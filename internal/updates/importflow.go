package updates

import (
	"context"
	"errors"
	"io/fs"

	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// afterImport is item 5 of p6-ops 6.2: what happens to a file that was read. A refused file is recorded against its class. A staged file
// of a data kind goes to the kind's importer at once; any other kind stays staged, which makes it available to nodes and installs nothing.
// It returns the code the file ended with ("" for success, held included) so the upload rows can be answered. done says the file's
// outcome is written although err is errLeaseLost: an importer that finished while the beat was cancelling it (O3b-r6-1). The caller then
// closes the file as usual and ends the pass.
func (e *Engine) afterImport(ctx context.Context, res importResult, origin Origin) (code Code, done bool, err error) {
	if res.code != "" {
		e.log.Warn("bundle refused", logattr.Enum("code", res.code))
		// A file the scheduler fetched is recorded by the scheduler, once, with its backoff: recording here too would count one failure twice.
		if res.class != "" && origin != OriginMirror {
			return res.code, false, e.record(ctx, res.class, outcome{code: res.code})
		}
		return res.code, false, nil
	}
	if !res.staged || res.m == nil {
		if res.m != nil && res.rowState == "active" {
			// The same file again changes nothing in the tree, but a pass that cut off after BundleActivate never wrote the class row.
			return "", false, e.catchUp(ctx, res)
		}
		return "", false, nil // the same file again, changes nothing
	}
	spec, _ := specOf(res.class)
	kn := KindName(res.kind)
	version := int64(res.m.Version)
	if !spec.Data {
		return "", false, e.record(ctx, res.class, outcome{staged: version, tag: res.m.Tag})
	}
	imp, ok := e.importer[res.kind]
	if !ok {
		// CAT's importer is not registered in this build: the files wait staged and the class says why.
		return "", false, e.record(ctx, res.class, outcome{held: "no_importer", staged: version})
	}
	br, err := openRoot(e.cfg.BundlesDir)
	if err != nil {
		return "", false, e.undoStage(ctx, res, err)
	}
	defer br.Close()
	sub, err := br.OpenRoot(versionDir(res.kind, res.m.Version))
	if err != nil {
		return "", false, e.undoStage(ctx, res, err)
	}
	defer sub.Close()
	// The importer may read a large directory for longer than a lease lasts.
	r, lost, err := e.importHoldingLease(ctx, imp, sub.FS(), res.m, origin)
	if errors.Is(err, errLeaseLost) {
		// The lease is gone and another worker may already hold the same inbox file, its staged row and its directory: this worker
		// writes nothing and deletes nothing. The row stays staged and the file stays in the inbox, so the holder sends it again (O3b-r5-3).
		return "", false, err
	}
	if err != nil {
		// The importer could not continue (a store that is down, a cancelled context). The staged row is taken back, so the file that
		// stays in the inbox is read again and imported, and not found "unchanged".
		return "", false, e.undoStage(ctx, res, err)
	}
	o, err := e.resultOutcome(ctx, spec, kn, version, res.reoffer, r)
	if err != nil {
		// A lost lease stays on the error: the pass ends there whatever the store says now (O3b-r1-4).
		return "", false, errors.Join(err, lostErr(lost))
	}
	o.staged = version
	if o.code != "" && origin == OriginMirror {
		return o.code, lost, lostErr(lost)
	}
	if err := e.record(ctx, spec.Class, o); err != nil {
		return "", false, errors.Join(err, lostErr(lost))
	}
	return o.code, lost, lostErr(lost)
}

// catchUp writes the class row of a file whose own row is the active one but whose class row names another version: the second window
// of O3b-r1-5 (the row was activated, the write of the class row failed, and the file came again as "the same file"). A class row that
// already names the version, a class whose row the panel's Publish moves, and a kind with no class row are left alone.
func (e *Engine) catchUp(ctx context.Context, res importResult) error {
	spec, ok := specOf(res.class)
	if !ok || !spec.Data || spec.Published {
		return nil
	}
	version, now := int64(res.m.Version), e.now()
	var wrote bool
	err := e.db.Do(ctx, func(tx Tx) error {
		wrote = false
		rows, err := tx.UpdateStatusAll()
		if err != nil {
			return blink(err)
		}
		for _, st := range rows {
			if Class(st.Class) != spec.Class || (st.ActiveVersion != nil && *st.ActiveVersion == version) {
				continue
			}
			wrote = true
			_, err := tx.UpdateStatusSet(applyOutcome(spec, st, outcome{version: version, staged: version, tag: res.m.Tag}, now))
			return err
		}
		return nil
	})
	if err == nil && wrote {
		e.noteStreak(spec.Class, outcome{}, now)
	}
	return err
}

// lostErr is errLeaseLost when the lease went while the importer ran, and nil otherwise.
func lostErr(lost bool) error {
	if lost {
		return errLeaseLost
	}
	return nil
}

// blink marks an error of a store READ, so that a store that stumbles is no strike on a good file (O3b-r5-2, r6-2). Only reads carry it:
// 6.2 item 3 counts a store that refuses a write as a strike, and a write that is always refused must not send the same file to the
// importer on every pass (O3b-r1-5).
func blink(err error) error {
	if err == nil {
		return nil
	}
	return errors.Join(errStoreBlink, err)
}

// blinkRead marks a failed read, except a row that is not there, which is an answer.
func blinkRead(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return err
	}
	return blink(err)
}

// importHoldingLease is imp.Import with the lease kept for as long as it runs; the beat ends with the call even when the importer panics.
// lost says the beat cancelled the importer: the pass must end. Only an answer that is the cancel's doing (an error, an invalid or a
// failed result) is dropped, as errLeaseLost; an import that finished and said Activated, Held or Unchanged is a fact of the importer's
// own tables and is returned to be written, as rollbackHoldingLease does (O3b-r6-1, r6-3).
func (e *Engine) importHoldingLease(ctx context.Context, imp Importer, files fs.FS, m *Manifest, origin Origin) (r Result, lost bool, err error) {
	hctx, stop := e.holdLease(ctx)
	defer stop()
	r, err = imp.Import(hctx, files, m, origin)
	if hctx.Err() != nil && ctx.Err() == nil {
		if err != nil || !r.Valid() || r.Outcome() == OutcomeFailed {
			// What it answered is what the cancel did to it, not a verdict on the file: the staged row is taken back by the caller and the
			// file is read again.
			return Result{}, true, errLeaseLost
		}
		return r, true, nil
	}
	return r, false, err
}

// resultOutcome carries out what an importer answered and says what the class row should record. A failed import marks the bundle row
// failed (a file's row only: the online path has none, version 0), and an activation of a kind the worker does not publish makes the
// file's own row the active one.
func (e *Engine) resultOutcome(ctx context.Context, spec Spec, kn string, version int64, reoffer bool, r Result) (outcome, error) {
	if !r.Valid() {
		r = Failed(CodeImportFailed)
	}
	now := e.now()
	switch r.Outcome() {
	case OutcomeActivated:
		if version > 0 && !spec.Published {
			err := e.db.Do(ctx, func(tx Tx) error { return tx.BundleActivate(kn, version, now) })
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return outcome{}, err
			}
		}
		return outcome{version: int64(r.Version())}, nil
	case OutcomeHeld:
		held := r.Reason()
		if held == "" {
			held = "held"
		}
		return outcome{held: held}, nil
	case OutcomeUnchanged:
		if reoffer && version > 0 && !spec.Published {
			// A staged row that goes to the importer again is one whose answer was never written: the importer may have activated it and
			// the BundleActivate or the class row failed after that. Unchanged then means "I already hold it", which is the activation
			// the rows missed, so the file's row is made active (idempotent when it already is) and the class row records the version
			// (O3b-r1-5). A row the store will not activate (failed, gone) records nothing.
			err := e.db.Do(ctx, func(tx Tx) error { return tx.BundleActivate(kn, version, now) })
			switch {
			case err == nil:
				return outcome{version: version}, nil
			case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrBundleNotActivatable):
				return outcome{}, nil
			}
			return outcome{}, err
		}
		return outcome{}, nil
	}
	code := r.Code()
	if version > 0 {
		err := e.db.Do(ctx, func(tx Tx) error {
			b, err := tx.BundleGet(kn, version)
			if err != nil {
				return blinkRead(err)
			}
			_, err = tx.BundleSetState(b.ID, "failed", nil, string(code))
			return err
		})
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return outcome{}, err
		}
	}
	e.log.Warn("import failed", logattr.Enum("code", code))
	return outcome{code: code}, nil
}

// undoStage removes the version a file added when the importer could not run, so the same file can be imported again. cause is returned
// as the error, joined with a failure of the undo itself.
func (e *Engine) undoStage(ctx context.Context, res importResult, cause error) error {
	kn, version := KindName(res.kind), int64(res.m.Version)
	gone := false
	err := e.db.Do(ctx, func(tx Tx) error {
		gone = false // a retried transaction starts again
		b, err := tx.BundleGet(kn, version)
		if err != nil {
			return err
		}
		// BundleDelete leaves an active or previous row alone and says so. The files go only with a row that was deleted: another
		// worker holding the lease may have imported and activated this version since (O3b-r4-4).
		gone, err = tx.BundleDelete(b.ID)
		return err
	})
	if err == nil && gone {
		if br, oerr := openRoot(e.cfg.BundlesDir); oerr == nil {
			removeAll(br, versionDir(res.kind, res.m.Version))
			_ = br.Close()
		}
	}
	return errors.Join(cause, err)
}
