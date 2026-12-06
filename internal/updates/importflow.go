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
// It returns the code the file ended with ("" for success, held included) so the upload rows can be answered.
func (e *Engine) afterImport(ctx context.Context, res importResult, origin Origin) (Code, error) {
	if res.code != "" {
		e.log.Warn("bundle refused", logattr.Enum("code", res.code))
		// A file the scheduler fetched is recorded by the scheduler, once, with its backoff: recording here too would count one failure twice.
		if res.class != "" && origin != OriginMirror {
			return res.code, e.record(ctx, res.class, outcome{code: res.code})
		}
		return res.code, nil
	}
	if !res.staged || res.m == nil {
		return "", nil // the same file again, changes nothing
	}
	spec, _ := specOf(res.class)
	kn := KindName(res.kind)
	version := int64(res.m.Version)
	if !spec.Data {
		return "", e.record(ctx, res.class, outcome{staged: version, tag: res.m.Tag})
	}
	imp, ok := e.importer[res.kind]
	if !ok {
		// CAT's importer is not registered in this build: the files wait staged and the class says why.
		return "", e.record(ctx, res.class, outcome{held: "no_importer", staged: version})
	}
	br, err := openRoot(e.cfg.BundlesDir)
	if err != nil {
		return "", e.undoStage(ctx, res, err)
	}
	defer br.Close()
	sub, err := br.OpenRoot(versionDir(res.kind, res.m.Version))
	if err != nil {
		return "", e.undoStage(ctx, res, err)
	}
	defer sub.Close()
	// The importer may read a large directory for longer than a lease lasts.
	r, err := e.importHoldingLease(ctx, imp, sub.FS(), res.m, origin)
	if errors.Is(err, errLeaseLost) {
		// The lease is gone and another worker may already hold the same inbox file, its staged row and its directory: this worker
		// writes nothing and deletes nothing. The row stays staged and the file stays in the inbox, so the holder sends it again (O3b-r5-3).
		return "", err
	}
	if err != nil {
		// The importer could not continue (a store that is down, a cancelled context). The staged row is taken back, so the file that
		// stays in the inbox is read again and imported, and not found "unchanged".
		return "", e.undoStage(ctx, res, err)
	}
	o, err := e.resultOutcome(ctx, spec, kn, version, r)
	if err != nil {
		return "", err
	}
	o.staged = version
	if o.code != "" && origin == OriginMirror {
		return o.code, nil
	}
	return o.code, e.record(ctx, spec.Class, o)
}

// importHoldingLease is imp.Import with the lease kept for as long as it runs; the beat ends with the call even when the importer panics.
func (e *Engine) importHoldingLease(ctx context.Context, imp Importer, files fs.FS, m *Manifest, origin Origin) (Result, error) {
	hctx, stop := e.holdLease(ctx)
	defer stop()
	r, err := imp.Import(hctx, files, m, origin)
	if hctx.Err() != nil && ctx.Err() == nil && (err != nil || !r.Valid() || r.Outcome() == OutcomeFailed) {
		// The lease was lost under the importer and what it answered is what the cancel did to it, not a verdict on the file: the staged
		// row is taken back by the caller and the file is read again.
		return Result{}, errLeaseLost
	}
	return r, err
}

// resultOutcome carries out what an importer answered and says what the class row should record. A failed import marks the bundle row
// failed (a file's row only: the online path has none, version 0), and an activation of a kind the worker does not publish makes the
// file's own row the active one.
func (e *Engine) resultOutcome(ctx context.Context, spec Spec, kn string, version int64, r Result) (outcome, error) {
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
		return outcome{}, nil
	}
	code := r.Code()
	if version > 0 {
		err := e.db.Do(ctx, func(tx Tx) error {
			b, err := tx.BundleGet(kn, version)
			if err != nil {
				return err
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
