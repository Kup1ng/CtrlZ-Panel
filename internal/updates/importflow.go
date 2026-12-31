package updates

import (
	"context"
	"errors"
	"io/fs"

	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// noteNoImporter is the note of a held class whose file is staged and was never read, because the worker had no importer for its kind. It is
// named apart from the other held notes because no person's decision answers it (heldForAPerson).
const noteNoImporter = "no_importer"

// afterImport is item 5 of p6-ops 6.2: what happens to a file that was read. A refused file is recorded against its class. A staged file
// of a data kind goes to the kind's importer at once; any other kind stays staged, which makes it available to nodes and installs nothing.
// It returns the code the file ended with ("" for success, held included) so the upload rows can be answered. done says the file's
// outcome is written although err is errLeaseLost: an importer that finished while the beat was cancelling it (O3b-r6-1). The caller then
// closes the file as usual and ends the pass.
//
// sum is the SHA-256 the file is named by in the inbox, for the log lines.
func (e *Engine) afterImport(ctx context.Context, res importResult, sum []byte, origin Origin) (code Code, done bool, err error) {
	if res.code != "" {
		// With no class and no alert for a forged file, the line is what an operator has to go on: which file (the hash of a signed bundle
		// is no secret) and how it arrived (upload, cli or mirror).
		e.log.Warn("bundle refused", logattr.SHA256("sha256", sum), logattr.Enum("code", res.code), logattr.Enum("origin", origin))
		// A file the scheduler fetched is recorded by the scheduler, once, with its backoff: recording here too would count one failure twice.
		if res.class != "" && origin != OriginMirror {
			return res.code, false, e.record(ctx, res.class, outcome{code: res.code})
		}
		return res.code, false, nil
	}
	if !res.staged || res.m == nil {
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
		return "", false, e.record(ctx, res.class, outcome{held: noteNoImporter, staged: version})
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
	o := resultOutcome(version, r)
	o.staged = version
	if o.code != "" {
		// The file's row says failed and the class row counts the failure in one transaction: a write that fails between them would leave
		// a failed row the next pass takes for "the same file again", and the class would never hear of it (O3b-r1-2). A mirror file has no
		// class row to write: the scheduler records its failure, once, with its backoff.
		// Closed before the directory is removed under it.
		_ = sub.Close()
		if err := e.failAndRecord(ctx, spec, res.kind, version, sum, o, origin != OriginMirror); err != nil {
			// A lost lease stays on the error: the pass ends there whatever the store says now (O3b-r1-4).
			return "", false, errors.Join(err, lostErr(lost))
		}
		return o.code, lost, lostErr(lost)
	}
	if r.Valid() && r.Outcome() == OutcomeActivated && version > 0 && !spec.Published {
		// The file's row and the class row move together: a write that fails between them would leave a row that is active while the
		// class row names another version, and nothing can tell that from a later state (a rollback, an online activation) (O3b-r1-3).
		err = e.activateAndRecord(ctx, spec, kn, version, o)
	} else {
		err = e.record(ctx, spec.Class, o)
	}
	if err != nil {
		return "", false, errors.Join(err, lostErr(lost))
	}
	return o.code, lost, lostErr(lost)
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

// activateAndRecord makes the file's own row the active one and writes the class row in one transaction. A row the store no longer has is
// no reason to keep the class row from the importer's answer; any other refusal rolls both back, so the file (still staged, still in the
// inbox) goes to the importer again, which answers Activated for what it holds.
func (e *Engine) activateAndRecord(ctx context.Context, spec Spec, kn string, version int64, o outcome) error {
	now := e.now()
	err := e.db.Do(ctx, func(tx Tx) error {
		if err := tx.BundleActivate(kn, version, now); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		return e.recordTx(tx, spec, o, now)
	})
	if err == nil {
		e.noteStreak(spec.Class, o, now)
	}
	return err
}

// failAndRecord marks the file's own row failed and, when record is set, writes the class row in the same transaction. A row the store no
// longer has is no reason to keep the class row from the importer's answer.
//
// Once that is written the version's directory goes: the inbox file is removed, the same file offered again changes nothing and no request can
// activate a failed row, so nothing would read it before retention did. Not when the write fails, since the row stays staged and the file that
// comes again is not placed again for a staged row. Not for a row that was in use, either.
func (e *Engine) failAndRecord(ctx context.Context, spec Spec, kind Kind, version int64, sum []byte, o outcome, record bool) error {
	now := e.now()
	kn := KindName(kind)
	e.log.Warn("import failed", logattr.SHA256("sha256", sum), logattr.Enum("code", o.code))
	unused := false
	err := e.db.Do(ctx, func(tx Tx) error {
		unused = false // a retried transaction starts again
		if version > 0 {
			b, err := tx.BundleGet(kn, version)
			switch {
			case err == nil:
				unused = b.State == "staged" || b.State == "failed"
				if _, err := tx.BundleSetState(b.ID, "failed", nil, string(o.code)); err != nil {
					return err
				}
			case errors.Is(err, store.ErrNotFound):
				unused = true
			default:
				return blinkRead(err)
			}
		}
		if !record {
			return nil
		}
		return e.recordTx(tx, spec, o, now)
	})
	if err == nil && record {
		e.noteStreak(spec.Class, o, now)
	}
	if err == nil && unused {
		e.removeVersion(kind, uint64(version))
	}
	return err
}

// removeVersion deletes a version's directory, as far as it can: one that stays has a failed row or none, and retention or the start removes it.
func (e *Engine) removeVersion(kind Kind, version uint64) {
	br, err := openRoot(e.cfg.BundlesDir)
	if err != nil {
		return
	}
	defer br.Close()
	removeAll(br, versionDir(kind, version))
}

// resultOutcome says what the class row should record for what an importer answered. A failure of a file is written by failAndRecord
// (its row is the file's; version 0 is the online path, which has none and whose failure the scheduler records). The activation of the
// file's own row, for a kind the worker does not publish, is activateAndRecord's, so that it shares a transaction with the class row.
// Unchanged of an imported file is "nothing was applied": it never activates a row and never clears a failure, a held note or the
// class's age, because the panel records nothing for it (p6-ops 6.4; O3b-r1-1, r1-3). An importer that already holds a re-offered file's
// content answers Activated. The online path's Unchanged is a good fetch of a source with nothing new, and stays a success.
func resultOutcome(version int64, r Result) outcome {
	if !r.Valid() {
		r = Failed(CodeImportFailed)
	}
	switch r.Outcome() {
	case OutcomeActivated:
		return outcome{version: int64(r.Version())}
	case OutcomeHeld:
		held := r.Reason()
		if held == "" {
			held = "held"
		}
		return outcome{held: held}
	case OutcomeUnchanged:
		return outcome{unchanged: version > 0}
	}
	return outcome{code: r.Code()}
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
		e.removeVersion(res.kind, res.m.Version)
	}
	return errors.Join(cause, err)
}
