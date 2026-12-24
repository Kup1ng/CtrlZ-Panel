package updates

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The operator's requests (p6-ops 6.2 item 5, 10.1): `:activate` and `:rollback` of a bundle and `:fetch` of a class. The admin has no
// route out and no way to write a bundle row, so each is a row the worker answers. The answer is `ok` or a code; the routes judge most of
// these first, and the worker judges again because the row is the only thing that crosses.

// The result codes of a request that are not codes of 6.6.
const (
	resultOK          = "ok"
	resultBundleState = "bundle_state"
	resultBelowMin    = "below_min_version"
	resultOfflineOnly = "class_offline_only"
	resultNoImporter  = "no_importer"
	// resultNothingDue answers a fetch of a class whose sources are all younger than their period. It is healthy, so it is no code of a class.
	resultNothingDue    = "nothing_due"
	maxRequestsPerTick  = 8
	fetchRequestFailure = string(CodeImportFailed)
)

// requests answers up to a few requests of the operators, oldest first.
func (e *Engine) requests(ctx context.Context) error {
	for i := 0; i < maxRequestsPerTick && ctx.Err() == nil; i++ {
		more, err := e.oneRequest(ctx)
		if err != nil || !more {
			return err
		}
	}
	return nil
}

// oneRequest takes the oldest open request. An activation is answered in the transaction that took it, because the row it changes is in
// that transaction, so a worker that dies in the middle leaves the request open and nothing done. A fetch and a rollback are long and
// have effects outside the transaction (files, the importer's own commits), so they end it first:
//
//   - a fetch is idempotent, so the answer is written afterwards and a worker that dies leaves the request open to be run again;
//   - a rollback is not (a second one goes back a second step), so the transaction that takes it writes its answer at once, as a failure,
//     and the result replaces that after the importer has run. A worker that dies in between leaves an answered request that says
//     `import_failed`, never one that runs again; the status page and the importer's own rows say where the content stands.
func (e *Engine) oneRequest(ctx context.Context) (bool, error) {
	var (
		fetch    *store.BundleRequest
		rollback *rollbackJob
		found    bool
	)
	err := e.db.Do(ctx, func(tx Tx) error {
		fetch, rollback, found = nil, nil, false
		r, ok, err := tx.BundleRequestNext()
		if err != nil || !ok {
			return err
		}
		found = true
		if r.Action == "fetch" {
			fetch = &r
			return nil
		}
		if r.Action == "rollback" {
			job, code := e.beginRollback(r)
			if code != "" {
				_, err := tx.BundleRequestDone(r.ID, e.now(), code)
				return err
			}
			if _, err := tx.BundleRequestDone(r.ID, e.now(), claimedCode); err != nil {
				return err
			}
			rollback = job
			return nil
		}
		code, err := e.handleActivate(tx, r)
		if err != nil {
			return err
		}
		_, err = tx.BundleRequestDone(r.ID, e.now(), code)
		return err
	})
	if err != nil || !found {
		return false, err
	}
	switch {
	case fetch != nil:
		code, err := e.fetchRequest(ctx, Class(fetch.Class))
		if err != nil {
			return false, err
		}
		err = e.db.Do(ctx, func(tx Tx) error {
			_, err := tx.BundleRequestDone(fetch.ID, e.now(), code)
			return err
		})
		return true, err
	case rollback != nil:
		return true, e.finishRollback(ctx, rollback)
	}
	return true, nil
}

// handleActivate answers an activation.
func (e *Engine) handleActivate(tx Tx, r store.BundleRequest) (string, error) {
	kind, ok := KindByName(r.Kind)
	class, known := ClassOfKind(kind)
	if !ok || !known || refusedOnImport(kind) || r.Action != "activate" {
		return string(CodeKindRefused), nil
	}
	spec, _ := specOf(class)
	return e.activate(tx, spec, r)
}

// activate names the version the node pages offer first, for a kind that stays staged (item 5). It installs nothing. A data kind goes to
// use when it is imported, so asking for it again is refused: the way back for those is `:rollback`.
func (e *Engine) activate(tx Tx, spec Spec, r store.BundleRequest) (string, error) {
	if spec.Data {
		return string(CodeKindRefused), nil
	}
	kn := KindName(spec.Kind)
	rows, err := tx.BundlesOfKind(kn, 64)
	if err != nil {
		return "", err
	}
	var target, active *store.Bundle
	for i := range rows {
		if rows[i].Version == r.Version {
			target = &rows[i]
		}
		if rows[i].State == "active" {
			active = &rows[i]
		}
	}
	switch {
	case target == nil:
		return resultBundleState, nil
	case target.State == "active":
		return resultOK, nil
	case target.State != "staged" && target.State != "previous":
		return resultBundleState, nil
	case active != nil && active.MinVersion != nil && target.Version < *active.MinVersion:
		// The version being named is older than the oldest the active one lets a rollback reach (4.3, CheckRollbackTarget).
		return resultBelowMin, nil
	}
	if err := tx.BundleActivate(kn, r.Version, e.now()); err != nil {
		if errors.Is(err, store.ErrBundleNotActivatable) || errors.Is(err, store.ErrNotFound) {
			return resultBundleState, nil
		}
		return "", err
	}
	// Naming a version is not a try of the class: only active_version moves, and the clock, the failures and the error stay as they are,
	// so a class that fails or is stale does not turn ok because an operator picked an older file.
	return resultOK, e.setActiveTx(tx, spec, r.Version)
}

// claimedCode is what a rollback request says from the moment the worker takes it until the importer has answered.
const claimedCode = string(CodeImportFailed)

// rollbackJob is a rollback request that passed the checks and was claimed.
type rollbackJob struct {
	id   uuid.UUID
	spec Spec
	imp  Importer
}

// beginRollback judges a rollback request (6.2 item 5): only filters, services and geoip have a previous version that is content, and
// nothing here publishes for it. A code answers the request at once.
func (e *Engine) beginRollback(r store.BundleRequest) (*rollbackJob, string) {
	kind, ok := KindByName(r.Kind)
	class, known := ClassOfKind(kind)
	if !ok || !known || refusedOnImport(kind) {
		return nil, string(CodeKindRefused)
	}
	spec, _ := specOf(class)
	if !spec.Data || spec.Class == ClassDNSRoot {
		return nil, string(CodeKindRefused)
	}
	imp, ok := e.importer[spec.Kind]
	if !ok {
		return nil, resultNoImporter
	}
	return &rollbackJob{id: r.ID, spec: spec, imp: imp}, ""
}

// finishRollback runs the importer's rollback outside every transaction of ours and writes what came of it: the request's answer, and
// active_version or the held note in the class's row. A rollback is not a try of the class (3.2 item 4: last_ok_at, the failures and
// last_error are the source's), so none of those move.
func (e *Engine) finishRollback(ctx context.Context, job *rollbackJob) error {
	r, lost, err := e.rollbackHoldingLease(ctx, job.imp)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// The request already says import_failed; the error is the machinery's, and is logged by the step.
		return err
	}
	if !r.Valid() {
		r = Failed(CodeImportFailed)
	}
	code := resultOK
	switch r.Outcome() {
	case OutcomeHeld:
		code = string(CodeHeld)
	case OutcomeFailed:
		code = string(r.Code())
	}
	err = e.db.Do(ctx, func(tx Tx) error {
		if _, err := tx.BundleRequestSettle(job.id, claimedCode, code); err != nil {
			return err
		}
		switch r.Outcome() {
		case OutcomeActivated:
			return e.setActiveTx(tx, job.spec, int64(r.Version()))
		case OutcomeHeld:
			return e.noteHeldTx(tx, job.spec, r.Reason())
		}
		return nil
	})
	if err == nil {
		e.alertDirty = true
	}
	if lost {
		// The verdict is written, but the lease is gone, so the pass ends here.
		return errors.Join(errLeaseLost, err)
	}
	return err
}

// rollbackHoldingLease is imp.Rollback with the lease kept. lost says the beat cancelled the importer: the pass must end (Tick reads
// errLeaseLost). Only an answer that is the cancel's doing (an error, an invalid or a failed result) is dropped, as importHoldingLease
// does; a rollback that finished and said Activated or Held is a fact of the importer's own tables, and is returned to be written (O3b-r5-1).
func (e *Engine) rollbackHoldingLease(ctx context.Context, imp Importer) (r Result, lost bool, err error) {
	hctx, stop := e.holdLease(ctx)
	defer stop()
	r, err = imp.Rollback(hctx)
	if hctx.Err() != nil && ctx.Err() == nil {
		if err != nil || !r.Valid() || r.Outcome() == OutcomeFailed {
			// The request stays answered import_failed, so the rollback is never run twice (O3b-r4-2).
			return Result{}, true, errors.Join(errLeaseLost, err)
		}
		return r, true, nil
	}
	return r, false, err
}

// setActiveTx writes the version a class runs, and nothing else of its row.
func (e *Engine) setActiveTx(tx Tx, spec Spec, version int64) error {
	return e.editClassTx(tx, spec, func(st *store.UpdateClass) {
		v := version
		st.ActiveVersion = &v
	})
}

// noteHeldTx shows why content waits for a person (CAT's approval page is the way out) without touching the try, the success or the
// failures of the class.
func (e *Engine) noteHeldTx(tx Tx, spec Spec, reason string) error {
	if reason == "" {
		reason = "held"
	}
	return e.editClassTx(tx, spec, func(st *store.UpdateClass) {
		st.LastError = string(CodeHeld)
		st.AvailableNote = reason
	})
}

func (e *Engine) editClassTx(tx Tx, spec Spec, edit func(*store.UpdateClass)) error {
	rows, err := tx.UpdateStatusAll()
	if err != nil {
		return err
	}
	for _, st := range rows {
		if Class(st.Class) != spec.Class {
			continue
		}
		edit(&st)
		_, err := tx.UpdateStatusSet(st)
		return err
	}
	return nil
}

// fetchRequest runs a class's online source now, on the operator's word, whether the class is switched on or not (the switch stops the
// clock, not a person). It answers `ok` or the code the run ended with. The error is a lost lease or a stopping worker: the request is
// not answered and the next pass takes it again.
func (e *Engine) fetchRequest(ctx context.Context, class Class) (string, error) {
	spec, ok := specOf(class)
	if !ok || class == ClassCertificate {
		return resultOfflineOnly, nil
	}
	if err := e.renew(ctx); err != nil {
		return "", err
	}
	answer, err := e.runClass(ctx, spec)
	switch {
	case errors.Is(err, errOffline):
		// The class has no source on this host (an offline-only install, or nothing registered): the page says so.
		return resultOfflineOnly, nil
	case ctx.Err() != nil || errors.Is(err, errLeaseLost):
		return "", errors.Join(err, ctx.Err())
	case err != nil:
		return fetchRequestFailure, nil
	case answer != "":
		return answer, nil
	}
	return resultOK, nil
}
