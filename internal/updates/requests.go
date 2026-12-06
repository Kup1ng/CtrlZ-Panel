package updates

import (
	"context"
	"errors"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The operator's requests (p6-ops 6.2 item 5, 10.1): `:activate` and `:rollback` of a bundle and `:fetch` of a class. The admin has no
// route out and no way to write a bundle row, so each is a row the worker answers. The answer is `ok` or a code; the routes judge most of
// these first, and the worker judges again because the row is the only thing that crosses.

// The result codes of a request that are not codes of 6.6.
const (
	resultOK            = "ok"
	resultBundleState   = "bundle_state"
	resultBelowMin      = "below_min_version"
	resultOfflineOnly   = "class_offline_only"
	resultNoImporter    = "no_importer"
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

// oneRequest takes the oldest open request. An activation or a rollback is answered in the transaction that took it, so a worker that
// dies in the middle leaves the request open; a fetch is long, so the transaction ends first and a second one writes the answer.
func (e *Engine) oneRequest(ctx context.Context) (bool, error) {
	var fetch *store.BundleRequest
	var found bool
	err := e.db.Do(ctx, func(tx Tx) error {
		fetch, found = nil, false
		r, ok, err := tx.BundleRequestNext()
		if err != nil || !ok {
			return err
		}
		found = true
		if r.Action == "fetch" {
			fetch = &r
			return nil
		}
		code, err := e.handleBundleRequest(ctx, tx, r)
		if err != nil {
			return err
		}
		_, err = tx.BundleRequestDone(r.ID, e.now(), code)
		return err
	})
	if err != nil || !found {
		return false, err
	}
	if fetch == nil {
		return true, nil
	}
	code := e.fetchRequest(ctx, Class(fetch.Class))
	err = e.db.Do(ctx, func(tx Tx) error {
		_, err := tx.BundleRequestDone(fetch.ID, e.now(), code)
		return err
	})
	return true, err
}

// handleBundleRequest answers an activation or a rollback.
func (e *Engine) handleBundleRequest(ctx context.Context, tx Tx, r store.BundleRequest) (string, error) {
	kind, ok := KindByName(r.Kind)
	class, known := ClassOfKind(kind)
	if !ok || !known || refusedOnImport(kind) {
		return string(CodeKindRefused), nil
	}
	spec, _ := specOf(class)
	switch r.Action {
	case "activate":
		return e.activate(tx, spec, r)
	case "rollback":
		return e.rollback(ctx, tx, spec)
	}
	return string(CodeKindRefused), nil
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
	return resultOK, e.recordTx(tx, spec, outcome{version: r.Version}, e.now())
}

// rollback hands the request to the kind's importer (6.2 item 5): only filters, services and geoip have a previous version that is
// content, and nothing here publishes for it. The importer's own store work happens beside this transaction, which holds only the request.
func (e *Engine) rollback(ctx context.Context, tx Tx, spec Spec) (string, error) {
	if !spec.Data || spec.Class == ClassDNSRoot {
		return string(CodeKindRefused), nil
	}
	imp, ok := e.importer[spec.Kind]
	if !ok {
		return resultNoImporter, nil
	}
	r, err := imp.Rollback(ctx)
	if err != nil {
		return "", err
	}
	if !r.Valid() {
		r = Failed(CodeImportFailed)
	}
	now := e.now()
	switch r.Outcome() {
	case OutcomeActivated:
		if err := e.recordTx(tx, spec, outcome{version: int64(r.Version())}, now); err != nil {
			return "", err
		}
		e.alertDirty = true
		return resultOK, nil
	case OutcomeHeld:
		return string(CodeHeld), e.recordTx(tx, spec, outcome{held: r.Reason()}, now)
	case OutcomeUnchanged:
		return resultOK, nil
	}
	e.alertDirty = true
	return string(r.Code()), e.recordTx(tx, spec, outcome{code: r.Code()}, now)
}

// fetchRequest runs a class's online source now, on the operator's word, whether the class is switched on or not (the switch stops the
// clock, not a person). It answers `ok` or the code the run ended with.
func (e *Engine) fetchRequest(ctx context.Context, class Class) string {
	spec, ok := specOf(class)
	if !ok || class == ClassCertificate {
		return resultOfflineOnly
	}
	code, err := e.runClass(ctx, spec)
	switch {
	case errors.Is(err, errOffline):
		// The class has no source on this host (an offline-only install, or nothing registered): the page says so.
		return resultOfflineOnly
	case err != nil:
		return fetchRequestFailure
	case code != "":
		return string(code)
	}
	return resultOK
}
