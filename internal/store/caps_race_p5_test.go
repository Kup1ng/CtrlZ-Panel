package store_test

import (
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The race drivers of the filter mode preview (docs/specs/p5-analytics.md 9). A job is claimed by the worker that River hands it to
// and ended by that worker or by a sweep, so the claim and the end are the statements several actors race for.

func p5Drivers() map[string]func(*testing.T, *raceEnv) {
	return map[string]func(*testing.T, *raceEnv){
		"preview.claim": drivePreviewClaim,
		"preview.end":   drivePreviewEnd,
	}
}

// previewJobOf is the job the seed gave tenant A, made a queued one with no result row (a finish makes its own).
func previewJobOf(t *testing.T, e *raceEnv) uuid.UUID {
	t.Helper()
	e.exec(t, `DELETE FROM ctrlz.filter_preview_results`)
	e.exec(t, `UPDATE ctrlz.filter_preview_jobs SET status = 'queued', from_mode = 'strict', to_mode = 'relaxed'`)
	var id uuid.UUID
	if err := e.super.QueryRow(e.ctx, `SELECT id FROM ctrlz.filter_preview_jobs WHERE tenant_id = $1`, e.A.Tenant).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// drivePreviewClaim: a claim makes a queued job running and a second claim of a running job is the retry of the same work, so every
// spender proceeds; what no claim may do is revive a job that has ended.
func drivePreviewClaim(t *testing.T, e *raceEnv) {
	id := previewJobOf(t, e)
	claim := func(i int, hold func()) (bool, error) {
		var w store.Won
		err := e.worker.WithTenant(e.ctx, e.A.Tenant, store.TxOpts{}, func(tx store.Tx) (err error) {
			hold()
			_, w, err = tx.PreviewClaim(id, 1)
			return err
		})
		return w.Yes(), err
	}
	if got := wins(t, spenders, claim); got != spenders {
		t.Errorf("%d of %d claims of a live job proceeded", got, spenders)
	}
	if err := e.worker.WithTenant(e.ctx, e.A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
		w, err := tx.PreviewEnd(id, store.PreviewFailed, "internal")
		if err == nil && !w.Yes() {
			t.Error("a running job could not be ended")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if over := wins(t, spenders, claim); over != 0 {
		t.Errorf("%d claims revived an ended job", over)
	}
	// B's job is not A's to claim.
	var other uuid.UUID
	if err := e.super.QueryRow(e.ctx, `SELECT id FROM ctrlz.filter_preview_jobs WHERE tenant_id = $1`, e.B.Tenant).Scan(&other); err != nil {
		t.Fatal(err)
	}
	if err := e.worker.WithTenant(e.ctx, e.A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
		_, w, err := tx.PreviewClaim(other, 1)
		if err == nil && w.Yes() {
			t.Error("a job of another tenant was claimed")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// drivePreviewEnd: the worker's finish, its end with a failure and the sweep's end race for one running job, and exactly one of them
// ends it; a result row exists only for the finish that won.
func drivePreviewEnd(t *testing.T, e *raceEnv) {
	for _, winner := range []string{"finish", "end"} {
		id := previewJobOf(t, e)
		if err := e.worker.WithTenant(e.ctx, e.A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
			_, w, err := tx.PreviewClaim(id, 1)
			if err == nil && !w.Yes() {
				t.Error("claim lost")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		got := wins(t, spenders, func(i int, hold func()) (bool, error) {
			var w store.Won
			err := e.worker.WithTenant(e.ctx, e.A.Tenant, store.TxOpts{}, func(tx store.Tx) (err error) {
				hold()
				if (i%2 == 0) == (winner == "finish") {
					w, err = tx.PreviewFinish(id, 0.5, []byte(`{}`))
				} else {
					w, err = tx.PreviewEnd(id, store.PreviewFailed, "interrupted")
				}
				return err
			})
			return w.Yes(), err
		})
		if got != 1 {
			t.Errorf("%s: %d spenders ended one job, want exactly 1", winner, got)
		}
		results := e.count(t, `SELECT count(*) FROM ctrlz.filter_preview_results WHERE job_id = $1`, id)
		done := e.count(t, `SELECT count(*) FROM ctrlz.filter_preview_jobs WHERE id = $1 AND status = 'done'`, id)
		if results != done {
			t.Errorf("%s: %d result rows for %d done jobs", winner, results, done)
		}
	}
}
