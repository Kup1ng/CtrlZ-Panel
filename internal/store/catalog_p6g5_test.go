package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// T-361 (P6G5, p6-catalog 5.5 row 2): the two statements that write the state of a source around the stale alert, on Postgres. The importer tests run the
// same rules on a fake database; this one runs the SQL. Container test: it runs on GitHub (D69).

type sourceStateRow struct {
	state    string
	failures int32
	checked  time.Time
}

func readSourceState(t *testing.T, ctx context.Context, db *testpg.DB, id string) sourceStateRow {
	t.Helper()
	var r sourceStateRow
	if err := db.Scan(ctx, `SELECT state, failures, last_checked_at FROM ctrlz.catalog_sources WHERE id = $1`, []any{id}, &r.state, &r.failures, &r.checked); err != nil {
		t.Fatalf("the row of source %s: %v", id, err)
	}
	return r
}

// Mutations: the move without `AND state = $2` (a `failing` row becomes `stale`, the second step below); the move that also writes last_checked_at
// (the third step); the check that writes `ok` over a `stale` row (the first step: the row flaps, F1 of the review); a check that keeps `stale` for any
// state it is given (the `failing` step); a check that never lets a row leave `stale` (the recovery step).
func TestCatalogSourceStateMoveIsGuardedAndACheckKeepsStale(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if err := g.CatalogSourceEnsure("nocoin", "filters"); err != nil {
			return err
		}
		if err := g.CatalogSourceChecked("nocoin", "ok", 0, nil, nil, true, nil); err != nil {
			return err
		}
		ok, err := g.CatalogSourceStateMove("nocoin", "ok", "stale")
		if err != nil || !ok {
			t.Fatalf("ok to stale: %v %v", ok, err)
		}
		return nil
	})
	if r := readSourceState(t, ctx, db, "nocoin"); r.state != "stale" {
		t.Fatalf("after the move the row is %q, want stale", r.state)
	}

	// A check that brings the same bytes ends ok and must not write ok over the stale row.
	global(t, ctx, worker, func(g store.GlobalTx) error {
		return g.CatalogSourceChecked("nocoin", "ok", 0, nil, nil, true, nil)
	})
	if r := readSourceState(t, ctx, db, "nocoin"); r.state != "stale" {
		t.Fatalf("a check that ended ok over a stale row left it %q, want stale", r.state)
	}

	// A failed check is written as given: failing wins over stale.
	global(t, ctx, worker, func(g store.GlobalTx) error {
		code := "http_500"
		return g.CatalogSourceChecked("nocoin", "failing", 2, &code, nil, false, nil)
	})
	failing := readSourceState(t, ctx, db, "nocoin")
	if failing.state != "failing" || failing.failures != 2 {
		t.Fatalf("a failed check over a stale row: %q with %d failures, want failing with 2", failing.state, failing.failures)
	}

	// The compare-and-set: a move from `ok` finds a `failing` row, moves nothing and writes nothing (not the state, not the failure count, not the time).
	global(t, ctx, worker, func(g store.GlobalTx) error {
		moved, err := g.CatalogSourceStateMove("nocoin", "ok", "stale")
		if err != nil || moved {
			t.Fatalf("a move from ok over a failing row: moved %v, err %v, want false", moved, err)
		}
		return nil
	})
	if r := readSourceState(t, ctx, db, "nocoin"); r != failing {
		t.Fatalf("a refused move changed the row: %+v, was %+v", r, failing)
	}

	// A recovered check ends ok (the sync marks it stale again when the revision is still old), and a move that goes through writes the state only.
	global(t, ctx, worker, func(g store.GlobalTx) error {
		return g.CatalogSourceChecked("nocoin", "ok", 0, nil, nil, true, nil)
	})
	recovered := readSourceState(t, ctx, db, "nocoin")
	if recovered.state != "ok" || recovered.failures != 0 {
		t.Fatalf("a recovered check: %q with %d failures, want ok with 0", recovered.state, recovered.failures)
	}
	global(t, ctx, worker, func(g store.GlobalTx) error {
		moved, err := g.CatalogSourceStateMove("nocoin", "ok", "stale")
		if err != nil || !moved {
			t.Fatalf("ok to stale after the recovery: moved %v, err %v", moved, err)
		}
		return nil
	})
	if r := readSourceState(t, ctx, db, "nocoin"); r.state != "stale" || !r.checked.Equal(recovered.checked) {
		t.Fatalf("a move wrote more than the state: %+v, was %+v", r, recovered)
	}
}
