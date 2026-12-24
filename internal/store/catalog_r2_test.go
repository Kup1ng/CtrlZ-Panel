package store_test

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// Review round 2 of M1 (p6-m1): the age of a running request counts from its take, a missing JSON document is the empty object, the newest retired
// row is not work for ever, and a clean stop leaves no common domain behind. Container tests: they run on GitHub (D69).

// TestCatalogRequestWaitingInTheQueueIsNotInterrupted (M1-r2-5): a request that was queued long ago and taken just now is not failed by the hourly
// bound, and its answer is recorded; one that was taken long ago and never answered is.
func TestCatalogRequestWaitingInTheQueueIsNotInterrupted(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	admin := db.Store(ctx, t, store.RoleAdmin)
	op := uuid.MustParse(p6Operator)
	var id uuid.UUID
	global(t, ctx, admin, func(g store.GlobalTx) error {
		var err error
		id, _, err = g.CatalogRequestQueue("restore", []byte(`{"source":"base"}`), digest("restore"), op)
		return err
	})
	// The request waited 40 minutes behind a build, longer than the bound of the hourly call.
	if err := db.Exec(ctx, `UPDATE ctrlz.catalog_requests SET created_at = now() - interval '40 minutes' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	global(t, ctx, worker, func(g store.GlobalTx) error {
		r, ok, err := g.CatalogRequestTake()
		if err != nil || !ok || r.ID != id {
			t.Fatalf("take: %+v %v %v", r, ok, err)
		}
		return nil
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if n, err := g.CatalogRequestsInterrupted(20 * time.Minute); err != nil || n != 0 {
			t.Errorf("a request taken just now was failed because it was queued long ago: %d %v", n, err)
		}
		return nil
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if ok, err := g.CatalogRequestFinish(id, "done", nil); err != nil || !ok {
			t.Errorf("the answer of the running request was lost: %v %v", ok, err)
		}
		return nil
	})
	// A second request taken 40 minutes ago whose worker died is failed.
	var dead uuid.UUID
	global(t, ctx, admin, func(g store.GlobalTx) error {
		var err error
		dead, _, err = g.CatalogRequestQueue("restore", []byte(`{"source":"other"}`), digest("restore2"), op)
		return err
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		_, _, err := g.CatalogRequestTake()
		return err
	})
	if err := db.Exec(ctx, `UPDATE ctrlz.catalog_requests SET started_at = now() - interval '40 minutes' WHERE id = $1`, dead); err != nil {
		t.Fatal(err)
	}
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if n, err := g.CatalogRequestsInterrupted(20 * time.Minute); err != nil || n != 1 {
			t.Errorf("a request taken long ago and never answered: %d %v", n, err)
		}
		return nil
	})
}

// TestCatalogNilDocumentsAreTheEmptyObject (M1-r2-3): params, inputs and report are NOT NULL jsonb columns, and an explicit NULL does not take the
// column default, so a caller with nothing to say must not be refused with a constraint error.
func TestCatalogNilDocumentsAreTheEmptyObject(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	admin := db.Store(ctx, t, store.RoleAdmin)
	global(t, ctx, admin, func(g store.GlobalTx) error {
		id, created, err := g.CatalogRequestQueue("rebuild", nil, digest("nil"), uuid.MustParse(p6Operator))
		if err != nil || !created {
			t.Fatalf("a request with no parameters: %v %v", created, err)
		}
		r, ok, err := g.CatalogRequestGet(id)
		if err != nil || !ok || string(r.Params) != "{}" {
			t.Errorf("the parameters of the request: %q %v %v", r.Params, ok, err)
		}
		return nil
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		v, err := g.CatalogVersionStage(digest("key")[:16], nil, "schedule", nil)
		if err != nil {
			t.Fatalf("a version staged with no inputs: %v", err)
		}
		if err := g.CatalogVersionBuilt(v, nil, 5); err != nil {
			t.Fatalf("a version built with no report: %v", err)
		}
		got, ok, err := g.CatalogVersionGet(v)
		if err != nil || !ok || string(got.Inputs) != "{}" || string(got.Report) != "{}" {
			t.Errorf("the version: inputs %q report %q %v %v", got.Inputs, got.Report, ok, err)
		}
		return nil
	})
}

// TestCatalogVersionsDueNeverListsTheRowThatCannotBeDropped (M1-r2-2): the newest retired or failed row is kept for ever by CatalogVersionDrop (its
// number was on the wire), so past 90 days it is not work; an older row past 90 days is.
func TestCatalogVersionsDueNeverListsTheRowThatCannotBeDropped(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	for _, v := range []int{1, 2} {
		if err := db.Exec(ctx, `INSERT INTO ctrlz.catalog_versions (version, key, state, retired_at) VALUES ($1, decode(repeat('01', 16), 'hex'), 'failed', now() - interval '91 days')`, v); err != nil {
			t.Fatal(err)
		}
	}
	global(t, ctx, worker, func(g store.GlobalTx) error {
		due, err := g.CatalogVersionsDue(10)
		if err != nil || len(due) != 1 || due[0].Version != 1 {
			t.Errorf("due: %+v %v", due, err)
		}
		return nil
	})
}

// TestCatalogStagedDropTakesItsCommonDomains (M1-r2-4): catalog_common_domains has no foreign key to the version, so the clean stop of a build deletes
// its rows itself; without it they would stay for ever, because the hourly step only finds a version that still has a row.
func TestCatalogStagedDropTakesItsCommonDomains(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	var staged, other int64
	global(t, ctx, worker, func(g store.GlobalTx) error {
		staged = stage(t, g, "schedule")
		if err := g.CatalogCommonDomainAdd(staged, "staged.example.test"); err != nil {
			return err
		}
		// The rows of another version stay when a drop names the staged one.
		other = staged + 1
		if err := g.CatalogCommonDomainAdd(other, "other.example.test"); err != nil {
			return err
		}
		return g.CatalogStagedDrop(staged)
	})
	var n int
	if err := db.Scan(ctx, `SELECT count(*) FROM ctrlz.catalog_common_domains WHERE version = $1`, []any{staged}, &n); err != nil || n != 0 {
		t.Errorf("common domains of the dropped staged version: %d %v", n, err)
	}
	if err := db.Scan(ctx, `SELECT count(*) FROM ctrlz.catalog_common_domains WHERE version = $1`, []any{other}, &n); err != nil || n != 1 {
		t.Errorf("common domains of another version: %d %v", n, err)
	}
}

// TestCatalogStagedDropLosesToARelease (M1-r3-2): a drop that meets a release of the same version in flight must leave the released version whole. The
// release holds the row of the staged version (its UPDATE) until it commits; the drop is one DELETE ... WHERE state = 'staged' that waits for that
// lock, finds the row current when it gets it, and matches nothing, so the common domains of the now current version are not purged. A drop that read
// the state first and purged after it saw 'staged' in its snapshot and deleted them.
func TestCatalogStagedDropLosesToARelease(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	var v int64
	global(t, ctx, worker, func(g store.GlobalTx) error {
		v = stage(t, g, "schedule")
		return g.CatalogCommonDomainAdd(v, "released.example.test")
	})
	released := make(chan struct{})
	commit := make(chan struct{})
	releaseDone := make(chan error, 1)
	go func() {
		releaseDone <- worker.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
			if _, err := g.CatalogRelease(v, false); err != nil {
				return err
			}
			close(released)
			<-commit
			return nil
		})
	}()
	select {
	case <-released:
	case err := <-releaseDone:
		t.Fatalf("the release ended before it held the row: %v", err)
	}
	dropDone := make(chan error, 1)
	go func() {
		dropDone <- worker.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error { return g.CatalogStagedDrop(v) })
	}()
	// The race is the one the test is named for only when the drop is parked on the row lock of the release, so wait for a lock wait on its DELETE
	// (a condition, not a clock) before the release commits.
	testwait.UntilEvery(t, 20*time.Second, 25*time.Millisecond, "the drop to wait for the row lock of the release", func() bool {
		var n int
		if err := db.Scan(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE $1`,
			[]any{"DELETE FROM ctrlz.catalog_versions WHERE version = $1 AND state = 'staged'%"}, &n); err != nil {
			t.Fatal(err)
		}
		return n > 0
	})
	close(commit)
	if err := <-releaseDone; err != nil {
		t.Fatalf("the release: %v", err)
	}
	if err := <-dropDone; err != nil {
		t.Fatalf("the drop: %v", err)
	}
	var state string
	if err := db.Scan(ctx, `SELECT state FROM ctrlz.catalog_versions WHERE version = $1`, []any{v}, &state); err != nil || state != "current" {
		t.Errorf("the version after a drop that met its release: %q %v", state, err)
	}
	var n int
	if err := db.Scan(ctx, `SELECT count(*) FROM ctrlz.catalog_common_domains WHERE version = $1`, []any{v}, &n); err != nil || n != 1 {
		t.Errorf("common domains of the released version: %d %v", n, err)
	}
}
