package store_test

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Review round 1 of M1 (p6-m1): the numbering of versions, the drop of a staged one, the times a bundle brings, what a rejection clears, the recovery of
// a request a dead worker left running, and the activation of a geoip row that does not exist. Container tests: they run on GitHub (D69).

// TestCatalogVersionNumbersNeverGoBack: a version is the greater of max+1 and the Unix second of the database clock (6.4), so a panel restored to an
// earlier state does not hand out a number its nodes know for other content, and the row with the greatest number is never dropped.
func TestCatalogVersionNumbersNeverGoBack(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	var first, second int64
	before := time.Now().Add(-time.Minute).Unix()
	global(t, ctx, worker, func(g store.GlobalTx) error {
		first = stage(t, g, "schedule")
		return nil
	})
	if first < before {
		t.Fatalf("the first version %d is below the clock (%d): a restored panel would reuse the numbers of its nodes", first, before)
	}
	global(t, ctx, worker, func(g store.GlobalTx) error {
		second = stage(t, g, "schedule")
		return nil
	})
	if second <= first {
		t.Fatalf("the second version %d does not follow the first %d", second, first)
	}
	// A number above the clock (a gap, or releases faster than one a second) is followed by the next one.
	const high = int64(9_000_000_000_000)
	if err := db.Exec(ctx, `INSERT INTO ctrlz.catalog_versions (version, key, state) VALUES ($1, decode(repeat('01', 16), 'hex'), 'failed')`, high); err != nil {
		t.Fatal(err)
	}
	var next int64
	global(t, ctx, worker, func(g store.GlobalTx) error {
		next = stage(t, g, "schedule")
		return nil
	})
	if next != high+1 {
		t.Fatalf("the version after %d is %d", high, next)
	}
	// The greatest row stays whatever its state and age; a smaller failed one goes. The staged one goes with CatalogStagedDrop, a clean stop.
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if err := g.CatalogFileAdd(next, "service", digest("s"), 5, 1); err != nil {
			return err
		}
		if ok, err := g.CatalogVersionMove(next, "staged", "failed"); err != nil || !ok {
			t.Fatalf("fail the newest: %v %v", ok, err)
		}
		if err := g.CatalogVersionDrop(next); err != nil {
			return err
		}
		if _, ok, _ := g.CatalogVersionGet(next); !ok {
			t.Errorf("the row with the greatest number was dropped")
		}
		if err := g.CatalogVersionDrop(high); err != nil {
			return err
		}
		if _, ok, _ := g.CatalogVersionGet(high); ok {
			t.Errorf("a failed row below the greatest was not dropped")
		}
		return g.CatalogStagedDrop(first)
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if _, ok, _ := g.CatalogVersionGet(first); ok {
			t.Errorf("a staged version was not dropped")
		}
		if _, ok, _ := g.CatalogVersionGet(second); !ok {
			t.Errorf("the drop of one staged version took another")
		}
		// A version in any other state is left by CatalogStagedDrop.
		if err := g.CatalogStagedDrop(next); err != nil {
			return err
		}
		if _, ok, _ := g.CatalogVersionGet(next); !ok {
			t.Errorf("CatalogStagedDrop dropped a failed version")
		}
		return nil
	})
}

// TestCatalogVersionsDueSkipsWhatIsPurged: with more purged versions than the window, the newest version that still has files is listed.
func TestCatalogVersionsDueSkipsWhatIsPurged(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	// Five old retired versions with no rows left, a version row that is past its 90 days, and a newer retired one that still has its files.
	for i := int64(1); i <= 5; i++ {
		if err := db.Exec(ctx, `INSERT INTO ctrlz.catalog_versions (version, key, state, retired_at) VALUES ($1, decode(repeat('01', 16), 'hex'), 'retired', now() - interval '2 days')`, i); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Exec(ctx, `INSERT INTO ctrlz.catalog_versions (version, key, state, retired_at) VALUES (6, decode(repeat('01', 16), 'hex'), 'retired', now() - interval '91 days')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(ctx, `INSERT INTO ctrlz.catalog_versions (version, key, state, retired_at) VALUES (7, decode(repeat('01', 16), 'hex'), 'retired', now() - interval '2 days')`); err != nil {
		t.Fatal(err)
	}
	global(t, ctx, worker, func(g store.GlobalTx) error { return g.CatalogCommonDomainAdd(7, "example.test") })
	global(t, ctx, worker, func(g store.GlobalTx) error {
		due, err := g.CatalogVersionsDue(2)
		if err != nil || len(due) != 2 || due[0].Version != 6 || due[1].Version != 7 {
			t.Errorf("due with a window of two: %+v %v", due, err)
		}
		return nil
	})
}

// TestCatalogBundleTimesAndRejection: a bundle's own time is stored (a future one is cut to now), a person's decision outlives the automatic moves
// after it, and a rejection clears the body, the licence text and the sample in the one statement.
func TestCatalogBundleTimesAndRejection(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	op := uuid.MustParse(p6Operator)
	tenDays := time.Now().Add(-10 * 24 * time.Hour)
	future := time.Now().Add(24 * time.Hour)
	var rev uuid.UUID
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if err := g.CatalogSourceEnsure("base", "services"); err != nil {
			return err
		}
		if err := g.CatalogSourceChecked("base", "ok", 0, nil, nil, true, &tenDays); err != nil {
			return err
		}
		licence := "licence text"
		var err error
		rev, err = g.CatalogRevisionInsert(store.CatalogRevisionNew{SourceID: "base", SHA256: digest("b"), Origin: "bundle", State: "held", Bytes: 2,
			Sample: []byte(`{"a":1}`), LicenceText: &licence, Body: []byte("ab"), FetchedAt: &tenDays})
		if err != nil {
			return err
		}
		_, err = g.CatalogRevisionInsert(store.CatalogRevisionNew{SourceID: "base", SHA256: digest("c"), Origin: "bundle", State: "rejected", FetchedAt: &future})
		return err
	})
	var success, fetched, futureFetched time.Time
	if err := db.Scan(ctx, `SELECT last_success_at FROM ctrlz.catalog_sources WHERE id = 'base'`, nil, &success); err != nil {
		t.Fatal(err)
	}
	if err := db.Scan(ctx, `SELECT fetched_at FROM ctrlz.catalog_revisions WHERE id = $1`, []any{rev}, &fetched); err != nil {
		t.Fatal(err)
	}
	if err := db.Scan(ctx, `SELECT fetched_at FROM ctrlz.catalog_revisions WHERE sha256 = $1`, []any{digest("c")}, &futureFetched); err != nil {
		t.Fatal(err)
	}
	if d := success.Sub(tenDays).Abs(); d > time.Second {
		t.Errorf("last_success_at is %v from the bundle's time", d)
	}
	if d := fetched.Sub(tenDays).Abs(); d > time.Second {
		t.Errorf("fetched_at is %v from the bundle's time", d)
	}
	if futureFetched.After(time.Now().Add(time.Minute)) {
		t.Errorf("a bundle time in the future was stored: %v", futureFetched)
	}
	// A failed check leaves the time of the last success.
	global(t, ctx, worker, func(g store.GlobalTx) error {
		code := "http_500"
		return g.CatalogSourceChecked("base", "failing", 1, &code, nil, false, nil)
	})
	var after time.Time
	if err := db.Scan(ctx, `SELECT last_success_at FROM ctrlz.catalog_sources WHERE id = 'base'`, nil, &after); err != nil || !after.Equal(success) {
		t.Errorf("last_success_at after a failure: %v %v, was %v", after, err, success)
	}

	global(t, ctx, worker, func(g store.GlobalTx) error {
		if ok, err := g.CatalogRevisionSetState(rev, "accepted", nil, op); err != nil || !ok {
			t.Fatalf("accept: %v %v", ok, err)
		}
		// An automatic move keeps the person and the time of the decision.
		if ok, err := g.CatalogRevisionSetState(rev, "previous", nil, uuid.Nil); err != nil || !ok {
			t.Fatalf("previous: %v %v", ok, err)
		}
		r, _, err := g.CatalogRevisionGet(rev)
		if err != nil || r.DecidedBy != op || r.DecidedAt == nil || r.State != "previous" {
			t.Errorf("after the automatic move: %+v %v", r, err)
		}
		if _, ok, _ := g.CatalogRevisionBody(rev); !ok || r.LicenceText == nil || r.Sample == nil {
			t.Errorf("a previous revision lost its files: %v %+v", ok, r)
		}
		if ok, err := g.CatalogRevisionSetState(rev, "rejected", []string{"licence"}, uuid.Nil); err != nil || !ok {
			t.Fatalf("reject: %v %v", ok, err)
		}
		r, _, err = g.CatalogRevisionGet(rev)
		if err != nil || r.State != "rejected" || r.LicenceText != nil || r.Sample != nil || r.DecidedBy != op {
			t.Errorf("after the rejection: %+v %v", r, err)
		}
		if _, ok, _ := g.CatalogRevisionBody(rev); ok {
			t.Errorf("a rejected revision keeps its body")
		}
		return nil
	})
}

// TestCatalogRunningRequestOfADeadWorker: a request left running blocks its identical ask, and CatalogRequestsInterrupted ends it.
func TestCatalogRunningRequestOfADeadWorker(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	admin := db.Store(ctx, t, store.RoleAdmin)
	op := uuid.MustParse(p6Operator)
	ask := func() (uuid.UUID, bool) {
		var id uuid.UUID
		var created bool
		global(t, ctx, admin, func(g store.GlobalTx) error {
			var err error
			id, created, err = g.CatalogRequestQueue("rebuild", []byte(`{}`), digest("p"), op)
			return err
		})
		return id, created
	}
	first, created := ask()
	if !created {
		t.Fatal("the first ask was not created")
	}
	global(t, ctx, worker, func(g store.GlobalTx) error {
		r, ok, err := g.CatalogRequestTake()
		if err != nil || !ok || r.ID != first {
			t.Fatalf("take: %+v %v %v", r, ok, err)
		}
		// The admin who asked comes back with the row: a revision they accept keeps them as decided_by (S2-r1-11).
		if r.RequestedBy != op {
			t.Errorf("the request was taken without its requester: %v, want %v", r.RequestedBy, op)
		}
		return nil
	})
	// The worker dies here. The same ask is answered with the dead row.
	if id, created := ask(); created || id != first {
		t.Fatalf("the ask beside a running one: %v %v", id, created)
	}
	// A bound longer than the row's age leaves it: another worker may be running it.
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if n, err := g.CatalogRequestsInterrupted(time.Hour); err != nil || n != 0 {
			t.Errorf("a young running request was failed: %d %v", n, err)
		}
		return nil
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if n, err := g.CatalogRequestsInterrupted(0); err != nil || n != 1 {
			t.Errorf("the dead request: %d %v", n, err)
		}
		return nil
	})
	global(t, ctx, admin, func(g store.GlobalTx) error {
		r, ok, err := g.CatalogRequestGet(first)
		if err != nil || !ok || r.State != "failed" || r.Error == nil || *r.Error != "interrupted" || r.FinishedAt == nil {
			t.Errorf("the ended request: %+v %v %v", r, ok, err)
		}
		return nil
	})
	if id, created := ask(); !created || id == first {
		t.Errorf("the ask after the recovery: %v %v", id, created)
	}
}

// TestGeoipActivateOfAnUnknownRowChangesNothing: found=false leaves the active row of the kind where it was, so a caller that commits on it does not
// leave the kind with no active file.
func TestGeoipActivateOfAnUnknownRowChangesNothing(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	var a uuid.UUID
	global(t, ctx, worker, func(g store.GlobalTx) error {
		var err error
		if a, err = g.GeoipVersionAdd("country", "2026-11", digest("a"), uuid.Nil, nil); err != nil {
			return err
		}
		if ok, err := g.GeoipVersionActivate(a, "country"); err != nil || !ok {
			t.Fatalf("activate: %v %v", ok, err)
		}
		return nil
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if ok, err := g.GeoipVersionActivate(uuid.New(), "country"); err != nil || ok {
			t.Errorf("an id that does not exist: %v %v", ok, err)
		}
		if ok, err := g.GeoipVersionActivate(a, "asn"); err != nil || ok {
			t.Errorf("an id of another kind: %v %v", ok, err)
		}
		return nil // committed, as a caller that reads found=false as nothing to do would
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		act, err := g.GeoipVersionsActive()
		if err != nil || len(act) != 1 || act[0].ID != a {
			t.Errorf("the active row after the refused activations: %+v %v", act, err)
		}
		return nil
	})
}
