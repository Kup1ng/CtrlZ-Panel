package store_test

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// P5 7.1 to 7.4 and 7.6 at the store: the tenant's statements and the worker's, with two tenants whose rows share every shape.

func floorOf(t *testing.T, tx store.Tx, endpoint uuid.UUID, scope string) (time.Time, bool) {
	t.Helper()
	a, err := tx.AnalyticsAccess()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range a.Floors {
		if f.EndpointID == endpoint && f.Scope == scope {
			return f.ClearedAt, true
		}
	}
	return time.Time{}, false
}

// A floor only ever rises, and a write of tenant A moves nothing of B's.
func TestAFloorOnlyRisesAndStaysInItsTenant(t *testing.T) {
	f := newFixture(t)
	s := f.db.Store(f.ctx, t, store.RoleTenant)
	t0 := time.Now().UTC().Truncate(time.Microsecond)
	later, earlier := t0.Add(time.Hour), t0.Add(-time.Hour)

	f.inTenant(t, s, f.A.Tenant, func(tx store.Tx) {
		for _, at := range []time.Time{later, earlier} {
			if err := tx.FloorRaise(uuid.Nil, store.FloorScopeAll, at); err != nil {
				t.Fatal(err)
			}
		}
		if got, ok := floorOf(t, tx, uuid.Nil, store.FloorScopeAll); !ok || !got.Equal(later) {
			t.Fatalf("account floor = %v (%v), want %v: a later write lowered it", got, ok, later)
		}
		// One row for the account and scope, not one per write.
		if err := tx.FloorRaise(uuid.Nil, store.FloorScopeRaw, t0); err != nil {
			t.Fatal(err)
		}
		if err := tx.FloorRaise(uuid.Nil, "bogus", t0); err == nil {
			t.Fatal("a floor of an unknown scope was written")
		}
	})
	f.inTenant(t, s, f.B.Tenant, func(tx store.Tx) {
		if _, ok := floorOf(t, tx, uuid.Nil, store.FloorScopeAll); ok {
			t.Fatal("tenant B sees tenant A's account floor")
		}
		if _, ok := floorOf(t, tx, uuid.Nil, store.FloorScopeRaw); ok {
			t.Fatal("tenant B sees tenant A's raw floor")
		}
	})
}

func openPurges(t *testing.T, f *fixture, tenant uuid.UUID, reason string) (n int, before time.Time) {
	t.Helper()
	var b *time.Time
	if err := f.db.Scan(f.ctx, `SELECT count(*), max(before_ts) FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND reason = $2 AND masked_at IS NULL`,
		[]any{tenant, reason}, &n, &b); err != nil {
		t.Fatal(err)
	}
	if b != nil {
		before = *b
	}
	return n, before
}

// A thousand clears are one open row whose before_ts only grows, and a purge that was masked is not raised again.
func TestARepeatedPurgeRaisesTheOpenRowAndAMaskedOneIsNew(t *testing.T) {
	f := newFixture(t)
	s := f.db.Store(f.ctx, t, store.RoleTenant)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	t0 := time.Now().UTC().Truncate(time.Microsecond)

	wasA, _ := openPurges(t, f, f.A.Tenant, store.PurgeReasonRetention)
	for i := 0; i < 5; i++ {
		at := t0.Add(time.Duration(i) * time.Minute)
		if i == 3 {
			at = t0 // an older raise after newer ones must not lower anything
		}
		f.inTenant(t, s, f.A.Tenant, func(tx store.Tx) {
			if err := tx.PurgeRaise(store.PurgeRaise{Scope: store.FloorScopeAll, Reason: store.PurgeReasonRetention, BeforeTS: at, RedoUntil: at.Add(24 * time.Hour), RaisedAt: at}); err != nil {
				t.Fatal(err)
			}
		})
	}
	n, before := openPurges(t, f, f.A.Tenant, store.PurgeReasonRetention)
	if n != wasA+1 || !before.Equal(t0.Add(4*time.Minute)) {
		t.Fatalf("open retention purges = %d (was %d), before_ts %v: want one new row at %v", n, wasA, before, t0.Add(4*time.Minute))
	}
	if n, _ := openPurges(t, f, f.B.Tenant, store.PurgeReasonRetention); n != 0 {
		t.Fatalf("tenant B has %d retention purges after tenant A raised its own", n)
	}

	// The worker closes it at the value it used; a raise in between keeps the row open.
	var row store.PurgeRow
	f.global(t, worker, func(g store.GlobalTx) {
		rows, err := g.PurgesOpen(1000, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range rows {
			if p.Tenant == f.A.Tenant && p.Reason == store.PurgeReasonRetention {
				row = p
			}
		}
	})
	if row.ID == uuid.Nil {
		t.Fatal("the worker does not see the open purge")
	}
	f.inTenant(t, s, f.A.Tenant, func(tx store.Tx) {
		if err := tx.PurgeRaise(store.PurgeRaise{Scope: store.FloorScopeAll, Reason: store.PurgeReasonRetention, BeforeTS: t0.Add(time.Hour), RedoUntil: t0.Add(48 * time.Hour), RaisedAt: t0.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	})
	f.global(t, worker, func(g store.GlobalTx) {
		if ok, err := g.PurgeMask(f.A.Tenant, row.ID, t0, row.BeforeTS); err != nil || ok {
			t.Fatalf("masked a purge whose before_ts moved: %v %v", ok, err)
		}
		if ok, err := g.PurgeMask(f.A.Tenant, row.ID, t0, t0.Add(time.Hour)); err != nil || !ok {
			t.Fatalf("could not mask at the current before_ts: %v %v", ok, err)
		}
		if ok, err := g.PurgeMask(f.A.Tenant, row.ID, t0, t0.Add(time.Hour)); err != nil || ok {
			t.Fatal("a purge was masked twice")
		}
		if err := g.PurgeDone(f.A.Tenant, row.ID, t0); err != nil {
			t.Fatal(err)
		}
	})
	f.inTenant(t, s, f.A.Tenant, func(tx store.Tx) {
		if err := tx.PurgeRaise(store.PurgeRaise{Scope: store.FloorScopeAll, Reason: store.PurgeReasonRetention, BeforeTS: t0.Add(2 * time.Hour), RaisedAt: t0}); err != nil {
			t.Fatal(err)
		}
	})
	if n, _ := openPurges(t, f, f.A.Tenant, store.PurgeReasonRetention); n != wasA+1 {
		t.Fatalf("after a masked purge a new raise opens a new row: open = %d, want %d", n, wasA+1)
	}
}

func TestTheRetentionIsReadLockedAndSetPerTenant(t *testing.T) {
	f := newFixture(t)
	s := f.db.Store(f.ctx, t, store.RoleTenant)
	days := func(tenant uuid.UUID) (n int) {
		t.Helper()
		return f.count(t, `SELECT raw_retention_days FROM ctrlz.tenants WHERE id = $1`, tenant)
	}
	otherBefore := days(f.B.Tenant)
	f.inTenant(t, s, f.A.Tenant, func(tx store.Tx) {
		if _, err := tx.RetentionLock(); err != nil {
			t.Fatal(err)
		}
		if err := tx.RetentionSet(store.Retention{RawDays: 3, AggMonths: 3}); err != nil {
			t.Fatal(err)
		}
	})
	// A value outside the CHECK is refused. It is its own transaction: a statement that fails aborts the one it is in, so a test that
	// went on in it would see the COMMIT fail as a driver error and not the refusal under test.
	err := s.WithTenant(f.ctx, f.A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
		return tx.RetentionSet(store.Retention{RawDays: 2, AggMonths: 3})
	})
	if !errors.Is(err, store.ErrConstraint) {
		t.Fatalf("a value outside the CHECK: %v", err)
	}
	if got := days(f.A.Tenant); got != 3 {
		t.Fatalf("tenant A's raw days = %d, want the 3 that was stored before the refusal", got)
	}
	if got := days(f.B.Tenant); got != otherBefore {
		t.Fatalf("tenant B's raw days = %d, were %d: tenant A's write reached it", got, otherBefore)
	}
}

func TestTheStoredPreviewResultsOfOneTenantGoAlone(t *testing.T) {
	f := newFixture(t)
	s := f.db.Store(f.ctx, t, store.RoleTenant)
	before := f.count(t, `SELECT count(*) FROM ctrlz.filter_preview_results WHERE tenant_id = $1`, f.B.Tenant)
	f.inTenant(t, s, f.A.Tenant, func(tx store.Tx) {
		if _, err := tx.PreviewResultsDelete(); err != nil {
			t.Fatal(err)
		}
	})
	if n := f.count(t, `SELECT count(*) FROM ctrlz.filter_preview_results WHERE tenant_id = $1`, f.A.Tenant); n != 0 {
		t.Fatalf("tenant A still has %d results", n)
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.filter_preview_results WHERE tenant_id = $1`, f.B.Tenant); n != before {
		t.Fatalf("tenant B has %d results, had %d", n, before)
	}
}

// The end of an account: a hold refuses it for that tenant alone, the worker's steps need the outbox empty and a day, and the purge takes
// one tenant's rows and none of the other's.
func TestDeleteAccountEndsOneTenantAndTheHoldRefusesIt(t *testing.T) {
	f := newFixture(t)
	s := f.db.Store(f.ctx, t, store.RoleTenant)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	super := f.superConn(t)

	if _, err := super.Exec(f.ctx, `UPDATE ctrlz.tenants SET admin_hold = true WHERE id = $1`, f.A.Tenant); err != nil {
		t.Fatal(err)
	}
	err := s.WithTenant(f.ctx, f.A.Tenant, store.TxOpts{}, func(tx store.Tx) error { _, err := tx.TenantBeginDelete(true); return err })
	if !store.IsAccountHeld(err) || !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a held account was ended: %v", err)
	}

	var began bool
	f.inTenant(t, s, f.B.Tenant, func(tx store.Tx) {
		var err error
		if began, err = tx.TenantBeginDelete(false); err != nil {
			t.Fatal(err)
		}
		if err := tx.ShareLinksRevokeAll(); err != nil {
			t.Fatal(err)
		}
		if err := tx.DownloadLinksDeleteAll(); err != nil {
			t.Fatal(err)
		}
	})
	if !began {
		t.Fatal("tenant B could not begin to end")
	}
	// B is gone from the share and download tables, A is not.
	if n := f.count(t, `SELECT count(*) FROM ctrlz.setup_share_tokens WHERE tenant_id = $1 AND revoked_at IS NULL`, f.B.Tenant); n != 0 {
		t.Fatalf("tenant B has %d live share links", n)
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.setup_share_tokens WHERE tenant_id = $1 AND revoked_at IS NULL`, f.A.Tenant); n == 0 {
		t.Fatal("tenant A lost its share links")
	}
	// A second begin is no change.
	f.inTenant(t, s, f.B.Tenant, func(tx store.Tx) {
		if again, err := tx.TenantBeginDelete(true); err != nil || again {
			t.Fatalf("a second begin: %v %v", again, err)
		}
	})

	// The worker sees only B as ending, and only B can be given a purge sequence.
	var list []store.DeletingTenant
	f.global(t, worker, func(g store.GlobalTx) {
		var err error
		if list, err = g.DeletingTenants(uuid.Nil, 10); err != nil {
			t.Fatal(err)
		}
	})
	if len(list) != 1 || list[0].ID != f.B.Tenant || list[0].DeleteAnalytics || list[0].HasPurgeSeq || list[0].Aged {
		t.Fatalf("ending accounts = %+v", list)
	}
	if _, err := super.Exec(f.ctx, `DELETE FROM ctrlz.policy_outbox WHERE tenant_id = $1`, f.B.Tenant); err != nil {
		t.Fatal(err)
	}
	for tenant, want := range map[uuid.UUID]bool{f.A.Tenant: false, f.B.Tenant: true} {
		f.inTenantAs(t, worker, tenant, func(tx store.Tx) {
			if got, err := tx.PurgeSeqSet(); err != nil || got != want {
				t.Fatalf("PurgeSeqSet(%v) = %v, %v; want %v", tenant, got, err, want)
			}
		})
	}
	// The seven days have not passed: the database refuses to purge, as "not ready", which is no error.
	f.global(t, worker, func(g store.GlobalTx) {
		if deleted, held, err := g.TenantPurge(f.B.Tenant); err != nil || deleted || held {
			t.Fatalf("purged inside its grace: %v %v %v", deleted, held, err)
		}
	})
	if _, err := super.Exec(f.ctx, `UPDATE ctrlz.tenants SET deleted_at = now() - interval '169 hours' WHERE id = $1`, f.B.Tenant); err != nil {
		t.Fatal(err)
	}
	f.global(t, worker, func(g store.GlobalTx) {
		list, err := g.DeletingTenants(uuid.Nil, 10)
		if err != nil || len(list) != 1 || !list[0].Aged || !list[0].HasPurgeSeq {
			t.Fatalf("after the grace: %+v %v", list, err)
		}
		if deleted, held, err := g.TenantPurge(f.B.Tenant); err != nil || !deleted || held {
			t.Fatalf("purge: %v %v %v", deleted, held, err)
		}
	})
	if n := f.count(t, `SELECT count(*) FROM ctrlz.users WHERE tenant_id = $1`, f.B.Tenant); n != 0 {
		t.Fatalf("tenant B still has %d users after the purge", n)
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.users WHERE tenant_id = $1`, f.A.Tenant); n == 0 {
		t.Fatal("the purge of B took A's user")
	}

	// A held tenant is told apart: the purge of an account that ends while held says so and deletes nothing.
	if _, err := super.Exec(f.ctx, `UPDATE ctrlz.tenants SET status = 'deleting', admin_hold = true WHERE id = $1`, f.A.Tenant); err != nil {
		t.Fatal(err)
	}
	f.global(t, worker, func(g store.GlobalTx) {
		if deleted, held, err := g.TenantPurge(f.A.Tenant); err != nil || deleted || !held {
			t.Fatalf("a held account's purge: %v %v %v", deleted, held, err)
		}
	})
}

func (f *fixture) inTenantAs(t *testing.T, s *store.Store, tenant uuid.UUID, fn func(tx store.Tx)) {
	t.Helper()
	f.inTenant(t, s, tenant, fn)
}

// The sweeps of 7.6: a test and a result past their life go, and only the tenant's own.
func TestTheSweepsOfDomainTestsPreviewResultsAndEndpointFloors(t *testing.T) {
	f := newFixture(t)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	super := f.superConn(t)

	if _, err := super.Exec(f.ctx, `UPDATE ctrlz.domain_tests SET created_at = now() - interval '11 minutes' WHERE tenant_id = $1`, f.A.Tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := super.Exec(f.ctx, `UPDATE ctrlz.filter_preview_results SET created_at = now() - interval '61 minutes' WHERE tenant_id = $1`, f.A.Tenant); err != nil {
		t.Fatal(err)
	}
	bTests := f.count(t, `SELECT count(*) FROM ctrlz.domain_tests WHERE tenant_id = $1`, f.B.Tenant)
	bResults := f.count(t, `SELECT count(*) FROM ctrlz.filter_preview_results WHERE tenant_id = $1`, f.B.Tenant)

	for _, tenant := range []uuid.UUID{f.A.Tenant, f.B.Tenant} {
		for _, step := range []store.TenantSweepStep{store.TenantSweepDomainTests, store.TenantSweepPreviewResults} {
			f.inTenantAs(t, worker, tenant, func(tx store.Tx) {
				if _, err := tx.SweepTenantBatch(step, 100, time.Now()); err != nil {
					t.Fatalf("%s: %v", step, err)
				}
			})
		}
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.domain_tests WHERE tenant_id = $1`, f.A.Tenant); n != 0 {
		t.Fatalf("tenant A keeps %d old domain tests", n)
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.filter_preview_results WHERE tenant_id = $1`, f.A.Tenant); n != 0 {
		t.Fatalf("tenant A keeps %d old preview results", n)
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.domain_tests WHERE tenant_id = $1`, f.B.Tenant); n != bTests {
		t.Fatalf("a fresh domain test of B was swept: %d of %d", n, bTests)
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.filter_preview_results WHERE tenant_id = $1`, f.B.Tenant); n != bResults {
		t.Fatalf("a fresh result of B was swept: %d of %d", n, bResults)
	}

	// Endpoint floors: an old one with an open purge stays; with the purge done it goes; the account's own and a young one stay.
	for _, ids := range []uuid.UUID{f.A.Tenant, f.B.Tenant} {
		ep := f.A.Endpoint
		if ids == f.B.Tenant {
			ep = f.B.Endpoint
		}
		if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.analytics_read_floors (tenant_id, endpoint_id, scope, cleared_at) VALUES ($1, $2, 'raw', now() - interval '40 days')`, ids, ep); err != nil {
			t.Fatal(err)
		}
		if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.analytics_read_floors (tenant_id, endpoint_id, scope, cleared_at) VALUES ($1, NULL, 'raw', now() - interval '40 days')`, ids); err != nil {
			t.Fatal(err)
		}
	}
	cutoff := time.Now().Add(-31 * 24 * time.Hour)
	sweep := func(tenant uuid.UUID) int {
		var n int
		f.inTenantAs(t, worker, tenant, func(tx store.Tx) {
			var err error
			if n, err = tx.EndpointFloorsSweep(100, cutoff); err != nil {
				t.Fatal(err)
			}
		})
		return n
	}
	if n := sweep(f.A.Tenant); n != 0 {
		t.Fatalf("an old floor with an open purge was swept (%d)", n)
	}
	if _, err := super.Exec(f.ctx, `UPDATE ctrlz.analytics_purges SET masked_at = now(), done_at = now() WHERE tenant_id = $1`, f.A.Tenant); err != nil {
		t.Fatal(err)
	}
	if n := sweep(f.A.Tenant); n != 1 {
		t.Fatalf("swept %d floors of A, want its one old Endpoint floor", n)
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.analytics_read_floors WHERE tenant_id = $1 AND endpoint_id IS NULL`, f.A.Tenant); n != 1 {
		t.Fatalf("the account's own floor was swept: %d left", n)
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.analytics_read_floors WHERE tenant_id = $1 AND endpoint_id IS NOT NULL`, f.B.Tenant); n != 2 {
		t.Fatalf("tenant B has %d Endpoint floors, want its two untouched", n)
	}
}

// The night reads a capped list: a Clear or an account purge comes before every retention purge whatever its age, and no tenant takes more
// than its share (C3-r1-6). Retention purges stay open for months, so an order by age alone filled the read with them.
func TestOpenPurgesComeClearFirstAndNoTenantTakesMoreThanItsShare(t *testing.T) {
	f := newFixture(t)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	super := f.superConn(t)
	if _, err := super.Exec(f.ctx, `DELETE FROM ctrlz.analytics_purges`); err != nil {
		t.Fatal(err)
	}
	insert := func(tenant uuid.UUID, reason string, age time.Duration) uuid.UUID {
		id := uuid.New()
		if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.analytics_purges (tenant_id, id, endpoint_id, scope, before_ts, reason, raised_at) VALUES ($1, $2, $3, 'all', now(), $4, now() - $5::float8 * interval '1 second')`,
			tenant, id, uuid.New(), reason, age.Seconds()); err != nil {
			t.Fatal(err)
		}
		return id
	}
	// A has three old retention purges and a Clear raised after them; B has two retention purges that are younger than A's.
	aOld := insert(f.A.Tenant, store.PurgeReasonRetention, 300*time.Hour)
	insert(f.A.Tenant, store.PurgeReasonRetention, 290*time.Hour)
	insert(f.A.Tenant, store.PurgeReasonRetention, 280*time.Hour)
	aClear := insert(f.A.Tenant, store.PurgeReasonClear, time.Hour)
	bOld := insert(f.B.Tenant, store.PurgeReasonRetention, 200*time.Hour)
	insert(f.B.Tenant, store.PurgeReasonRetention, 190*time.Hour)

	var rows []store.PurgeRow
	f.global(t, worker, func(g store.GlobalTx) {
		var err error
		if rows, err = g.PurgesOpen(3, 2); err != nil {
			t.Fatal(err)
		}
	})
	var got []uuid.UUID
	for _, r := range rows {
		got = append(got, r.ID)
	}
	// The Clear first although it is the youngest; then, A being at its share of two, the oldest of B (and not A's second retention).
	if want := []uuid.UUID{aClear, aOld, bOld}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("open purges = %v, want the Clear of A, the oldest retention of A, the oldest of B (%v)", got, want)
	}
}

// The backlog is its own read: purges that are late are found whatever the night read, and a retention purge counts from its last pass.
func TestStalePurgesAreTheOnesThatHaveNotCaughtUp(t *testing.T) {
	f := newFixture(t)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	super := f.superConn(t)
	if _, err := super.Exec(f.ctx, `DELETE FROM ctrlz.analytics_purges`); err != nil {
		t.Fatal(err)
	}
	day := 24 * time.Hour
	add := func(tenant uuid.UUID, reason string, raised time.Duration, applied *time.Duration, masked, done bool) uuid.UUID {
		id := uuid.New()
		var ap any // NULL for a purge that never ran
		if applied != nil {
			ap = applied.Seconds()
		}
		if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.analytics_purges (tenant_id, id, endpoint_id, scope, before_ts, reason, raised_at, applied_ts, masked_at, done_at)
			VALUES ($1, $2, $3, 'all', now(), $4, now() - $5::float8 * interval '1 second', now() - $6::float8 * interval '1 second', CASE WHEN $7 THEN now() END, CASE WHEN $8 THEN now() END)`,
			tenant, id, uuid.New(), reason, raised.Seconds(), ap, masked, done); err != nil {
			t.Fatal(err)
		}
		return id
	}
	pass := func(d time.Duration) *time.Duration { return &d }
	late := map[uuid.UUID]bool{
		add(f.A.Tenant, store.PurgeReasonClear, 36*day, nil, false, false):               true,  // a Clear 36 days old
		add(f.B.Tenant, store.PurgeReasonAccount, 36*day, nil, true, false):              true,  // masked, not done in 35 days
		add(f.A.Tenant, store.PurgeReasonRetention, 200*day, pass(36*day), false, false): true,  // no complete pass for 36 days
		add(f.B.Tenant, store.PurgeReasonRetention, 36*day, nil, false, false):           true,  // never run, raised 36 days ago
		add(f.A.Tenant, store.PurgeReasonClear, 34*day, nil, false, false):               false, // young
		add(f.A.Tenant, store.PurgeReasonClear, 40*day, nil, true, true):                 false, // done
		add(f.B.Tenant, store.PurgeReasonRetention, 200*day, pass(1*day), false, false):  false, // open for a year, last pass yesterday
		add(f.B.Tenant, store.PurgeReasonRetention, 200*day, pass(40*day), true, false):  false, // masked: it only waits out its 31 days
	}
	var rows []store.PurgeRow
	f.global(t, worker, func(g store.GlobalTx) {
		var err error
		if rows, err = g.PurgesStale(time.Now().Add(-35*day), 100); err != nil {
			t.Fatal(err)
		}
	})
	got := map[uuid.UUID]bool{}
	for _, r := range rows {
		got[r.ID] = true
	}
	for id, isLate := range late {
		if got[id] != isLate {
			t.Errorf("purge %v: listed = %v, want %v", id, got[id], isLate)
		}
	}
}

// applied_ts of a masked Clear or account purge is the night its 31 days count from (7.3). The clean night writes it in one statement over
// every tenant's rows: once, never on a retention purge (the column is the time of its last pass there), an open row, a done one or one
// masked after the night read the parts. Rows already settled, more of one tenant than a batch or a read holds, do not keep another
// tenant's new purge from being recorded or, 31 days on, from being listed as due (RESTOREFIX-S3-2).
// Mutations it catches: the statement without the reason, without masked_at <= maskedBy, without done_at or without "applied_ts IS NULL"
// (a later night moves the first); the rows taken from a capped read of the masked ones; the due read returning rows that are not due,
// so that the settled ones of tenant A fill it.
func TestACleanNightSettlesEveryUnsettledPurgeOnce(t *testing.T) {
	f := newFixture(t)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	super := f.superConn(t)
	if _, err := super.Exec(f.ctx, `DELETE FROM ctrlz.analytics_purges`); err != nil {
		t.Fatal(err)
	}
	first := time.Date(2026, 12, 4, 23, 0, 0, 0, time.UTC)
	before, after := first.Add(-time.Hour), first.Add(time.Hour)
	add := func(tenant uuid.UUID, reason string, masked, done, applied any) uuid.UUID {
		id := uuid.New()
		if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.analytics_purges (tenant_id, id, endpoint_id, scope, before_ts, reason, masked_at, done_at, applied_ts)
			VALUES ($1, $2, $3, 'all', now(), $4, $5, $6, $7)`, tenant, id, uuid.New(), reason, masked, done, applied); err != nil {
			t.Fatal(err)
		}
		return id
	}
	applied := func(id uuid.UUID) *time.Time {
		var at *time.Time
		if err := super.QueryRow(f.ctx, `SELECT applied_ts FROM ctrlz.analytics_purges WHERE id = $1`, id).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	// Tenant A's rows that were settled a week ago: more than the batch and the read below.
	old := first.AddDate(0, 0, -7)
	var settled []uuid.UUID
	for range 5 {
		settled = append(settled, add(f.A.Tenant, store.PurgeReasonClear, old, nil, old))
	}
	clearA := add(f.A.Tenant, store.PurgeReasonClear, before, nil, nil)
	clearA2 := add(f.A.Tenant, store.PurgeReasonClear, before, nil, nil)
	accountB := add(f.B.Tenant, store.PurgeReasonAccount, before, nil, nil)
	refused := map[string]uuid.UUID{
		"a retention purge":                add(f.A.Tenant, store.PurgeReasonRetention, before, nil, nil),
		"an open purge":                    add(f.A.Tenant, store.PurgeReasonClear, nil, nil, nil),
		"a done purge":                     add(f.B.Tenant, store.PurgeReasonClear, before, before, nil),
		"a purge masked after the reading": add(f.B.Tenant, store.PurgeReasonClear, after, nil, nil),
	}
	settle := func(at time.Time) (total int) {
		t.Helper()
		f.global(t, worker, func(g store.GlobalTx) {
			for {
				n, err := g.PurgesSettle(first, at, 2)
				if err != nil {
					t.Fatal(err)
				}
				if n > 2 {
					t.Fatalf("a batch of 2 wrote %d rows", n)
				}
				total += n
				if n < 2 {
					return
				}
			}
		})
		return total
	}
	if n := settle(first); n != 3 {
		t.Errorf("%d purges recorded, want 3", n)
	}
	if n := settle(first.Add(24 * time.Hour)); n != 0 {
		t.Errorf("a later night recorded %d again", n)
	}
	for _, id := range []uuid.UUID{clearA, clearA2, accountB} {
		if at := applied(id); at == nil || !at.Equal(first) {
			t.Errorf("purge %v is stamped %v, want the first night %v", id, at, first)
		}
	}
	for name, id := range refused {
		if at := applied(id); at != nil {
			t.Errorf("%s was stamped %v", name, at)
		}
	}
	for _, id := range settled {
		if at := applied(id); at == nil || !at.Equal(old) {
			t.Errorf("a settled purge moved to %v", at)
		}
	}
	// 31 days after this night, and no earlier, the three are due; a read smaller than tenant A's rows still reaches them in turn.
	f.global(t, worker, func(g store.GlobalTx) {
		rows, err := g.PurgesDue(first.Add(-time.Second), 100)
		if err != nil {
			t.Fatal(err)
		}
		// Due a second before this night: tenant A's older ones, and the retention purge, whose 31 days count from masked_at, an hour
		// before, and not from applied_ts (qPurgesDue). Asked by id, so a row that is not due cannot stand in for one that is.
		older := map[uuid.UUID]bool{refused["a retention purge"]: true}
		for _, id := range settled {
			older[id] = true
		}
		for _, r := range rows {
			if !older[r.ID] {
				t.Errorf("purge %v is due before its 31 days", r.ID)
			}
			delete(older, r.ID)
		}
		if len(older) != 0 {
			t.Errorf("due before the night's own, and not listed: %v", older)
		}
		rows, err = g.PurgesDue(first, 100)
		if err != nil {
			t.Fatal(err)
		}
		got := map[uuid.UUID]time.Time{}
		for _, r := range rows {
			got[r.ID] = r.AppliedTS
		}
		for _, id := range []uuid.UUID{clearA, clearA2, accountB} {
			if !got[id].Equal(first) {
				t.Errorf("the due read gives applied_ts %v for %v, want %v", got[id], id, first)
			}
		}
		for name, id := range refused {
			if _, ok := got[id]; ok && name != "a retention purge" {
				t.Errorf("%s is listed as due", name)
			}
		}
	})
}

// Done purges go in bounded batches, of both tenants (the table is the worker's own).
func TestDonePurgesAreDeletedInBatches(t *testing.T) {
	f := newFixture(t)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	super := f.superConn(t)
	if _, err := super.Exec(f.ctx, `DELETE FROM ctrlz.analytics_purges`); err != nil {
		t.Fatal(err)
	}
	for i, tenant := range []uuid.UUID{f.A.Tenant, f.B.Tenant, f.A.Tenant} {
		if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.analytics_purges (tenant_id, endpoint_id, scope, before_ts, reason, masked_at, done_at) VALUES ($1, $2, 'all', now(), 'clear', now() - interval '40 days', now() - interval '31 days' - $3::float8 * interval '1 hour')`,
			tenant, uuid.New(), float64(i)); err != nil {
			t.Fatal(err)
		}
	}
	// One that is done yesterday, and one that is not done, stay.
	if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.analytics_purges (tenant_id, endpoint_id, scope, before_ts, reason, masked_at, done_at) VALUES ($1, $2, 'all', now(), 'clear', now(), now() - interval '1 day')`, f.A.Tenant, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.analytics_purges (tenant_id, endpoint_id, scope, before_ts, reason) VALUES ($1, $2, 'all', now(), 'clear')`, f.B.Tenant, uuid.New()); err != nil {
		t.Fatal(err)
	}
	cut := time.Now().Add(-30 * 24 * time.Hour)
	var n []int
	for i := 0; i < 3; i++ {
		f.global(t, worker, func(g store.GlobalTx) {
			c, err := g.PurgesDeleteDone(cut, 2)
			if err != nil {
				t.Fatal(err)
			}
			n = append(n, c)
		})
	}
	if fmt.Sprint(n) != "[2 1 0]" {
		t.Fatalf("batches of 2 over 3 old done rows deleted %v, want [2 1 0]", n)
	}
	if left := f.count(t, `SELECT count(*) FROM ctrlz.analytics_purges`); left != 2 {
		t.Fatalf("%d purges left, want the one done yesterday and the one not done", left)
	}
	f.global(t, worker, func(g store.GlobalTx) {
		if _, err := g.PurgesDeleteDone(cut, 0); err == nil {
			t.Fatal("a batch size of zero was accepted")
		}
	})
}

// The sweep keys on the whole row: an open purge of another tenant that carries the id of a done one is not deleted with it (C3-r2-4).
func TestTheDonePurgeSweepSparesAnOpenRowThatSharesTheId(t *testing.T) {
	f := newFixture(t)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	super := f.superConn(t)
	if _, err := super.Exec(f.ctx, `DELETE FROM ctrlz.analytics_purges`); err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.analytics_purges (id, tenant_id, endpoint_id, scope, before_ts, reason, masked_at, done_at) VALUES ($1, $2, $3, 'all', now(), 'clear', now() - interval '40 days', now() - interval '31 days')`, id, f.A.Tenant, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.analytics_purges (id, tenant_id, endpoint_id, scope, before_ts, reason) VALUES ($1, $2, $3, 'all', now(), 'clear')`, id, f.B.Tenant, uuid.New()); err != nil {
		t.Fatal(err)
	}
	f.global(t, worker, func(g store.GlobalTx) {
		c, err := g.PurgesDeleteDone(time.Now().Add(-30*24*time.Hour), 10)
		if err != nil || c != 1 {
			t.Fatalf("deleted %d, err %v, want the one done row", c, err)
		}
	})
	if left := f.count(t, `SELECT count(*) FROM ctrlz.analytics_purges WHERE done_at IS NULL`); left != 1 {
		t.Fatalf("the open purge of tenant B was deleted with the done row of tenant A (%d open left)", left)
	}
}

// D1-r1-5: AnalyticsAccess says when the hub's state is not a measurement: no row at all, or a row older than 90 s. A row that
// the hub refreshes keeps the state it holds. The table is global, so both tenants read the same answer, and neither reads
// anything of the other's.
func TestAnalyticsAccessSaysWhenTheHubIsSilent(t *testing.T) {
	f := newFixture(t)
	s := f.db.Store(f.ctx, t, store.RoleTenant)
	set := func(rows ...string) {
		t.Helper()
		if err := f.db.Exec(f.ctx, `DELETE FROM ctrlz.analytics_ingest_state`); err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if err := f.db.Exec(f.ctx, r); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Cleanup(func() { _ = f.db.Exec(f.ctx, `DELETE FROM ctrlz.analytics_ingest_state`) })
	read := func(tenant uuid.UUID) store.AnalyticsAccessRow {
		var a store.AnalyticsAccessRow
		f.inTenant(t, s, tenant, func(tx store.Tx) {
			var err error
			if a, err = tx.AnalyticsAccess(); err != nil {
				t.Fatal(err)
			}
		})
		return a
	}
	both := func(name string, silent bool, state string) {
		t.Helper()
		for _, tenant := range []uuid.UUID{f.A.Tenant, f.B.Tenant} {
			if a := read(tenant); a.IngestSilent != silent || a.IngestState != state {
				t.Errorf("%s: silent=%v state=%q, want silent=%v state=%q", name, a.IngestSilent, a.IngestState, silent, state)
			}
		}
	}
	set()
	both("no row", true, "ok")
	set(`INSERT INTO ctrlz.analytics_ingest_state (stream, state) VALUES ('logs', 'ok'), ('counters', 'ok')`)
	both("fresh rows", false, "ok")
	set(`INSERT INTO ctrlz.analytics_ingest_state (stream, state, updated_at) VALUES ('logs', 'ok', now() - interval '5 minutes'), ('counters', 'ok', now() - interval '5 minutes')`)
	both("rows five minutes old", true, "ok")
	set(`INSERT INTO ctrlz.analytics_ingest_state (stream, state) VALUES ('logs', 'ok')`,
		`INSERT INTO ctrlz.analytics_ingest_state (stream, state, updated_at) VALUES ('counters', 'delayed', now() - interval '5 minutes')`)
	both("one stream silent", true, "delayed")
	set(`INSERT INTO ctrlz.analytics_ingest_state (stream, state) VALUES ('logs', 'stopped'), ('counters', 'ok')`)
	both("a stopped stream that reports", false, "stopped")
}

// T-336 (p7-admin-ops 7.2 to 7.4): an own max_realtime_sessions in tenant_entitlements is what stream admission reads. The one statement that
// decides it is ctrlz_fn.tenant_plan(), read into AnalyticsAccessRow.MaxRealtime, and every stream test in internal/api injects a fake Access, so a
// tenant_plan() that ignored the own value (or read a plan column in its place) would leave those green. Here the real function answers, for two
// tenants on the same plan: only the tenant with the own value changes, NULL falls back to the plan, and an own 0 is a limit of 0, not "unset".
func TestAnOwnRealtimeLimitDecidesAnalyticsAccessMaxRealtime(t *testing.T) {
	f := newFixture(t)
	s := f.db.Store(f.ctx, t, store.RoleTenant)

	var plan int
	if err := f.db.Scan(f.ctx, `SELECT p.max_realtime_sessions FROM ctrlz.plans p JOIN ctrlz.tenants t ON t.plan_id = p.id WHERE t.id = $1`, []any{f.A.Tenant}, &plan); err != nil {
		t.Fatal(err)
	}
	var planB int
	if err := f.db.Scan(f.ctx, `SELECT p.max_realtime_sessions FROM ctrlz.plans p JOIN ctrlz.tenants t ON t.plan_id = p.id WHERE t.id = $1`, []any{f.B.Tenant}, &planB); err != nil {
		t.Fatal(err)
	}
	// An own value below the plan's, and distinct from 0, so that each of the three answers below differs from the other two.
	if plan != planB || plan < 2 {
		t.Fatalf("the seed gives plan limits %d and %d: the test needs one shared plan with at least 2 Real-Time places", plan, planB)
	}
	own := plan - 1

	read := func(tenant uuid.UUID) int {
		t.Helper()
		var got int
		f.inTenant(t, s, tenant, func(tx store.Tx) {
			a, err := tx.AnalyticsAccess()
			if err != nil {
				t.Fatal(err)
			}
			got = a.MaxRealtime
		})
		return got
	}
	set := func(value any) {
		t.Helper()
		if err := f.db.Exec(f.ctx, `UPDATE ctrlz.tenant_entitlements SET max_realtime_sessions = $2 WHERE tenant_id = $1`, f.A.Tenant, value); err != nil {
			t.Fatal(err)
		}
	}
	check := func(step string, wantA int) {
		t.Helper()
		if got := read(f.A.Tenant); got != wantA {
			t.Errorf("%s: tenant A MaxRealtime = %d, want %d", step, got, wantA)
		}
		// B never has an own value here: whatever is done to A, B keeps its plan's number.
		if got := read(f.B.Tenant); got != plan {
			t.Errorf("%s: tenant B MaxRealtime = %d, want its plan's %d", step, got, plan)
		}
	}

	check("no own value", plan)
	set(own)
	check("own value below the plan", own)
	set(0)
	check("own 0", 0)
	set(nil)
	check("own value cleared to NULL", plan)
}

// p5-analytics 6.5: every tenant sees every lost bucket as Partial Data, and a comparison with an earlier period is taken away only
// by the marks that can concern the tenant. Tenant B's Endpoints are on a second pair; a fifth node is in no pair any more.
func TestTheGapsThatTakeAComparisonAwayAreThoseOfTheTenantsPairs(t *testing.T) {
	f := newFixture(t)
	s := f.db.Store(f.ctx, t, store.RoleTenant)
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := f.db.Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	const nodeA, nodeB, gone = "00000000-0000-7000-8000-0000000000c1", "00000000-0000-7000-8000-0000000000c3", "00000000-0000-7000-8000-0000000000c5"
	exec(`INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip) VALUES
		($1, 3, 'node-3', 'active', '192.0.2.3'), ('00000000-0000-7000-8000-0000000000c4', 4, 'node-4', 'active', '192.0.2.4')`, nodeB)
	exec(`INSERT INTO ctrlz.node_pairs (id, primary_node_id, fallback_node_id) VALUES ('00000000-0000-7000-8000-0000000000d2', $1, '00000000-0000-7000-8000-0000000000c4')`, nodeB)
	exec(`UPDATE ctrlz.endpoints SET pair_override_node_a = $2, pair_override_node_b = '00000000-0000-7000-8000-0000000000c4' WHERE tenant_id = $1`, f.B.Tenant, nodeB)

	base := time.Now().UTC().Truncate(5 * time.Minute).Add(-time.Hour)
	ofA, ofB, ofGone := base, base.Add(-5*time.Minute), base.Add(-10*time.Minute)
	for node, at := range map[string]time.Time{nodeA: ofA, nodeB: ofB, gone: ofGone} {
		exec(`INSERT INTO ctrlz.analytics_gaps (node_id, bucket) VALUES ($1, $2)`, node, at)
	}
	unix := func(in []time.Time) (out []int64) {
		for _, v := range in {
			out = append(out, v.Unix())
		}
		return out
	}
	for _, x := range []struct {
		tenant uuid.UUID
		own    []time.Time
	}{{f.A.Tenant, []time.Time{ofA, ofGone}}, {f.B.Tenant, []time.Time{ofB, ofGone}}} {
		f.inTenant(t, s, x.tenant, func(tx store.Tx) {
			a, err := tx.AnalyticsAccess()
			if err != nil {
				t.Fatal(err)
			}
			// Mutations: the marks of every node count for the comparison; a foreign mark is hidden from the coverage; a node in no
			// pair is taken for a foreign one.
			if want := unix([]time.Time{ofA, ofB, ofGone}); !slices.Equal(unix(a.Gaps), want) {
				t.Errorf("tenant %v: gaps %v, want %v", x.tenant, unix(a.Gaps), want)
			}
			if !slices.Equal(unix(a.OwnGaps), unix(x.own)) {
				t.Errorf("tenant %v: own gaps %v, want %v", x.tenant, unix(a.OwnGaps), unix(x.own))
			}
		})
	}
}
