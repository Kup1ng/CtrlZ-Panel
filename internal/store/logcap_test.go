package store_test

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// T-563 and T-336 for the log ceiling (P5 5.6): the hub's maps hold the effective number of every account, read with the hub's own
// grants. A and B are on the seeded plan; only A is given an own value, above it, below it, zero and none.
//
// Mutations: the statement that reads the plan's value only (an own value changes nothing); LEAST(own, plan) (the value above the plan
// is lost); NULLIF(own, 0) (an own zero reads as the plan's); a join without tenant_id (A's value reaches B); a missing hub grant or
// policy on plans or tenant_entitlements (the read fails or finds no own value).
func TestTheHubsMapsHoldTheEffectiveLogCeilingOfEveryAccount(t *testing.T) {
	f := newFixture(t)
	hub := f.db.Store(f.ctx, t, store.RoleHub)
	read := func() (a, b int) {
		t.Helper()
		m, err := hub.HubIngestMaps(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		a, b = -1, -1
		for _, x := range m.Tenants {
			switch x.ID {
			case f.A.Tenant:
				a = x.LogRowsPerDay
			case f.B.Tenant:
				b = x.LogRowsPerDay
			}
		}
		return a, b
	}
	const plan = 60_000_000
	for _, step := range []struct {
		name string
		own  any
		want int
	}{
		{"no own value", nil, plan},
		{"an own value above the plan", 90_000_000, 90_000_000},
		{"an own value below the plan", 1_000, 1_000},
		{"an own zero", 0, 0},
		{"the own value cleared", nil, plan},
	} {
		if err := f.db.Exec(f.ctx, `UPDATE ctrlz.tenant_entitlements SET max_log_rows_per_day = $2 WHERE tenant_id = $1`, f.A.Tenant, step.own); err != nil {
			t.Fatal(err)
		}
		if a, b := read(); a != step.want || b != plan {
			t.Errorf("%s: A %d and B %d, want %d and %d", step.name, a, b, step.want, plan)
		}
	}
	// A change of the plan reaches both at the next read, and no job is needed for it.
	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.plans SET max_log_rows_per_day = 5000`); err != nil {
		t.Fatal(err)
	}
	if a, b := read(); a != 5000 || b != 5000 {
		t.Errorf("after the plan moved: A %d and B %d, want 5000", a, b)
	}
}

// P5 5.6: the marks of cut days. The hub writes them for the accounts that exist, each account reads its own only, and the hub can
// remove none that is younger than 90 days.
//
// Mutations: an insert without the join to tenants (a purged account's mark fails the whole batch); an insert without ON CONFLICT (the
// second write of a day fails, and the hub retries it forever); a read without the tenant line or a table without its tenant policy
// (A reads B's day); a sweep, or a DELETE policy, without the age (today's mark is removed); a read of fewer days than the rollups live.
func TestTheCutDaysOfTheLogAreEachAccountsOwn(t *testing.T) {
	f := newFixture(t)
	hub := f.db.Store(f.ctx, t, store.RoleHub)
	tenant := f.db.Store(f.ctx, t, store.RoleTenant)
	// The seed holds one mark for each account; this test counts its own.
	if err := f.db.Exec(f.ctx, `DELETE FROM ctrlz.analytics_log_cuts`); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	yesterday := today.AddDate(0, 0, -1)
	marks := []store.HubLogCut{
		{Tenant: f.A.Tenant, Day: today, Reason: "plan"},
		{Tenant: uuid.New(), Day: today, Reason: "plan"}, // an account that is gone
		{Tenant: f.B.Tenant, Day: yesterday, Reason: "disk"},
	}
	for range 2 {
		if err := hub.HubLogCutsAdd(f.ctx, marks); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.analytics_log_cuts`); n != 2 {
		t.Fatalf("%d marks, want one for each account that exists", n)
	}
	read := func(id uuid.UUID) store.AnalyticsAccessRow {
		var a store.AnalyticsAccessRow
		f.inTenant(t, tenant, id, func(tx store.Tx) {
			var err error
			if a, err = tx.AnalyticsAccess(); err != nil {
				t.Fatal(err)
			}
		})
		return a
	}
	for _, c := range []struct {
		who    string
		id     uuid.UUID
		day    time.Time
		reason string
	}{{"A", f.A.Tenant, today, "plan"}, {"B", f.B.Tenant, yesterday, "disk"}} {
		a := read(c.id)
		if len(a.LogCuts) != 1 || !a.LogCuts[0].Day.Equal(c.day) || a.LogCuts[0].Reason != c.reason {
			t.Errorf("%s reads %+v, want its own %s of %s", c.who, a.LogCuts, c.reason, c.day.Format(time.DateOnly))
		}
		if a.LogRowsPerDay != 60_000_000 {
			t.Errorf("%s: LogRowsPerDay = %d, want the plan's", c.who, a.LogRowsPerDay)
		}
	}
	// Without the tenant line the policy alone keeps A to its own rows.
	f.inTenant(t, tenant, f.A.Tenant, func(tx store.Tx) {
		var n int
		if err := tx.DB().QueryRow(tx.Context(), `SELECT count(*) FROM ctrlz.analytics_log_cuts`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("A sees %d marks, want its own one", n)
		}
	})

	// A mark as old as the oldest rollup is still its account's to read, and the hub may not remove it.
	if err := f.db.Exec(f.ctx, `INSERT INTO ctrlz.analytics_log_cuts (tenant_id, day, reason) VALUES ($1, CURRENT_DATE - 90, 'disk')`, f.A.Tenant); err != nil {
		t.Fatal(err)
	}
	if a, b := read(f.A.Tenant), read(f.B.Tenant); len(a.LogCuts) != 2 || a.LogCuts[1].Reason != "disk" || len(b.LogCuts) != 1 {
		t.Errorf("with a mark of 90 days ago A reads %+v and B %+v", a.LogCuts, b.LogCuts)
	}

	for _, id := range []uuid.UUID{f.A.Tenant, f.B.Tenant} {
		if err := f.db.Exec(f.ctx, `INSERT INTO ctrlz.analytics_log_cuts (tenant_id, day, reason) VALUES ($1, CURRENT_DATE - 91, 'plan')`, id); err != nil {
			t.Fatal(err)
		}
	}
	// A DELETE that forgets the age removes the old rows only: the policy holds it.
	if err := hub.WithGlobal(f.ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		tag, err := g.DB().Exec(g.Context(), `DELETE FROM ctrlz.analytics_log_cuts`)
		if err == nil && tag.RowsAffected() != 2 {
			t.Errorf("an unbounded DELETE of the hub removed %d rows, want the 2 old ones", tag.RowsAffected())
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Exec(f.ctx, `INSERT INTO ctrlz.analytics_log_cuts (tenant_id, day, reason) VALUES ($1, CURRENT_DATE - 91, 'plan'), ($1, CURRENT_DATE - 92, 'plan')`, f.A.Tenant); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{1, 1, 0} {
		n, err := hub.HubLogCutsSweep(f.ctx, 1)
		if err != nil || n != want {
			t.Fatalf("a sweep of one removed %d, %v; want %d", n, err, want)
		}
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.analytics_log_cuts`); n != 3 {
		t.Fatalf("%d marks after the sweep, want the 3 young ones", n)
	}
}

// The reader's Access, through analytics.StoreDirectory, for both roles that read it: the api as the tenant role and the worker, whose
// filter mode preview reads it first. Each account sees its own ceiling and its own cut days.
//
// Mutations: no SELECT on analytics_log_cuts for the worker (every preview job fails with 42501); the directory dropping LogRowsPerDay or
// LogCuts on the way to analytics.Access (the Activity Log shows no cap and no notice); A's own value or mark read for B.
func TestTheReadersAccessHoldsTheCeilingAndTheCutDaysForTheTenantAndTheWorker(t *testing.T) {
	f := newFixture(t)
	if err := f.db.Exec(f.ctx, `DELETE FROM ctrlz.analytics_log_cuts`); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	yesterday := today.AddDate(0, 0, -1)
	want := []struct {
		who    string
		id     uuid.UUID
		max    int
		day    time.Time
		reason string
	}{{"A", f.A.Tenant, 1234, today, "plan"}, {"B", f.B.Tenant, 5678, yesterday, "disk"}}
	for _, w := range want {
		if err := f.db.Exec(f.ctx, `INSERT INTO ctrlz.tenant_entitlements (tenant_id, max_log_rows_per_day) VALUES ($1, $2)
ON CONFLICT (tenant_id) DO UPDATE SET max_log_rows_per_day = $2`, w.id, w.max); err != nil {
			t.Fatal(err)
		}
		if err := f.db.Exec(f.ctx, `INSERT INTO ctrlz.analytics_log_cuts (tenant_id, day, reason) VALUES ($1, $2, $3)`, w.id, w.day, w.reason); err != nil {
			t.Fatal(err)
		}
	}
	for _, role := range []store.Role{store.RoleTenant, store.RoleWorker} {
		dir := analytics.StoreDirectory{Store: f.db.Store(f.ctx, t, role)}
		for _, w := range want {
			acc, err := dir.Access(f.ctx, w.id)
			if err != nil {
				t.Fatalf("%s as %v: %v", w.who, role, err)
			}
			if acc.LogRowsPerDay != w.max {
				t.Errorf("%s as %v: LogRowsPerDay = %d, want its own %d", w.who, role, acc.LogRowsPerDay, w.max)
			}
			if len(acc.LogCuts) != 1 || !acc.LogCuts[0].Day.Equal(w.day) || acc.LogCuts[0].Reason != w.reason {
				t.Errorf("%s as %v reads %+v, want its own %s of %s", w.who, role, acc.LogCuts, w.reason, w.day.Format(time.DateOnly))
			}
		}
	}
}
