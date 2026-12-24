package store_test

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The store half of the plans and caps routes (p7-admin-ops 7). The routes' own tests run the same methods through the handler; these hold the
// rules that live in the statements.

func TestLimitOverrides(t *testing.T) {
	five, nine := 5, 9
	plan := store.Limits{MaxProfiles: 1, MaxEndpoints: 2, MaxIPClaims: 3, MaxLogRowsPerDay: 4}
	o := store.LimitOverrides{MaxProfiles: &five, MaxIPClaims: &nine, MaxLogRowsPerDay: &nine}
	got := o.Over(plan)
	if got.MaxProfiles != 5 || got.MaxEndpoints != 2 || got.MaxIPClaims != 9 || got.MaxLogRowsPerDay != 9 {
		t.Fatalf("Over = %+v", got)
	}
	if !o.Any() || (store.LimitOverrides{}).Any() {
		t.Fatal("Any")
	}
	if (store.LimitOverrides{}).Over(plan) != plan {
		t.Fatal("no override must give the plan back")
	}
	// The three arrays keep one order, the one the pages show.
	keys, ov, pl := store.LimitOrder(), o.Array(), plan.Array()
	if keys[0] != "max_profiles" || keys[10] != "max_ip_claims" || keys[11] != "max_log_rows_per_day" || ov[0] == nil || ov[10] == nil || ov[11] == nil ||
		ov[1] != nil || pl[1] != 2 || pl[11] != 4 {
		t.Fatalf("order: %v %v %v", keys, ov, pl)
	}
}

func TestPlanRules(t *testing.T) {
	f := newFixture(t)
	admin := f.db.Store(f.ctx, t, store.RoleAdmin)
	in := store.PlanWriteIn{Name: "unit-plan", Description: "d", Limits: store.Limits{MaxProfiles: 4, MaxEndpoints: 5}}
	var id uuid.UUID
	err := admin.WithGlobal(f.ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		var w store.Won
		var err error
		if id, w, err = g.PlanInsert(in); err != nil || !w.Yes() {
			t.Fatalf("insert: %v, won %v", err, w.Yes())
		}
		row, found, err := g.PlanLock(id)
		if err != nil || !found || row.IsDefault || row.Tenants != 0 || row.Limits.MaxProfiles != 4 {
			t.Fatalf("lock: %+v %v %v", row, found, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// A name is unique.
	err = admin.WithGlobal(f.ctx, store.TxOpts{}, func(g store.GlobalTx) error { _, _, err := g.PlanInsert(in); return err })
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a second plan of the name: %v", err)
	}
	// The default plan is never deleted by the statement, whatever the route checked first; a plan a tenant holds is refused by the key.
	var def uuid.UUID
	if err := admin.WithGlobal(f.ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) error {
		rows, err := g.Plans()
		for _, r := range rows {
			if r.IsDefault {
				def = r.ID
			}
		}
		return err
	}); err != nil || def == uuid.Nil {
		t.Fatalf("no default plan: %v", err)
	}
	if err := admin.WithGlobal(f.ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		ok, err := g.PlanDelete(def)
		if ok || err != nil {
			t.Errorf("the default plan: deleted %v, err %v", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Make the new plan the default: exactly one marker, and it moved.
	if err := admin.WithGlobal(f.ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		previous, ok, err := g.PlanMakeDefault(id)
		if !ok || err != nil || previous != def {
			t.Errorf("make default: %v %v, previous %v, want %v", ok, err, previous, def)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	super := f.superConn(t)
	var n, onNew int
	_ = super.QueryRow(f.ctx, `SELECT count(*), count(*) FILTER (WHERE id = $1) FROM ctrlz.plans WHERE is_default`, id).Scan(&n, &onNew)
	if n != 1 || onNew != 1 {
		t.Fatalf("%d defaults, %d of them the new plan", n, onNew)
	}
	// The old default holds both seeded tenants, so the key refuses its deletion.
	err = admin.WithGlobal(f.ctx, store.TxOpts{}, func(g store.GlobalTx) error { _, err := g.PlanDelete(def); return err })
	if !errors.Is(err, store.ErrConstraint) {
		t.Fatalf("a plan with tenants: %v", err)
	}
	// Paging the tenants of a plan: by id, after the cursor, nothing past the end.
	if err := admin.WithGlobal(f.ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) error {
		first, err := g.TenantIDsOfPlan(def, uuid.Nil, 1)
		if err != nil || len(first) != 1 {
			t.Fatalf("first page: %v %v", first, err)
		}
		second, err := g.TenantIDsOfPlan(def, first[0], 1)
		if err != nil || len(second) != 1 || second[0] == first[0] {
			t.Fatalf("second page: %v %v", second, err)
		}
		third, err := g.TenantIDsOfPlan(def, second[0], 1)
		if err != nil || len(third) != 0 {
			t.Fatalf("third page: %v %v", third, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestAccountPlanIsTheCallersOwn: two tenants with their own limits read their own flags and counts, and the count of one never includes a
// row of the other.
func TestAccountPlanIsTheCallersOwn(t *testing.T) {
	f := newFixture(t)
	tenant := f.db.Store(f.ctx, t, store.RoleTenant)
	super := f.superConn(t)
	if _, err := super.Exec(f.ctx, `UPDATE ctrlz.tenant_entitlements SET max_profiles = 3 WHERE tenant_id = $1`, f.A.Tenant); err != nil {
		t.Fatal(err)
	}
	read := func(id uuid.UUID) (store.AccountPlanFacts, map[string]store.UsageRow) {
		var facts store.AccountPlanFacts
		var usage map[string]store.UsageRow
		if err := tenant.WithTenant(f.ctx, id, store.TxOpts{ReadOnly: true}, func(tx store.Tx) error {
			var found bool
			var err error
			if facts, found, err = tx.AccountPlan(); err != nil || !found {
				t.Fatalf("plan: %v %v", found, err)
			}
			usage, err = tx.AccountUsage()
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return facts, usage
	}
	fa, ua := read(f.A.Tenant)
	fb, ub := read(f.B.Tenant)
	if !fa.Custom.MaxProfiles || fa.Limits.MaxProfiles != 3 || fb.Custom.MaxProfiles {
		t.Fatalf("A %+v, B %+v", fa.Custom, fb.Custom)
	}
	for who, p := range map[string]struct {
		id uuid.UUID
		u  map[string]store.UsageRow
	}{"A": {f.A.Tenant, ua}, "B": {f.B.Tenant, ub}} {
		var profiles, endpoints int
		_ = super.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM ctrlz.profiles WHERE tenant_id = $1), (SELECT count(*) FROM ctrlz.endpoints WHERE tenant_id = $1)`, p.id).Scan(&profiles, &endpoints)
		if p.u["max_profiles"].Used != profiles || p.u["max_endpoints"].Used != endpoints {
			t.Errorf("%s counts %d and %d, the tables hold %d and %d", who, p.u["max_profiles"].Used, p.u["max_endpoints"].Used, profiles, endpoints)
		}
	}
}

// waitForLockWait returns when some session of the test database waits for a row lock, so a test that holds one transaction open knows the
// other is queued behind it and not merely slow to start. Nothing else in the fixture's database takes a lock for long.
func waitForLockWait(t *testing.T, f *fixture) {
	t.Helper()
	super := f.superConn(t)
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		var n int
		if err := super.QueryRow(f.ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no session ever waited for a lock")
}

// newPlanIn makes one plan that is not the default.
func newPlanIn(t *testing.T, f *fixture, admin *store.Store, name string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := admin.WithGlobal(f.ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		var w store.Won
		var err error
		id, w, err = g.PlanInsert(store.PlanWriteIn{Name: name, Limits: store.Limits{MaxProfiles: 1}})
		if err == nil && !w.Yes() {
			err = errors.New("plan not inserted")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

// P7B4-r1-4: of two make-defaults at once the second queues on the old default's row, finds it no longer the default, and meets
// plans_one_default at its own promotion: one is 409 conflict (ErrConflict), and exactly one plan holds the marker.
func TestTwoMakeDefaultsAtOnceLeaveOneDefault(t *testing.T) {
	f := newFixture(t)
	admin := f.db.Store(f.ctx, t, store.RoleAdmin)
	p1, p2 := newPlanIn(t, f, admin, "race-one"), newPlanIn(t, f, admin, "race-two")
	held, release := make(chan struct{}), make(chan struct{})
	errA, errB := make(chan error, 1), make(chan error, 1)
	go func() {
		errA <- admin.WithGlobal(f.ctx, store.TxOpts{}, func(g store.GlobalTx) error {
			if _, ok, err := g.PlanMakeDefault(p1); err != nil || !ok {
				return errors.Join(err, errors.New("first make-default did not find its plan"))
			}
			close(held)
			<-release
			return nil
		})
	}()
	select {
	case <-held:
	case err := <-errA:
		t.Fatalf("the first make-default ended before it held the rows: %v", err)
	}
	go func() {
		errB <- admin.WithGlobal(f.ctx, store.TxOpts{}, func(g store.GlobalTx) error {
			_, _, err := g.PlanMakeDefault(p2)
			return err
		})
	}()
	waitForLockWait(t, f)
	close(release)
	if err := <-errA; err != nil {
		t.Fatalf("the first make-default: %v", err)
	}
	if err := <-errB; !errors.Is(err, store.ErrConflict) {
		t.Fatalf("the second make-default: %v, want ErrConflict", err)
	}
	super := f.superConn(t)
	var n, onFirst int
	_ = super.QueryRow(f.ctx, `SELECT count(*), count(*) FILTER (WHERE id = $1) FROM ctrlz.plans WHERE is_default`, p1).Scan(&n, &onFirst)
	if n != 1 || onFirst != 1 {
		t.Fatalf("%d defaults, %d of them the first plan", n, onFirst)
	}
}

// P7B4-r1-4: a tenant that joined a plan (its row key-shares the plan's) between the delete's check and the delete makes the delete wait,
// and when the tenant commits the restricting key refuses it: ErrConstraint, which the route answers as plan_in_use. The plan and the
// tenant's membership are both still there.
func TestPlanDeleteMeetsATenantThatJoinedFirst(t *testing.T) {
	f := newFixture(t)
	admin := f.db.Store(f.ctx, t, store.RoleAdmin)
	plan := newPlanIn(t, f, admin, "joined-first")
	held, release := make(chan struct{}), make(chan struct{})
	errA, errB := make(chan error, 1), make(chan error, 1)
	go func() {
		errA <- admin.WithTenant(f.ctx, f.A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
			if moved, err := tx.AdminTenantPlanSet(plan); err != nil || !moved {
				return errors.Join(err, errors.New("the tenant did not move"))
			}
			close(held)
			<-release
			return nil
		})
	}()
	select {
	case <-held:
	case err := <-errA:
		t.Fatalf("the join ended before it held the plan: %v", err)
	}
	go func() {
		errB <- admin.WithGlobal(f.ctx, store.TxOpts{}, func(g store.GlobalTx) error {
			row, found, err := g.PlanLock(plan)
			if err != nil || !found || row.Tenants != 0 {
				return errors.Join(err, errors.New("the plan was not seen empty"))
			}
			_, err = g.PlanDelete(plan)
			return err
		})
	}()
	waitForLockWait(t, f)
	close(release)
	if err := <-errA; err != nil {
		t.Fatalf("the join: %v", err)
	}
	if err := <-errB; !errors.Is(err, store.ErrConstraint) {
		t.Fatalf("the delete: %v, want ErrConstraint", err)
	}
	var onPlan, plans int
	_ = f.superConn(t).QueryRow(f.ctx, `SELECT (SELECT count(*) FROM ctrlz.tenants WHERE id = $1 AND plan_id = $2), (SELECT count(*) FROM ctrlz.plans WHERE id = $2)`, f.A.Tenant, plan).Scan(&onPlan, &plans)
	if onPlan != 1 || plans != 1 {
		t.Fatalf("the tenant is on the plan: %d, the plan exists: %d", onPlan, plans)
	}
}
