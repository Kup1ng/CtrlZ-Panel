package store_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The store half of the plans and caps routes (p7-admin-ops 7). The routes' own tests run the same methods through the handler; these hold the
// rules that live in the statements.

func TestLimitOverrides(t *testing.T) {
	five, nine := 5, 9
	plan := store.Limits{MaxProfiles: 1, MaxEndpoints: 2, MaxIPClaims: 3}
	o := store.LimitOverrides{MaxProfiles: &five, MaxIPClaims: &nine}
	got := o.Over(plan)
	if got.MaxProfiles != 5 || got.MaxEndpoints != 2 || got.MaxIPClaims != 9 {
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
	if keys[0] != "max_profiles" || keys[10] != "max_ip_claims" || ov[0] == nil || ov[10] == nil || ov[1] != nil || pl[1] != 2 {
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
