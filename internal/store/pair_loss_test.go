package store_test

import (
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// p4b-proxy 13.1, finding T404-loc-1: what the admin role reads to say what a change of the global pair takes away. It runs on the
// admin's own grants, so a column that migration 0110 does not give it fails here and not in front of the admin.
func TestLocationLossCountsProfilesAndAccountsOfEveryTenant(t *testing.T) {
	f := newFixture(t)
	admin := f.db.Store(f.ctx, t, store.RoleAdmin)
	seedLoc := uuid.MustParse(p4bLoc)

	read := func(fn func(store.GlobalTx) error) {
		t.Helper()
		if err := admin.WithGlobal(f.ctx, store.TxOpts{ReadOnly: true}, fn); err != nil {
			t.Fatal(err)
		}
	}
	shared := func() (global, pair int) {
		t.Helper()
		read(func(g store.GlobalTx) error {
			a, err := g.GlobalPairShared()
			if err != nil {
				return err
			}
			b, err := g.NodesShared(p4bNode1, p4bNode2)
			global, pair = len(a), len(b)
			return err
		})
		return global, pair
	}
	// Mutations caught: the join of the two nodes dropped, so that one node's exits count as shared; a switched-off exit counted.
	f.p4bConfig(t, p4bNode1, "one", 0, true)
	f.p4bConfig(t, p4bNode2, "off", 0, false)
	if g, p := shared(); g != 0 || p != 0 {
		t.Fatalf("one enabled node shares %d and %d locations", g, p)
	}
	f.p4bConfig(t, p4bNode2, "two", 0, true)
	if g, p := shared(); g != 1 || p != 1 {
		t.Fatalf("both nodes share %d and %d locations, want 1 and 1", g, p)
	}

	use := func(step string, lost []uuid.UUID, none bool, profiles, accounts int) {
		t.Helper()
		read(func(g store.GlobalTx) error {
			p, a, err := g.LocationLossUse(lost, none)
			if err != nil {
				return err
			}
			if p != profiles || a != accounts {
				t.Errorf("%s: %d profiles of %d accounts, want %d of %d", step, p, a, profiles, accounts)
			}
			return nil
		})
	}
	// The seed gives the first profile of each of the two tenants a Default Rule to the location. Mutations caught: a count of rows,
	// of one tenant, or of accounts by profile.
	use("the default rules", []uuid.UUID{seedLoc}, false, 2, 2)
	use("another location", []uuid.UUID{uuid.New()}, false, 0, 0)
	use("nothing lost", nil, false, 0, 0)

	exec := func(sql string, args ...any) {
		t.Helper()
		if err := f.db.Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Mutations caught: one of the four places a target lives is not read. Each step adds a profile or an account that only that place
	// names. The second profiles have no Default Rule of their own.
	exec(`INSERT INTO ctrlz.rules (tenant_id, profile_id, rule_key, match_kind, action, target_kind, target_location_id)
		VALUES ($1, $2, 'loc.example.com', 'domain', 'redirect', 'location', $3)`, f.A.Tenant, f.A.Profile2, seedLoc)
	use("a custom rule", []uuid.UUID{seedLoc}, false, 3, 2)
	exec(`INSERT INTO ctrlz.rule_folders (tenant_id, profile_id, name, action, target_kind, target_location_id)
		VALUES ($1, $2, 'moved', 'redirect', 'location', $3)`, f.B.Tenant, f.B.Profile2, seedLoc)
	use("a folder", []uuid.UUID{seedLoc}, false, 4, 2)
	exec(`DELETE FROM ctrlz.rules WHERE rule_key = 'loc.example.com'`)
	exec(`INSERT INTO ctrlz.profile_services (tenant_id, profile_id, service_slug, action, target_kind, target_location_id)
		VALUES ($1, $2, 'youtube', 'redirect', 'location', $3)`, f.A.Tenant, f.A.Profile2, seedLoc)
	use("a service", []uuid.UUID{seedLoc}, false, 4, 2)

	// An Auto or Random target names no location: it loses one only when nothing stays shared.
	exec(`UPDATE ctrlz.profile_services SET target_kind = 'random', target_location_id = NULL WHERE tenant_id = $1 AND profile_id = $2`, f.A.Tenant, f.A.Profile2)
	use("Random while another location stays", []uuid.UUID{seedLoc}, false, 3, 2)
	use("Random when nothing stays", []uuid.UUID{seedLoc}, true, 4, 2)

	// Mutation caught: one of the four tables is missing from the Auto and Random branch. Each table in turn is the only place that
	// names A's second profile.
	exec(`DELETE FROM ctrlz.profile_services WHERE tenant_id = $1 AND profile_id = $2`, f.A.Tenant, f.A.Profile2)
	for _, c := range []struct{ name, set, unset string }{
		{"an Auto rule", `INSERT INTO ctrlz.rules (tenant_id, profile_id, rule_key, match_kind, action, target_kind)
			VALUES ($1, $2, 'auto.example.com', 'domain', 'redirect', 'auto')`, `DELETE FROM ctrlz.rules WHERE tenant_id = $1 AND profile_id = $2`},
		{"an Auto folder", `INSERT INTO ctrlz.rule_folders (tenant_id, profile_id, name, action, target_kind)
			VALUES ($1, $2, 'auto', 'redirect', 'auto')`, `DELETE FROM ctrlz.rule_folders WHERE tenant_id = $1 AND profile_id = $2`},
		// The seed gives the second profile no options row.
		{"an Auto Default Rule", `INSERT INTO ctrlz.profile_options (tenant_id, profile_id, default_action, default_target_kind)
			VALUES ($1, $2, 'redirect', 'auto')`, `DELETE FROM ctrlz.profile_options WHERE tenant_id = $1 AND profile_id = $2`},
	} {
		exec(c.set, f.A.Tenant, f.A.Profile2)
		use(c.name+" while another location stays", []uuid.UUID{seedLoc}, false, 3, 2) // B's folder still names it
		use(c.name+" when nothing stays", []uuid.UUID{seedLoc}, true, 4, 2)
		exec(c.unset, f.A.Tenant, f.A.Profile2)
	}
}
