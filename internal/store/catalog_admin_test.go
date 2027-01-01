package store_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// The admin's membership reads and the list statements (internal/store/catalog_admin.go) against the real tables, through the admin's own login.
// Each read must answer for the effective state: the tables of the last build with the pending overrides applied (p6-catalog 15.1). Container
// tests: they run on GitHub (D69).

func seedCatalogRows(t *testing.T, ctx context.Context, db *testpg.DB) {
	t.Helper()
	for _, q := range []string{
		`INSERT INTO ctrlz.catalog_service (slug, wire_id, category_id, name_en, name_fa) VALUES ('adm-a', 62001, 'video', 'A', 'ا'), ('adm-ir', 62002, 'video', 'I', 'ا')`,
		`UPDATE ctrlz.catalog_service SET redirect_allowed = false WHERE slug = 'adm-ir'`,
		`INSERT INTO ctrlz.catalog_service_domain (slug, pattern, kind) VALUES ('adm-a', 'x.adm.example.test', 'domain'), ('adm-a', 'y.adm.example.test', 'domain'), ('adm-ir', 'shop.adm-ir.test', 'domain')`,
		`INSERT INTO ctrlz.catalog_no_redirect_domain (pattern, scope) VALUES ('nr.adm.example.test', 'domain'), ('hostonly.adm.example.test', 'host')`,
		`INSERT INTO ctrlz.catalog_infra_denylist (pattern) VALUES ('deny.adm.example.test')`,
		`INSERT INTO ctrlz.catalog_protected_domains (pattern) VALUES ('prot.adm.example.test')`,
	} {
		if err := db.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCatalogAdminReadsAreOfTheEffectiveState(t *testing.T) {
	ctx, db := p6Setup(t)
	seedCatalogRows(t, ctx, db)
	admin := db.Store(ctx, t, store.RoleAdmin)
	op := uuid.MustParse(p6Operator)
	add := func(g store.GlobalTx, target, key, op_, value string) {
		t.Helper()
		var v []byte
		if value != "" {
			v = []byte(value)
		}
		if _, created, err := g.CatalogOverrideAdd(target, key, op_, v, nil, op); err != nil || !created {
			t.Fatalf("override %s %s: %v %v", target, key, created, err)
		}
	}

	var base store.CatalogSizes
	global(t, ctx, admin, func(g store.GlobalTx) error {
		var err error
		if base, err = g.CatalogSizes(); err != nil {
			t.Fatal(err)
		}
		owners, err := g.CatalogDomainOwners("x.adm.example.test")
		if err != nil || !slices.Equal(owners, []string{"adm-a"}) {
			t.Errorf("the owner in the table: %v %v", owners, err)
		}
		return nil
	})

	global(t, ctx, admin, func(g store.GlobalTx) error {
		// The pending overrides of one request-sized batch: a service that is not built yet with two domains, a removal of a built domain, a never-proxied
		// row of each scope, a denylist row and two protected rows (one of them a removal).
		add(g, "service", "adm-new", "add", `{"iranian": false}`)
		add(g, "service_domain", "adm-new/x.adm.example.test", "add", `{"kind":"domain"}`)
		add(g, "service_domain", "adm-new/api.hostrow.adm.example.test", "add", `{"kind":"domain"}`)
		add(g, "service_domain", "adm-a/y.adm.example.test", "remove", "")
		add(g, "no_redirect", "pending.adm.example.test", "add", `{"scope":"domain"}`)
		add(g, "no_redirect", "pendinghost.adm.example.test", "add", `{"scope":"host"}`)
		add(g, "no_redirect", "nr.adm.example.test", "remove", "")
		add(g, "infra_denylist", "pdeny.adm.example.test", "add", "")
		add(g, "protected", "pprot.adm.example.test", "add", "")
		add(g, "protected", "prot.adm.example.test", "remove", "")
		return nil
	})

	global(t, ctx, admin, func(g store.GlobalTx) error {
		// S3: the pending add of another slug is an owner, the pending remove is not.
		owners, err := g.CatalogDomainOwners("x.adm.example.test")
		if err != nil || !slices.Equal(owners, []string{"adm-a", "adm-new"}) {
			t.Errorf("owners with a pending add: %v %v", owners, err)
		}
		if owners, err = g.CatalogDomainOwners("y.adm.example.test"); err != nil || len(owners) != 0 {
			t.Errorf("owners of a domain with a pending remove: %v %v", owners, err)
		}
		// The never-proxied list: a pending row counts, by its scope; a pending removal takes the row out.
		for name, want := range map[string]bool{
			"pending.adm.example.test":         true,
			"sub.pending.adm.example.test":     true,
			"pendinghost.adm.example.test":     true,
			"sub.pendinghost.adm.example.test": false,
			"nr.adm.example.test":              false,
			"hostonly.adm.example.test":        true,
			"sub.hostonly.adm.example.test":    false,
		} {
			if got, err := g.CatalogNoRedirectCovers(name); err != nil || got != want {
				t.Errorf("never-proxied covers %s: %v %v, want %v", name, got, err, want)
			}
		}
		// Exact membership of the effective list, in any scope: the table's row less the pending remove, plus the pending add.
		for _, c := range []struct {
			list, pattern string
			want          bool
		}{
			{"no-redirect", "hostonly.adm.example.test", true},
			{"no-redirect", "nr.adm.example.test", false}, // the pending remove hides it
			{"no-redirect", "pending.adm.example.test", true},
			{"no-redirect", "pendinghost.adm.example.test", true},
			{"no-redirect", "sub.hostonly.adm.example.test", false}, // exact, not covered
			{"protected", "prot.adm.example.test", false},
			{"protected", "pprot.adm.example.test", true},
			{"infra-denylist", "deny.adm.example.test", true},
			{"infra-denylist", "pdeny.adm.example.test", true},
			{"infra-denylist", "none.adm.example.test", false},
			{"nothing", "deny.adm.example.test", false},
		} {
			if got, err := g.CatalogListHas(c.list, c.pattern); err != nil || got != c.want {
				t.Errorf("list %s has %s: %v %v, want %v", c.list, c.pattern, got, err, c.want)
			}
		}
		// The table's own row ignores the overrides: nr is hidden by a pending remove and still has its row.
		for _, c := range []struct {
			list, pattern, scope, origin string
			found                        bool
		}{
			{"no-redirect", "nr.adm.example.test", "domain", "base", true},
			{"no-redirect", "hostonly.adm.example.test", "host", "base", true},
			{"no-redirect", "pending.adm.example.test", "", "", false}, // a pending add has no table row yet
			{"protected", "prot.adm.example.test", "", "base", true},
			{"infra-denylist", "deny.adm.example.test", "", "base", true},
			{"nothing", "deny.adm.example.test", "", "", false},
		} {
			scope, origin, found, err := g.CatalogListRow(c.list, c.pattern)
			if err != nil || found != c.found || scope != c.scope || origin != c.origin {
				t.Errorf("row of %s in %s: %q %q %v %v, want %q %q %v", c.pattern, c.list, scope, origin, found, err, c.scope, c.origin, c.found)
			}
		}
		for name, want := range map[string]bool{"pdeny.adm.example.test": true, "a.pdeny.adm.example.test": true, "deny.adm.example.test": true, "other.adm.example.test": false} {
			if got, err := g.CatalogDenylistCovers(name); err != nil || got != want {
				t.Errorf("denylist covers %s: %v %v, want %v", name, got, err, want)
			}
		}
		// covers_service: the pending service holds api.hostrow.adm.example.test and is not Iranian. A row of scope domain for its parent would reach it;
		// a row of scope host would not.
		if slug, found, err := g.CatalogCoveredService("hostrow.adm.example.test", "domain"); err != nil || !found || slug != "adm-new" {
			t.Errorf("a domain row over a pending service's name: %q %v %v", slug, found, err)
		}
		if _, found, err := g.CatalogCoveredService("hostrow.adm.example.test", "host"); err != nil || found {
			t.Errorf("a host row over a pending service's name: %v %v", found, err)
		}
		// The built service's removed domain is not covered any more, the other is.
		if _, found, err := g.CatalogCoveredService("y.adm.example.test", "domain"); err != nil || found {
			t.Errorf("a removed domain still covered: %v %v", found, err)
		}
		if slug, found, err := g.CatalogCoveredService("adm.example.test", "domain"); err != nil || !found || slug != "adm-a" {
			t.Errorf("the table's service under a parent: %q %v %v", slug, found, err)
		}
		// An Iranian service is not one that a row may not cover.
		if _, found, err := g.CatalogCoveredService("shop.adm-ir.test", "domain"); err != nil || found {
			t.Errorf("an Iranian service's domain is covered: %v %v", found, err)
		}
		if ir, err := g.CatalogIranianDomain("shop.adm-ir.test"); err != nil || !ir {
			t.Errorf("the Iranian domain: %v %v", ir, err)
		}
		if ir, err := g.CatalogIranianDomain("x.adm.example.test"); err != nil || ir {
			t.Errorf("a plain domain is Iranian: %v %v", ir, err)
		}
		// The sizes: the table plus the pending adds less the pending removes, each set once.
		sz, err := g.CatalogSizes()
		if err != nil {
			t.Fatal(err)
		}
		want := store.CatalogSizes{
			Services: base.Services + 1, ServiceDomains: base.ServiceDomains + 2 - 1, NoRedirect: base.NoRedirect + 2 - 1,
			Protected: base.Protected + 1 - 1, Denylist: base.Denylist + 1,
		}
		if sz != want {
			t.Errorf("sizes %+v, want %+v (base %+v)", sz, want, base)
		}
		return nil
	})

	// A pending override that the build already applied is the table's row, counted once.
	global(t, ctx, admin, func(g store.GlobalTx) error {
		add(g, "protected", "pprot-applied.adm.example.test", "add", "")
		return nil
	})
	if err := db.Exec(ctx, `INSERT INTO ctrlz.catalog_protected_domains (pattern) VALUES ('pprot-applied.adm.example.test')`); err != nil {
		t.Fatal(err)
	}
	global(t, ctx, admin, func(g store.GlobalTx) error {
		sz, err := g.CatalogSizes()
		if err != nil || sz.Protected != base.Protected+1-1+1 {
			t.Errorf("an applied add counted twice: %d, want %d (%v)", sz.Protected, base.Protected+1, err)
		}
		return nil
	})
}

func TestCatalogAdminListsAndStateReads(t *testing.T) {
	ctx, db := p6Setup(t)
	seedCatalogRows(t, ctx, db)
	admin := db.Store(ctx, t, store.RoleAdmin)
	global(t, ctx, admin, func(g store.GlobalTx) error {
		for list, want := range map[string]string{"protected": "prot.adm.example.test", "infra-denylist": "deny.adm.example.test", "no-redirect": "hostonly.adm.example.test"} {
			rows, err := g.CatalogAdminList(list, "adm.example", "", "", 5)
			if err != nil || len(rows) == 0 || rows[0].Pattern != want {
				t.Errorf("%s: %+v %v, want %s first", list, rows, err, want)
			}
		}
		if rows, err := g.CatalogAdminList("nothing", "", "", "", 5); err != nil || rows != nil {
			t.Errorf("an unknown list: %v %v", rows, err)
		}
		return nil
	})
}

func TestCatalogAdminVersionAndRequestReads(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	admin := db.Store(ctx, t, store.RoleAdmin)
	var v1, v2, v3 int64
	global(t, ctx, worker, func(g store.GlobalTx) error {
		for i, dst := range []*int64{&v1, &v2, &v3} {
			*dst = stage(t, g, "schedule")
			if err := g.CatalogVersionBuilt(*dst, []byte(`{"services":{"n":1}}`), int32(100+i)); err != nil {
				return err
			}
			if _, err := g.CatalogRelease(*dst, false); err != nil {
				return err
			}
		}
		return nil
	})
	global(t, ctx, admin, func(g store.GlobalTx) error {
		heads, err := g.CatalogVersionHeads(10)
		if err != nil || len(heads) < 3 || heads[0].Version != v3 || heads[0].Report != nil || heads[0].Inputs != nil {
			t.Errorf("heads: %d rows, first %+v, %v", len(heads), heads[0], err)
		}
		cur, ok, err := g.CatalogVersionInState("current")
		if err != nil || !ok || cur.Version != v3 || len(cur.Report) == 0 {
			t.Errorf("current: %+v %v %v", cur, ok, err)
		}
		two, err := g.CatalogVersionsBefore(v3+1, 2)
		if err != nil || len(two) != 2 || two[0].Version != v3 || two[1].Version != v2 || len(two[1].Report) == 0 {
			t.Errorf("before: %+v %v", two, err)
		}
		if _, ok, err := g.CatalogVersionInState("staged"); err != nil || ok {
			t.Errorf("a state with no version: %v %v", ok, err)
		}
		return nil
	})

	// The newest revision of a source in a state is found however many newer ones of other states stand before it, and an open request is found by kind
	// and, for a decision, by its revision.
	var acc, held uuid.UUID
	if err := db.Exec(ctx, `INSERT INTO ctrlz.catalog_sources (id, class) VALUES ('hagezi/light', 'filters')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Scan(ctx, `INSERT INTO ctrlz.catalog_revisions (source_id, sha256, origin, state, fetched_at) VALUES ('hagezi/light', decode(repeat('01', 32), 'hex'), 'online', 'accepted', now() - interval '3 days') RETURNING id`, nil, &acc); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 60; i++ {
		if err := db.Exec(ctx, `INSERT INTO ctrlz.catalog_revisions (source_id, sha256, origin, state, fetched_at) VALUES ('hagezi/light', decode(repeat('02', 31) || lpad(to_hex($1::int), 2, '0'), 'hex'), 'online', 'rejected', now() - interval '1 hour')`, i); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Scan(ctx, `INSERT INTO ctrlz.catalog_revisions (source_id, sha256, origin, state) VALUES ('hagezi/light', decode(repeat('03', 32), 'hex'), 'online', 'held') RETURNING id`, nil, &held); err != nil {
		t.Fatal(err)
	}
	global(t, ctx, admin, func(g store.GlobalTx) error {
		r, ok, err := g.CatalogRevisionInState("hagezi/light", "accepted")
		if err != nil || !ok || r.ID != acc {
			t.Errorf("the accepted revision below sixty newer ones: %+v %v %v", r.ID, ok, err)
		}
		if _, ok, err := g.CatalogRevisionInState("hagezi/light", "previous"); err != nil || ok {
			t.Errorf("a state with no revision: %v %v", ok, err)
		}
		if _, _, err := g.CatalogRequestQueue("accept", []byte(`{"revision":"`+held.String()+`","note":"n"}`), digest("accept-held"), uuid.MustParse(p6Operator)); err != nil {
			return err
		}
		id, found, err := g.CatalogRequestOpenOf([]string{"accept", "reject", "reopen"}, held.String())
		if err != nil || !found || id == uuid.Nil {
			t.Errorf("the open decision of the revision: %v %v %v", id, found, err)
		}
		if _, found, err := g.CatalogRequestOpenOf([]string{"accept", "reject", "reopen"}, acc.String()); err != nil || found {
			t.Errorf("a decision of another revision: %v %v", found, err)
		}
		if _, found, err := g.CatalogRequestOpenOf([]string{"rebuild"}, ""); err != nil || found {
			t.Errorf("an open rebuild that is not there: %v %v", found, err)
		}
		if _, found, err := g.CatalogRequestOpenOf([]string{"accept"}, ""); err != nil || !found {
			t.Errorf("an open accept by kind alone: %v %v", found, err)
		}
		return nil
	})
}

// What drops the note of a failed filters rollback (p6-ops 6.2 item 5), read as the admin role: a restore released since counts when later builds
// have retired it, and not once it is marked failed. A restore that is not of the pair does not count. Mutations: only the current version
// looked at; the state, time, trigger or mark not compared.
func TestCatalogPairRestoredSince(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	admin := db.Store(ctx, t, store.RoleAdmin)
	release := func(trigger, inputs string) (version int64) {
		t.Helper()
		global(t, ctx, worker, func(g store.GlobalTx) error {
			v, err := g.CatalogVersionStage(digest("key")[:16], nil, trigger, []byte(inputs))
			if err != nil {
				return err
			}
			version = v
			if err := g.CatalogVersionBuilt(v, []byte(`{}`), 1); err != nil {
				return err
			}
			_, err = g.CatalogRelease(v, false)
			return err
		})
		return version
	}
	ask := func(at time.Time, want bool) {
		t.Helper()
		global(t, ctx, admin, func(g store.GlobalTx) error {
			if got, err := g.CatalogPairRestoredSince(at); err != nil || got != want {
				t.Errorf("a restore of the pair since %v: %v %v, want %v", at, got, err, want)
			}
			return nil
		})
	}
	before, after := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	release("restore", `{"swap":[{"source":"base"}]}`)
	release("schedule", `{"pair":true}`)
	ask(before, false)
	restored := release("restore", `{"pair":true}`)
	release("schedule", `{}`)
	release("schedule", `{}`)
	ask(before, true)
	ask(after, false)
	if err := db.Exec(ctx, `UPDATE ctrlz.catalog_versions SET state = 'failed' WHERE version = $1`, restored); err != nil {
		t.Fatal(err)
	}
	ask(before, false)
}

// The flag ends by itself 90 days after the last hit (8.5, D31). Mutations: `c.reregistered_at IS NOT NULL` for the service's flag flags adm-ir,
// whose hit is 91 days old; the bare column in the domain read lists that old time; a shorter window loses adm-a's hit of 89 days.
func TestCatalogRegisteredAgainEndsAfterNinetyDays(t *testing.T) {
	ctx, db := p6Setup(t)
	seedCatalogRows(t, ctx, db)
	admin := db.Store(ctx, t, store.RoleAdmin)
	if err := db.Exec(ctx, `INSERT INTO ctrlz.catalog_domain_check (pattern, state, reregistered_at) VALUES
  ('x.adm.example.test', 'alive', now() - interval '89 days'), ('shop.adm-ir.test', 'alive', now() - interval '91 days')`); err != nil {
		t.Fatal(err)
	}
	global(t, ctx, admin, func(g store.GlobalTx) error {
		flagged, err := g.CatalogAdminServices("", "", "", "registered_again", "", 100)
		if err != nil {
			t.Fatal(err)
		}
		var slugs []string
		for _, s := range flagged {
			slugs = append(slugs, s.Slug)
		}
		if !slices.Equal(slugs, []string{"adm-a"}) {
			t.Errorf("the services registered again: %v, want adm-a alone", slugs)
		}
		old, ok, err := g.CatalogAdminServiceGet("adm-ir")
		if err != nil || !ok || old.ReregisteredAgain {
			t.Errorf("a hit of 91 days ago still flags its service: %v %v %v", old.ReregisteredAgain, ok, err)
		}
		for slug, want := range map[string]int{"adm-a": 1, "adm-ir": 0} {
			doms, err := g.CatalogAdminDomains(slug)
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			for _, d := range doms {
				if d.ReregisteredAt != nil {
					n++
				}
			}
			if n != want {
				t.Errorf("%s lists %d domains with a time of registering again, want %d", slug, n, want)
			}
		}
		return nil
	})
}
