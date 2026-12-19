package store_test

import (
	"regexp"
	"slices"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The by-difference writes of the catalogue release (p6-catalog 6.5, internal/store/catalog_content.go) through the worker's own login. A container test: it
// runs on GitHub (D69).

func TestCatalogContentWritesByDifference(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	global(t, ctx, worker, func(g store.GlobalTx) error {
		svcs := []store.CatalogSvc{
			{Slug: "b-svc", WireID: 60002, Category: "tools", NameEN: "B", NameFA: "ب", Origin: "admin", AllowedRegions: []string{"US"}},
			{Slug: "a-svc", WireID: 60001, Category: "tools", NameEN: "A", NameFA: "آ", Origin: "base"},
		}
		if err := g.CatalogServicesUpsert(7, svcs); err != nil {
			t.Fatal(err)
		}
		mine := func() map[string]store.CatalogSvc {
			all, err := g.CatalogServicesAll()
			if err != nil {
				t.Fatal(err)
			}
			out := map[string]store.CatalogSvc{}
			for _, s := range all {
				if s.Slug == "a-svc" || s.Slug == "b-svc" {
					out[s.Slug] = s
				}
			}
			return out
		}
		got := mine()
		if len(got) != 2 || got["b-svc"].State != "available" || !slices.Equal(got["b-svc"].AllowedRegions, []string{"US"}) {
			t.Fatalf("services: %+v", got)
		}
		if err := g.CatalogServiceDomainsUpsert([]store.CatalogServiceDomain{{Slug: "a-svc", Pattern: "a.example", Kind: "domain", Origin: "base"}, {Slug: "a-svc", Pattern: "www.a.example", Kind: "full", Origin: "base"}}); err != nil {
			t.Fatal(err)
		}
		if err := g.CatalogAliasesUpsert([]store.CatalogAlias{{Alias: "alpha", Slug: "a-svc"}}); err != nil {
			t.Fatal(err)
		}
		if err := g.CatalogServiceDomainsRemove([]string{"a-svc"}, []string{"www.a.example"}); err != nil {
			t.Fatal(err)
		}
		doms, err := g.CatalogServiceDomainsAll()
		if err != nil || !hasDomain(doms, "a-svc", "a.example") || hasDomain(doms, "a-svc", "www.a.example") {
			t.Fatalf("domains after a remove: %+v %v", doms, err)
		}
		// Deprecated is a state, not a delete: the profiles that use the service keep their rows, and its domains stay (8.6).
		if err := g.CatalogServicesDeprecate(8, []string{"a-svc"}); err != nil {
			t.Fatal(err)
		}
		if got = mine(); got["a-svc"].State != "deprecated" || got["b-svc"].State != "available" {
			t.Fatalf("after a deprecate: %+v", got)
		}
		if doms, _ = g.CatalogServiceDomainsAll(); !hasDomain(doms, "a-svc", "a.example") {
			t.Fatalf("a deprecated service lost its domains")
		}
		// An upsert of a deprecated service brings it back.
		if err := g.CatalogServicesUpsert(9, svcs[1:]); err != nil {
			t.Fatal(err)
		}
		if got = mine(); got["a-svc"].State != "available" {
			t.Fatalf("an upserted service stayed deprecated: %+v", got["a-svc"])
		}

		if err := g.CatalogProtectedUpsert([]store.CatalogListRow{{Pattern: "shaparak.ir", Origin: "base"}}); err != nil {
			t.Fatal(err)
		}
		if err := g.CatalogNoRedirectUpsert([]store.CatalogNoRedirect{{Pattern: "example-bank.com", Scope: "domain", Origin: "base", Flags: []string{"filtered-in-iran"}}, {Pattern: "x.example", Scope: "host", Origin: "import", MissingRuns: 1}}); err != nil {
			t.Fatal(err)
		}
		nr, err := g.CatalogNoRedirectAll()
		if err != nil || len(nr) < 2 {
			t.Fatalf("no-redirect: %+v %v", nr, err)
		}
		if err := g.CatalogNoRedirectRemove([]string{"x.example"}); err != nil {
			t.Fatal(err)
		}
		if after, _ := g.CatalogNoRedirectAll(); len(after) != len(nr)-1 {
			t.Fatalf("no-redirect after a remove: %d rows, was %d", len(after), len(nr))
		}
		if err := g.CatalogProtectedRemove([]string{"shaparak.ir"}); err != nil {
			t.Fatal(err)
		}
		return nil
	})
}

// A batch above MaxCatalogBatch is refused before it reaches the database, so one release statement never holds more than that many row locks.
func TestCatalogContentRefusesAnOversizeBatch(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	global(t, ctx, worker, func(g store.GlobalTx) error {
		big := make([]string, store.MaxCatalogBatch+1)
		for i := range big {
			big[i] = "x"
		}
		if err := g.CatalogAliasesRemove(big); err == nil {
			t.Errorf("an oversize batch was accepted")
		}
		return nil
	})
}

func hasDomain(l []store.CatalogServiceDomain, slug, pattern string) bool {
	return slices.ContainsFunc(l, func(d store.CatalogServiceDomain) bool { return d.Slug == slug && d.Pattern == pattern })
}

// T-157 (a) over the real SQL, p6-catalog 6.3: the statements the release uses for catalog_protected_domains. An upsert of a name that is already there
// takes the new origin (the admin adding a name the base holds, so the base dropping it later does not unprotect it), an untouched name keeps its
// own, and a remove deletes only the names it is given. The importer's test reads a fake of these two statements; this reads the table.
// Mutations that fail it: an upsert that is DO NOTHING or leaves the origin alone; a remove that is not keyed on the pattern; an upsert that writes
// the origin of the first row to all.
func TestCatalogProtectedRowsKeepTheirOriginAndRemoveByPattern(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	rows := func() string {
		t.Helper()
		var s string
		if err := db.Scan(ctx, `SELECT coalesce(string_agg(pattern || '=' || origin, ',' ORDER BY pattern), '') FROM ctrlz.catalog_protected_domains WHERE pattern ~ '^p[0-9][.]example$'`, nil, &s); err != nil {
			t.Fatalf("read the table: %v", err)
		}
		return s
	}
	step := func(name string, f func(g store.GlobalTx) error, want string) {
		t.Helper()
		global(t, ctx, worker, f)
		if got := rows(); got != want {
			t.Fatalf("%s: rows %q, want %q", name, got, want)
		}
	}
	base := func(p string) store.CatalogListRow { return store.CatalogListRow{Pattern: p, Origin: "base"} }
	admin := func(p string) store.CatalogListRow { return store.CatalogListRow{Pattern: p, Origin: "admin"} }
	step("release 1", func(g store.GlobalTx) error {
		return g.CatalogProtectedUpsert([]store.CatalogListRow{base("p1.example"), base("p2.example"), admin("p3.example")})
	}, "p1.example=base,p2.example=base,p3.example=admin")
	step("the admin takes a base name", func(g store.GlobalTx) error {
		return g.CatalogProtectedUpsert([]store.CatalogListRow{admin("p2.example")})
	}, "p1.example=base,p2.example=admin,p3.example=admin")
	step("the base loses p1 only", func(g store.GlobalTx) error { return g.CatalogProtectedRemove([]string{"p1.example"}) },
		"p2.example=admin,p3.example=admin")
}

// T-157 (a) over the real SQL, p6-catalog 6.3: CatalogProtectedAll, the read that feeds the release's diffList, returns the exact (pattern, origin)
// pairs of the table, and a release that is driven by that read alone (the same rule as importer.desiredList: the base's names with origin base, the
// admin's adds with origin admin, and a name in both is the admin's) ends with the table the rule says. The three releases are the ones of the
// importer's own test (TestReleaseFillsAndTrimsTheProtectedRowsWithTheirOrigins): the first fills base p1 and p2 and admin p3, with p1 also an admin
// add; the second has a base without p2; the third drops the admin's add of p1. The importer's test runs these over a fake of the store; this one is
// the read over Postgres, so a SELECT that drops the origin column, orders by something else, or returns another table's rows fails it.
//
// Scope: this checks the read and the store statements (upsert, remove) over Postgres, not the importer's desiredList or diffList, which the closure
// below rebuilds by hand. Why not the whole release here: the importer's release over Postgres is held by TestCatalogReleaseKeepsTheProtectedRowsOverRealSQL in internal/app,
// which needs the worker wiring this package does not have. Mutations that fail this one: CatalogProtectedAll that selects a constant origin or
// no origin; one that reads the denylist's table; an upsert that does not take the new origin (p1 stays base in the first release).
func TestCatalogProtectedAllReadsThePairsTheReleaseDiffs(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	mine := regexp.MustCompile(`^p[0-9][.]example$`)
	// pairs is what CatalogProtectedAll gives for the test's own names, in the order it gave them: the order is part of what a diff relies on.
	pairs := func() []string {
		t.Helper()
		var out []string
		global(t, ctx, worker, func(g store.GlobalTx) error {
			rows, err := g.CatalogProtectedAll()
			if err != nil {
				return err
			}
			for _, r := range rows {
				if mine.MatchString(r.Pattern) {
					out = append(out, r.Pattern+"="+r.Origin)
				}
			}
			return nil
		})
		return out
	}
	// release is the diff of the importer's release, written from the read alone: what the read says is in the table is compared with what the
	// rule wants, and only the differences are written.
	release := func(baseNames, adminAdds []string) {
		t.Helper()
		desired := map[string]string{}
		for _, n := range baseNames {
			desired[n] = "base"
		}
		for _, n := range adminAdds {
			desired[n] = "admin"
		}
		global(t, ctx, worker, func(g store.GlobalTx) error {
			have, err := g.CatalogProtectedAll()
			if err != nil {
				return err
			}
			haveOrigin := map[string]string{}
			for _, r := range have {
				if mine.MatchString(r.Pattern) {
					haveOrigin[r.Pattern] = r.Origin
				}
			}
			var up []store.CatalogListRow
			for p, o := range desired {
				if haveOrigin[p] != o {
					up = append(up, store.CatalogListRow{Pattern: p, Origin: o})
				}
			}
			var rm []string
			for p := range haveOrigin {
				if _, ok := desired[p]; !ok {
					rm = append(rm, p)
				}
			}
			if err := g.CatalogProtectedUpsert(up); err != nil {
				return err
			}
			return g.CatalogProtectedRemove(rm)
		})
	}
	expect := func(step string, want ...string) {
		t.Helper()
		if got := pairs(); !slices.Equal(got, want) {
			t.Fatalf("%s: CatalogProtectedAll gives %v, want %v", step, got, want)
		}
	}

	expect("before any release")
	release([]string{"p1.example", "p2.example"}, []string{"p3.example", "p1.example"})
	expect("first release", "p1.example=admin", "p2.example=base", "p3.example=admin")
	release([]string{"p1.example"}, []string{"p3.example", "p1.example"})
	expect("a base without p2", "p1.example=admin", "p3.example=admin")
	release([]string{"p1.example"}, []string{"p3.example"})
	expect("the admin's add of p1 removed", "p1.example=base", "p3.example=admin")
	// The same release twice writes nothing and reads the same.
	release([]string{"p1.example"}, []string{"p3.example"})
	expect("a repeated release", "p1.example=base", "p3.example=admin")
}
