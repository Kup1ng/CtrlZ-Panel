package importer

import (
	"slices"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

func svc(slug string, wire int64, cat string, regions ...string) store.CatalogSvc {
	return store.CatalogSvc{Slug: slug, WireID: wire, Category: cat, NameEN: slug, State: svcAvailable, Origin: "own", AllowedRegions: regions}
}

func TestDiffServicesWritesOnlyWhatDiffers(t *testing.T) {
	have := []store.CatalogSvc{svc("a", 1, "tools"), svc("b", 2, "tools"), svc("gone", 3, "shop")}
	want := []store.CatalogSvc{svc("a", 1, "tools"), svc("b", 2, "video"), svc("new", 4, "shop")}
	d := diffServices(have, want)
	var up []string
	for _, s := range d.Upsert {
		up = append(up, s.Slug)
	}
	if !slices.Equal(up, []string{"b", "new"}) {
		t.Errorf("upsert = %v, want the changed b and the new one only", up)
	}
	// A build deletes none: a service that is no longer built is deprecated (8.6).
	if !slices.Equal(d.Deprecate, []string{"gone"}) {
		t.Errorf("deprecate = %v", d.Deprecate)
	}
	if d.LocationsChanged {
		t.Errorf("no region changed")
	}
}

func TestDiffServicesRegionsQueueTheLocationsJob(t *testing.T) {
	cases := []struct {
		name       string
		have, want []store.CatalogSvc
		changed    bool
	}{
		{"a region is added", []store.CatalogSvc{svc("a", 1, "tools")}, []store.CatalogSvc{svc("a", 1, "tools", "US")}, true},
		{"the same regions in another order and case", []store.CatalogSvc{svc("a", 1, "tools", "DE", "US")}, []store.CatalogSvc{svc("a", 1, "tools", "US", "DE")}, false},
		{"a service with regions is retired", []store.CatalogSvc{svc("a", 1, "tools", "US")}, nil, true},
		{"a new service with no region", nil, []store.CatalogSvc{svc("a", 1, "tools")}, false},
		{"a new service with a region", nil, []store.CatalogSvc{svc("a", 1, "tools", "US")}, true},
	}
	for _, c := range cases {
		if got := diffServices(c.have, normAll(c.want)).LocationsChanged; got != c.changed {
			t.Errorf("%s: LocationsChanged = %v, want %v", c.name, got, c.changed)
		}
	}
}

func normAll(l []store.CatalogSvc) []store.CatalogSvc {
	for i := range l {
		l[i].AllowedRegions = normRegions(l[i].AllowedRegions)
	}
	return l
}

func TestDiffServicesBringsADeprecatedServiceBack(t *testing.T) {
	old := svc("a", 1, "tools")
	old.State = svcDeprecated
	d := diffServices([]store.CatalogSvc{old}, []store.CatalogSvc{svc("a", 1, "tools")})
	if len(d.Upsert) != 1 || len(d.Deprecate) != 0 {
		t.Errorf("a service that is built again must be written as available: %+v", d)
	}
}

func TestDiffServicesHonoursTheAdminsRetirement(t *testing.T) {
	want := svc("a", 1, "tools")
	want.State = svcDeprecated
	d := diffServices([]store.CatalogSvc{svc("a", 1, "tools")}, []store.CatalogSvc{want})
	if !slices.Equal(d.Deprecate, []string{"a"}) {
		t.Errorf("deprecate = %v", d.Deprecate)
	}
	// Nothing to do when it already is.
	have := svc("a", 1, "tools")
	have.State = svcDeprecated
	if d := diffServices([]store.CatalogSvc{have}, []store.CatalogSvc{want}); len(d.Deprecate) != 0 || len(d.Upsert) != 0 {
		t.Errorf("a second pass wrote again: %+v", d)
	}
}

// A service that is not built keeps its domains and aliases (8.6): they are not removals.
func TestDiffDomainsKeepsWhatAnUnbuiltServiceOwns(t *testing.T) {
	have := []store.CatalogServiceDomain{{Slug: "a", Pattern: "a.com", Kind: "domain"}, {Slug: "a", Pattern: "old.a.com", Kind: "domain"}, {Slug: "dep", Pattern: "dep.com", Kind: "domain"}}
	want := []store.CatalogServiceDomain{{Slug: "a", Pattern: "a.com", Kind: "domain"}, {Slug: "a", Pattern: "new.a.com", Kind: "domain"}}
	up, rs, rp := diffDomains(have, want, map[string]bool{"a": true})
	if len(up) != 1 || up[0].Pattern != "new.a.com" {
		t.Errorf("upsert = %+v", up)
	}
	if !slices.Equal(rs, []string{"a"}) || !slices.Equal(rp, []string{"old.a.com"}) {
		t.Errorf("remove = %v %v: the deprecated service's row must stay", rs, rp)
	}
}

func TestDiffAliasesAndListsAndNoRedirect(t *testing.T) {
	up, rm := diffAliases([]store.CatalogAlias{{Alias: "x", Slug: "a"}, {Alias: "y", Slug: "a"}, {Alias: "z", Slug: "dep"}}, []store.CatalogAlias{{Alias: "x", Slug: "b"}, {Alias: "n", Slug: "a"}}, map[string]bool{"a": true, "b": true})
	if len(up) != 2 || !slices.Equal(rm, []string{"y"}) {
		t.Errorf("aliases: up %+v rm %v", up, rm)
	}
	lu, lr := diffList([]store.CatalogListRow{{Pattern: "a", Origin: "base"}, {Pattern: "b", Origin: "base"}}, []store.CatalogListRow{{Pattern: "a", Origin: "admin"}, {Pattern: "c", Origin: "base"}})
	if len(lu) != 2 || !slices.Equal(lr, []string{"b"}) {
		t.Errorf("lists: up %+v rm %v", lu, lr)
	}
	nu, nr := diffNoRedirect([]store.CatalogNoRedirect{{Pattern: "a", Scope: "domain", Origin: "import", MissingRuns: 1}, {Pattern: "b", Scope: "domain", Origin: "base"}},
		[]store.CatalogNoRedirect{{Pattern: "a", Scope: "domain", Origin: "import", MissingRuns: 0}})
	if len(nu) != 1 || nu[0].Pattern != "a" || !slices.Equal(nr, []string{"b"}) {
		t.Errorf("no-redirect: up %+v rm %v", nu, nr)
	}
	// Same input, nothing to write.
	same := []store.CatalogNoRedirect{{Pattern: "a", Scope: "domain", Origin: "base", Flags: []string{"filtered-in-iran"}}}
	if u, r := diffNoRedirect(same, same); len(u) != 0 || len(r) != 0 {
		t.Errorf("an equal list wrote %v %v", u, r)
	}
}
