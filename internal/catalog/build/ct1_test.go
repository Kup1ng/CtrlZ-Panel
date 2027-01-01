package build

import (
	"slices"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
)

// CT1-r2-1 and CT1-r2-4 (9.1 item 3): the import domains of a service that a new base dropped stay import domains. As base domains they would take the
// import rows related to them off the never-proxied list, and skip the drops that an import domain gets.
func TestAKeptServicesImportDomainsStayImportDomains(t *testing.T) {
	b := parsedBase(t)
	in := serviceInput(b, exportOf(t, map[string][]string{"google": {}, "gmail": {}, "youtube": {}}, "google", "gmail", "youtube"))
	dom := func(p string, o check.Origin) check.Domain {
		return check.Domain{Pattern: p, Kind: check.KindDomain, Origin: o, State: check.StateUnknown}
	}
	in.Kept = []check.Service{{Slug: "foo", WireID: 900, Category: "tools", NameEN: "Foo", Origin: check.OriginBase, SingleReviewed: true, Domains: []check.Domain{
		dom("foo-import.com", check.OriginImport),
		dom("foo-base.com", check.OriginBase),
		// The lists changed since this import row was stored: a protected name, a TLD of Iran and a row the base now gives.
		dom("bank.example", check.OriginImport),
		dom("foo.shad.ir", check.OriginImport),
		dom("example-bank.com", check.OriginImport),
	}}}
	out := BuildServices(in)
	got := domainsOf(out, "foo")
	slices.Sort(got)
	if want := []string{"foo-base.com", "foo-import.com"}; !slices.Equal(got, want) {
		t.Fatalf("the kept service's domains are %v, want %v", got, want)
	}
	l := ApplyOverrides(b, Overrides{})
	imp := ImportOf([]string{"foo-import.com", "foo-base.com"}, check.ImportContext{Denylist: l.Denylist, Deny: l.Deny}, DropMap{})
	rows, _, err := FinalRows(out, imp, nil, Overrides{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	has := map[string]bool{}
	for _, r := range rows {
		has[r.Pattern] = true
	}
	if !has["foo-import.com"] {
		t.Errorf("an import domain of a kept service took its import row off the never-proxied list")
	}
	if has["foo-base.com"] {
		t.Errorf("control: a base domain of a kept service must still rank above an import row")
	}
}

// A dropped service the build still emits with no domain (every one of them now belongs to another) matches nothing under a
// block or a redirect, so the report names it. A service with a domain is not named.
func TestAKeptServiceWithNoDomainIsReported(t *testing.T) {
	in := serviceInput(parsedBase(t), exportOf(t, map[string][]string{"google": {}, "gmail": {}, "youtube": {}}, "google", "gmail", "youtube"))
	kept := func(slug string, wire uint32, patterns ...string) check.Service {
		s := check.Service{Slug: slug, WireID: wire, Category: "tools", NameEN: slug, Origin: check.OriginBase, SingleReviewed: true}
		for _, p := range patterns {
			s.Domains = append(s.Domains, check.Domain{Pattern: p, Kind: check.KindDomain, Origin: check.OriginBase, State: check.StateUnknown})
		}
		return s
	}
	in.Kept = []check.Service{kept("foo", 900, "foo-base.com"), kept("bare", 901)}
	got := BuildServices(in).Report.OwnDrops["empty"]
	if got == nil || got.Count != 1 || !slices.Equal(got.Names, []string{"bare"}) {
		t.Fatalf("the report names %+v, want the one service without a domain", got)
	}
}
