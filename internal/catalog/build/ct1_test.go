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
