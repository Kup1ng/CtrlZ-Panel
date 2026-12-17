//go:build !ctrlz_lab

package source

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// A release build has no fixture registry and the registry it embeds names no fixture: the overlay of lab.go is not compiled in, and nothing
// in sources.yaml points at the host that overlay uses. The same precedent as internal/fetch and shared/netclass: the lab's exception is a file
// that only the ctrlz_lab tag builds, and a release test holds the other side. (The name is the one the lane's plan gave it.)
func TestReleaseRegistryHasNoLabSource(t *testing.T) {
	if _, err := Lab(); err == nil {
		t.Fatal("a release build answered Lab with a registry")
	}
	r, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range r.Sources() {
		for _, raw := range append([]string{s.LicenceURL, s.ChecksumURL}, s.URLs...) {
			if raw == "" {
				continue
			}
			u, err := url.Parse(strings.ReplaceAll(raw, monthHole, "2000-01"))
			if err != nil {
				t.Fatalf("%s: %v", s.ID, err)
			}
			// .invalid is the reserved top-level domain of the lab host (RFC 6761): no real source lives there.
			if strings.HasSuffix(u.Hostname(), ".invalid") || strings.Contains(u.Hostname(), "ctrlz") {
				t.Fatalf("%s: the registry names the fixture host %s", s.ID, u.Hostname())
			}
		}
	}
	for _, c := range []Class{ClassFilters, ClassServices, ClassGeoIP} {
		for _, h := range r.Hosts(c) {
			if strings.HasSuffix(h, ".invalid") {
				t.Fatalf("class %s may ask %s", c, h)
			}
		}
	}
}

// Load is what the importers, the worker, the routes and `ctrlz-release` read, so it is the one place a fixture registry could reach a
// production binary. In a release build it must be the embedded file exactly: the same sources, none announced by the lab, none at the lab host.
func TestLoadIsTheEmbeddedRegistryInARelease(t *testing.T) {
	got, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	want, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Sources(), want.Sources()) || !reflect.DeepEqual(got.Modes(), want.Modes()) {
		t.Fatal("Load answered with something other than the embedded registry")
	}
	for _, s := range got.Sources() {
		// "2000-01-01" is the date lab.go announces with; the shipped file announces nothing yet, and a real date is never that one.
		if s.Announced == "2000-01-01" {
			t.Fatalf("%s carries the overlay's announcement date", s.ID)
		}
	}
}
