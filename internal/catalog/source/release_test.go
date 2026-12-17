//go:build !ctrlz_lab

package source

import (
	"net/url"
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
