//go:build ctrlz_lab

package source

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func labHostOf(t testing.TB, raw string) string {
	u, err := url.Parse(strings.ReplaceAll(raw, monthHole, "2000-01"))
	if err != nil {
		panic(err)
	}
	return u.Hostname()
}

// Every source the overlay announces asks LabHost and nothing else, carries the hash of the fixture licence, and is one the real registry
// has; the one it leaves alone is hagezi-nrd. A real host left in an announced source would be a lab that fetches a real list.
func TestLabRegistryPointsAnnouncedSourcesAtTheFixtureHost(t *testing.T) {
	prod, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	lab, err := Lab()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(LabLicence())
	want := hex.EncodeToString(sum[:])
	if len(LabLicence()) == 0 {
		t.Fatal("no fixture licence is embedded")
	}
	announced := 0
	for _, s := range lab.Sources() {
		p, ok := prod.Get(s.ID)
		if !ok {
			t.Fatalf("%s is not in the embedded registry", s.ID)
		}
		if len(s.URLs) != len(p.URLs) || s.Class != p.Class || s.Format != p.Format || s.Match != p.Match || s.MaxBytes != p.MaxBytes {
			t.Fatalf("%s: the overlay changed more than the registry's URLs, licence hash, date and lowest count", s.ID)
		}
		if s.Online() && s.ID == labLeft {
			if s.Fetchable() || s.LicenceSHA256 != "" || !slices.Equal(s.URLs, p.URLs) {
				t.Fatalf("%s: fetchable %v, hash %q; it must be left out, with the registry's own URLs", s.ID, s.Fetchable(), s.LicenceSHA256)
			}
			continue
		}
		if s.Online() {
			announced++
			if !s.Fetchable() || s.LicenceSHA256 != want {
				t.Fatalf("%s: announced %q, licence hash %q", s.ID, s.Announced, s.LicenceSHA256)
			}
			for _, u := range append([]string{s.LicenceURL, s.ChecksumURL}, s.URLs...) {
				if u != "" && labHostOf(t, u) != LabHost {
					t.Fatalf("%s: a URL asks %s", s.ID, labHostOf(t, u))
				}
			}
			if s.Expect.Min > 1 {
				t.Fatalf("%s: the lowest count is %d, above what a fixture holds", s.ID, s.Expect.Min)
			}
		}
		if s.Cut != nil && s.LicenceSHA256 != lab.sources[lab.byID[s.Cut.From]].LicenceSHA256 {
			t.Fatalf("%s: a cut does not follow its parent's licence", s.ID)
		}
	}
	if announced < 40 {
		t.Fatalf("only %d sources are announced", announced)
	}
	for _, c := range []Class{ClassFilters, ClassServices, ClassGeoIP} {
		for _, h := range lab.Hosts(c) {
			if h != LabHost && !(c == ClassFilters && prodAsksNrd(prod, h)) {
				t.Fatalf("class %s may ask %s", c, h)
			}
		}
	}
	dbip, _ := lab.Get("dbip")
	if len(dbip.URLs) != 3 || !strings.Contains(dbip.URLs[0], monthHole) {
		t.Fatalf("the GeoIP source lost its three month URLs: %v", dbip.URLs)
	}
	if got, want := len(lab.Modes()), len(prod.Modes()); got != want {
		t.Fatalf("%d modes, the registry has %d", got, want)
	}
}

// The overlay of a registry that already announces hagezi-nrd still leaves it out. Catches: an overlay that only skips the source, so that a
// pinned shipped file makes it fetchable in the lab.
func TestLabOverlayLeavesAPinnedNrdOut(t *testing.T) {
	emb, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := emb.Unannounced().WithPins(map[string]string{labLeft: strings.Repeat("ab", 32)}, "2026-12-23")
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := pinned.Get(labLeft); !s.Fetchable() {
		t.Fatalf("the premise: %s is not announced in the pinned registry", labLeft)
	}
	lab, err := overlay(pinned)
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := lab.Get(labLeft); s.Fetchable() || s.LicenceSHA256 != "" {
		t.Fatalf("announced %q with hash %q", s.Announced, s.LicenceSHA256)
	}
}

// prodAsksNrd says whether host is one of the hosts of hagezi-nrd, which the overlay leaves with the registry's own URLs and does not announce.
func prodAsksNrd(r *Registry, host string) bool {
	s, _ := r.Get(labLeft)
	for _, u := range s.URLs {
		if labHostOf(nil, u) == host {
			return true
		}
	}
	return false
}

// In a lab build Load is the overlay (that is what lets the lab panel and `ctrlz-release build dir` judge the fixture catalogue), and the
// embedded registry stays reachable beside it, still with nothing announced.
func TestLoadIsTheOverlayInALabBuild(t *testing.T) {
	got, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	lab, err := Lab()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Sources(), lab.Sources()) {
		t.Fatal("Load did not answer with the overlay in a lab build")
	}
	emb, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range emb.Sources() {
		for _, u := range s.URLs {
			if labHostOf(t, u) == LabHost {
				t.Fatalf("%s: the embedded registry names the fixture host; the overlay must not be written into it", s.ID)
			}
		}
	}
	announced := 0
	for _, s := range got.Sources() {
		if s.Fetchable() {
			announced++
		}
	}
	if announced == 0 {
		t.Fatal("the overlay announces nothing")
	}
}

// LABCAT-r2-1: the overlay announces sources the panel may never fetch, and says so, so the wiring (fetcher.Register) registers no fetch
// function on it. The embedded registry, announced or not, is not marked.
func TestLabRegistryIsOffline(t *testing.T) {
	lab, err := Lab()
	if err != nil {
		t.Fatal(err)
	}
	if !lab.Offline() {
		t.Fatal("the lab overlay may be fetched from")
	}
	l, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !l.Offline() {
		t.Fatal("Load in a lab build answers a registry that may be fetched from")
	}
	prod, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	if prod.Offline() {
		t.Fatal("the embedded registry is marked offline")
	}
}

// The lab has one fixture host, so it names no provider: with one, the loader would refuse the overlay or the fixture would be
// paced.
func TestTheLabNamesNoProvider(t *testing.T) {
	lab, err := Lab()
	if err != nil {
		t.Fatal(err)
	}
	if got := lab.Providers(); len(got) != 0 {
		t.Errorf("providers %v", got)
	}
}
