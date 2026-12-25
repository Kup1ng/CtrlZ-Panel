package fetcher

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// The class fetches only with a source it may ask (p6-ops 6.7 rule 1): without one the engine must see no online source at all, so the
// page says offline only and the age counts from the last bundle. The embedded registry is that case today.
//
// Mutations: a fetch function for a class whose sources are unannounced (it reports success with nothing fetched); no client when only
// geoip is announced (the worker's geoip fetch function would have nothing to fetch with).
func TestRegisterGivesAFetchOnlyToAClassWithAnAnnouncedSource(t *testing.T) {
	for _, tc := range []struct {
		name              string
		reg               *source.Registry
		filters, services bool
		client            bool
	}{
		{"nothing announced", registry(t, listSource("a", source.ClassFilters, "unannounced", aURL), listSource("s", source.ClassServices, "unannounced", bURL)), false, false, false},
		{"filters alone", registry(t, listSource("a", source.ClassFilters, "", aURL), listSource("s", source.ClassServices, "unannounced", bURL)), true, false, true},
		{"services alone", registry(t, listSource("a", source.ClassFilters, "unannounced", aURL), listSource("s", source.ClassServices, "", bURL)), false, true, true},
		{"geoip alone", registry(t, geoSource("geo", "https://g.example.org/{yyyy-mm}.mmdb.gz")), false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg updates.Config
			if err := newFetcher(t, tc.reg, &memState{}).Register(&cfg, secret.String{}); err != nil {
				t.Fatal(err)
			}
			_, filters := cfg.Fetchers[updates.ClassFilters]
			_, services := cfg.Fetchers[updates.ClassServices]
			if filters != tc.filters || services != tc.services || (cfg.Catalog != nil) != tc.client {
				t.Fatalf("filters %v services %v client %v, want %v %v %v", filters, services, cfg.Catalog != nil, tc.filters, tc.services, tc.client)
			}
		})
	}
}

// A registry the panel may fetch from gets the fetch functions of the filters and services classes and the catalogue client, and nothing
// for geoip, whose fetch function the worker registers with the importer of the class (app.wireGeoIP), never Register.
func TestRegisterWiresTheOnlineHalfOfAFetchableRegistry(t *testing.T) {
	reg := registry(t, listSource("a", source.ClassFilters, "", aURL), listSource("s", source.ClassServices, "", bURL))
	var cfg updates.Config
	if err := newFetcher(t, reg, &memState{}).Register(&cfg, secret.String{}); err != nil {
		t.Fatal(err)
	}
	if cfg.Fetchers[updates.ClassFilters] == nil || cfg.Fetchers[updates.ClassServices] == nil {
		t.Fatalf("the filters and services fetch functions were not registered: %v", cfg.Fetchers)
	}
	if _, ok := cfg.Fetchers[updates.ClassGeoIP]; ok {
		t.Fatal("a geoip fetch function was registered by Register, which leaves it to the worker's geoip wiring")
	}
	if cfg.Catalog == nil {
		t.Fatal("no catalogue client")
	}
}

// LABCAT-r2-1: the lab overlay announces its sources so that the importer can read their manifests, and its host never resolves. The panel
// must register nothing to fetch on it, or the engine tries every source on schedule and records a failed class on a healthy lab.
func TestRegisterAsksForNothingOnAnOfflineRegistry(t *testing.T) {
	reg := registry(t, listSource("a", source.ClassFilters, "", aURL))
	reg.MarkOffline()
	var cfg updates.Config
	if err := newFetcher(t, reg, &memState{}).Register(&cfg, secret.String{}); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Fetchers) != 0 || cfg.Catalog != nil {
		t.Fatalf("an offline registry got a fetch wiring: fetchers %v, client %v", cfg.Fetchers, cfg.Catalog)
	}
}
