package fetcher

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// A registry the panel may fetch from gets the fetch functions of the filters and services classes and the catalogue client, and nothing
// for geoip, whose fetch function the worker registers with the importer of the class (app.wireGeoIP), never Register.
func TestRegisterWiresTheOnlineHalfOfAFetchableRegistry(t *testing.T) {
	reg := registry(t, listSource("a", source.ClassFilters, "", aURL))
	var cfg updates.Config
	if err := newFetcher(t, reg, &memState{}).Register(&cfg, ""); err != nil {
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
	if err := newFetcher(t, reg, &memState{}).Register(&cfg, ""); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Fetchers) != 0 || cfg.Catalog != nil {
		t.Fatalf("an offline registry got a fetch wiring: fetchers %v, client %v", cfg.Fetchers, cfg.Catalog)
	}
}
