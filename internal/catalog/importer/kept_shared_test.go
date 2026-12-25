package importer

import (
	"maps"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The exact rows of the seed: every domain of bbc-news is also one of bbc-iplayer, which sorts first by slug. Each pattern has
// one owner and neither service is left without a domain, or a block of it matches nothing.
func TestADroppedServiceIsNotEmptiedByALargerOne(t *testing.T) {
	svc := func(slug string, wire int64) store.CatalogSvc {
		return store.CatalogSvc{Slug: slug, WireID: wire, Category: "news", NameEN: slug, Origin: string(check.OriginBase)}
	}
	rows := func(slug string, patterns ...string) (out []store.CatalogServiceDomain) {
		for _, p := range patterns {
			out = append(out, store.CatalogServiceDomain{Slug: slug, Pattern: p, Kind: "domain", Origin: string(check.OriginBase)})
		}
		return out
	}
	s := &snapshot{
		services: []store.CatalogSvc{svc("bbc-news", 58), svc("bbc-iplayer", 142)},
		domains: map[string][]store.CatalogServiceDomain{
			"bbc-news":    rows("bbc-news", "bbc.co.uk", "bbc.com"),
			"bbc-iplayer": rows("bbc-iplayer", "bbc.co.uk", "bbc.com", "bbci.co.uk", "bbc.co"),
		},
	}
	got := map[string]string{}
	for _, cs := range keptServices(s, &base.Base{}, overrideSet{}).services {
		for _, d := range cs.Domains {
			got[d.Pattern] += cs.Slug
		}
	}
	want := map[string]string{"bbc.co.uk": "bbc-news", "bbc.com": "bbc-news", "bbci.co.uk": "bbc-iplayer", "bbc.co": "bbc-iplayer"}
	if !maps.Equal(got, want) {
		t.Fatalf("owners %v, want %v", got, want)
	}
}

// The seeded catalogue has two services that hold the same patterns. A base that lists neither keeps both (8.6), and each pattern
// and alias must still have one owner, or S3 fails every build after it.
func TestTwoDroppedServicesDoNotKeepTheSamePattern(t *testing.T) {
	svc := func(slug string, wire int64) store.CatalogSvc {
		return store.CatalogSvc{Slug: slug, WireID: wire, Category: "news", NameEN: slug, Origin: string(check.OriginBase)}
	}
	dom := func(slug, pattern string) store.CatalogServiceDomain {
		return store.CatalogServiceDomain{Slug: slug, Pattern: pattern, Kind: "domain", Origin: string(check.OriginBase)}
	}
	s := &snapshot{
		services: []store.CatalogSvc{svc("b-second", 2), svc("a-first", 1)},
		domains: map[string][]store.CatalogServiceDomain{
			"a-first":  {dom("a-first", "shared.example")},
			"b-second": {dom("b-second", "shared.example"), dom("b-second", "own.example")},
		},
		aliases: map[string][]string{"a-first": {"both"}, "b-second": {"both"}},
	}
	k := keptServices(s, &base.Base{}, overrideSet{})
	got := map[string]int{}
	for _, cs := range k.services {
		for _, d := range cs.Domains {
			got[d.Pattern]++
		}
		for _, a := range cs.Aliases {
			got["alias "+a]++
		}
	}
	if len(k.services) != 2 || got["shared.example"] != 1 || got["own.example"] != 1 || got["alias both"] != 1 {
		t.Fatalf("%d kept services, owners %v", len(k.services), got)
	}
}
