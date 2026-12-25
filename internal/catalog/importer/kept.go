package importer

import (
	"cmp"
	"maps"
	"slices"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// kept is the set of services that a new base dropped and that the build must still emit (8.6, 8.7.1 item 4, T-171). A deprecated service keeps its
// domains in the tables and keeps acting: a profile that blocks it holds its wire id, and a service table without that id would match nothing on the
// node while the dashboard still showed the service as blocked.
type kept struct {
	// services are the services as the build reads them: origin base, the stored domains as base domains.
	services []check.Service
	// rows are the stored rows of those services, whose fields (risk, regions, names) the release writes back unchanged.
	rows map[string]store.CatalogSvc
}

// applySetToRow puts the fields of an admin's `set` that change a service's identity on its row, as applySets does on a base service. Risk, regions and
// state are applied by desiredServices to every row alike.
func applySetToRow(r store.CatalogSvc, v ServiceValue) store.CatalogSvc {
	if v.Category != nil {
		r.Category = *v.Category
	}
	if v.NameEN != nil {
		r.NameEN = *v.NameEN
	}
	if v.NameFA != nil {
		r.NameFA = *v.NameFA
		r.NameFAReviewed = true
	}
	if v.Iranian != nil {
		r.Iranian = *v.Iranian
	}
	if v.Logo != nil {
		r.Logo = *v.Logo
	}
	return r
}

// keptServices picks the stored services of origin base that neither the base nor the admin lists now. The base the caller passes is the one the build
// reads (the admin's `set` fields applied). A slug that returns in a base is not here: it becomes `available` through the normal path (8.6).
func keptServices(s *snapshot, b *base.Base, over overrideSet) kept {
	k := kept{rows: map[string]store.CatalogSvc{}}
	listed := map[string]bool{}
	// A pattern or an alias that a listed service holds is not given to a kept one, so no pattern has two owners (S3) and no alias two services.
	owned := map[string]bool{}
	aliases := map[string]bool{}
	for _, sv := range b.Services {
		listed[sv.Slug] = true
		aliases[sv.Slug] = true
		for _, d := range sv.Domains {
			owned[d.Pattern] = true
		}
		for _, a := range sv.Aliases {
			aliases[a] = true
		}
	}
	for _, sv := range over.build.Services {
		listed[sv.Slug] = true
		aliases[sv.Slug] = true
		for _, d := range sv.Domains {
			owned[d.Pattern] = true
		}
		for _, a := range sv.Aliases {
			aliases[a] = true
		}
	}
	for _, adds := range over.build.DomainAdd {
		for _, d := range adds {
			owned[d.Pattern] = true
		}
	}
	for _, a := range slices.Sorted(maps.Keys(over.aliasAdd)) {
		aliases[a] = true
	}
	for _, sv := range s.services {
		if listed[sv.Slug] || sv.Origin != string(check.OriginBase) {
			continue
		}
		// The admin's `set` on a service holds for a dropped one as for a listed one: the admin page reads it as in effect (8.6, 9.1 item 1), so the
		// build and the row written back use it too.
		if v, ok := over.set[sv.Slug]; ok {
			sv = applySetToRow(sv, v)
		}
		k.rows[sv.Slug] = sv
	}
	// eligible are the stored domains a kept service could take: what a listed service holds, the admin removed or comes back by
	// another way is out.
	eligible := map[string][]store.CatalogServiceDomain{}
	for slug, sv := range k.rows {
		removed := map[string]bool{}
		for _, p := range over.build.DomainRemove[slug] {
			removed[p] = true
		}
		for _, d := range s.domains[slug] {
			// An admin's domain comes back through the override rows, so it is not copied as a base one. An Iranian service has no
			// import domain (its lists give no import rows).
			if d.Origin == string(check.OriginAdmin) || owned[d.Pattern] || removed[d.Pattern] ||
				(sv.Iranian && d.Origin == string(check.OriginImport)) {
				continue
			}
			eligible[slug] = append(eligible[slug], d)
		}
	}
	// Two services that both left the base may hold one pattern (the seed does), and only one may keep it, or S3 fails every
	// build from here on. The service with the fewest domains takes first: by slug alone bbc-iplayer took both domains of
	// bbc-news, which then matched nothing.
	order := slices.SortedFunc(maps.Keys(k.rows), func(a, b string) int {
		return cmp.Or(cmp.Compare(len(eligible[a]), len(eligible[b])), cmp.Compare(a, b))
	})
	for _, slug := range order {
		sv := k.rows[slug]
		cs := check.Service{
			Slug: sv.Slug, WireID: uint32(sv.WireID), Category: sv.Category, NameEN: sv.NameEN, NameFA: sv.NameFA, NameFAReviewed: sv.NameFAReviewed,
			Origin: check.OriginBase, Iranian: sv.Iranian,
			// The service passed the gate while it was in a base; S7 would otherwise fail a one-domain service for a review it already had.
			SingleReviewed: true,
			Source:         sv.Source, Licence: sv.License, Logo: sv.Logo,
		}
		for _, a := range s.aliases[slug] {
			if !aliases[a] {
				cs.Aliases = append(cs.Aliases, a)
				aliases[a] = true
			}
		}
		for _, d := range eligible[slug] {
			if owned[d.Pattern] {
				continue
			}
			// An import domain keeps its origin: as a base domain it would take the import rows related to it off the never-proxied list (9.1 item 3),
			// and skip the drops an import domain gets.
			origin := check.OriginBase
			if d.Origin == string(check.OriginImport) {
				origin = check.OriginImport
			}
			cs.Domains = append(cs.Domains, check.Domain{Pattern: d.Pattern, Kind: check.DomainKind(d.Kind), Origin: origin, State: check.StateUnknown})
			owned[d.Pattern] = true
		}
		k.services = append(k.services, cs)
	}
	return k
}
