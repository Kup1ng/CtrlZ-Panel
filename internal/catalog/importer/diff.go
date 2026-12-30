package importer

import (
	"slices"
	"sort"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/build"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The by-difference computation of a release (6.5): from the rows in force and the rows of the version just built, what to write. Everything here is
// a pure function over slices, so it is tested without a database; the release runs the result in the transaction that holds the lock.

const (
	svcAvailable  = "available"
	svcDeprecated = "deprecated"
)

// desiredServices are the rows of the built services with the admin's `set` fields on them (risk, regions, state).
func desiredServices(out *build.Output, over overrideSet, keep map[string]store.CatalogSvc) []store.CatalogSvc {
	rows := make([]store.CatalogSvc, 0, len(out.Services))
	for _, s := range out.Services {
		r := store.CatalogSvc{
			Slug: s.Slug, WireID: int64(s.WireID), Category: s.Category, NameEN: s.NameEN, NameFA: s.NameFA, NameFAReviewed: s.NameFAReviewed,
			Source: s.Source, License: s.Licence, Logo: s.Logo, Risk: s.Risk, AllowedRegions: normRegions(s.AllowedRegions), Iranian: s.Iranian,
			Origin: string(s.Origin), State: svcAvailable,
		}
		// A service the base dropped (8.6) is written back as it is stored, and stays deprecated; only its domains came from the build.
		if old, ok := keep[s.Slug]; ok {
			r = old
			r.State = svcDeprecated
		}
		if v, ok := over.set[s.Slug]; ok {
			if v.Risk != nil {
				r.Risk = *v.Risk
			}
			if v.AllowedRegions != nil {
				r.AllowedRegions = normRegions(*v.AllowedRegions)
			}
			if v.State != nil && *v.State == svcDeprecated {
				r.State = svcDeprecated
			}
		}
		rows = append(rows, r)
	}
	slices.SortFunc(rows, func(a, b store.CatalogSvc) int { return strings.Compare(a.Slug, b.Slug) })
	return rows
}

func normRegions(r []string) []string {
	if len(r) == 0 {
		return nil
	}
	out := make([]string, len(r))
	for i, x := range r {
		out[i] = strings.ToUpper(x)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func sameSvc(a, b store.CatalogSvc) bool {
	return a.WireID == b.WireID && a.Category == b.Category && a.NameEN == b.NameEN && a.NameFA == b.NameFA && a.NameFAReviewed == b.NameFAReviewed &&
		a.Source == b.Source && a.License == b.License && a.Logo == b.Logo && a.Risk == b.Risk && slices.Equal(normRegions(a.AllowedRegions), normRegions(b.AllowedRegions)) &&
		a.Iranian == b.Iranian && a.Origin == b.Origin
}

// serviceDiff is what to write for the services.
type serviceDiff struct {
	Upsert    []store.CatalogSvc
	Deprecate []string
	// LocationsChanged says an `allowed_regions` changed (6.5): the release then queues the job that re-evaluates every tenant's locations.
	LocationsChanged bool
}

// diffServices: a desired service that is new, changed, or comes back from `deprecated` is written; a service that is in force and not desired is
// deprecated (a build deletes none, 8.6); a service the admin retired by hand is deprecated.
func diffServices(existing, desired []store.CatalogSvc) serviceDiff {
	var d serviceDiff
	have := make(map[string]store.CatalogSvc, len(existing))
	for _, e := range existing {
		have[e.Slug] = e
	}
	want := make(map[string]bool, len(desired))
	for _, w := range desired {
		want[w.Slug] = true
		e, ok := have[w.Slug]
		if !ok {
			d.Upsert = append(d.Upsert, w)
			if len(w.AllowedRegions) > 0 {
				d.LocationsChanged = true
			}
		} else {
			if !sameSvc(e, w) || e.State == svcDeprecated && w.State == svcAvailable {
				d.Upsert = append(d.Upsert, w)
			}
			if !slices.Equal(normRegions(e.AllowedRegions), w.AllowedRegions) {
				d.LocationsChanged = true
			}
		}
		if w.State == svcDeprecated && (!ok || e.State != svcDeprecated || len(d.Upsert) > 0 && d.Upsert[len(d.Upsert)-1].Slug == w.Slug) {
			d.Deprecate = append(d.Deprecate, w.Slug)
		}
	}
	for _, e := range existing {
		if !want[e.Slug] && e.State != svcDeprecated {
			d.Deprecate = append(d.Deprecate, e.Slug)
			if len(e.AllowedRegions) > 0 {
				d.LocationsChanged = true
			}
		}
	}
	slices.Sort(d.Deprecate)
	d.Deprecate = slices.Compact(d.Deprecate)
	return d
}

// desiredDomains are the effective domains of the built services (8.2), with the origin and the source text beside each.
func desiredDomains(out *build.Output, keep map[string]store.CatalogSvc, stored []store.CatalogServiceDomain) []store.CatalogServiceDomain {
	var rows []store.CatalogServiceDomain
	have := map[domainKey]store.CatalogServiceDomain{}
	for _, e := range stored {
		if _, ok := keep[e.Slug]; ok {
			have[domainKey{e.Slug, e.Pattern}] = e
		}
	}
	for _, s := range out.Services {
		for _, d := range s.Domains {
			// A kept service keeps the row it has (origin, source, licence): the build only decided which patterns stay.
			if e, ok := have[domainKey{s.Slug, d.Pattern}]; ok {
				rows = append(rows, e)
				continue
			}
			m := s.Meta[d.Pattern]
			rows = append(rows, store.CatalogServiceDomain{Slug: s.Slug, Pattern: d.Pattern, Kind: string(d.Kind), Origin: string(d.Origin), Source: m.Source, License: m.License})
		}
	}
	return rows
}

type domainKey struct{ slug, pattern string }

// diffDomains compares the rows in force with the desired ones of the services that are built. A service that is not built (deprecated) keeps its
// domains (8.6), so its rows are not removals.
func diffDomains(existing, desired []store.CatalogServiceDomain, built map[string]bool) (upsert []store.CatalogServiceDomain, rmSlug, rmPattern []string) {
	have := make(map[domainKey]store.CatalogServiceDomain, len(existing))
	for _, e := range existing {
		have[domainKey{e.Slug, e.Pattern}] = e
	}
	want := make(map[domainKey]bool, len(desired))
	for _, w := range desired {
		k := domainKey{w.Slug, w.Pattern}
		want[k] = true
		if e, ok := have[k]; !ok || e != w {
			upsert = append(upsert, w)
		}
	}
	for _, e := range existing {
		if built[e.Slug] && !want[domainKey{e.Slug, e.Pattern}] {
			rmSlug = append(rmSlug, e.Slug)
			rmPattern = append(rmPattern, e.Pattern)
		}
	}
	return upsert, rmSlug, rmPattern
}

// desiredAliases are the aliases of the built services, with the admin's added and removed ones.
func desiredAliases(out *build.Output, over overrideSet) []store.CatalogAlias {
	built := map[string]bool{}
	m := map[string]string{}
	for _, s := range out.Services {
		built[s.Slug] = true
		for _, a := range s.Aliases {
			m[a] = s.Slug
		}
	}
	for a, slug := range over.aliasAdd {
		if built[slug] {
			m[a] = slug
		}
	}
	for a := range over.aliasRemove {
		delete(m, a)
	}
	rows := make([]store.CatalogAlias, 0, len(m))
	for a, s := range m {
		rows = append(rows, store.CatalogAlias{Alias: a, Slug: s})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Alias < rows[j].Alias })
	return rows
}

func diffAliases(existing, desired []store.CatalogAlias, built map[string]bool) (upsert []store.CatalogAlias, remove []string) {
	have := make(map[string]string, len(existing))
	for _, e := range existing {
		have[e.Alias] = e.Slug
	}
	want := make(map[string]bool, len(desired))
	for _, w := range desired {
		want[w.Alias] = true
		if s, ok := have[w.Alias]; !ok || s != w.Slug {
			upsert = append(upsert, w)
		}
	}
	for _, e := range existing {
		if built[e.Slug] && !want[e.Alias] {
			remove = append(remove, e.Alias)
		}
	}
	return upsert, remove
}

// desiredList makes the rows of the protected list or the denylist: the effective names of the build, each with the origin it has (the admin's add, else
// the base's).
func desiredList(names, adminAdds []string) []store.CatalogListRow {
	admin := make(map[string]bool, len(adminAdds))
	for _, a := range adminAdds {
		admin[a] = true
	}
	rows := make([]store.CatalogListRow, 0, len(names))
	for _, n := range names {
		o := string(check.OriginBase)
		if admin[n] {
			o = string(check.OriginAdmin)
		}
		rows = append(rows, store.CatalogListRow{Pattern: n, Origin: o})
	}
	return rows
}

func diffList(existing, desired []store.CatalogListRow) (upsert []store.CatalogListRow, remove []string) {
	have := make(map[string]string, len(existing))
	for _, e := range existing {
		have[e.Pattern] = e.Origin
	}
	want := make(map[string]bool, len(desired))
	for _, w := range desired {
		want[w.Pattern] = true
		if o, ok := have[w.Pattern]; !ok || o != w.Origin {
			upsert = append(upsert, w)
		}
	}
	for _, e := range existing {
		if !want[e.Pattern] {
			remove = append(remove, e.Pattern)
		}
	}
	return upsert, remove
}

// desiredNoRedirect makes the rows of the never-proxied list, with the flags of the base's rows and the runs each import row has been missing (9.1 item 4).
// freezeMissing keeps the counters as they are (one of the two sources is off: no row leaves, none is counted).
func desiredNoRedirect(out *build.Output, b *base.Base, prev []store.CatalogNoRedirect, freezeMissing bool) []store.CatalogNoRedirect {
	flags := map[string][]string{}
	for _, r := range b.NoRedirect {
		flags[r.Row.Pattern] = r.Flags
	}
	fresh := map[string]bool{}
	for _, r := range out.Imports {
		fresh[r.Key()] = true
	}
	before := map[string]int16{}
	for _, p := range prev {
		before[string(check.Scope(p.Scope))+":"+p.Pattern] = p.MissingRuns
	}
	rows := make([]store.CatalogNoRedirect, 0, len(out.Rows))
	for _, r := range out.Rows {
		row := store.CatalogNoRedirect{Pattern: r.Pattern, Scope: string(r.Scope), Origin: string(r.Origin)}
		if r.Origin == check.OriginBase {
			row.Flags = flags[r.Pattern]
		}
		if r.Origin == check.OriginImport {
			switch {
			case fresh[r.Key()]:
				row.MissingRuns = 0
			case freezeMissing:
				row.MissingRuns = before[r.Key()]
			default:
				row.MissingRuns = before[r.Key()] + 1
			}
		}
		rows = append(rows, row)
	}
	slices.SortFunc(rows, func(a, b store.CatalogNoRedirect) int { return strings.Compare(a.Pattern, b.Pattern) })
	return rows
}

func sameNR(a, b store.CatalogNoRedirect) bool {
	return a.Scope == b.Scope && a.Origin == b.Origin && a.MissingRuns == b.MissingRuns && slices.Equal(a.Flags, b.Flags)
}

func diffNoRedirect(existing, desired []store.CatalogNoRedirect) (upsert []store.CatalogNoRedirect, remove []string) {
	have := make(map[string]store.CatalogNoRedirect, len(existing))
	for _, e := range existing {
		have[e.Pattern] = e
	}
	want := make(map[string]bool, len(desired))
	for _, w := range desired {
		want[w.Pattern] = true
		if e, ok := have[w.Pattern]; !ok || !sameNR(e, w) {
			upsert = append(upsert, w)
		}
	}
	for _, e := range existing {
		if !want[e.Pattern] {
			remove = append(remove, e.Pattern)
		}
	}
	return upsert, remove
}
