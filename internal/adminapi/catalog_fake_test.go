package adminapi

import (
	"context"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// fakeCatalog is an in-memory catalogStore for the handler tests of the catalogue routes (p6-catalog 15.1): no database, so the tests run under
// -short. It implements the methods the routes call and embeds the interface for the rest, so a route that starts to use another method fails a
// test with a nil dereference and not with a silent zero. It does not roll back: a test that expects a refusal asserts that the state did not move.
// What the real tables enforce (the unique key of an override, the grants that keep the admin from writing content) is the real store's and is
// tested by the store's own tests; the fake mirrors the unique key because the routes depend on it.
type fakeCatalog struct {
	catalogTx

	mu  sync.Mutex
	ctx context.Context

	audits    []store.AuditEntry
	sources   []store.CatalogSource
	stats     []store.CatalogSourceStat
	revisions map[string]store.CatalogRevision // by id string
	requests  map[uuid.UUID]store.CatalogRequest
	open      map[string]uuid.UUID // kind + digest of an open request
	versions  []store.CatalogVersion
	nodes     []store.CatalogNodeVersion
	filters   []store.CatalogAdminFilter
	cats      []store.CategoryRow
	services  map[string]store.CatalogAdminService
	domains   map[string][]store.CatalogAdminDomain
	lists     map[string][]store.CatalogAdminListRow
	overrides []store.CatalogOverride
	sizes     store.CatalogSizes
	geoip     []store.CatalogGeoipFile
	classes   []store.UpdateClass
	denylist  []string
	noRedir   []string // scope domain rows
	iranianOf map[string]bool
}

func newFakeCatalog() *fakeCatalog {
	return &fakeCatalog{
		revisions: map[string]store.CatalogRevision{}, requests: map[uuid.UUID]store.CatalogRequest{}, open: map[string]uuid.UUID{},
		services: map[string]store.CatalogAdminService{}, domains: map[string][]store.CatalogAdminDomain{}, lists: map[string][]store.CatalogAdminListRow{},
		iranianOf: map[string]bool{},
		cats:      []store.CategoryRow{{ID: "video", NameFA: "ویدیو", NameEN: "Video"}, {ID: "social", NameFA: "شبکه اجتماعی", NameEN: "Social"}},
		classes:   []store.UpdateClass{{Class: "geoip", State: "ok"}},
	}
}

func (f *fakeCatalog) WithCatalog(ctx context.Context, _ bool, fn func(catalogTx) error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ctx = ctx
	return fn(f)
}

func (f *fakeCatalog) Context() context.Context { return f.ctx }

func (f *fakeCatalog) AuditAppend(e store.AuditEntry) (int64, error) {
	f.audits = append(f.audits, e)
	return int64(len(f.audits)), nil
}

func (f *fakeCatalog) CatalogSources() ([]store.CatalogSource, error) {
	return slices.Clone(f.sources), nil
}

func (f *fakeCatalog) CatalogSourceGet(id string) (store.CatalogSource, bool, error) {
	for _, s := range f.sources {
		if s.ID == id {
			return s, true, nil
		}
	}
	return store.CatalogSource{}, false, nil
}

func (f *fakeCatalog) CatalogSourceSetEnabled(id string, enabled bool) (bool, error) {
	for i := range f.sources {
		if f.sources[i].ID == id {
			f.sources[i].Enabled = enabled
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeCatalog) CatalogSourceStats() ([]store.CatalogSourceStat, error) {
	return slices.Clone(f.stats), nil
}

func (f *fakeCatalog) CatalogRevisionGet(id uuid.UUID) (store.CatalogRevision, bool, error) {
	r, ok := f.revisions[id.String()]
	return r, ok, nil
}

func (f *fakeCatalog) CatalogRevisionsOf(source string, limit int) ([]store.CatalogRevision, error) {
	var out []store.CatalogRevision
	for _, r := range f.revisions {
		if r.SourceID == source {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FetchedAt.After(out[j].FetchedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeCatalog) CatalogRequestQueue(kind string, params, digest []byte, by uuid.UUID) (uuid.UUID, bool, error) {
	key := kind + string(digest)
	if id, ok := f.open[key]; ok {
		return id, false, nil
	}
	id := uuid.New()
	f.open[key] = id
	f.requests[id] = store.CatalogRequest{ID: id, Kind: kind, Params: params, State: "queued", RequestedBy: by}
	return id, true, nil
}

func (f *fakeCatalog) CatalogRequestGet(id uuid.UUID) (store.CatalogRequest, bool, error) {
	r, ok := f.requests[id]
	return r, ok, nil
}

func (f *fakeCatalog) CatalogVersionGet(v int64) (store.CatalogVersion, bool, error) {
	for _, x := range f.versions {
		if x.Version == v {
			return x, true, nil
		}
	}
	return store.CatalogVersion{}, false, nil
}

func (f *fakeCatalog) CatalogVersionList(limit int) ([]store.CatalogVersion, error) {
	out := slices.Clone(f.versions)
	sort.Slice(out, func(i, j int) bool { return out[i].Version > out[j].Version })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeCatalog) CatalogNodeVersions() ([]store.CatalogNodeVersion, error) { return f.nodes, nil }
func (f *fakeCatalog) CatalogAdminFilters() ([]store.CatalogAdminFilter, error) {
	return f.filters, nil
}
func (f *fakeCatalog) CatalogCategoriesAll() ([]store.CategoryRow, error) { return f.cats, nil }

func (f *fakeCatalog) CatalogAdminServices(q, category, state, flag, after string, limit int) ([]store.CatalogAdminService, error) {
	var out []store.CatalogAdminService
	for _, s := range f.services {
		if s.Slug <= after || (q != "" && !strings.Contains(strings.ToLower(s.Slug+" "+s.NameEN+" "+s.NameFA), strings.ToLower(q))) ||
			(category != "" && s.Category != category) || (state != "" && s.State != state) {
			continue
		}
		switch flag {
		case "dead":
			if !s.Dead {
				continue
			}
		case "one_domain":
			if s.Domains != 1 {
				continue
			}
		case "name_unreviewed":
			if s.NameFAReviewed {
				continue
			}
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slug < out[j].Slug })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeCatalog) CatalogAdminServiceGet(slug string) (store.CatalogAdminService, bool, error) {
	s, ok := f.services[slug]
	return s, ok, nil
}

func (f *fakeCatalog) CatalogAdminDomains(slug string) ([]store.CatalogAdminDomain, error) {
	return slices.Clone(f.domains[slug]), nil
}

func (f *fakeCatalog) CatalogAdminList(list, q, origin, after string, limit int) ([]store.CatalogAdminListRow, error) {
	var out []store.CatalogAdminListRow
	for _, r := range f.lists[list] {
		if r.Pattern > after && strings.Contains(r.Pattern, q) && (origin == "" || r.Origin == origin) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pattern < out[j].Pattern })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func under(name, row string) bool { return name == row || strings.HasSuffix(name, "."+row) }

func (f *fakeCatalog) CatalogNoRedirectCovers(name string) (bool, error) {
	for _, r := range f.noRedir {
		if under(name, r) {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeCatalog) CatalogDenylistCovers(name string) (bool, error) {
	for _, r := range f.denylist {
		if under(name, r) {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeCatalog) CatalogCoveredService(pattern string) (string, bool, error) {
	for slug, ds := range f.domains {
		if f.services[slug].Iranian {
			continue
		}
		for _, d := range ds {
			if under(d.Pattern, pattern) && (d.Origin == "base" || d.Origin == "admin") {
				return slug, true, nil
			}
		}
	}
	return "", false, nil
}

func (f *fakeCatalog) CatalogIranianDomain(pattern string) (bool, error) {
	for slug, ds := range f.domains {
		if !f.services[slug].Iranian {
			continue
		}
		for _, d := range ds {
			if d.Pattern == pattern {
				return true, nil
			}
		}
	}
	return false, nil
}

func (f *fakeCatalog) CatalogDomainOwners(pattern string) ([]string, error) {
	var out []string
	for slug, ds := range f.domains {
		for _, d := range ds {
			if d.Pattern == pattern {
				out = append(out, slug)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func (f *fakeCatalog) CatalogSizes() (store.CatalogSizes, error) { return f.sizes, nil }

func (f *fakeCatalog) CatalogOverrides() ([]store.CatalogOverride, error) {
	out := slices.Clone(f.overrides)
	sort.Slice(out, func(i, j int) bool { return out[i].Target+out[i].Key < out[j].Target+out[j].Key })
	return out, nil
}

func (f *fakeCatalog) CatalogOverrideGet(target, key string) (store.CatalogOverride, bool, error) {
	for _, o := range f.overrides {
		if o.Target == target && o.Key == key {
			return o, true, nil
		}
	}
	return store.CatalogOverride{}, false, nil
}

func (f *fakeCatalog) CatalogOverrideByID(id uuid.UUID) (store.CatalogOverride, bool, error) {
	for _, o := range f.overrides {
		if o.ID == id {
			return o, true, nil
		}
	}
	return store.CatalogOverride{}, false, nil
}

func (f *fakeCatalog) CatalogOverrideAdd(target, key, op string, value []byte, note *string, by uuid.UUID) (uuid.UUID, bool, error) {
	if _, ok, _ := f.CatalogOverrideGet(target, key); ok {
		return uuid.Nil, false, nil
	}
	o := store.CatalogOverride{ID: uuid.New(), Target: target, Key: key, Op: op, Value: value, Note: note, CreatedBy: by, CreatedAt: time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)}
	f.overrides = append(f.overrides, o)
	return o.ID, true, nil
}

func (f *fakeCatalog) CatalogOverrideDelete(id uuid.UUID) (bool, error) {
	for i, o := range f.overrides {
		if o.ID == id {
			f.overrides = slices.Delete(f.overrides, i, i+1)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeCatalog) CatalogGeoipFiles() ([]store.CatalogGeoipFile, error) { return f.geoip, nil }
func (f *fakeCatalog) UpdateStatusAll() ([]store.UpdateClass, error)        { return f.classes, nil }

func (f *fakeCatalog) auditActions() []string {
	var out []string
	for _, a := range f.audits {
		out = append(out, a.Action)
	}
	return out
}
