package adminapi

import (
	"bytes"
	"cmp"
	"context"
	"maps"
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
// test with a nil dereference and not with a silent zero. It rolls back as a transaction does: a route that returns an error leaves overrides, requests,
// switches and audit rows as they were before it ran, so a test of a refusal that comes after a first write proves what the real rollback must do.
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
	queued    []uuid.UUID          // the queued requests in the order they were asked, as created_at orders them
	writes    []string             // "row" and "audit" in the order the routes wrote them, for the lock order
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
	// The snapshot of everything a route may write: the three writes of the admin's grants, and the audit log.
	audits, overrides, sources := slices.Clone(f.audits), slices.Clone(f.overrides), slices.Clone(f.sources)
	requests, open := maps.Clone(f.requests), maps.Clone(f.open)
	if err := fn(f); err != nil {
		f.audits, f.overrides, f.sources, f.requests, f.open = audits, overrides, sources, requests, open
		return err
	}
	return nil
}

func (f *fakeCatalog) Context() context.Context { return f.ctx }

func (f *fakeCatalog) AuditAppend(e store.AuditEntry) (int64, error) {
	f.writes = append(f.writes, "audit")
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
	f.writes = append(f.writes, "row")
	key := kind + string(digest)
	if id, ok := f.open[key]; ok {
		return id, false, nil
	}
	id := uuid.New()
	f.open[key] = id
	f.requests[id] = store.CatalogRequest{ID: id, Kind: kind, Params: params, State: "queued", RequestedBy: by}
	f.queued = append(f.queued, id)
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

func (f *fakeCatalog) sortedVersions() []store.CatalogVersion {
	out := slices.Clone(f.versions)
	sort.Slice(out, func(i, j int) bool { return out[i].Version > out[j].Version })
	return out
}

// CatalogVersionHeads has no report and no inputs, as the real read has none.
func (f *fakeCatalog) CatalogVersionHeads(limit int) ([]store.CatalogVersion, error) {
	out := f.sortedVersions()
	if len(out) > limit {
		out = out[:limit]
	}
	for i := range out {
		out[i].Inputs, out[i].Report = nil, nil
	}
	return out, nil
}

func (f *fakeCatalog) CatalogVersionsBefore(before int64, limit int) ([]store.CatalogVersion, error) {
	var out []store.CatalogVersion
	for _, v := range f.sortedVersions() {
		if v.Version < before && len(out) < limit {
			out = append(out, v)
		}
	}
	return out, nil
}

func (f *fakeCatalog) CatalogVersionInState(state string) (store.CatalogVersion, bool, error) {
	for _, v := range f.sortedVersions() {
		if v.State == state {
			return v, true, nil
		}
	}
	return store.CatalogVersion{}, false, nil
}

func (f *fakeCatalog) CatalogRevisionInState(source, state string) (store.CatalogRevision, bool, error) {
	var best store.CatalogRevision
	found := false
	for _, r := range f.revisions {
		if r.SourceID == source && r.State == state && (!found || r.FetchedAt.After(best.FetchedAt)) {
			best, found = r, true
		}
	}
	return best, found, nil
}

// CatalogRequestOpenOf looks at the open requests the fake holds, as the real one does at the table: the oldest first.
func (f *fakeCatalog) CatalogRequestOpenOf(kinds []string, revision string) (uuid.UUID, bool, error) {
	for _, id := range f.queued {
		r := f.requests[id]
		if r.State != "queued" && r.State != "running" || !slices.Contains(kinds, r.Kind) {
			continue
		}
		if revision != "" && !strings.Contains(string(r.Params), revision) {
			continue
		}
		return id, true, nil
	}
	return uuid.Nil, false, nil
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

// pendingOf is the keys of the pending overrides of a target by op.
func (f *fakeCatalog) pendingOf(target, op string) []store.CatalogOverride {
	var out []store.CatalogOverride
	for _, o := range f.overrides {
		if o.Target == target && o.Op == op {
			out = append(out, o)
		}
	}
	return out
}

// effective is the rows of a list as the build would make them: the table less the pending removes, plus the pending adds, with the scope an add holds.
func (f *fakeCatalog) effective(target string, rows []string) map[string]string {
	out := map[string]string{}
	for _, r := range rows {
		out[r] = "domain"
	}
	for _, o := range f.pendingOf(target, "remove") {
		delete(out, o.Key)
	}
	for _, o := range f.pendingOf(target, "add") {
		scope := "domain"
		if bytes.Contains(o.Value, []byte(`"host"`)) {
			scope = "host"
		}
		out[o.Key] = scope
	}
	return out
}

func (f *fakeCatalog) CatalogNoRedirectCovers(name string) (bool, error) {
	for row, scope := range f.effective("no_redirect", f.noRedir) {
		if name == row || scope == "domain" && under(name, row) {
			return true, nil
		}
	}
	return false, nil
}

// hasAdd reports whether an add override of the key is pending.
func (f *fakeCatalog) hasAdd(target, key string) bool {
	for _, o := range f.pendingOf(target, "add") {
		if o.Key == key {
			return true
		}
	}
	return false
}

// listTable is the table rows the fake holds for a list: its plain slice (rows of origin base and scope domain) and the rows it shows on the page.
func (f *fakeCatalog) listTable(list string) (target string, rows map[string]store.CatalogAdminListRow, ok bool) {
	var plain []string
	switch list {
	case "protected":
		target = "protected"
	case "no-redirect":
		target, plain = "no_redirect", f.noRedir
	case "infra-denylist":
		target, plain = "infra_denylist", f.denylist
	default:
		return "", nil, false
	}
	rows = map[string]store.CatalogAdminListRow{}
	for _, p := range plain {
		rows[p] = store.CatalogAdminListRow{Pattern: p, Origin: "base", Scope: "domain"}
	}
	for _, r := range f.lists[list] {
		r.Scope = cmp.Or(r.Scope, "domain")
		rows[r.Pattern] = r
	}
	return target, rows, true
}

// CatalogListHas is the membership of the effective list in any scope, as the real read is: the table row less a pending remove, or a pending add.
func (f *fakeCatalog) CatalogListHas(list, pattern string) (bool, error) {
	target, table, ok := f.listTable(list)
	if !ok {
		return false, nil
	}
	_, held := table[pattern]
	for _, o := range f.pendingOf(target, "remove") {
		if o.Key == pattern {
			held = false
		}
	}
	return held || f.hasAdd(target, pattern), nil
}

// CatalogListRow is the table's own row with no override applied, as the real read is. Only the never-proxied list has a scope.
func (f *fakeCatalog) CatalogListRow(list, pattern string) (string, string, bool, error) {
	_, table, _ := f.listTable(list)
	r, ok := table[pattern]
	if !ok {
		return "", "", false, nil
	}
	if list != "no-redirect" {
		r.Scope = ""
	}
	return r.Scope, r.Origin, true, nil
}

// CatalogNoRedirectScope reads the table rows of the fake: the plain rows are of scope domain, the rows of lists["no-redirect"] have their own.
func (f *fakeCatalog) CatalogNoRedirectScope(pattern string) (string, bool, error) {
	_, table, _ := f.listTable("no-redirect")
	if r, ok := table[pattern]; ok {
		return r.Scope, true, nil
	}
	return "", false, nil
}

func (f *fakeCatalog) CatalogDenylistCovers(name string) (bool, error) {
	for row := range f.effective("infra_denylist", f.denylist) {
		if under(name, row) {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeCatalog) CatalogCoveredService(pattern, scope string) (string, bool, error) {
	for slug, ds := range f.domains {
		if f.services[slug].Iranian {
			continue
		}
		for _, d := range ds {
			if (d.Pattern == pattern || scope == "domain" && under(d.Pattern, pattern)) && (d.Origin == "base" || d.Origin == "admin") {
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

// CatalogDomainOwners is the effective state, as the real read is: the table's owners less the pending removes, and the pending adds.
func (f *fakeCatalog) CatalogDomainOwners(pattern string) ([]string, error) {
	removed, added := map[string]bool{}, map[string]bool{}
	for _, o := range f.overrides {
		if o.Target == "service_domain" {
			if slug, p, ok := strings.Cut(o.Key, "/"); ok && p == pattern {
				removed[slug] = removed[slug] || o.Op == "remove"
				added[slug] = added[slug] || o.Op == "add"
			}
		}
	}
	set := map[string]bool{}
	for slug, ds := range f.domains {
		for _, d := range ds {
			if d.Pattern == pattern && !removed[slug] {
				set[slug] = true
			}
		}
	}
	for slug, yes := range added {
		if yes {
			set[slug] = true
		}
	}
	var out []string
	for slug := range set {
		out = append(out, slug)
	}
	sort.Strings(out)
	return out, nil
}

// CatalogSizes is f.sizes (the tables) plus the rows the pending adds would make and less the rows the pending removes take.
func (f *fakeCatalog) CatalogSizes() (store.CatalogSizes, error) {
	sz := f.sizes
	for _, o := range f.overrides {
		d := int64(0)
		switch o.Op {
		case "add":
			d = 1
		case "remove":
			d = -1
		}
		switch o.Target {
		case "service":
			if _, built := f.services[o.Key]; !built {
				sz.Services += d
			}
		case "service_domain":
			sz.ServiceDomains += d
		case "no_redirect":
			sz.NoRedirect += d
		case "protected":
			sz.Protected += d
		case "infra_denylist":
			sz.Denylist += d
		}
	}
	return sz, nil
}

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
	f.writes = append(f.writes, "row")
	f.overrides = append(f.overrides, o)
	return o.ID, true, nil
}

func (f *fakeCatalog) CatalogOverrideDelete(id uuid.UUID) (bool, error) {
	for i, o := range f.overrides {
		if o.ID == id {
			f.writes = append(f.writes, "row")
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
