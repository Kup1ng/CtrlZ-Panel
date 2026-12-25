package importer

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// fakeDB is the worker's database in memory: the tables the importer reads and writes, with the rules of the real statements and indexes that it relies
// on (one accepted and one held revision of a source, one staged, current and previous version, retire-then-demote-then-promote in a release, an alert
// open once). Methods the tests do not reach are left to the embedded nil interface, so a call that was not expected panics at the call.
type fakeDB struct {
	mu  sync.Mutex
	now time.Time

	sources  map[string]*store.CatalogSource
	revs     []*fakeRev
	versions map[int64]*store.CatalogVersion
	tables   map[int64][]store.CatalogFilterTable
	files    map[int64][]store.CatalogFile
	rewrites map[int64]int
	common   map[int64]int

	services  map[string]store.CatalogSvc
	domains   map[domainKey]store.CatalogServiceDomain
	aliases   map[string]store.CatalogAlias
	protected map[string]store.CatalogListRow
	denylist  map[string]store.CatalogListRow
	noredir   map[string]store.CatalogNoRedirect
	filters   []store.CatalogFilterInfo
	modes     []store.CatalogModeRow
	public    map[string]string
	overrides []store.CatalogOverride
	requests  []*store.CatalogRequest
	alerts    map[string]bool
	// alertParams is the params of each open alert by the same key, so a test can read the count an alert carries.
	alertParams map[string][]byte
	// stateWrites is the state each write of a source row carried, in order, so a test can say a check never wrote `ok` over a stale row.
	stateWrites map[string][]string
	// raised counts each alert that was opened (an open one that is raised again counts once), so a test can see an alert that a later step closed.
	raised map[string]int

	// writes counts the rows the by-difference statements carried, so a test can say a release wrote only what changed.
	writes map[string]int
	// failRelease makes CatalogRelease fail, as a store that is down at the worst moment would.
	failRelease error
	// leaseHeldByOther makes LeaseTake refuse, as when another worker holds the lease; leaseCalls counts the takes, and dueRows is what the daily check reads.
	leaseHeldByOther bool
	leaseCalls       int
	dueRows          []store.CatalogDomainCheck
	// reregistered are the patterns releases recorded as registered again, in the order of the calls; reregisteredCalls counts the statements, and
	// writtenAfterHits says a later statement of the release ran after the hits, which hold the rows the daily check waits on.
	reregistered      []string
	reregisteredCalls int
	writtenAfterHits  bool
	// checkSets are the answers the daily check wrote, as pattern=state.
	checkSets []string
}

type fakeRev struct {
	store.CatalogRevision
	body []byte
}

func newFakeDB(now time.Time) *fakeDB {
	return &fakeDB{
		now: now, sources: map[string]*store.CatalogSource{}, versions: map[int64]*store.CatalogVersion{}, tables: map[int64][]store.CatalogFilterTable{},
		files: map[int64][]store.CatalogFile{}, rewrites: map[int64]int{}, common: map[int64]int{}, services: map[string]store.CatalogSvc{},
		domains: map[domainKey]store.CatalogServiceDomain{}, aliases: map[string]store.CatalogAlias{}, protected: map[string]store.CatalogListRow{},
		denylist: map[string]store.CatalogListRow{}, noredir: map[string]store.CatalogNoRedirect{}, public: map[string]string{}, alerts: map[string]bool{},
		alertParams: map[string][]byte{}, stateWrites: map[string][]string{}, raised: map[string]int{}, writes: map[string]int{},
	}
}

func (d *fakeDB) Do(_ context.Context, fn func(Tx) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return fn(&fakeTx{d: d})
}

func (d *fakeDB) SweepRequests(context.Context, time.Time) error { return nil }

type fakeTx struct {
	Tx
	d *fakeDB
}

func (t *fakeTx) CatalogNow() (time.Time, error) { return t.d.now, nil }

func (t *fakeTx) CatalogSourceEnsure(id, class string) error {
	if _, ok := t.d.sources[id]; !ok {
		t.d.sources[id] = &store.CatalogSource{ID: id, Class: class, Enabled: true, State: "ok"}
	}
	return nil
}

func (t *fakeTx) CatalogSourcesOff([]string) (int, error) { return 0, nil }

func (t *fakeTx) CatalogSources() ([]store.CatalogSource, error) {
	var out []store.CatalogSource
	for _, s := range t.d.sources {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *fakeTx) CatalogSourceGet(id string) (store.CatalogSource, bool, error) {
	s, ok := t.d.sources[id]
	if !ok {
		return store.CatalogSource{}, false, nil
	}
	return *s, true, nil
}

func (t *fakeTx) CatalogSourceChecked(id, state string, failures int32, lastError, etag *string, success bool, contentAt *time.Time) error {
	s := t.d.sources[id]
	// The store's statement keeps a `stale` row `stale` when the check says `ok` (qCatalogSourceChecked).
	if state == stateOK && s.State == stateStale {
		state = stateStale
	}
	t.d.stateWrites[id] = append(t.d.stateWrites[id], state)
	s.State, s.Failures, s.LastError = state, failures, lastError
	if etag != nil {
		s.ETag = etag
	}
	now := t.d.now
	s.LastCheckedAt = &now
	if success {
		at := now
		if contentAt != nil {
			at = *contentAt
		}
		s.LastSuccessAt = &at
	}
	return nil
}

// CatalogSourceStateMove is the store's compare-and-set: it writes the state and nothing else.
func (t *fakeTx) CatalogSourceStateMove(id, from, to string) (bool, error) {
	s, ok := t.d.sources[id]
	if !ok || s.State != from {
		return false, nil
	}
	t.d.stateWrites[id] = append(t.d.stateWrites[id], to)
	s.State = to
	return true, nil
}

func (t *fakeTx) CatalogSourceParsing(id string, sha []byte) (int16, error) {
	s := t.d.sources[id]
	if string(s.Parsing) == string(sha) {
		s.ParsingTries++
	} else {
		s.ParsingTries = 1
	}
	s.Parsing = sha
	return s.ParsingTries, nil
}

func (t *fakeTx) CatalogSourceParsingClear(id string) error {
	s := t.d.sources[id]
	s.Parsing, s.ParsingTries = nil, 0
	return nil
}

func (t *fakeTx) CatalogSourceEtagClear(id string) error {
	t.d.sources[id].ETag = nil
	return nil
}

var errUnique = errors.New("unique violation")

func (t *fakeTx) CatalogRevisionInsert(r store.CatalogRevisionNew) (uuid.UUID, error) {
	for _, o := range t.d.revs {
		if o.SourceID == r.SourceID && string(o.SHA256) == string(r.SHA256) {
			return uuid.Nil, errUnique
		}
		if o.SourceID == r.SourceID && o.State == r.State && (r.State == "accepted" || r.State == "held") {
			return uuid.Nil, errUnique
		}
	}
	at := t.d.now
	if r.FetchedAt != nil {
		at = *r.FetchedAt
	}
	rev := &fakeRev{CatalogRevision: store.CatalogRevision{ID: uuid.New(), SourceID: r.SourceID, SHA256: r.SHA256, UpstreamVersion: r.UpstreamVersion,
		UpstreamTime: r.UpstreamTime, Bytes: r.Bytes, Counts: r.Counts, Origin: r.Origin, State: r.State, Reasons: r.Reasons, Sample: r.Sample,
		LicenceText: r.LicenceText, FetchedAt: at}, body: r.Body}
	t.d.revs = append(t.d.revs, rev)
	return rev.ID, nil
}

func (t *fakeTx) find(id uuid.UUID) *fakeRev {
	for _, r := range t.d.revs {
		if r.ID == id {
			return r
		}
	}
	return nil
}

func (t *fakeTx) CatalogRevisionGet(id uuid.UUID) (store.CatalogRevision, bool, error) {
	if r := t.find(id); r != nil {
		return r.CatalogRevision, true, nil
	}
	return store.CatalogRevision{}, false, nil
}

func (t *fakeTx) CatalogRevisionsOf(source string, limit int) ([]store.CatalogRevision, error) {
	var out []store.CatalogRevision
	for _, r := range t.d.revs {
		if r.SourceID == source {
			out = append(out, r.CatalogRevision)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].FetchedAt.After(out[j].FetchedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (t *fakeTx) CatalogRevisionInState(source, state string) (store.CatalogRevision, bool, error) {
	var best *store.CatalogRevision
	for _, r := range t.d.revs {
		if r.SourceID == source && r.State == state && (best == nil || r.FetchedAt.After(best.FetchedAt)) {
			c := r.CatalogRevision
			best = &c
		}
	}
	if best == nil {
		return store.CatalogRevision{}, false, nil
	}
	return *best, true, nil
}

func (t *fakeTx) CatalogRevisionsByState(state string, limit int) ([]store.CatalogRevision, error) {
	var out []store.CatalogRevision
	for _, r := range t.d.revs {
		if r.State == state {
			out = append(out, r.CatalogRevision)
		}
	}
	return out, nil
}

func (t *fakeTx) CatalogRevisionBody(id uuid.UUID) ([]byte, bool, error) {
	if r := t.find(id); r != nil && r.body != nil {
		return r.body, true, nil
	}
	return nil, false, nil
}

func (t *fakeTx) CatalogRevisionSetState(id uuid.UUID, state string, reasons []string, by uuid.UUID) (bool, error) {
	r := t.find(id)
	if r == nil {
		return false, nil
	}
	for _, o := range t.d.revs {
		if o != r && o.SourceID == r.SourceID && o.State == state && (state == "accepted" || state == "held") {
			return false, errUnique
		}
	}
	r.State = state
	if reasons != nil {
		r.Reasons = reasons
	}
	if by != uuid.Nil {
		r.DecidedBy = by
		at := t.d.now
		r.DecidedAt = &at
	}
	if state == "rejected" {
		r.body, r.LicenceText, r.Sample = nil, nil, nil
	}
	return true, nil
}

func (t *fakeTx) CatalogSourceEtagSet(id, etag string) error {
	t.d.sources[id].ETag = &etag
	return nil
}

func (t *fakeTx) CatalogRevisionCountsSet(id uuid.UUID, counts []byte) error {
	if r := t.find(id); r != nil {
		r.Counts = counts
	}
	return nil
}

func (t *fakeTx) CatalogRevisionSampleSet(id uuid.UUID, sample []byte) error {
	if r := t.find(id); r != nil {
		r.Sample = sample
	}
	return nil
}

func (t *fakeTx) CatalogRevisionDelete(id uuid.UUID) (bool, error) {
	for i, r := range t.d.revs {
		if r.ID == id {
			t.d.revs = append(t.d.revs[:i], t.d.revs[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (t *fakeTx) CatalogRequestTake() (store.CatalogRequest, bool, error) {
	for _, r := range t.d.requests {
		if r.State == "queued" {
			r.State = "running"
			return *r, true, nil
		}
	}
	return store.CatalogRequest{}, false, nil
}

func (t *fakeTx) CatalogRequestsInterrupted(time.Duration) (int, error) {
	n := 0
	for _, r := range t.d.requests {
		if r.State == "running" {
			r.State = "failed"
			e := "interrupted"
			r.Error = &e
			n++
		}
	}
	return n, nil
}

func (t *fakeTx) CatalogRequestFinish(id uuid.UUID, state string, code *string) (bool, error) {
	for _, r := range t.d.requests {
		if r.ID == id {
			r.State, r.Error = state, code
			return true, nil
		}
	}
	return false, nil
}

func (t *fakeTx) CatalogOverrides() ([]store.CatalogOverride, error) { return t.d.overrides, nil }

func (t *fakeTx) CatalogVersionStage(key []byte, _ *int64, trigger string, inputs []byte) (int64, error) {
	max := int64(0)
	for v := range t.d.versions {
		if v > max {
			max = v
		}
	}
	n := max + 1
	if u := t.d.now.Unix(); u > n {
		n = u
	}
	t.d.versions[n] = &store.CatalogVersion{Version: n, Key: key, State: "staged", Trigger: trigger, Inputs: inputs, Report: []byte("{}"), CreatedAt: t.d.now}
	return n, nil
}

func (t *fakeTx) CatalogVersionBuilt(v int64, report []byte, ms int32) error {
	r, ok := t.d.versions[v]
	if !ok || r.State != "staged" {
		return store.ErrCatalogVersionState
	}
	r.Report = report
	at := t.d.now
	r.BuiltAt = &at
	r.BuildMs = &ms
	return nil
}

func (t *fakeTx) CatalogVersionMove(v int64, from, to string) (bool, error) {
	r, ok := t.d.versions[v]
	if !ok || r.State != from {
		return false, nil
	}
	r.State = to
	at := t.d.now
	if to == "current" {
		r.ReleasedAt = &at
	}
	if (to == "retired" || to == "failed") && r.RetiredAt == nil {
		r.RetiredAt = &at
	}
	return true, nil
}

func (t *fakeTx) CatalogVersionGet(v int64) (store.CatalogVersion, bool, error) {
	if r, ok := t.d.versions[v]; ok {
		return *r, true, nil
	}
	return store.CatalogVersion{}, false, nil
}

func (t *fakeTx) CatalogVersionList(limit int) ([]store.CatalogVersion, error) {
	var out []store.CatalogVersion
	for _, v := range t.d.versions {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version > out[j].Version })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (t *fakeTx) CatalogVersionsLive() ([]store.CatalogVersion, error) {
	var out []store.CatalogVersion
	for _, v := range t.d.versions {
		if v.State == "current" || v.State == "previous" {
			out = append(out, *v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version > out[j].Version })
	return out, nil
}

func (t *fakeTx) CatalogStagedDrop(v int64) error {
	if r, ok := t.d.versions[v]; ok && r.State == "staged" {
		delete(t.d.versions, v)
	}
	return nil
}

func (t *fakeTx) CatalogRelease(staged int64, _ bool) (store.CatalogReleased, error) {
	var out store.CatalogReleased
	if t.d.failRelease != nil {
		return out, t.d.failRelease
	}
	s, ok := t.d.versions[staged]
	if !ok || s.State != "staged" {
		return out, store.ErrCatalogVersionState
	}
	var prev, cur *store.CatalogVersion
	for _, v := range t.d.versions {
		switch v.State {
		case "previous":
			prev = v
		case "current":
			cur = v
		}
	}
	at := t.d.now
	if prev != nil {
		prev.State, prev.RetiredAt = "retired", &at
		out.Retired = prev.Version
	}
	if cur != nil {
		cur.State = "previous"
		out.Previous = cur.Version
	}
	s.State, s.ReleasedAt = "current", &at
	return out, nil
}

func (t *fakeTx) CatalogFilterTableAdd(v int64, filter, mode string, hash []byte, size, entries int64) error {
	t.d.tables[v] = append(t.d.tables[v], store.CatalogFilterTable{Filter: filter, Mode: mode, Hash: hash, Size: size, Entries: entries})
	return nil
}

func (t *fakeTx) CatalogFileAdd(v int64, kind string, hash []byte, size, entries int64) error {
	t.d.files[v] = append(t.d.files[v], store.CatalogFile{Kind: kind, Hash: hash, Size: size, Entries: entries})
	return nil
}

func (t *fakeTx) CatalogRewriteAdd(v int64, _, _, _ string) error { t.d.rewrites[v]++; return nil }
func (t *fakeTx) CatalogCommonDomainAdd(v int64, _ string) error  { t.d.common[v]++; return nil }

func (t *fakeTx) CatalogTablesOf(v int64) ([]store.CatalogFilterTable, error) {
	return t.d.tables[v], nil
}
func (t *fakeTx) CatalogFilesOf(v int64) ([]store.CatalogFile, error) { return t.d.files[v], nil }

func (t *fakeTx) CatalogServicesAll() ([]store.CatalogSvc, error) {
	var out []store.CatalogSvc
	for _, s := range t.d.services {
		out = append(out, s)
	}
	return out, nil
}

func (t *fakeTx) CatalogServicesUpsert(_ int64, rows []store.CatalogSvc) error {
	for _, r := range rows {
		r.State = "available"
		t.d.services[r.Slug] = r
	}
	t.d.writes["services"] += len(rows)
	return nil
}

func (t *fakeTx) CatalogServicesDeprecate(_ int64, slugs []string) error {
	for _, s := range slugs {
		r := t.d.services[s]
		r.State = "deprecated"
		t.d.services[s] = r
	}
	t.d.writes["deprecated"] += len(slugs)
	return nil
}

func (t *fakeTx) CatalogServiceDomainsAll() ([]store.CatalogServiceDomain, error) {
	var out []store.CatalogServiceDomain
	for _, d := range t.d.domains {
		out = append(out, d)
	}
	return out, nil
}

func (t *fakeTx) CatalogServiceDomainsUpsert(rows []store.CatalogServiceDomain) error {
	for _, r := range rows {
		t.d.domains[domainKey{r.Slug, r.Pattern}] = r
	}
	t.d.writes["domains"] += len(rows)
	return nil
}

func (t *fakeTx) CatalogServiceDomainsRemove(slugs, patterns []string) error {
	for i := range slugs {
		delete(t.d.domains, domainKey{slugs[i], patterns[i]})
	}
	t.d.writes["domains_removed"] += len(slugs)
	return nil
}

func (t *fakeTx) CatalogAliasesAll() ([]store.CatalogAlias, error) {
	var out []store.CatalogAlias
	for _, a := range t.d.aliases {
		out = append(out, a)
	}
	return out, nil
}

func (t *fakeTx) CatalogAliasesUpsert(rows []store.CatalogAlias) error {
	for _, r := range rows {
		t.d.aliases[r.Alias] = r
	}
	t.d.writes["aliases"] += len(rows)
	return nil
}

func (t *fakeTx) CatalogAliasesRemove(a []string) error {
	for _, x := range a {
		delete(t.d.aliases, x)
	}
	return nil
}

func listAll(m map[string]store.CatalogListRow) []store.CatalogListRow {
	var out []store.CatalogListRow
	for _, r := range m {
		out = append(out, r)
	}
	return out
}

func (t *fakeTx) CatalogProtectedAll() ([]store.CatalogListRow, error) {
	return listAll(t.d.protected), nil
}
func (t *fakeTx) CatalogDenylistAll() ([]store.CatalogListRow, error) {
	return listAll(t.d.denylist), nil
}

func (t *fakeTx) CatalogProtectedUpsert(rows []store.CatalogListRow) error {
	for _, r := range rows {
		t.d.protected[r.Pattern] = r
	}
	t.d.writes["protected"] += len(rows)
	return nil
}

func (t *fakeTx) CatalogDenylistUpsert(rows []store.CatalogListRow) error {
	for _, r := range rows {
		t.d.denylist[r.Pattern] = r
	}
	t.d.writes["denylist"] += len(rows)
	return nil
}

func (t *fakeTx) CatalogProtectedRemove(p []string) error {
	for _, x := range p {
		delete(t.d.protected, x)
	}
	return nil
}

func (t *fakeTx) CatalogDenylistRemove(p []string) error {
	for _, x := range p {
		delete(t.d.denylist, x)
	}
	return nil
}

func (t *fakeTx) CatalogNoRedirectAll() ([]store.CatalogNoRedirect, error) {
	var out []store.CatalogNoRedirect
	for _, r := range t.d.noredir {
		out = append(out, r)
	}
	return out, nil
}

func (t *fakeTx) CatalogNoRedirectUpsert(rows []store.CatalogNoRedirect) error {
	for _, r := range rows {
		t.d.noredir[r.Pattern] = r
	}
	t.d.writes["noredirect"] += len(rows)
	return nil
}

func (t *fakeTx) CatalogNoRedirectRemove(p []string) error {
	for _, x := range p {
		delete(t.d.noredir, x)
	}
	t.d.writes["noredirect_removed"] += len(p)
	return nil
}

func (t *fakeTx) CatalogFiltersAll() ([]store.CatalogFilterInfo, error)  { return t.d.filters, nil }
func (t *fakeTx) CatalogFilterModesAll() ([]store.CatalogModeRow, error) { return t.d.modes, nil }

func (t *fakeTx) CatalogFilterModeSet(filter, mode string, version int64, sources []byte) error {
	for i := range t.d.modes {
		if t.d.modes[i].Filter == filter && t.d.modes[i].Mode == mode {
			t.d.modes[i].Version, t.d.modes[i].Sources = version, sources
		}
	}
	return nil
}

func (t *fakeTx) CatalogFilterStateSet(id, state string) error {
	for i := range t.d.filters {
		if t.d.filters[i].ID == id && t.d.filters[i].State != "deprecated" {
			t.d.filters[i].State = state
		}
	}
	return nil
}

func (t *fakeTx) CatalogPublicSourceSet(id, v string) error { t.d.public[id] = v; return nil }

func (t *fakeTx) CatalogPublicSourcesKeep(keep []string) error {
	t.d.writtenAfterHits = t.d.writtenAfterHits || t.d.reregisteredCalls > 0
	k := map[string]bool{}
	for _, x := range keep {
		k[x] = true
	}
	for id := range t.d.public {
		if !k[id] {
			delete(t.d.public, id)
		}
	}
	return nil
}

func (t *fakeTx) AlertOnce(_, kind string, key closed.Key, p closed.Params) (bool, error) {
	k := kind + "|" + key.String()
	if t.d.alerts[k] {
		return false, nil
	}
	t.d.alerts[k] = true
	t.d.raised[k]++
	t.d.alertParams[k] = p.JSON()
	return true, nil
}

func (t *fakeTx) WorkerAlertClose(kind string, key closed.Key) (int, error) {
	k := kind + "|" + key.String()
	if t.d.alerts[k] {
		delete(t.d.alerts, k)
		delete(t.d.alertParams, k)
		return 1, nil
	}
	return 0, nil
}

func (t *fakeTx) LeaseTake(string, string, int) (bool, error) {
	t.d.leaseCalls++
	return !t.d.leaseHeldByOther, nil
}

func (d *fakeDB) alertOpen(kind string, key closed.Key) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.alerts[kind+"|"+key.String()]
}

func (t *fakeTx) CatalogVersionsDue(int) ([]store.CatalogDue, error) {
	var out []store.CatalogDue
	for _, v := range t.d.versions {
		if v.State == "retired" || v.State == "failed" {
			out = append(out, store.CatalogDue{Version: v.Version, State: v.State, RetiredAt: v.RetiredAt})
		}
	}
	return out, nil
}

func (t *fakeTx) CatalogVersionStampFailed(v int64) error {
	if r, ok := t.d.versions[v]; ok && r.RetiredAt == nil {
		at := t.d.now
		r.RetiredAt = &at
	}
	return nil
}

func (t *fakeTx) CatalogVersionPurge(v int64) error {
	delete(t.d.tables, v)
	delete(t.d.files, v)
	delete(t.d.rewrites, v)
	delete(t.d.common, v)
	return nil
}

func (t *fakeTx) CatalogVersionDrop(v int64) error { delete(t.d.versions, v); return nil }

func (t *fakeTx) CatalogDomainsReregistered(patterns []string) error {
	t.d.reregistered = append(t.d.reregistered, patterns...)
	t.d.reregisteredCalls++
	return nil
}

func (t *fakeTx) CatalogDomainChecksSeed([]string) error { return nil }
func (t *fakeTx) CatalogDomainCheckSet(pattern, state string) error {
	t.d.checkSets = append(t.d.checkSets, pattern+"="+state)
	return nil
}
func (t *fakeTx) CatalogDomainChecksDue(int) ([]string, error) { return nil, nil }
func (t *fakeTx) CatalogDomainChecksDueRows(int) ([]store.CatalogDomainCheck, error) {
	return t.d.dueRows, nil
}
