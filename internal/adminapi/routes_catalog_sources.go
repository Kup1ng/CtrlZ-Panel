package adminapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/rules"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The source, revision, version and request routes of p6-catalog 15.1. The admin never writes catalogue content: a decision, a rebuild and a
// restore are rows of catalog_requests that the worker answers, and the only direct write here is the switch of a source.

// registry reads the embedded source registry. It is parsed on each call: the file is small, the routes are the admin's, and holding the result
// in a package variable would be mutable state for nothing.
func registry() (*source.Registry, error) { return source.Load() }

// revCounts is the `counts` column of a revision as S1 writes it (6.3) and as the page reads it. The three optional numbers are the ones the
// admin page needs beyond the entry count; a row that lacks them shows "unknown", never zero. The worker writes the number of never-proxied names that
// leave if the revision comes back under the key `leaves` (importer.counts, spec S2-r1), so that is the key read here. It writes `added` and `removed`
// for every revision it compared; a row from before that has them only in its sample (knownCount).
type revCounts struct {
	Entries             int64            `json:"entries"`
	Modes               map[string]int64 `json:"modes"`
	Added               *int64           `json:"added"`
	Removed             *int64           `json:"removed"`
	NeverProxiedLeaving *int64           `json:"leaves"`
	// NeverProxiedLacking is `lacks`: for an `uncompared` hold of bootmortis or geosite/category-ir, the import rows of the never-proxied list that neither
	// it nor the other import source gives (p6-catalog 6.8). Nil is unknown.
	NeverProxiedLacking *int64 `json:"lacks"`
}

func decodeCounts(b []byte) revCounts {
	var c revCounts
	if len(b) > 0 {
		// A column that does not decode is shown as empty counts: the page is for reading, and a refusal here would hide the row that needs a look.
		_ = json.Unmarshal(b, &c)
	}
	return c
}

// ---- status -----------------------------------------------------------------------------------------------------------------------------

// reportDoc is the part of catalog_versions.report that the page reads (build.Report). Result has no json tags, so its keys are the Go names and
// the decoder matches them without regard to case.
type reportDoc struct {
	Modes map[string]struct {
		Before int `json:"before"`
		After  int `json:"after"`
		// IR is the number of .ir and .ایران names New Domains dropped from the mode (7 item 5, T-538).
		IR int `json:"ir"`
	} `json:"modes"`
	Services struct {
		Drops    map[string]struct{ Count int } `json:"drops"`
		OwnDrops map[string]struct{ Count int } `json:"own_drops"`
		Held     []struct {
			Slug       string   `json:"slug"`
			Reason     string   `json:"reason"`
			Old        int      `json:"old"`
			New        int      `json:"new"`
			Added      []string `json:"added"`
			Removed    []string `json:"removed"`
			RowsSHA256 string   `json:"rows_sha256"`
		} `json:"held"`
	} `json:"services"`
	NoRedirect struct {
		Import  map[string]struct{ Count int } `json:"import"`
		Added   struct{ Count int }            `json:"added"`
		Removed struct{ Count int }            `json:"removed"`
	} `json:"no_redirect"`
	Categories map[string]int `json:"categories"`
	Lines      []struct {
		ID       string
		Required bool
		Total    int
		Info     map[string]int
	} `json:"lines"`
	Truncated bool `json:"truncated"`
}

func decodeReport(b []byte) reportDoc {
	var r reportDoc
	if len(b) > 0 {
		_ = json.Unmarshal(b, &r)
	}
	return r
}

func (r reportDoc) services() int {
	n := 0
	for _, c := range r.Categories {
		n += c
	}
	return n
}

func (r reportDoc) filterEntries() int64 {
	var n int64
	for _, m := range r.Modes {
		n += int64(m.After)
	}
	return n
}

// inputsSources is the `sources` object of a version's inputs, as far as it is one: a map of source id to the revision used. The importer owns
// the shape (6.4); a version whose inputs carry no such object shows no changed source.
func inputsSources(b []byte) map[string]json.RawMessage {
	var in struct {
		Sources map[string]json.RawMessage `json:"sources"`
	}
	if len(b) > 0 {
		_ = json.Unmarshal(b, &in)
	}
	return in.Sources
}

// versionSummary builds the summary of v against the version before it (prev, nil for the oldest known), which is where every delta comes from.
func versionSummary(v store.CatalogVersion, prev *store.CatalogVersion) gen.CatalogVersionSummary {
	rep := decodeReport(v.Report)
	ch := gen.CatalogVersionChanges{SourcesChanged: []gen.CatalogSourceId{}}
	ch.NeverProxiedAdded = gen.CatalogCount(rep.NoRedirect.Added.Count)
	ch.NeverProxiedRemoved = gen.CatalogCount(rep.NoRedirect.Removed.Count)
	if prev != nil {
		pr := decodeReport(prev.Report)
		ch.FilterEntriesDelta = gen.CatalogDelta(rep.filterEntries() - pr.filterEntries())
		ch.ServicesDelta = gen.CatalogDelta(rep.services() - pr.services())
		cur, old := inputsSources(v.Inputs), inputsSources(prev.Inputs)
		for id, raw := range cur {
			if o, ok := old[id]; !ok || string(o) != string(raw) {
				ch.SourcesChanged = append(ch.SourcesChanged, gen.CatalogSourceId(id))
			}
		}
		sort.Slice(ch.SourcesChanged, func(i, j int) bool { return ch.SourcesChanged[i] < ch.SourcesChanged[j] })
	}
	out := gen.CatalogVersionSummary{
		Version: v.Version, Trigger: gen.CatalogVersionSummaryTrigger(v.Trigger), State: gen.CatalogVersionSummaryState(v.State),
		BuiltAt: timePtr(v.BuiltAt), ReleasedAt: timePtr(v.ReleasedAt), Changes: ch,
	}
	if v.BuildMs != nil {
		out.BuildMs = int(*v.BuildMs)
	}
	return out
}

// summaryOf reads one version with its report and the version under it, and summarises it against that one. Only the versions a page shows are read
// with their reports (a report is large, and a list of a hundred versions would carry a hundred of them).
func summaryOf(g catalogTx, version int64) (gen.CatalogVersionSummary, error) {
	vs, err := g.CatalogVersionsBefore(version+1, 2)
	if err != nil {
		return gen.CatalogVersionSummary{}, err
	}
	if len(vs) == 0 || vs[0].Version != version {
		return gen.CatalogVersionSummary{}, errNotFound()
	}
	var prev *store.CatalogVersion
	if len(vs) > 1 {
		prev = &vs[1]
	}
	return versionSummary(vs[0], prev), nil
}

// GetCatalogStatus is GET /catalog/status.
func (s *Server) GetCatalogStatus(ctx context.Context, _ gen.GetCatalogStatusRequestObject) (gen.GetCatalogStatusResponseObject, error) {
	out := gen.CatalogStatus{Nodes: []gen.CatalogNodeVersion{}, PairSources: []gen.CatalogSourceId{}, RestoreSources: []gen.CatalogRestoreSource{}}
	err := s.catalogRead(ctx, func(g catalogTx) error {
		// The current and previous versions are read by state, not from the newest rows: every failed build is a new, higher version number, so a long
		// outage with inputs that keep changing would push both out of a window and take the one-click way back from the page.
		cur, haveCur, err := g.CatalogVersionInState("current")
		if err != nil {
			return err
		}
		if haveCur {
			sum, err := summaryOf(g, cur.Version)
			if err != nil {
				return err
			}
			out.Current = &sum
		}
		prev, havePrev, err := g.CatalogVersionInState("previous")
		if err != nil {
			return err
		}
		if havePrev {
			sum, err := summaryOf(g, prev.Version)
			if err != nil {
				return err
			}
			out.Previous = &sum
		}
		// Named by the same rule the restore request is judged by, so the page enables "Restore previous" exactly when the request would be taken.
		// Empty sources are a normal answer: the two versions can differ only in what a restore never touches.
		if haveCur && havePrev {
			back, err := rules.PairReturns(g, prev.Inputs, cur.Inputs)
			if err != nil {
				return err
			}
			for _, r := range back {
				out.PairSources = append(out.PairSources, gen.CatalogSourceId(r.Source))
			}
		}
		// The window serves what is about the newest rows: a build is running, the newest failed one is newer than the current, and a restore is owed.
		vs, err := g.CatalogVersionHeads(rules.VersionWindow)
		if err != nil {
			return err
		}
		for i := range vs {
			v := &vs[i]
			// The heads carry no report. The two places that need one read the row: the failure the page shows, and a restore that died, which
			// the owed rule tells apart from one that was refused.
			isShownFailure := v.State == "failed" && out.Failed == nil && (out.Current == nil || v.Version > out.Current.Version)
			if isShownFailure || rules.Retriable(*v) {
				full, found, err := g.CatalogVersionGet(v.Version)
				if err != nil {
					return err
				}
				if found {
					v.Report = full.Report
				}
			}
			if v.State == "staged" {
				out.Building = true
			}
			// The newest failed version newer than the current one is the one the page shows; an older one is history.
			if isShownFailure {
				at := v.CreatedAt
				if v.RetiredAt != nil {
					at = *v.RetiredAt
				}
				out.Failed = &struct {
					At      time.Time `json:"at"`
					Error   string    `json:"error"`
					Version int64     `json:"version"`
				}{At: at.UTC(), Error: rules.BuildCode(*v), Version: v.Version}
			}
		}
		if bad := rules.Swapped(vs); bad != nil && haveCur {
			full, found, err := g.CatalogVersionGet(bad.Version)
			if err != nil {
				return err
			}
			if found {
				// What the undone release had added to the never-proxied list, which the version that is current again does not have.
				out.RestoreOwed = &struct {
					NeverProxiedMissing gen.CatalogCount `json:"never_proxied_missing"`
				}{NeverProxiedMissing: gen.CatalogCount(decodeReport(full.Report).NoRedirect.Added.Count)}
			}
		}
		stats, err := g.CatalogSourceStats()
		if err != nil {
			return err
		}
		for _, st := range stats {
			if st.HeldRevision != uuid.Nil {
				out.HeldCount++
			}
		}
		nodes, err := g.CatalogNodeVersions()
		if err != nil {
			return err
		}
		for _, n := range nodes {
			out.Nodes = append(out.Nodes, gen.CatalogNodeVersion{Id: n.ID, Name: n.Name, CatalogVersion: n.CatalogVersion})
		}
		for _, id := range []string{"base", "bootmortis", "geosite/category-ir"} {
			// By state, not from the newest few: a source that keeps changing upstream holds many newer held or rejected revisions.
			accepted, haveAccepted, err := g.CatalogRevisionInState(id, "accepted")
			if err != nil {
				return err
			}
			prev, havePrev, err := g.CatalogRevisionInState(id, "previous")
			if err != nil {
				return err
			}
			if !haveAccepted || !havePrev {
				continue
			}
			// The worker restores nothing of a source that is off (6.5), so its button would only ever fail.
			src, found, err := g.CatalogSourceGet(id)
			if err != nil {
				return err
			}
			if found && src.Enabled {
				row := gen.CatalogRestoreSource{Source: gen.CatalogSourceId(id), Replaces: accepted.ID, PersonOnly: true}
				row.Leaves = decodeCounts(prev.Counts).NeverProxiedLeaving
				out.RestoreSources = append(out.RestoreSources, row)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.GetCatalogStatus200JSONResponse(out), nil
}

// ---- sources ----------------------------------------------------------------------------------------------------------------------------

// sourceRows builds the rows of GET /catalog/sources for the sources that the registry knows. A database row the registry no longer lists was
// turned `off` by the worker (CatalogSourcesOff) and is not offered, because nothing can fetch it.
func sourceRows(g catalogTx, reg *source.Registry) ([]gen.CatalogSourceRow, error) {
	rows, err := g.CatalogSources()
	if err != nil {
		return nil, err
	}
	stats, err := g.CatalogSourceStats()
	if err != nil {
		return nil, err
	}
	byID := map[string]store.CatalogSourceStat{}
	for _, st := range stats {
		byID[st.SourceID] = st
	}
	feeds := map[string][]string{}
	for _, m := range reg.Modes() {
		for _, id := range m.Sources {
			feeds[id] = append(feeds[id], string(m.Key))
		}
	}
	out := []gen.CatalogSourceRow{}
	for _, r := range rows {
		src, ok := reg.Get(r.ID)
		if !ok {
			continue
		}
		out = append(out, sourceRow(r, src, byID[r.ID], feeds[r.ID]))
	}
	return out, nil
}

func sourceRow(r store.CatalogSource, src source.Source, st store.CatalogSourceStat, feeds []string) gen.CatalogSourceRow {
	if feeds == nil {
		feeds = []string{}
	}
	row := gen.CatalogSourceRow{
		Id: gen.CatalogSourceId(r.ID), Class: gen.CatalogClass(r.Class), Feeds: feeds, Enabled: r.Enabled, Required: r.ID == "base",
		State: gen.CatalogSourceRowState(r.State), Failures: int(r.Failures), LastCheckedAt: timePtr(r.LastCheckedAt), LastSuccessAt: timePtr(r.LastSuccessAt),
		Licence: src.Licence, MaxAgeHours: int(src.MaxAge.Std().Hours()), RejectedCount: gen.CatalogCount(st.Rejected),
	}
	if !r.Enabled {
		row.State = gen.CatalogSourceRowState("off")
	}
	if r.LastError != nil {
		row.LastError = r.LastError
	}
	if st.HeldRevision != uuid.Nil {
		id := st.HeldRevision
		row.HeldRevisionId = &id
	}
	if st.AcceptedCounts != nil {
		n := decodeCounts(st.AcceptedCounts).Entries
		row.AcceptedEntries = &n
		row.NearLimit = src.Expect.NearMax(n)
	}
	return row
}

// ListCatalogSources is GET /catalog/sources.
func (s *Server) ListCatalogSources(ctx context.Context, _ gen.ListCatalogSourcesRequestObject) (gen.ListCatalogSourcesResponseObject, error) {
	reg, err := registry()
	if err != nil {
		return nil, httpx.Internal()
	}
	var out gen.CatalogSourceList
	err = s.catalogRead(ctx, func(g catalogTx) (e error) { out.Items, e = sourceRows(g, reg); return })
	if err != nil {
		return nil, err
	}
	return gen.ListCatalogSources200JSONResponse(out), nil
}

// SetCatalogSourceEnabled is PATCH /catalog/sources/{id}. The base cannot be switched off: the table refuses it too, and the route says so first
// with its own code. A request that repeats the stored switch writes no audit row, as the other switches do.
func (s *Server) SetCatalogSourceEnabled(ctx context.Context, req gen.SetCatalogSourceEnabledRequestObject) (gen.SetCatalogSourceEnabledResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	reg, err := registry()
	if err != nil {
		return nil, httpx.Internal()
	}
	id := string(req.Id)
	src, ok := reg.Get(id)
	if !ok {
		return nil, errNotFound()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var out gen.CatalogSourceRow
	err = s.catalogWrite(ctx, func(g catalogTx) error {
		cur, found, err := g.CatalogSourceGet(id)
		if err != nil {
			return err
		}
		if !found {
			return errNotFound()
		}
		if id == "base" && !req.Body.Enabled {
			return errConflict(httpx.CodeSourceRequired)
		}
		if cur.Enabled != req.Body.Enabled {
			ok, err := g.CatalogSourceSetEnabled(id, req.Body.Enabled)
			if errors.Is(err, store.ErrConstraint) {
				return errConflict(httpx.CodeSourceRequired)
			}
			if err := orNotFound(err, ok); err != nil {
				return err
			}
			cur.Enabled = req.Body.Enabled
			class, _ := audit.ParseCatalogClass(string(src.Class))
			if _, err := audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.CatalogSourceSwitch{Class: class, Enabled: cur.Enabled}); err != nil {
				return err
			}
		}
		stats, err := g.CatalogSourceStats()
		if err != nil {
			return err
		}
		var st store.CatalogSourceStat
		for _, x := range stats {
			if x.SourceID == id {
				st = x
			}
		}
		feeds := []string{}
		for _, m := range reg.Modes() {
			for _, sid := range m.Sources {
				if sid == id {
					feeds = append(feeds, string(m.Key))
				}
			}
		}
		out = sourceRow(cur, src, st, feeds)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.SetCatalogSourceEnabled200JSONResponse(out), nil
}

// ---- revisions --------------------------------------------------------------------------------------------------------------------------

func revisionRow(r store.CatalogRevision) gen.CatalogRevisionRow {
	c := decodeCounts(r.Counts)
	counts := gen.CatalogRevisionCounts{Entries: gen.CatalogCount(c.Entries)}
	if len(c.Modes) > 0 {
		m := make(map[string]interface{}, len(c.Modes))
		for k, v := range c.Modes {
			m[k] = v
		}
		counts.Modes = &m
	}
	reasons := make([]gen.CatalogRevisionRowReasons, 0, len(r.Reasons))
	for _, x := range r.Reasons {
		reasons = append(reasons, gen.CatalogRevisionRowReasons(x))
	}
	return gen.CatalogRevisionRow{
		Id: r.ID, SourceId: gen.CatalogSourceId(r.SourceID), State: gen.CatalogRevisionRowState(r.State), UpstreamVersion: r.UpstreamVersion,
		UpstreamTime: timePtr(r.UpstreamTime), Bytes: gen.CatalogCount(r.Bytes), Counts: counts, Origin: gen.CatalogRevisionRowOrigin(r.Origin),
		Reasons: reasons, FetchedAt: r.FetchedAt.UTC(), DecidedAt: timePtr(r.DecidedAt), DecidedByPerson: r.DecidedBy != uuid.Nil,
	}
}

// ListCatalogRevisions is GET /catalog/sources/{id}/revisions: the newest 50, never a body.
func (s *Server) ListCatalogRevisions(ctx context.Context, req gen.ListCatalogRevisionsRequestObject) (gen.ListCatalogRevisionsResponseObject, error) {
	reg, err := registry()
	if err != nil {
		return nil, httpx.Internal()
	}
	if _, ok := reg.Get(string(req.Id)); !ok {
		return nil, errNotFound()
	}
	out := gen.CatalogRevisionList{Items: []gen.CatalogRevisionRow{}}
	err = s.catalogRead(ctx, func(g catalogTx) error {
		revs, err := g.CatalogRevisionsOf(string(req.Id), 50)
		for _, r := range revs {
			out.Items = append(out.Items, revisionRow(r))
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.ListCatalogRevisions200JSONResponse(out), nil
}

type revSample struct {
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
	// Truncated is a sample that kept its counts and dropped its rows (6.3): its lists then say nothing about how many names changed.
	Truncated bool `json:"truncated"`
}

// sampleListMax is the length at which the worker cuts a list of the sample (importer sampleMax, p6-catalog 6.3). A list that long says "at least this many",
// not how many, so it is never a count.
const sampleListMax = 100

// knownCount is a number of names changed that the worker wrote in the counts (every compared revision has them, 6.8 item 6), else, for a row from before
// that, the length of a sample's list when that length can be the whole number: more than none (an empty list is also what a failed name pass leaves, and
// the sample `{}` of such a row cannot tell none from not known) and below the cut. Anything else is nil: an unknown count is null, never 0.
func knownCount(written *int64, hasSample bool, smp revSample, listed []string) *int64 {
	if written != nil {
		n := *written
		return &n
	}
	if !hasSample || smp.Truncated || len(listed) == 0 || len(listed) >= sampleListMax {
		return nil
	}
	n := int64(len(listed))
	return &n
}

// GetCatalogRevision is GET /catalog/revisions/{id}: the counts, the sample, and the licence text beside the accepted one of the same source.
func (s *Server) GetCatalogRevision(ctx context.Context, req gen.GetCatalogRevisionRequestObject) (gen.GetCatalogRevisionResponseObject, error) {
	var out gen.CatalogRevisionDetail
	err := s.catalogRead(ctx, func(g catalogTx) error {
		r, ok, err := g.CatalogRevisionGet(req.Id)
		if err != nil || !ok {
			return orNotFound(err, ok)
		}
		row := revisionRow(r)
		c := decodeCounts(r.Counts)
		var smp revSample
		if len(r.Sample) > 0 {
			_ = json.Unmarshal(r.Sample, &smp)
		}
		out = gen.CatalogRevisionDetail{
			Id: row.Id, SourceId: row.SourceId, State: gen.CatalogRevisionDetailState(row.State), UpstreamVersion: row.UpstreamVersion,
			UpstreamTime: row.UpstreamTime, Bytes: row.Bytes, Counts: row.Counts, Origin: gen.CatalogRevisionDetailOrigin(row.Origin),
			FetchedAt: row.FetchedAt, DecidedAt: row.DecidedAt, DecidedByPerson: row.DecidedByPerson, NeverProxiedLeaving: c.NeverProxiedLeaving,
			NeverProxiedLacking: c.NeverProxiedLacking,
		}
		out.Reasons = make([]gen.CatalogRevisionDetailReasons, 0, len(row.Reasons))
		for _, x := range row.Reasons {
			out.Reasons = append(out.Reasons, gen.CatalogRevisionDetailReasons(x))
		}
		out.Sample.Added, out.Sample.Removed = []gen.CatalogPattern{}, []gen.CatalogPattern{}
		for _, a := range smp.Added {
			out.Sample.Added = append(out.Sample.Added, gen.CatalogPattern(a))
		}
		for _, a := range smp.Removed {
			out.Sample.Removed = append(out.Sample.Removed, gen.CatalogPattern(a))
		}
		// The counts of a revision say how many names it adds and removes when they were counted; otherwise a whole sample is the only evidence, and with
		// neither the answer is null, which the page shows as not known (an `uncompared` hold has no sample, and "0" there would be wrong).
		hasSample := len(r.Sample) > 0
		out.AddedCount = knownCount(c.Added, hasSample, smp, smp.Added)
		out.RemovedCount = knownCount(c.Removed, hasSample, smp, smp.Removed)
		if r.LicenceText != nil && *r.LicenceText != "" {
			out.LicenceText = r.LicenceText
		}
		// Beside the licence text of a held revision stands the accepted one's, which is what the person compares it with.
		if r.State != "accepted" {
			o, found, err := g.CatalogRevisionInState(r.SourceID, "accepted")
			if err != nil {
				return err
			}
			if found {
				if o.LicenceText != nil && *o.LicenceText != "" {
					out.AcceptedLicenceText = o.LicenceText
				}
				out.AcceptedCounts = &struct {
					Entries gen.CatalogCount `json:"entries"`
				}{Entries: gen.CatalogCount(decodeCounts(o.Counts).Entries)}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.GetCatalogRevision200JSONResponse(out), nil
}

// ---- requests ---------------------------------------------------------------------------------------------------------------------------

// queueRequest writes the row of a request to the worker and the audit row of it, in the caller's transaction. A request that is already queued
// or running with the same parameters is request_running: the page then follows the one in flight instead of making a second.
func (s *Server) queueRequest(g catalogTx, adminID uuid.UUID, kind audit.CatalogRequestKind, params any, revision uuid.UUID) (uuid.UUID, error) {
	return s.queueRequestAs(g, adminID, kind, params, params, revision)
}

// requestRunning is the 409 of a request that is already open. It carries the id of the open one, so that the page follows it through
// GET /catalog/requests/{id} as it would its own (15.1).
func requestRunning(open uuid.UUID) *httpx.Error {
	e := errConflict(httpx.CodeRequestRunning)
	if open != uuid.Nil {
		e = e.WithFields(httpx.FieldError{Name: "request_id", Code: open.String()})
	}
	return e
}

// queueRequestAs is queueRequest with the identity that makes two asks one separate from the params the worker reads: a note a person types is a
// param and is not part of what the ask is, so the same ask with another note is still the open one.
func (s *Server) queueRequestAs(g catalogTx, adminID uuid.UUID, kind audit.CatalogRequestKind, params, identity any, revision uuid.UUID) (uuid.UUID, error) {
	b, err := json.Marshal(params)
	if err != nil {
		return uuid.Nil, httpx.Internal()
	}
	ib, err := json.Marshal(identity)
	if err != nil {
		return uuid.Nil, httpx.Internal()
	}
	sum := sha256.Sum256(append([]byte(string(kind)+"\x00"), ib...))
	id, created, err := g.CatalogRequestQueue(string(kind), b, sum[:], adminID)
	if errors.Is(err, store.ErrCatalogRequestBusy) {
		return uuid.Nil, requestRunning(uuid.Nil)
	}
	if err != nil {
		return uuid.Nil, err
	}
	if !created {
		return uuid.Nil, requestRunning(id)
	}
	if _, err := audit.Admin(g, s.now(), adminID, httpx.ClientIPFrom(g.Context()), audit.CatalogRequestQueue{Request: id, Kind: kind, Revision: revision}); err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

func (s *Server) decide(ctx context.Context, id uuid.UUID, kind audit.CatalogRequestKind, want string, note *gen.CatalogNote) (gen.CatalogAccepted, error) {
	p, err := principal(ctx)
	if err != nil {
		return gen.CatalogAccepted{}, err
	}
	var out gen.CatalogAccepted
	err = s.catalogWrite(ctx, func(g catalogTx) error {
		r, ok, err := g.CatalogRevisionGet(id)
		if err != nil || !ok {
			return orNotFound(err, ok)
		}
		if r.State != want {
			return errConflict(httpx.CodeRevisionState)
		}
		// One open decision for a revision, of whatever kind: an accept and a reject of the same held revision would otherwise both be queued and the
		// worker would run the second against a state the first had changed.
		if open, found, err := g.CatalogRequestOpenOf([]string{string(audit.CatalogAccept), string(audit.CatalogReject), string(audit.CatalogReopen)}, id.String()); err != nil || found {
			if err != nil {
				return err
			}
			return requestRunning(open)
		}
		params := struct {
			Revision uuid.UUID `json:"revision"`
			Note     string    `json:"note,omitempty"`
		}{Revision: id}
		if note != nil {
			params.Note = string(*note)
		}
		rid, err := s.queueRequestAs(g, p.AdminID, kind, params, struct {
			Revision uuid.UUID `json:"revision"`
		}{id}, id)
		out.RequestId = rid
		return err
	})
	return out, err
}

// AcceptCatalogRevision is POST /catalog/revisions/{id}:accept.
func (s *Server) AcceptCatalogRevision(ctx context.Context, req gen.AcceptCatalogRevisionRequestObject) (gen.AcceptCatalogRevisionResponseObject, error) {
	var note *gen.CatalogNote
	if req.Body != nil {
		note = req.Body.Note
	}
	out, err := s.decide(ctx, req.Id, audit.CatalogAccept, "held", note)
	if err != nil {
		return nil, err
	}
	return gen.AcceptCatalogRevision202JSONResponse(out), nil
}

// RejectCatalogRevision is POST /catalog/revisions/{id}:reject.
func (s *Server) RejectCatalogRevision(ctx context.Context, req gen.RejectCatalogRevisionRequestObject) (gen.RejectCatalogRevisionResponseObject, error) {
	var note *gen.CatalogNote
	if req.Body != nil {
		note = req.Body.Note
	}
	out, err := s.decide(ctx, req.Id, audit.CatalogReject, "held", note)
	if err != nil {
		return nil, err
	}
	return gen.RejectCatalogRevision202JSONResponse(out), nil
}

// ReopenCatalogRevision is POST /catalog/revisions/{id}:reopen: a rejected revision is offered again (6.3).
func (s *Server) ReopenCatalogRevision(ctx context.Context, req gen.ReopenCatalogRevisionRequestObject) (gen.ReopenCatalogRevisionResponseObject, error) {
	var note *gen.CatalogNote
	if req.Body != nil {
		note = req.Body.Note
	}
	out, err := s.decide(ctx, req.Id, audit.CatalogReopen, "rejected", note)
	if err != nil {
		return nil, err
	}
	return gen.ReopenCatalogRevision202JSONResponse(out), nil
}

// RebuildCatalog is POST /catalog/versions:rebuild.
func (s *Server) RebuildCatalog(ctx context.Context, req gen.RebuildCatalogRequestObject) (gen.RebuildCatalogResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	type take struct {
		Slug       string `json:"slug"`
		RowsSHA256 string `json:"rows_sha256"`
	}
	params := struct {
		AcceptImports []take `json:"accept_imports,omitempty"`
	}{}
	if req.Body != nil && req.Body.AcceptImports != nil {
		seen := map[string]bool{}
		for _, t := range *req.Body.AcceptImports {
			if seen[string(t.Slug)] {
				return nil, errValidation("accept_imports", "duplicate")
			}
			seen[string(t.Slug)] = true
			params.AcceptImports = append(params.AcceptImports, take{Slug: string(t.Slug), RowsSHA256: t.RowsSha256})
		}
		// The order of the list is not part of the request: the same set twice is one request.
		sort.Slice(params.AcceptImports, func(i, j int) bool { return params.AcceptImports[i].Slug < params.AcceptImports[j].Slug })
	}
	var out gen.CatalogAccepted
	err = s.catalogWrite(ctx, func(g catalogTx) error {
		if len(params.AcceptImports) > 0 {
			// Only a pair the current report lists can be taken: the digest says which rows the person saw, and a row set over a limit has none to take.
			_, rep, _, err := currentReport(g)
			if err != nil {
				return err
			}
			held := map[string]string{}
			for _, h := range rep.Services.Held {
				if h.Reason != "limit" {
					held[h.Slug] = h.RowsSHA256
				}
			}
			for _, t := range params.AcceptImports {
				if d, ok := held[t.Slug]; !ok || d != t.RowsSHA256 {
					return errConflict(httpx.CodeRevisionState)
				}
			}
		}
		// A rebuild reads everything when it runs and holds the worker for up to 15 minutes: while one is open another, with whatever subset of the
		// held services, is the open one.
		if open, found, err := g.CatalogRequestOpenOf([]string{string(audit.CatalogRebuild)}, ""); err != nil || found {
			if err != nil {
				return err
			}
			return requestRunning(open)
		}
		out.RequestId, err = s.queueRequest(g, p.AdminID, audit.CatalogRebuild, params, uuid.Nil)
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.RebuildCatalog202JSONResponse(out), nil
}

// RestoreCatalog is POST /catalog/versions:restore. Without a source it returns to the previous version; with one it returns that source to its
// newest `previous` revision, and for the three sources of the last row of 6.5 the request must name the accepted revision it replaces.
func (s *Server) RestoreCatalog(ctx context.Context, req gen.RestoreCatalogRequestObject) (gen.RestoreCatalogResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var src string
	var replaces uuid.UUID
	if req.Body != nil {
		if req.Body.Source != nil {
			src = string(*req.Body.Source)
		}
		if req.Body.Replaces != nil {
			replaces = *req.Body.Replaces
		}
	}
	// `replaces` means something only for the three sources a person decides. Anywhere else it would be a free member of the params, so that the
	// same restore asked with different values would be different digests and the worker would run several restores back to back (15.1: one open
	// ask per identity).
	if replaces != uuid.Nil && !rules.PersonOnly(src) {
		return nil, errValidation("replaces", "not_applicable")
	}
	// A pointer, because omitempty never omits an array type: the pair restore must store {} and not the nil uuid, so that the worker can tell
	// "no revision named" from a name by the presence of the member (6.7 item 3).
	params := struct {
		Source   string     `json:"source,omitempty"`
		Replaces *uuid.UUID `json:"replaces,omitempty"`
	}{Source: src}
	if replaces != uuid.Nil {
		params.Replaces = &replaces
	}
	var out gen.CatalogAccepted
	err = s.catalogWrite(ctx, func(g catalogTx) error {
		if src == "" {
			// By state: a window of the newest rows loses the previous version after enough failed builds, which is when the way back is needed.
			prev, havePrev, err := g.CatalogVersionInState("previous")
			if err != nil {
				return err
			}
			cur, haveCur, err := g.CatalogVersionInState("current")
			if err != nil {
				return err
			}
			if !havePrev || !haveCur {
				return errConflict(httpx.CodeNothingToRestore)
			}
			// A previous version whose sources are all the current one's, or all out of reach, would be accepted here and refused by the worker.
			back, err := rules.PairReturns(g, prev.Inputs, cur.Inputs)
			if err != nil {
				return err
			}
			if len(back) == 0 {
				return errConflict(httpx.CodeNothingToRestore)
			}
		} else {
			reg, err := registry()
			if err != nil {
				return httpx.Internal()
			}
			def, ok := reg.Get(src)
			if !ok {
				return errNotFound()
			}
			row, found, err := g.CatalogSourceGet(src)
			if err != nil {
				return err
			}
			// A geoip source goes back through its bundle row on the Updates page, and a source that is off stays as it is (6.5): the worker
			// would end either request `nothing_to_restore`.
			if (def.Class != source.ClassFilters && def.Class != source.ClassServices) || !found || !row.Enabled {
				return errConflict(httpx.CodeNothingToRestore)
			}
			acc, _, err := g.CatalogRevisionInState(src, "accepted")
			if err != nil {
				return err
			}
			_, hasPrev, err := g.CatalogRevisionInState(src, "previous")
			if err != nil {
				return err
			}
			if !hasPrev {
				return errConflict(httpx.CodeNothingToRestore)
			}
			// A person decides these three: the request names the revision it replaces, so a second admin's stale page cannot restore over a
			// revision that was accepted in the meantime.
			if rules.PersonOnly(src) && (replaces == uuid.Nil || replaces != acc.ID) {
				return errConflict(httpx.CodeRevisionState)
			}
		}
		out.RequestId, err = s.queueRequest(g, p.AdminID, audit.CatalogRestore, params, uuid.Nil)
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.RestoreCatalog202JSONResponse(out), nil
}

// GetCatalogRequest is GET /catalog/requests/{id}: the state the page follows after a 202.
func (s *Server) GetCatalogRequest(ctx context.Context, req gen.GetCatalogRequestRequestObject) (gen.GetCatalogRequestResponseObject, error) {
	var out gen.CatalogRequestRow
	err := s.catalogRead(ctx, func(g catalogTx) error {
		r, ok, err := g.CatalogRequestGet(req.Id)
		if err != nil || !ok {
			return orNotFound(err, ok)
		}
		out = gen.CatalogRequestRow{Id: r.ID, Kind: gen.CatalogRequestRowKind(r.Kind), State: gen.CatalogRequestRowState(r.State), Error: r.Error}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.GetCatalogRequest200JSONResponse(out), nil
}

// ---- versions ---------------------------------------------------------------------------------------------------------------------------

func cursorOf(v int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(v, 10)))
}

func versionOfCursor(c string) (int64, bool) {
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseInt(string(b), 10, 64)
	return v, err == nil && v > 0
}

// ListCatalogVersions is GET /catalog/versions: newest first, paged by the number of the last row seen.
func (s *Server) ListCatalogVersions(ctx context.Context, req gen.ListCatalogVersionsRequestObject) (gen.ListCatalogVersionsResponseObject, error) {
	limit := 20
	if req.Params.Limit != nil {
		limit = int(*req.Params.Limit)
	}
	limit = max(1, min(limit, 100))
	var before int64 = 1<<62 - 1
	if req.Params.Cursor != nil && *req.Params.Cursor != "" {
		v, ok := versionOfCursor(*req.Params.Cursor)
		if !ok {
			return nil, errValidation("cursor", "invalid")
		}
		before = v
	}
	out := gen.CatalogVersionPage{Items: []gen.CatalogVersionSummary{}}
	err := s.catalogRead(ctx, func(g catalogTx) error {
		// One row more than the page: the version under the last row is what its summary is a delta against, and its existence is the next page.
		vs, err := g.CatalogVersionsBefore(before, limit+1)
		if err != nil {
			return err
		}
		for i, v := range vs {
			if i == limit {
				c := cursorOf(out.Items[len(out.Items)-1].Version)
				out.NextCursor = &c
				break
			}
			var prev *store.CatalogVersion
			if i+1 < len(vs) {
				prev = &vs[i+1]
			}
			out.Items = append(out.Items, versionSummary(v, prev))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListCatalogVersions200JSONResponse(out), nil
}

func gateLines(r reportDoc) []gen.CatalogGateLine {
	out := make([]gen.CatalogGateLine, 0, len(r.Lines))
	for _, l := range r.Lines {
		line := gen.CatalogGateLine{Id: strings.ToLower(l.ID), Required: l.Required, Passed: l.Total == 0}
		if l.Total > 0 {
			n := gen.CatalogCount(l.Total)
			line.Count = &n
		}
		out = append(out, line)
	}
	return out
}

// GetCatalogVersion is GET /catalog/versions/{v}: the summary and the report of the build.
func (s *Server) GetCatalogVersion(ctx context.Context, req gen.GetCatalogVersionRequestObject) (gen.GetCatalogVersionResponseObject, error) {
	var out gen.CatalogVersionDetail
	err := s.catalogRead(ctx, func(g catalogTx) error {
		v, ok, err := g.CatalogVersionGet(int64(req.V))
		if err != nil || !ok {
			return orNotFound(err, ok)
		}
		under, err := g.CatalogVersionsBefore(v.Version, 1)
		if err != nil {
			return err
		}
		var prev *store.CatalogVersion
		if len(under) > 0 {
			prev = &under[0]
		}
		sum := versionSummary(v, prev)
		rep := decodeReport(v.Report)
		out = gen.CatalogVersionDetail{
			Version: sum.Version, Trigger: gen.CatalogVersionDetailTrigger(sum.Trigger), State: gen.CatalogVersionDetailState(sum.State),
			BuiltAt: sum.BuiltAt, ReleasedAt: sum.ReleasedAt, BuildMs: sum.BuildMs, Changes: sum.Changes,
		}
		out.Report = gen.CatalogVersionReport{Gate: gateLines(rep), KeptServices: []gen.CatalogKeptService{}, Drops: map[string]interface{}{}}
		for _, h := range rep.Services.Held {
			k := gen.CatalogKeptService{Slug: gen.CatalogSlug(h.Slug), RowsSha256: h.RowsSHA256, AddedSample: []gen.CatalogPattern{}, RemovedSample: []gen.CatalogPattern{},
				Added: gen.CatalogCount(max(0, h.New-h.Old)), Removed: gen.CatalogCount(max(0, h.Old-h.New))}
			for _, a := range h.Added {
				k.AddedSample = append(k.AddedSample, gen.CatalogPattern(a))
			}
			for _, a := range h.Removed {
				k.RemovedSample = append(k.RemovedSample, gen.CatalogPattern(a))
			}
			// A held service is `growth` or `shrink` in the report; the page knows `churn` and `limit` (A0), and a row over a limit cannot be taken.
			reason := gen.CatalogKeptServiceReason("churn")
			if h.Reason == "limit" {
				reason = "limit"
			}
			k.Reason = &reason
			out.Report.KeptServices = append(out.Report.KeptServices, k)
		}
		for rule, d := range rep.Services.Drops {
			out.Report.Drops[rule] = d.Count
		}
		for rule, d := range rep.Services.OwnDrops {
			out.Report.Drops["own."+rule] = d.Count
		}
		for rule, d := range rep.NoRedirect.Import {
			out.Report.Drops["import."+rule] = d.Count
		}
		// The names New Domains left out for being Iranian (T-538), one count a mode: "new-domains.last_week.ir". The rule key shape of the
		// schema allows the dot and the hyphen, so the page reads it like any other drop.
		for mode, m := range rep.Modes {
			if m.IR > 0 {
				out.Report.Drops[strings.ReplaceAll(mode, "/", ".")+".ir"] = m.IR
			}
		}
		if rep.Truncated {
			out.Report.Truncated = ptr(true)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.GetCatalogVersion200JSONResponse(out), nil
}

// ---- filters ----------------------------------------------------------------------------------------------------------------------------

// ListCatalogFilterRows is GET /catalog/filters: each filter with its modes, the entries of the current version and the sources of the mode. The
// sources come from the registry in the binary, which is what the importer reads; a mode is `stale` or `unavailable` by its sources and the state
// of the filter.
func (s *Server) ListCatalogFilterRows(ctx context.Context, _ gen.ListCatalogFilterRowsRequestObject) (gen.ListCatalogFilterRowsResponseObject, error) {
	reg, err := registry()
	if err != nil {
		return nil, httpx.Internal()
	}
	out := gen.CatalogFilterRowList{Items: []gen.CatalogFilterRow{}}
	err = s.catalogRead(ctx, func(g catalogTx) error {
		fs, err := g.CatalogAdminFilters()
		if err != nil {
			return err
		}
		srcs, err := g.CatalogSources()
		if err != nil {
			return err
		}
		bad := map[string]bool{}
		for _, r := range srcs {
			bad[r.ID] = r.State == "stale" || r.State == "failing" || !r.Enabled
		}
		for _, f := range fs {
			row := gen.CatalogFilterRow{Slug: f.ID, Category: f.Category, Modes: []gen.CatalogFilterMode{}}
			row.Name.Fa, row.Name.En = f.NameFA, f.NameEN
			for _, m := range f.Modes {
				ids := reg.SourcesOf(source.ModeKey(f.ID + "/" + m.ID))
				mode := gen.CatalogFilterMode{Id: m.ID, Entries: gen.CatalogCount(m.Entries), Sources: []gen.CatalogSourceId{}, State: gen.CatalogFilterModeState("ok")}
				anyBad := false
				for _, id := range ids {
					mode.Sources = append(mode.Sources, gen.CatalogSourceId(id))
					anyBad = anyBad || bad[id]
				}
				switch {
				case f.State != "available":
					mode.State = "unavailable"
				case anyBad:
					mode.State = "stale"
				}
				row.Modes = append(row.Modes, mode)
			}
			out.Items = append(out.Items, row)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListCatalogFilterRows200JSONResponse(out), nil
}
