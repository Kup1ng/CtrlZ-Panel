package adminapi

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"github.com/Kup1ng/CtrlZ-Panel/api"
	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/importer"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/geoip"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// catRig is opsRig over the fake catalogue store: the generated strict handler behind the real router, with the admin principal planted.
type catRig struct {
	*opsRig
	c *fakeCatalog
}

func newCatRig(t *testing.T) *catRig {
	t.Helper()
	c := newFakeCatalog()
	r := &opsRig{t: t, admin: uuid.New(), now: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)}
	r.s = &Server{d: Deps{catalogStore: c, clock: func() time.Time { return r.now }, PanelHost: "panel.example.test", AdminHost: "admin.example.test"}}
	r.h = r.router(r.admin)
	return &catRig{opsRig: r, c: c}
}

func (r *catRig) patch(path string, body any) *opsResp { return r.do("PATCH", path, body) }

// seedSources puts two registry sources in the fake: one the base (which cannot be switched off) and one filter list.
func (r *catRig) seedSources() {
	now := r.now
	r.c.sources = []store.CatalogSource{
		{ID: "base", Class: "services", Enabled: true, State: "ok", LastCheckedAt: &now, LastSuccessAt: &now},
		{ID: "hagezi/light", Class: "filters", Enabled: true, State: "ok"},
	}
}

func (r *catRig) revision(source, state string, counts, sample string, reasons ...string) store.CatalogRevision {
	lic := "licence text\nline two"
	rev := store.CatalogRevision{ID: uuid.New(), SourceID: source, State: state, Counts: []byte(counts), Origin: "online", Reasons: reasons, FetchedAt: r.now.Add(-time.Duration(len(r.c.revisions)) * time.Hour), Bytes: 1000, LicenceText: &lic}
	if sample != "" {
		rev.Sample = []byte(sample)
	}
	r.c.revisions[rev.ID.String()] = rev
	return rev
}

func TestCatalogSourcesListAndSwitch(t *testing.T) {
	r := newCatRig(t)
	r.seedSources()
	held := r.revision("hagezi/light", "held", `{"entries": 900}`, "")
	r.revision("hagezi/light", "rejected", `{"entries": 10}`, "")
	acc := r.revision("hagezi/light", "accepted", `{"entries": 1000}`, "")
	_ = acc
	r.c.stats = []store.CatalogSourceStat{{SourceID: "hagezi/light", AcceptedCounts: []byte(`{"entries": 1000}`), HeldRevision: held.ID, Rejected: 1}}

	var list gen.CatalogSourceList
	r.get("/catalog/sources").want(200, "").into(&list)
	if len(list.Items) != 2 {
		t.Fatalf("%d sources, want the two the registry knows", len(list.Items))
	}
	var light gen.CatalogSourceRow
	for _, s := range list.Items {
		if s.Id == "hagezi/light" {
			light = s
		}
	}
	if light.HeldRevisionId == nil || *light.HeldRevisionId != held.ID || light.RejectedCount != 1 || light.AcceptedEntries == nil || *light.AcceptedEntries != 1000 {
		t.Fatalf("the row of the list does not carry its revisions: %+v", light)
	}
	if len(light.Feeds) == 0 {
		t.Fatal("a source that feeds a mode lists the mode")
	}

	// The id of a source holds a slash, which the client sends as %2F; the route reads it back as one id.
	var row gen.CatalogSourceRow
	r.patch("/catalog/sources/hagezi%2Flight", map[string]any{"enabled": false}).want(200, "").into(&row)
	if row.Enabled || string(row.State) != "off" || r.c.sources[1].Enabled {
		t.Fatalf("the switch did not move: %+v", row)
	}
	if got := r.c.auditActions(); len(got) != 1 || got[0] != "catalog.source" {
		t.Fatalf("audit = %v, want one catalog.source", got)
	}
	// The same switch again writes nothing.
	r.patch("/catalog/sources/hagezi%2Flight", map[string]any{"enabled": false}).want(200, "")
	if len(r.c.audits) != 1 {
		t.Fatalf("a repeated switch wrote an audit row: %v", r.c.auditActions())
	}
	// The base stays on, and the refusal changes nothing.
	r.patch("/catalog/sources/base", map[string]any{"enabled": false}).want(409, "source_required")
	if !r.c.sources[0].Enabled || len(r.c.audits) != 1 {
		t.Fatal("a refused switch of the base moved state")
	}
	r.patch("/catalog/sources/no-such-source", map[string]any{"enabled": false}).want(404, "not_found")
}

func TestCatalogRevisionReads(t *testing.T) {
	r := newCatRig(t)
	r.seedSources()
	acc := r.revision("hagezi/light", "accepted", `{"entries": 1000}`, "")
	held := r.revision("hagezi/light", "held", `{"entries": 1500, "added": 700, "removed": 200, "leaves": 3}`,
		`{"added": ["new.example.test"], "removed": ["old.example.test", "gone.example.test"]}`, "churn", "licence")

	var list gen.CatalogRevisionList
	r.get("/catalog/sources/hagezi%2Flight/revisions").want(200, "").into(&list)
	if len(list.Items) != 2 {
		t.Fatalf("%d revisions, want 2", len(list.Items))
	}
	r.get("/catalog/sources/not-a-source/revisions").want(404, "not_found")

	var d gen.CatalogRevisionDetail
	r.get("/catalog/revisions/"+held.ID.String()).want(200, "").into(&d)
	if d.AddedCount == nil || *d.AddedCount != 700 || d.RemovedCount == nil || *d.RemovedCount != 200 || d.NeverProxiedLacking != nil || d.NeverProxiedLeaving == nil || *d.NeverProxiedLeaving != 3 {
		t.Fatalf("counts: %+v", d)
	}
	if len(d.Sample.Added) != 1 || len(d.Sample.Removed) != 2 || d.LicenceText == nil || d.AcceptedLicenceText == nil || d.AcceptedCounts == nil || d.AcceptedCounts.Entries != 1000 {
		t.Fatalf("sample or licence texts missing: %+v", d)
	}
	// An accepted revision has no accepted one to stand beside.
	var a gen.CatalogRevisionDetail
	r.get("/catalog/revisions/"+acc.ID.String()).want(200, "").into(&a)
	if a.AcceptedLicenceText != nil || a.AcceptedCounts != nil {
		t.Fatal("the accepted revision is shown beside itself")
	}
	r.get("/catalog/revisions/"+uuid.NewString()).want(404, "not_found")
}

func TestCatalogDecisions(t *testing.T) {
	r := newCatRig(t)
	r.seedSources()
	held := r.revision("hagezi/light", "held", `{"entries": 1500}`, "")
	rejected := r.revision("hagezi/multi", "rejected", `{"entries": 5}`, "")
	accepted := r.revision("hagezi/pro", "accepted", `{"entries": 5}`, "")

	var acc gen.CatalogAccepted
	r.post(fmt.Sprintf("/catalog/revisions/%s:accept", held.ID), map[string]any{"note": "looked at it"}).want(202, "").into(&acc)
	req := r.c.requests[acc.RequestId]
	if req.Kind != "accept" || !strings.Contains(string(req.Params), held.ID.String()) || req.RequestedBy != r.admin {
		t.Fatalf("the request the worker will read is wrong: %+v", req)
	}
	// The same decision again while the first waits is one request: request_running, and nothing new. The 409 carries the open request's id, so the
	// page follows it as it would its own.
	var busy opsEnvelope
	r.post(fmt.Sprintf("/catalog/revisions/%s:accept", held.ID), map[string]any{"note": "looked at it"}).want(409, "request_running").into(&busy)
	if len(busy.Fields) != 1 || busy.Fields[0].Name != "request_id" || busy.Fields[0].Code != acc.RequestId.String() {
		t.Fatalf("request_running names %+v, want the open request %s", busy.Fields, acc.RequestId)
	}
	// The id is a uuid, which starts with a digit as often as not: the document's Error schema has to let a field code say it (A1-r2-4).
	var doc struct {
		Components struct {
			Schemas struct {
				Error struct {
					Properties struct {
						Fields struct {
							Items struct {
								Properties struct {
									Code struct {
										MaxLength int    `yaml:"maxLength"`
										Pattern   string `yaml:"pattern"`
									} `yaml:"code"`
								} `yaml:"properties"`
							} `yaml:"items"`
						} `yaml:"fields"`
					} `yaml:"properties"`
				} `yaml:"Error"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(api.Admin(), &doc); err != nil {
		t.Fatal(err)
	}
	code := doc.Components.Schemas.Error.Properties.Fields.Items.Properties.Code
	// The uuids of the test are random; ten of them include several that start with a digit.
	for range 10 {
		id := uuid.Must(uuid.NewV7()).String()
		if !regexp.MustCompile(code.Pattern).MatchString(id) || len(id) > code.MaxLength {
			t.Fatalf("the Error schema refuses %s as a field code (pattern %q, max %d)", id, code.Pattern, code.MaxLength)
		}
	}
	// Another note is not another ask (the note is not part of what the ask is), and a reject of the same held revision is not allowed beside the accept.
	r.post(fmt.Sprintf("/catalog/revisions/%s:accept", held.ID), map[string]any{"note": "a different note"}).want(409, "request_running")
	r.post(fmt.Sprintf("/catalog/revisions/%s:reject", held.ID), nil).want(409, "request_running")
	if len(r.c.requests) != 1 || len(r.c.audits) != 1 {
		t.Fatalf("a refused decision wrote: %d requests, %d audit rows", len(r.c.requests), len(r.c.audits))
	}
	// When the worker is done with it the revision can be decided again (here it is still held, as a failed request would leave it).
	r.finish(acc.RequestId)
	r.post(fmt.Sprintf("/catalog/revisions/%s:reject", held.ID), nil).want(202, "")
	r.post(fmt.Sprintf("/catalog/revisions/%s:reject", held.ID), nil).want(409, "request_running")
	// A revision that is not held cannot be accepted or rejected; one that is not rejected cannot be reopened.
	r.post(fmt.Sprintf("/catalog/revisions/%s:accept", accepted.ID), nil).want(409, "revision_state")
	r.post(fmt.Sprintf("/catalog/revisions/%s:reject", rejected.ID), nil).want(409, "revision_state")
	r.post(fmt.Sprintf("/catalog/revisions/%s:reopen", held.ID), nil).want(409, "revision_state")
	r.post(fmt.Sprintf("/catalog/revisions/%s:reopen", rejected.ID), nil).want(202, "")
	// A reopen while one waits is request_running too, and a missing revision is not_found for all three.
	r.post(fmt.Sprintf("/catalog/revisions/%s:reopen", rejected.ID), nil).want(409, "request_running")
	r.post(fmt.Sprintf("/catalog/revisions/%s:accept", uuid.New()), nil).want(404, "not_found")
	r.post(fmt.Sprintf("/catalog/revisions/%s:reject", uuid.New()), nil).want(404, "not_found")
	r.post(fmt.Sprintf("/catalog/revisions/%s:reopen", uuid.New()), nil).want(404, "not_found")
	for _, a := range r.c.audits {
		if a.Action != "catalog.request" {
			t.Fatalf("a decision wrote %s", a.Action)
		}
	}
}

// finish is what the worker does to a request it has answered: it is no longer open.
func (r *catRig) finish(id uuid.UUID) {
	q := r.c.requests[id]
	q.State = "done"
	r.c.requests[id] = q
	for k, v := range r.c.open {
		if v == id {
			delete(r.c.open, k)
		}
	}
}

func TestCatalogRebuildAndRestore(t *testing.T) {
	r := newCatRig(t)
	r.seedSources()
	r.c.versions = []store.CatalogVersion{
		{Version: 12, State: "current", Trigger: "schedule", Report: []byte(`{"services": {"held": [
			{"slug": "netflix", "reason": "growth", "old": 10, "new": 40, "rows_sha256": "` + strings.Repeat("a", 64) + `"},
			{"slug": "big", "reason": "limit", "old": 10, "new": 3000, "rows_sha256": "` + strings.Repeat("b", 64) + `"}]}}`), Inputs: sourceInputs("oisd/big", "bb")},
		{Version: 11, State: "previous", Trigger: "schedule", Inputs: sourceInputs("oisd/big", "aa")},
	}
	r.c.sources = append(r.c.sources, store.CatalogSource{ID: "oisd/big", Class: "filters", Enabled: true, State: "ok"})
	r.shaRevision("oisd/big", "previous", "aa")
	var acc gen.CatalogAccepted
	r.post("/catalog/versions:rebuild", map[string]any{}).want(202, "").into(&acc)
	r.post("/catalog/versions:rebuild", map[string]any{}).want(409, "request_running")

	take := func(slug, sum string) any {
		return map[string]any{"accept_imports": []map[string]string{{"slug": slug, "rows_sha256": sum}}}
	}
	// A pair the report does not list, a digest that is not the one it shows, and a row set over the limit are all revision_state.
	before := len(r.c.requests)
	r.post("/catalog/versions:rebuild", take("unlisted", strings.Repeat("a", 64))).want(409, "revision_state")
	r.post("/catalog/versions:rebuild", take("netflix", strings.Repeat("c", 64))).want(409, "revision_state")
	r.post("/catalog/versions:rebuild", take("big", strings.Repeat("b", 64))).want(409, "revision_state")
	if len(r.c.requests) != before {
		t.Fatal("a refused rebuild queued a request")
	}
	// While a rebuild is open another one, with a subset of its own, is the open one: it would only hold the worker twice.
	r.post("/catalog/versions:rebuild", take("netflix", strings.Repeat("a", 64))).want(409, "request_running")
	r.finish(acc.RequestId)
	r.post("/catalog/versions:rebuild", take("netflix", strings.Repeat("a", 64))).want(202, "")

	// Restore: the previous version used another revision of a source that can go back to it, so a plain restore is queued.
	r.post("/catalog/versions:restore", map[string]any{}).want(202, "")
	r.post("/catalog/versions:restore", map[string]any{}).want(409, "request_running")

	// One source: nothing to restore without a previous revision, then the person-only rule of 6.5.
	r.post("/catalog/versions:restore", map[string]any{"source": "hagezi/light"}).want(409, "nothing_to_restore")
	r.post("/catalog/versions:restore", map[string]any{"source": "nope"}).want(404, "not_found")
	r.revision("base", "previous", `{"entries": 1, "leaves": 40}`, "")
	cur := r.revision("base", "accepted", `{"entries": 2}`, "")
	r.post("/catalog/versions:restore", map[string]any{"source": "base"}).want(409, "revision_state")
	r.post("/catalog/versions:restore", map[string]any{"source": "base", "replaces": uuid.NewString()}).want(409, "revision_state")
	r.post("/catalog/versions:restore", map[string]any{"source": "base", "replaces": cur.ID.String()}).want(202, "")
	// `replaces` is meant only for the three sources a person decides: elsewhere it would make every body a new digest (A1-r3-3).
	r.post("/catalog/versions:restore", map[string]any{"replaces": cur.ID.String()}).want(422, "validation_failed")
	r.post("/catalog/versions:restore", map[string]any{"source": "hagezi/light", "replaces": cur.ID.String()}).want(422, "validation_failed")
	// Another source needs no revision named.
	r.revision("hagezi/light", "previous", `{"entries": 1}`, "")
	r.post("/catalog/versions:restore", map[string]any{"source": "hagezi/light"}).want(202, "")

	// With no previous version nothing can go back.
	r.c.versions = r.c.versions[:1]
	r.post("/catalog/versions:restore", map[string]any{}).want(409, "nothing_to_restore")
}

// A restore the worker would end `nothing_to_restore` is refused at the request. Each case fails with 202 when its check is removed: the empty pair
// check, the class check of one source (a geoip revision would be flipped under the geoip importer's feet) and the switched-off check.
func TestCatalogRestoreRefusesWhatTheWorkerWouldNotDo(t *testing.T) {
	r := newCatRig(t)
	r.seedSources()
	r.c.sources = append(r.c.sources, store.CatalogSource{ID: "dbip", Class: "geoip", Enabled: true, State: "ok"},
		store.CatalogSource{ID: "oisd/big", Class: "filters", Enabled: false, State: "off"})
	// The two versions differ only in the base, which only a person puts back, so a restore of the pair has nothing to do.
	r.c.versions = []store.CatalogVersion{
		{Version: 2, State: "current", Trigger: "schedule", Inputs: sourceInputs("base", "bb")},
		{Version: 1, State: "previous", Trigger: "schedule", Inputs: sourceInputs("base", "aa")},
	}
	r.shaRevision("base", "previous", "aa")
	r.post("/catalog/versions:restore", map[string]any{}).want(409, "nothing_to_restore")
	for _, id := range []string{"dbip", "oisd/big"} {
		r.shaRevision(id, "accepted", "cc")
		r.shaRevision(id, "previous", "dd")
		r.post("/catalog/versions:restore", map[string]any{"source": id}).want(409, "nothing_to_restore")
	}
	if len(r.c.queued) != 0 {
		t.Fatalf("queued: %d", len(r.c.queued))
	}
	var st gen.CatalogStatus
	r.get("/catalog/status").want(200, "").into(&st)
	if st.Previous == nil || len(st.PairSources) != 0 {
		t.Fatalf("a previous version with nothing to put back: %+v %v", st.Previous, st.PairSources)
	}
}

// The status says a restore is owed by the worker's own rule (6.5). It fails when restore_owed stays null, when a restore that is already built is
// still called owed, and when the report of a crashed restore is not read (the heads carry none), which would hide the retry that is still owed.
func TestCatalogStatusSaysARestoreIsOwed(t *testing.T) {
	r := newCatRig(t)
	at := r.now.Add(-time.Hour)
	released := store.CatalogVersion{Version: 2, State: "failed", Trigger: "schedule", ReleasedAt: &at, RetiredAt: &at, Report: []byte(`{"no_redirect": {"added": {"Count": 7}}}`)}
	current := store.CatalogVersion{Version: 1, State: "current", Trigger: "schedule", ReleasedAt: &at}
	status := func(vs ...store.CatalogVersion) gen.CatalogStatus {
		t.Helper()
		r.c.versions = vs
		var st gen.CatalogStatus
		r.get("/catalog/status").want(200, "").into(&st)
		return st
	}
	st := status(current, released)
	if st.RestoreOwed == nil || st.RestoreOwed.NeverProxiedMissing != 7 || st.Failed == nil || st.Failed.Error != "node_refused" {
		t.Fatalf("after a compensation: owed %+v failed %+v", st.RestoreOwed, st.Failed)
	}
	restore := store.CatalogVersion{Version: 3, State: "failed", Trigger: "restore", Report: []byte(`{"crashed": true, "crashes": 1}`)}
	if st = status(current, released, restore); st.RestoreOwed == nil || st.Failed == nil || st.Failed.Error != "crashed" {
		t.Fatalf("after a restore that crashed once: owed %+v failed %+v", st.RestoreOwed, st.Failed)
	}
	restore.Report = []byte(`{}`)
	if st = status(current, released, restore); st.RestoreOwed != nil {
		t.Fatalf("after a restore the gate refused: %+v", st.RestoreOwed)
	}
}

// sourceInputs is catalog_versions.inputs of a build that used one source, at the revision shaRevision(source, …, sum) writes.
func sourceInputs(source, sum string) []byte {
	return []byte(`{"sources": {"` + source + `": "` + sum + `"}}`)
}

func (r *catRig) shaRevision(source, state, sum string) {
	r.t.Helper()
	sha, err := hex.DecodeString(sum)
	if err != nil {
		r.t.Fatal(err)
	}
	rev := r.revision(source, state, `{"entries": 1}`, "")
	rev.SHA256 = sha
	r.c.revisions[rev.ID.String()] = rev
}

func TestCatalogStatusAndVersions(t *testing.T) {
	r := newCatRig(t)
	built := r.now.Add(-time.Hour)
	rep := func(entries, services int) []byte {
		return []byte(fmt.Sprintf(`{"modes": {"ads/strict": {"before": 1, "after": %d}, "new-domains/last_week": {"before": 9, "after": 7, "ir": 2}, "new-domains/last_month": {"before": 9, "after": 9}}, "categories": {"video": %d},
			"no_redirect": {"added": {"Count": 4}, "removed": {"Count": 1}},
			"lines": [{"ID": "S1", "Required": true, "Total": 0}, {"ID": "S7", "Required": false, "Total": 2, "Samples": ["foo: one domain, not reviewed"]}],
			"services": {"drops": {"denylist": {"Count": 9}}}}`, entries, services))
	}
	r.c.versions = []store.CatalogVersion{
		{Version: 3, State: "current", Trigger: "admin", BuiltAt: &built, ReleasedAt: &built, Report: rep(150, 12), Inputs: []byte(`{"sources": {"base": "f2", "hagezi/light": "f9"}}`)},
		{Version: 2, State: "previous", Trigger: "schedule", Report: rep(100, 10), Inputs: []byte(`{"sources": {"base": "f2", "hagezi/light": "f8"}}`)},
		{Version: 1, State: "retired", Trigger: "fixture", Report: rep(90, 9)},
		{Version: 4, State: "failed", Trigger: "schedule", CreatedAt: built},
	}
	held := r.revision("hagezi/light", "held", `{"entries": 1}`, "")
	r.c.stats = []store.CatalogSourceStat{{SourceID: "hagezi/light", HeldRevision: held.ID}}
	id := uuid.New()
	n := int64(2)
	r.c.nodes = []store.CatalogNodeVersion{{ID: id, Name: "node-a", CatalogVersion: &n}, {ID: uuid.New(), Name: "node-b"}}
	r.revision("base", "accepted", `{"entries": 3}`, "")
	prev := r.revision("base", "previous", `{"entries": 2, "leaves": 12}`, "")
	_ = prev
	r.seedSources()
	r.shaRevision("hagezi/light", "previous", "f8")

	var st gen.CatalogStatus
	r.get("/catalog/status").want(200, "").into(&st)
	if st.Current == nil || st.Current.Version != 3 || st.Previous == nil || st.Previous.Version != 2 || st.HeldCount != 1 || st.Failed == nil || st.Failed.Version != 4 {
		t.Fatalf("status: %+v", st)
	}
	if st.Current.Changes.FilterEntriesDelta != 50 || st.Current.Changes.ServicesDelta != 2 || st.Current.Changes.NeverProxiedAdded != 4 ||
		len(st.Current.Changes.SourcesChanged) != 1 || st.Current.Changes.SourcesChanged[0] != "hagezi/light" {
		t.Fatalf("changes: %+v", st.Current.Changes)
	}
	if len(st.Nodes) != 2 || st.Nodes[1].CatalogVersion != nil {
		t.Fatalf("nodes: %+v", st.Nodes)
	}
	if len(st.RestoreSources) != 1 || st.RestoreSources[0].Leaves == nil || *st.RestoreSources[0].Leaves != 12 {
		t.Fatalf("restore sources: %+v", st.RestoreSources)
	}
	// What "Restore previous" puts back is its own list: restore_sources holds only what a person returns one at a time. And the failed version says
	// why it failed, not the word of a request.
	if len(st.PairSources) != 1 || st.PairSources[0] != "hagezi/light" || st.Failed.Error != "gate_refused" {
		t.Fatalf("pair sources %v, failure %+v", st.PairSources, st.Failed)
	}

	var page gen.CatalogVersionPage
	r.get("/catalog/versions?limit=2").want(200, "").into(&page)
	if len(page.Items) != 2 || page.NextCursor == nil || page.Items[0].Version != 4 {
		t.Fatalf("first page: %+v", page)
	}
	var next gen.CatalogVersionPage
	r.get("/catalog/versions?limit=2&cursor="+*page.NextCursor).want(200, "").into(&next)
	if len(next.Items) != 2 || next.Items[0].Version != 2 || next.NextCursor != nil {
		t.Fatalf("second page: %+v", next)
	}
	r.get("/catalog/versions?cursor=!!").want(422, "validation_failed")

	var d gen.CatalogVersionDetail
	r.get("/catalog/versions/3").want(200, "").into(&d)
	if len(d.Report.Gate) != 2 || !d.Report.Gate[0].Passed || d.Report.Gate[1].Passed || d.Report.Gate[1].Count == nil || *d.Report.Gate[1].Count != 2 {
		t.Fatalf("gate: %+v", d.Report.Gate)
	}
	if d.Report.Drops["denylist"] == nil {
		t.Fatalf("drops: %+v", d.Report.Drops)
	}
	// T-538: the .ir names New Domains left out are counted in the report, per mode, and a mode with none has no entry.
	if v, ok := d.Report.Drops["new-domains.last_week.ir"]; !ok || fmt.Sprint(v) != "2" {
		t.Fatalf("the .ir count of Last Week: %+v", d.Report.Drops)
	}
	if _, ok := d.Report.Drops["new-domains.last_month.ir"]; ok {
		t.Fatalf("a mode with no .ir name has a drop: %+v", d.Report.Drops)
	}
	r.get("/catalog/versions/99").want(404, "not_found")

	// Coverage reads the same report, and a one-domain service named by S7 is not reviewed while one it does not name is not known to be.
	r.c.services["foo"] = store.CatalogAdminService{Slug: "foo", Category: "video", NameEN: "Foo", NameFA: "فو", State: "available", Domains: 1}
	r.c.services["irani"] = store.CatalogAdminService{Slug: "irani", Category: "social", NameEN: "Irani", NameFA: "ایرانی", State: "available", Iranian: true, Domains: 3}
	var cov gen.CatalogCoverage
	r.get("/catalog/coverage").want(200, "").into(&cov)
	if cov.Version == nil || *cov.Version != 3 || len(cov.Iranian) != 1 || len(cov.OneDomain) != 1 || cov.OneDomain[0].SingleReviewed {
		t.Fatalf("coverage: %+v", cov)
	}
	var video gen.CatalogCategoryCoverage
	for _, c := range cov.Categories {
		if c.Id == "video" {
			video = c
		}
	}
	if video.Services != 1 || video.OneDomain != 1 {
		t.Fatalf("category counts: %+v", video)
	}

	// A request that the page follows.
	req := uuid.New()
	msg := "bad_input"
	r.c.requests[req] = store.CatalogRequest{ID: req, Kind: "rebuild", State: "failed", Error: &msg}
	var row gen.CatalogRequestRow
	r.get("/catalog/requests/"+req.String()).want(200, "").into(&row)
	if string(row.State) != "failed" || row.Error == nil || *row.Error != msg {
		t.Fatalf("request: %+v", row)
	}
	r.get("/catalog/requests/"+uuid.NewString()).want(404, "not_found")
}

func TestCatalogFilterRows(t *testing.T) {
	r := newCatRig(t)
	r.c.filters = []store.CatalogAdminFilter{
		{ID: "ads-trackers", NameEN: "Ads", NameFA: "تبلیغات", Category: "privacy", State: "available", Modes: []store.CatalogAdminMode{{ID: "strict", Entries: 100}}},
		{ID: "porn", NameEN: "Adult", NameFA: "بزرگسال", State: "unavailable", Modes: []store.CatalogAdminMode{{ID: "strict", Entries: 0}}},
	}
	r.c.sources = []store.CatalogSource{{ID: "hagezi/pro", Class: "filters", Enabled: true, State: "stale"}}
	var list gen.CatalogFilterRowList
	r.get("/catalog/filters").want(200, "").into(&list)
	if len(list.Items) != 2 || list.Items[0].Name.Fa != "تبلیغات" || list.Items[0].Modes[0].Entries != 100 {
		t.Fatalf("filters: %+v", list)
	}
	if string(list.Items[1].Modes[0].State) != "unavailable" {
		t.Fatalf("an unavailable filter's mode is %q", list.Items[1].Modes[0].State)
	}
}

// ---- services ---------------------------------------------------------------------------------------------------------------------------

func (r *catRig) seedServices() {
	r.c.services["netflix"] = store.CatalogAdminService{Slug: "netflix", Category: "video", NameEN: "Netflix", NameFA: "نتفلیکس", State: "available", Origin: "base", Domains: 2, NameFAReviewed: true, WireID: 5, Logo: "netflix"}
	r.c.domains["netflix"] = []store.CatalogAdminDomain{{Pattern: "netflix.com", Kind: "domain", Origin: "base", Check: "alive"}, {Pattern: "nflxvideo.net", Kind: "domain", Origin: "base", Check: "dead"}}
	r.c.services["digikala"] = store.CatalogAdminService{Slug: "digikala", Category: "social", NameEN: "Digikala", NameFA: "دیجی‌کالا", State: "available", Origin: "base", Iranian: true, Domains: 1}
	r.c.domains["digikala"] = []store.CatalogAdminDomain{{Pattern: "digikala.com", Kind: "domain", Origin: "base", Check: "alive"}}
	r.c.denylist = []string{"cdn.example.test"}
	r.c.noRedir = []string{"digikala.com"}
}

func TestCatalogServiceReads(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	var page gen.CatalogServicePage
	r.get("/catalog/services").want(200, "").into(&page)
	if len(page.Items) != 2 || len(page.Categories) != 2 || page.Items[0].Slug != "digikala" {
		t.Fatalf("page: %+v", page)
	}
	r.get("/catalog/services?limit=1").want(200, "").into(&page)
	if len(page.Items) != 1 || page.NextCursor == nil {
		t.Fatalf("limit: %+v", page)
	}
	var second gen.CatalogServicePage
	r.get("/catalog/services?limit=1&cursor="+*page.NextCursor).want(200, "").into(&second)
	if len(second.Items) != 1 || second.Items[0].Slug != "netflix" || second.NextCursor != nil {
		t.Fatalf("second page: %+v", second)
	}
	var one gen.CatalogServicePage
	r.get("/catalog/services?flag=one_domain").want(200, "").into(&one)
	if len(one.Items) != 1 || one.Items[0].Slug != "digikala" || !slices.Contains(one.Items[0].Flags, "one_domain") {
		t.Fatalf("flag filter: %+v", one.Items)
	}

	var d gen.CatalogServiceDetail
	r.get("/catalog/services/netflix").want(200, "").into(&d)
	if len(d.Domains) != 2 || d.Domains[1].Check != "dead" || len(d.Flags) != 1 || d.Flags[0] != "dead" {
		t.Fatalf("detail: %+v", d)
	}
	r.get("/catalog/services/nothing").want(404, "not_found")
}

func (r *catRig) serviceBody(slug string, domains ...string) map[string]any {
	var ds []map[string]string
	for _, d := range domains {
		ds = append(ds, map[string]string{"pattern": d, "kind": "domain"})
	}
	return map[string]any{"slug": slug, "category": "video", "name_en": "Example", "name_fa": "نمونه", "domains": ds, "iranian": false, "risk": false}
}

func TestCatalogServiceCreateRefusals(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	r.s.d.LogoKnown = func(s string) bool { return s == "netflix" }
	r.c.sizes = store.CatalogSizes{Services: 10, ServiceDomains: 10}
	reason := func(body map[string]any, status int, code, field string) {
		t.Helper()
		a := r.post("/catalog/services", body).want(status, code)
		if field != "" {
			var e opsEnvelope
			a.into(&e)
			if len(e.Fields) == 0 || e.Fields[0].Code != field && e.Fields[0].Name != field {
				t.Fatalf("the first field names %+v, want the reason %q", e.Fields, field)
			}
		}
		if len(r.c.overrides) != 0 || len(r.c.audits) != 0 {
			t.Fatalf("a refused create wrote %d overrides and %d audit rows", len(r.c.overrides), len(r.c.audits))
		}
	}
	reason(r.serviceBody("netflix", "other.example.test"), 409, "slug_taken", "")
	pending := r.serviceBody("fresh", "fresh.example.test")
	pending["logo"] = "no-such-logo"
	reason(pending, 422, "logo_unknown", "")
	reason(r.serviceBody("fresh", "com"), 422, "domain_refused", "invalid")
	reason(r.serviceBody("fresh", "co.uk"), 422, "domain_refused", "public_suffix")
	reason(r.serviceBody("fresh", "x.cdn.example.test"), 422, "domain_refused", "denylist")
	reason(r.serviceBody("fresh", "netflix.com"), 422, "domain_refused", "other_service")
	reason(r.serviceBody("fresh", "shop.digikala.com"), 422, "iranian_name", "")
	reason(r.serviceBody("fresh", "fresh.ir"), 422, "iranian_name", "")
	bad := r.serviceBody("fresh", "fresh.example.test")
	bad["category"] = "nothing"
	reason(bad, 422, "validation_failed", "category")
	r.c.sizes.ServiceDomains = 100_000
	reason(r.serviceBody("fresh", "fresh.example.test"), 422, "domain_refused", "limit")
}

func TestCatalogServiceCreatePatchAndDomains(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	r.s.d.LogoKnown = func(s string) bool { return s == "netflix" }
	body := r.serviceBody("fresh", "fresh.example.test", "FRESH.example.test", "cdn.fresh.example.test")
	body["logo"] = "netflix"
	var d gen.CatalogServiceDetail
	r.post("/catalog/services", body).want(201, "").into(&d)
	if d.Origin != "admin" || len(d.Domains) != 2 || d.Domains[0].Origin != "admin" || d.NameFaReviewed != true {
		t.Fatalf("created: %+v", d)
	}
	// One override for the service and one per domain, each audited once, and no audit row names a slug or a pattern.
	if len(r.c.overrides) != 3 || len(r.c.audits) != 3 {
		t.Fatalf("%d overrides and %d audit rows, want 3 and 3", len(r.c.overrides), len(r.c.audits))
	}
	for _, a := range r.c.audits {
		if a.Action != "catalog.override_add" || strings.Contains(string(a.Params), "fresh") || strings.Contains(a.Target, "fresh") {
			t.Fatalf("audit row %s %s %s", a.Action, a.Target, a.Params)
		}
	}
	// The service is not in the table until the next build, but the effective view shows it.
	r.get("/catalog/services/fresh").want(200, "")
	r.post("/catalog/services", body).want(409, "slug_taken")

	// A patch merges into the one row: the old row goes, a new one is written, and the answer shows both edits.
	r.patch("/catalog/services/fresh", map[string]any{"name_en": "Renamed"}).want(200, "")
	r.patch("/catalog/services/fresh", map[string]any{"risk": true}).want(200, "").into(&d)
	if d.NameEn != "Renamed" || !d.Risk || len(r.c.overrides) != 3 {
		t.Fatalf("merged edit: %+v, %d overrides", d, len(r.c.overrides))
	}
	if got := strings.Join(r.c.auditActions()[3:], ","); got != "catalog.override_delete,catalog.override_add,catalog.override_delete,catalog.override_add" {
		t.Fatalf("audit of two patches: %s", got)
	}
	// A patch of a service of the base is a `set`.
	r.patch("/catalog/services/netflix", map[string]any{"state": "deprecated"}).want(200, "").into(&d)
	ov, _, _ := r.c.CatalogOverrideGet("service", "netflix")
	if string(d.State) != "deprecated" || ov.Op != "set" {
		t.Fatalf("base patch: state %s op %s", d.State, ov.Op)
	}
	n := len(r.c.overrides)
	r.patch("/catalog/services/netflix", map[string]any{"logo": "no-such-logo"}).want(422, "logo_unknown")
	r.patch("/catalog/services/netflix", map[string]any{"category": "nothing"}).want(422, "validation_failed")
	r.patch("/catalog/services/digikala", map[string]any{"iranian": false}).want(422, "iranian_name")
	r.patch("/catalog/services/nothing", map[string]any{"risk": true}).want(404, "not_found")
	if len(r.c.overrides) != n {
		t.Fatal("a refused patch wrote")
	}

	// Domains: add one, remove a base one, and undo each with the opposite request.
	r.post("/catalog/services/netflix/domains", map[string]any{"add": []map[string]string{{"pattern": "nflx.example.test", "kind": "full"}}, "remove": []string{"nflxvideo.net"}}).want(200, "").into(&d)
	var patterns []string
	for _, x := range d.Domains {
		patterns = append(patterns, string(x.Pattern))
	}
	if strings.Join(patterns, ",") != "netflix.com,nflx.example.test" {
		t.Fatalf("domains after edit: %v", patterns)
	}
	count := len(r.c.overrides)
	r.post("/catalog/services/netflix/domains", map[string]any{"remove": []string{"nflx.example.test"}}).want(200, "")
	if len(r.c.overrides) != count-1 {
		t.Fatal("removing a pending add must delete its override")
	}
	r.post("/catalog/services/netflix/domains", map[string]any{"add": []map[string]string{{"pattern": "nflxvideo.net", "kind": "domain"}}}).want(200, "").into(&d)
	if len(d.Domains) != 2 || len(r.c.overrides) != count-2 {
		t.Fatalf("adding back a removed domain must delete the remove override: %d overrides", len(r.c.overrides))
	}
	n = len(r.c.overrides)
	r.post("/catalog/services/netflix/domains", map[string]any{"add": []map[string]string{{"pattern": "shop.digikala.com", "kind": "domain"}}}).want(422, "iranian_name")
	r.post("/catalog/services/netflix/domains", map[string]any{"add": []map[string]string{{"pattern": "net", "kind": "domain"}}}).want(422, "domain_refused")
	r.post("/catalog/services/netflix/domains", map[string]any{"add": []map[string]string{{"pattern": "digikala.com", "kind": "domain"}}}).want(422, "domain_refused")
	r.post("/catalog/services/nothing/domains", map[string]any{"add": []map[string]string{{"pattern": "a.example.test", "kind": "domain"}}}).want(404, "not_found")
	if len(r.c.overrides) != n {
		t.Fatal("a refused domain edit wrote")
	}
	// The body of a patch with a region the registry does not know is a field error.
	r.patch("/catalog/services/netflix", map[string]any{"allowed_regions": []string{"ZZ"}}).want(422, "validation_failed")
	r.patch("/catalog/services/netflix", map[string]any{"allowed_regions": []string{"DE"}}).want(200, "")
}

// TestCatalogServiceWriteRefusalCodes drives each refusal of the service writes with the path and the code written out, which is what
// internal/lint/errorcodes_test.go reads to hold that every documented code is asserted.
func TestCatalogServiceWriteRefusalCodes(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	r.s.d.LogoKnown = func(s string) bool { return s == "netflix" }
	logo := r.serviceBody("fresh", "fresh.example.test")
	logo["logo"] = "no-such-logo"
	r.post("/catalog/services", logo).want(422, "logo_unknown")
	r.post("/catalog/services", r.serviceBody("fresh", "com")).want(422, "domain_refused")
	r.post("/catalog/services", r.serviceBody("fresh", "shop.digikala.com")).want(422, "iranian_name")
	cat := r.serviceBody("fresh", "fresh.example.test")
	cat["category"] = "nothing"
	r.post("/catalog/services", cat).want(422, "validation_failed")
	r.post("/catalog/services/netflix/domains", map[string]any{}).want(422, "validation_failed")
	if len(r.c.overrides) != 0 || len(r.c.audits) != 0 {
		t.Fatal("a refusal wrote")
	}
}

// TestCatalogListRefusalCodes is the same for the list edits.
func TestCatalogListRefusalCodes(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	add := func(p string) map[string]any {
		return map[string]any{"add": []map[string]string{{"pattern": p, "note": "x"}}}
	}
	r.post("/catalog/lists/no-redirect", add("com")).want(422, "pattern_invalid")
	r.post("/catalog/lists/no-redirect", add("shop.example.ir")).want(422, "tld_rule")
	r.post("/catalog/lists/no-redirect", add("netflix.com")).want(422, "covers_service")
	r.post("/catalog/lists/no-redirect", map[string]any{"remove": []map[string]string{{"pattern": "digikala.com", "note": "x"}}}).want(422, "iranian_name")
	r.post("/catalog/lists/protected", map[string]any{"add": []map[string]any{{"pattern": "x.example.test", "scope": "host", "note": "x"}}}).want(422, "validation_failed")
	if len(r.c.overrides) != 0 || len(r.c.audits) != 0 {
		t.Fatal("a refusal wrote")
	}
}

func TestCatalogServiceCheck(t *testing.T) {
	r := newCatRig(t)
	var acc gen.CatalogAccepted
	r.post("/catalog/services:check", nil).want(202, "").into(&acc)
	if r.c.requests[acc.RequestId].Kind != "check_domains" {
		t.Fatal("the request is not a domain check")
	}
	r.post("/catalog/services:check", nil).want(409, "request_running")
}

// ---- lists and overrides ----------------------------------------------------------------------------------------------------------------

func TestCatalogListReadsAndEdits(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	r.c.lists["no-redirect"] = []store.CatalogAdminListRow{{Pattern: "a.example.test", Origin: "base", Scope: "domain"}, {Pattern: "b.example.test", Origin: "admin", Scope: "host", Flags: []string{"import"}}}
	r.c.lists["protected"] = []store.CatalogAdminListRow{{Pattern: "gov.ir", Origin: "base"}}
	var page gen.CatalogListPage
	r.get("/catalog/lists/no-redirect?limit=1").want(200, "").into(&page)
	if len(page.Items) != 1 || page.NextCursor == nil || page.Items[0].Scope == nil {
		t.Fatalf("page: %+v", page)
	}
	r.get("/catalog/lists/no-redirect?origin=admin").want(200, "").into(&page)
	if len(page.Items) != 1 || page.Items[0].Pattern != "b.example.test" {
		t.Fatalf("origin filter: %+v", page)
	}
	r.get("/catalog/lists/protected").want(200, "").into(&page)
	if page.Items[0].Scope != nil {
		t.Fatal("a list with no scope shows none")
	}
	r.get("/catalog/lists/nothing").want(404, "not_found")

	edit := func(list string, body any) *opsResp { return r.post("/catalog/lists/"+list, body) }
	adds := func(p, note string) map[string]any {
		return map[string]any{"add": []map[string]string{{"pattern": p, "note": note}}}
	}
	// The refusals, each one with nothing written.
	edit("no-redirect", adds("com", "x")).want(422, "pattern_invalid")
	edit("no-redirect", adds("Not A Name", "x")).want(422, "pattern_invalid")
	edit("no-redirect", adds("shop.example.ir", "x")).want(422, "tld_rule")
	edit("no-redirect", adds("netflix.com", "x")).want(422, "covers_service")
	edit("protected", map[string]any{"add": []map[string]any{{"pattern": "x.example.test", "scope": "host", "note": "x"}}}).want(422, "validation_failed")
	edit("no-redirect", map[string]any{"remove": []map[string]string{{"pattern": "digikala.com", "note": "x"}}}).want(422, "iranian_name")
	if len(r.c.overrides) != 0 || len(r.c.audits) != 0 {
		t.Fatalf("a refused edit wrote %d overrides and %d audit rows", len(r.c.overrides), len(r.c.audits))
	}
	// The protected list takes .ir names that the never-proxied list refuses; both a suffix rule and the label rule are the list's own.
	edit("protected", adds("gov.example.ir", "x")).want(200, "")
	var ovs gen.CatalogOverrideList
	edit("no-redirect", adds("new.example.test", "added by hand")).want(200, "").into(&ovs)
	if len(ovs.Items) != 2 {
		t.Fatalf("overrides: %+v", ovs)
	}
	ov, _, _ := r.c.CatalogOverrideGet("no_redirect", "new.example.test")
	if ov.Op != "add" || !strings.Contains(string(ov.Value), `"domain"`) || ov.Note == nil || *ov.Note != "added by hand" {
		t.Fatalf("override: %+v", ov)
	}
	// A removal of the row the admin just added deletes that override; a removal of another row is a remove override.
	edit("no-redirect", map[string]any{"remove": []map[string]string{{"pattern": "new.example.test", "note": "undo"}}}).want(200, "")
	edit("no-redirect", map[string]any{"remove": []map[string]string{{"pattern": "a.example.test", "note": "gone"}}}).want(200, "")
	ov, found, _ := r.c.CatalogOverrideGet("no_redirect", "a.example.test")
	if !found || ov.Op != "remove" {
		t.Fatalf("remove override: %+v", ov)
	}
	if _, still, _ := r.c.CatalogOverrideGet("no_redirect", "new.example.test"); still {
		t.Fatal("the undone add is still there")
	}
}

// An add to the never-proxied list asks for a build, as Build now does: until a build holds the name the nodes may proxy it, and the
// worker's own look is hourly. Mutations: no ask after an add; an ask for a removal, for another list or for an add that changes nothing; an
// edit refused because a build is open; nothing queued behind a running build, which may have read the overrides already; one more behind it
// for every edit; a request whose params are not those of Build now.
func TestCatalogNeverProxiedAddAsksForABuild(t *testing.T) {
	r := newCatRig(t)
	add := func(list, pattern string) {
		t.Helper()
		r.post("/catalog/lists/"+list, map[string]any{"add": []map[string]string{{"pattern": pattern, "note": "x"}}}).want(200, "")
	}
	queued := func() (ids []uuid.UUID) {
		for id, q := range r.c.requests {
			if q.State == "queued" {
				if q.Kind != "rebuild" || string(q.Params) != "{}" {
					t.Fatalf("a queued request is %s %s", q.Kind, q.Params)
				}
				ids = append(ids, id)
			}
		}
		return ids
	}
	expect := func(when string, open, all int) {
		t.Helper()
		n := 0
		for _, a := range r.c.auditActions() {
			if a == "catalog.request" {
				n++
			}
		}
		if len(queued()) != open || len(r.c.requests) != all || n != all {
			t.Fatalf("%s: %d queued, %d requests, %d audit rows, want %d, %d and %d", when, len(queued()), len(r.c.requests), n, open, all, all)
		}
	}

	add("protected", "a.example.test")
	add("infra-denylist", "b.example.test")
	expect("adds to the other lists", 0, 0)

	add("no-redirect", "one.example.test")
	expect("the first add", 1, 1)
	first := queued()[0]
	add("no-redirect", "two.example.test")
	expect("an add while a build waits", 1, 1)
	r.post("/catalog/versions:rebuild", nil).want(409, "request_running")

	q := r.c.requests[first]
	q.State = "running"
	r.c.requests[first] = q
	add("no-redirect", "three.example.test")
	expect("an add during a build", 1, 2)
	add("no-redirect", "four.example.test")
	expect("a second add during the build", 1, 2)

	r.finish(first)
	r.finish(queued()[0])
	add("no-redirect", "one.example.test")
	expect("an add that is already pending", 0, 2)
	r.post("/catalog/lists/no-redirect", map[string]any{"remove": []map[string]string{{"pattern": "two.example.test", "note": "x"}}}).want(200, "")
	expect("a removal", 0, 2)
	add("no-redirect", "five.example.test")
	expect("an add after the builds", 1, 3)
}

// Taking back the removal of a never-proxied name puts the name back, so it asks for a build as an add does. Mutations: no ask after that
// delete; an ask after the delete of an add, or of a removal of another list; an ask for a delete that was refused.
func TestCatalogDeletingANeverProxiedRemovalAsksForABuild(t *testing.T) {
	r := newCatRig(t)
	undo := func(target, key, op string, status int, code string) {
		t.Helper()
		id, _, _ := r.c.CatalogOverrideAdd(target, key, op, nil, nil, r.admin)
		r.delete("/catalog/overrides/"+id.String()).want(status, code)
	}
	undo("no_redirect", "added.example.test", "add", 204, "")
	undo("protected", "back.example.test", "remove", 204, "")
	r.c.sizes = store.CatalogSizes{NoRedirect: source.MaxNoRedirect}
	undo("no_redirect", "over.example.test", "remove", 422, "pattern_invalid")
	if len(r.c.requests) != 0 {
		t.Fatalf("%d requests after deletes that put no name back", len(r.c.requests))
	}
	r.c.sizes = store.CatalogSizes{}
	undo("no_redirect", "back.example.test", "remove", 204, "")
	if len(r.c.requests) != 1 {
		t.Fatalf("%d requests after a removal was taken back, want 1", len(r.c.requests))
	}
	for _, q := range r.c.requests {
		if q.Kind != "rebuild" || q.State != "queued" || string(q.Params) != "{}" {
			t.Fatalf("the request is %s %s %s", q.Kind, q.State, q.Params)
		}
	}
}

// The audit append takes the lock that a transaction takes last, and `:rebuild` inserts its request row before it: a route that appends and then
// writes a row deadlocks with it. Mutations: an entry appended as it happens, in the list edit or in the delete; an entry dropped.
func TestCatalogEditsThatAskForABuildAppendTheAuditLogLast(t *testing.T) {
	r := newCatRig(t)
	check := func(when string, entries int) {
		t.Helper()
		got := strings.Join(r.c.writes, ",")
		rows, audits, _ := strings.Cut(got, "audit")
		if rows == "" || strings.Contains(audits, "row") || strings.Count(got, "audit") != entries {
			t.Fatalf("%s: writes %s, want every row before %d audit entries", when, got, entries)
		}
		r.c.writes = nil
	}
	r.post("/catalog/lists/no-redirect", map[string]any{"add": []map[string]string{{"pattern": "one.example.test", "note": "x"}, {"pattern": "two.example.test", "note": "x"}}}).want(200, "")
	check("an add of two names", 3)
	r.c.requests, r.c.open, r.c.queued = map[uuid.UUID]store.CatalogRequest{}, map[string]uuid.UUID{}, nil
	id, _, _ := r.c.CatalogOverrideAdd("no_redirect", "back.example.test", "remove", nil, nil, r.admin)
	r.c.writes = nil
	r.delete("/catalog/overrides/"+id.String()).want(204, "")
	check("the delete of a removal", 2)
}

// An add of a row the effective list holds, or a remove of one it does not, writes no override. Written, it would make the next opposite edit delete
// it and write nothing, so a later remove would leave the row on the list and a later add would never put the name on it, each with a 200 (A1-full-r3-1).
func TestCatalogListEditSkipsRowsThatChangeNothing(t *testing.T) {
	for _, list := range []string{"no-redirect", "protected", "infra-denylist"} {
		r := newCatRig(t)
		r.seedServices()
		body := func(op, pat string) map[string]any {
			row := map[string]string{"pattern": pat, "note": "x"}
			if list == "no-redirect" && op == "add" {
				row["scope"] = "host" // a base row of scope domain may be a host row that another source widened, so an add of it is written (A1C-r3-5)
			}
			return map[string]any{op: []map[string]string{row}}
		}
		edit := func(op, pat string) { r.post("/catalog/lists/"+list, body(op, pat)).want(200, "") }
		held := func(pat string) bool {
			ok, err := r.c.CatalogListHas(list, pat)
			if err != nil {
				t.Fatal(err)
			}
			return ok
		}
		// A table row of the list: the fake's plain slices for the two lists that have them, the page rows for the protected list.
		row := "row.example.test"
		switch list {
		case "no-redirect":
			r.c.lists["no-redirect"] = []store.CatalogAdminListRow{{Pattern: row, Origin: "base", Scope: "host"}}
		case "infra-denylist":
			r.c.denylist = append(r.c.denylist, row)
		default:
			r.c.lists["protected"] = []store.CatalogAdminListRow{{Pattern: row, Origin: "base"}}
		}

		// Order one: add what the list holds, then remove it. The add writes nothing, so the remove must take the row off.
		edit("add", row)
		if len(r.c.overrides) != 0 {
			t.Fatalf("%s: an add of a row the list holds wrote %d overrides", list, len(r.c.overrides))
		}
		edit("remove", row)
		if o, found, _ := r.c.CatalogOverrideGet(strings.ReplaceAll(list, "-", "_"), row); !found || o.Op != "remove" || held(row) {
			t.Fatalf("%s: the remove did not take the row off: %+v %v", list, o, found)
		}
		// The remove is taken back by an add, and nothing is left pending.
		edit("add", row)
		if len(r.c.overrides) != 0 || !held(row) {
			t.Fatalf("%s: the add did not restore the row: %d overrides", list, len(r.c.overrides))
		}

		// Order two: remove what no list holds, then add it. The remove writes nothing, so the add must put the name on the list.
		const gone = "gone.example.test"
		edit("remove", gone)
		if len(r.c.overrides) != 0 {
			t.Fatalf("%s: a remove of a row the list does not hold wrote %d overrides", list, len(r.c.overrides))
		}
		edit("add", gone)
		if o, found, _ := r.c.CatalogOverrideGet(strings.ReplaceAll(list, "-", "_"), gone); !found || o.Op != "add" || !held(gone) {
			t.Fatalf("%s: the add did not put the name on the list: %+v %v", list, o, found)
		}
		// Twice in one request is one write, and an add then a remove of the same new name in one request leaves nothing pending.
		r.post("/catalog/lists/"+list, map[string]any{"add": []map[string]string{{"pattern": gone, "note": "x"}, {"pattern": gone, "note": "x"}}}).want(200, "")
		if len(r.c.overrides) != 1 {
			t.Fatalf("%s: a repeated add wrote %d overrides", list, len(r.c.overrides))
		}
		edit("remove", gone)
		if len(r.c.overrides) != 0 {
			t.Fatalf("%s: the undone add is still pending", list)
		}
	}
}

func TestCatalogOverridesListAndDelete(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	note := "a note"
	id1, _, _ := r.c.CatalogOverrideAdd("protected", "x.example.test", "add", nil, &note, r.admin)
	idBuilt, _, _ := r.c.CatalogOverrideAdd("service", "netflix", "add", []byte(`{}`), nil, r.admin)
	idPending, _, _ := r.c.CatalogOverrideAdd("service", "not-built-yet", "add", []byte(`{}`), nil, r.admin)
	var list gen.CatalogOverrideList
	r.get("/catalog/overrides").want(200, "").into(&list)
	if len(list.Items) != 3 {
		t.Fatalf("overrides: %+v", list)
	}
	r.delete("/catalog/overrides/"+id1.String()).want(204, "")
	r.delete("/catalog/overrides/"+id1.String()).want(404, "not_found")
	// A service the build has already made stays: deprecate it instead. One it has not made yet can be taken back.
	r.delete("/catalog/overrides/"+idBuilt.String()).want(409, "service_permanent")
	r.delete("/catalog/overrides/"+idPending.String()).want(204, "")
	if got := strings.Join(r.c.auditActions(), ","); got != "catalog.override_delete,catalog.override_delete" {
		t.Fatalf("audit: %s", got)
	}
}

// ---- GeoIP ------------------------------------------------------------------------------------------------------------------------------

type fakeGeo struct{ seen []netip.Prefix }

func (g *fakeGeo) Lookup(p netip.Prefix) geoip.Info {
	g.seen = append(g.seen, p)
	return geoip.Info{Country: "DE", City: "Berlin", ASN: 64500}
}
func (g *fakeGeo) NetworkName(asn uint32) string { return fmt.Sprintf("AS%d Example", asn) }
func (g *fakeGeo) Size(k geoip.Kind) int64 {
	if k == geoip.KindCity {
		return 4096
	}
	return 0
}

func TestCatalogGeoip(t *testing.T) {
	r := newCatRig(t)
	next := r.now.Add(6 * time.Hour)
	r.c.classes = []store.UpdateClass{{Class: "geoip", NextTryAt: &next}}
	r.c.geoip = []store.CatalogGeoipFile{{Kind: "city", Version: "2026-12", BuiltAt: r.now.Add(-48 * time.Hour), Active: true}}
	var g gen.CatalogGeoip
	r.get("/catalog/geoip").want(200, "").into(&g)
	if len(g.Files) != 1 || g.NextTryAt == nil || !g.NextTryAt.Equal(next) || g.Files[0].SizeBytes != nil {
		t.Fatalf("geoip: %+v", g)
	}
	// With the reader the file in use shows its size; a file the reader has not open shows none.
	r.s.d.GeoIP = &fakeGeo{}
	r.c.geoip = append(r.c.geoip, store.CatalogGeoipFile{Kind: "asn", Version: "2026-12", BuiltAt: r.now, Active: true})
	r.get("/catalog/geoip").want(200, "").into(&g)
	if len(g.Files) != 2 || g.Files[0].SizeBytes == nil || *g.Files[0].SizeBytes != 4096 || g.Files[1].SizeBytes != nil {
		t.Fatalf("geoip sizes: %+v", g)
	}
	r.s.d.GeoIP = nil

	// Without a service the lookup is unavailable; with one it answers and never stores the address.
	r.get("/catalog/geoip/lookup?addr=203.0.113.7").want(503, "service_unavailable")
	geo := &fakeGeo{}
	r.s.d.GeoIP = geo
	var l gen.CatalogGeoipLookup
	r.get("/catalog/geoip/lookup?addr=203.0.113.7").want(200, "").into(&l)
	if l.Country == nil || *l.Country != "DE" || l.Asn == nil || *l.Asn != 64500 || l.Network == nil || len(geo.seen) != 1 || geo.seen[0].Bits() != 32 {
		t.Fatalf("lookup: %+v seen %v", l, geo.seen)
	}
	r.get("/catalog/geoip/lookup?addr=::ffff:203.0.113.7").want(200, "")
	if geo.seen[1].Addr().Is4In6() {
		t.Fatal("a mapped address is looked up as the IPv4 one")
	}
	r.get("/catalog/geoip/lookup?addr=not-an-address").want(422, "validation_failed")
	r.get("/catalog/geoip/lookup?addr=fe80::1%25eth0").want(422, "validation_failed")
	if len(r.c.audits) != 0 {
		t.Fatal("a lookup wrote an audit row")
	}
}

// ---- the effective state ----------------------------------------------------------------------------------------------------------------

// The build applies an override and does not judge it, so a route that judged only the tables of the last build would accept two edits that are each
// fine against the tables and make a set the next build refuses (S3, the limits), and a refused build stops every release. These tests make the edits
// before any build has run.
func TestCatalogEditsAreJudgedAgainstPendingOverrides(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	r.post("/catalog/services", r.serviceBody("svc-a", "shared.example.test")).want(201, "")
	// A second service may not take what the first has pending, in a create or in a domain edit of a built service.
	r.post("/catalog/services", r.serviceBody("svc-b", "shared.example.test")).want(422, "domain_refused")
	add := func(p string) map[string]any {
		return map[string]any{"add": []map[string]string{{"pattern": p, "kind": "domain"}}}
	}
	r.post("/catalog/services/netflix/domains", add("shared.example.test")).want(422, "domain_refused")
	if len(r.c.overrides) != 2 {
		t.Fatalf("a refusal wrote: %d overrides", len(r.c.overrides))
	}
	// A domain a service has pending removal of is free for another, and taking the removal back is refused while the other holds it.
	r.post("/catalog/services/netflix/domains", map[string]any{"remove": []string{"nflxvideo.net"}}).want(200, "")
	r.post("/catalog/services", r.serviceBody("svc-c", "nflxvideo.net")).want(201, "")
	rm, _, _ := r.c.CatalogOverrideGet("service_domain", "netflix/nflxvideo.net")
	before := len(r.c.overrides)
	r.delete("/catalog/overrides/"+rm.ID.String()).want(422, "domain_refused")
	if len(r.c.overrides) != before {
		t.Fatalf("a refused delete moved: %d overrides, want %d", len(r.c.overrides), before)
	}
}

func TestCatalogLimitsCountPendingOverrides(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	r.c.sizes = store.CatalogSizes{ServiceDomains: source.MaxServiceDomainsTotal - 2}
	r.post("/catalog/services", r.serviceBody("svc-a", "a.example.test")).want(201, "")
	r.post("/catalog/services", r.serviceBody("svc-b", "b.example.test")).want(201, "")
	// The table is two under the limit, and the two services are not in it yet.
	r.post("/catalog/services", r.serviceBody("svc-c", "c.example.test")).want(422, "domain_refused")

	r.c.sizes = store.CatalogSizes{Protected: source.MaxProtected}
	add := func(p string) map[string]any {
		return map[string]any{"add": []map[string]string{{"pattern": p, "note": "x"}}}
	}
	r.post("/catalog/lists/protected", add("a.example.test")).want(422, "pattern_invalid")
}

func TestCatalogRefusalAfterAWriteRollsBack(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	// The first domain is fine and is written; the second is another service's. The whole request leaves nothing.
	body := map[string]any{"add": []map[string]string{{"pattern": "good.example.test", "kind": "domain"}, {"pattern": "digikala.com", "kind": "domain"}}}
	r.post("/catalog/services/netflix/domains", body).want(422, "domain_refused")
	if len(r.c.overrides) != 0 || len(r.c.audits) != 0 {
		t.Fatalf("a refused request left %d overrides and %d audit rows", len(r.c.overrides), len(r.c.audits))
	}
	// A create whose second domain is refused leaves not even the service.
	r.post("/catalog/services", r.serviceBody("fresh", "fresh.example.test", "digikala.com")).want(422, "domain_refused")
	if len(r.c.overrides) != 0 || len(r.c.audits) != 0 {
		t.Fatalf("a refused create left %d overrides and %d audit rows", len(r.c.overrides), len(r.c.audits))
	}
}

func TestCatalogDeletingAPendingServiceTakesItsDomains(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	r.post("/catalog/services", r.serviceBody("fresh", "fresh.example.test", "two.example.test")).want(201, "")
	svc, _, _ := r.c.CatalogOverrideGet("service", "fresh")
	r.delete("/catalog/overrides/"+svc.ID.String()).want(204, "")
	if len(r.c.overrides) != 0 {
		t.Fatalf("the domains of the deleted service stayed: %d overrides", len(r.c.overrides))
	}
	if got := len(r.c.audits); got != 6 {
		t.Fatalf("%d audit rows, want the 3 adds and the 3 deletes", got)
	}
	// The same slug and domain can be made again: nothing stale is in the way.
	r.post("/catalog/services", r.serviceBody("fresh", "fresh.example.test")).want(201, "")
	// The override of one key written twice is a conflict that says what it is, not a running request.
	if _, created, _ := r.c.CatalogOverrideAdd("service", "x", "add", nil, nil, r.admin); !created {
		t.Fatal("the fake refused a new key")
	}
	err := r.c.WithCatalog(context.Background(), false, func(g catalogTx) error {
		if err := r.s.insertOverride(g, r.admin, "service", "x", "add", nil, nil); err == nil || !strings.Contains(err.Error(), "slug_taken") {
			t.Errorf("a service key written twice: %v", err)
		}
		if err := r.s.insertOverride(g, r.admin, "protected", "x.example.test", "add", nil, nil); err != nil {
			return err
		}
		if err := r.s.insertOverride(g, r.admin, "protected", "x.example.test", "add", nil, nil); err == nil || !strings.Contains(err.Error(), "conflict") {
			t.Errorf("a list key written twice: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCatalogDeletingAnIranianSetIsJudged(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	r.patch("/catalog/services/netflix", map[string]any{"iranian": true}).want(200, "")
	r.post("/catalog/services/netflix/domains", map[string]any{"add": []map[string]string{{"pattern": "shop.digikala.com", "kind": "domain"}}}).want(200, "")
	set, _, _ := r.c.CatalogOverrideGet("service", "netflix")
	before := len(r.c.overrides)
	// Undone, the service is not Iranian again and holds an Iranian name.
	r.delete("/catalog/overrides/"+set.ID.String()).want(422, "iranian_name")
	if len(r.c.overrides) != before {
		t.Fatal("a refused delete moved")
	}
}

// Deleting a pending add of a never-proxied name takes the name off the list as far as the next build goes, so it is judged as the list's
// remove path is: an Iranian service's name stays (A1-r3-4).
func TestCatalogDeletingANeverProxiedAddKeepsAnIranianName(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	// The name is on the list through the pending add alone: the table does not hold it.
	r.c.noRedir = nil
	ir, _, _ := r.c.CatalogOverrideAdd("no_redirect", "digikala.com", "add", nil, nil, r.admin)
	plain, _, _ := r.c.CatalogOverrideAdd("no_redirect", "plain.example.test", "add", nil, nil, r.admin)
	before := len(r.c.overrides)
	r.delete("/catalog/overrides/"+ir.String()).want(422, "iranian_name")
	if len(r.c.overrides) != before {
		t.Fatal("a refused delete moved")
	}
	r.delete("/catalog/overrides/"+plain.String()).want(204, "")
}

// An add of a name the table already holds is redundant: deleting it changes nothing the build sees, so an Iranian service's name does not
// refuse it, and neither does a table row of scope domain above the name (A1-r4-1).
func TestCatalogDeletingARedundantNeverProxiedAddIsAllowed(t *testing.T) {
	r := newCatRig(t)
	r.seedServices() // the table holds digikala.com
	same, _, _ := r.c.CatalogOverrideAdd("no_redirect", "digikala.com", "add", nil, nil, r.admin)
	r.delete("/catalog/overrides/"+same.String()).want(204, "")
	r.c.noRedir = []string{"com"}
	above, _, _ := r.c.CatalogOverrideAdd("no_redirect", "digikala.com", "add", nil, nil, r.admin)
	r.delete("/catalog/overrides/"+above.String()).want(204, "")
}

func TestCatalogNeverProxiedScopeDecidesWhatItCovers(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	r.c.services["api-only"] = store.CatalogAdminService{Slug: "api-only", Category: "video", NameEN: "A", NameFA: "ا", State: "available", Origin: "base", Domains: 1, NameFAReviewed: true}
	r.c.domains["api-only"] = []store.CatalogAdminDomain{{Pattern: "api.foo.example.test", Kind: "domain", Origin: "base"}}
	add := func(scope string) map[string]any {
		return map[string]any{"add": []map[string]string{{"pattern": "foo.example.test", "scope": scope, "note": "x"}}}
	}
	// A row of scope domain would reach the service's name; a row of scope host does not.
	r.post("/catalog/lists/no-redirect", add("domain")).want(422, "covers_service")
	r.post("/catalog/lists/no-redirect", add("host")).want(200, "")
}

// A removal taken back restores a row, and a list that is at its limit with an add pending in the removed row's place cannot take it.
func TestCatalogDeletingARemoveIsJudgedAgainstTheLimit(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	r.c.sizes = store.CatalogSizes{Protected: source.MaxProtected}
	rm, _, _ := r.c.CatalogOverrideAdd("protected", "old.example.test", "remove", nil, nil, r.admin)
	_, _, _ = r.c.CatalogOverrideAdd("protected", "new.example.test", "add", nil, nil, r.admin)
	// The table holds the limit, the pending remove frees one place and the pending add takes it: undone, the list is one over.
	before := len(r.c.overrides)
	r.delete("/catalog/overrides/"+rm.String()).want(422, "pattern_invalid")
	if len(r.c.overrides) != before {
		t.Fatalf("a refused delete moved: %d overrides, want %d", len(r.c.overrides), before)
	}
}

// A build that keeps failing makes a new, higher version each time. The current and the previous versions are found by state, so 150 failed ones
// above them leave the page its current version, its previous one and the one-click way back (A1-r2-3, A1-r2-6).
func TestCatalogStatusAndRestoreFindVersionsByStateNotByWindow(t *testing.T) {
	r := newCatRig(t)
	built := r.now.Add(-time.Hour)
	r.c.versions = []store.CatalogVersion{
		{Version: 1, State: "previous", Trigger: "schedule", Report: []byte(`{}`), Inputs: sourceInputs("oisd/big", "aa")},
		{Version: 2, State: "current", Trigger: "schedule", BuiltAt: &built, ReleasedAt: &built, Report: []byte(`{}`), Inputs: sourceInputs("oisd/big", "bb")},
	}
	r.c.sources = []store.CatalogSource{{ID: "oisd/big", Class: "filters", Enabled: true, State: "ok"}}
	r.shaRevision("oisd/big", "previous", "aa")
	for v := int64(3); v < 153; v++ {
		r.c.versions = append(r.c.versions, store.CatalogVersion{Version: v, State: "failed", Trigger: "schedule", CreatedAt: built})
	}
	var st gen.CatalogStatus
	r.get("/catalog/status").want(200, "").into(&st)
	if st.Current == nil || st.Current.Version != 2 || st.Previous == nil || st.Previous.Version != 1 || st.Failed == nil || st.Failed.Version != 152 {
		t.Fatalf("status: current %+v previous %+v failed %+v", st.Current, st.Previous, st.Failed)
	}
	r.post("/catalog/versions:restore", map[string]any{}).want(202, "")
	// The pair restore names no source and no revision, so its params hold neither member and not the nil uuid.
	for _, q := range r.c.requests {
		if q.Kind == "restore" && string(q.Params) != "{}" {
			t.Fatalf("restore params %s, want {}", q.Params)
		}
	}
}

// An admin takes a never-proxied row off the list, gives a service a name under it (which the edit route allows while the row is hidden), and then
// takes the removal back. Undone, the row would cover the domain, which the edit route refuses to add, so the delete is refused too (A1-r2-7).
func TestCatalogDeletingANeverProxiedRemoveIsJudgedAgainstCoveredServices(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	r.c.noRedir = []string{"foo.example.test"}
	r.post("/catalog/lists/no-redirect", map[string]any{"remove": []map[string]string{{"pattern": "foo.example.test", "note": "x"}}}).want(200, "")
	rm, found, _ := r.c.CatalogOverrideGet("no_redirect", "foo.example.test")
	if !found {
		t.Fatal("the removal was not written")
	}
	r.c.domains["netflix"] = append(r.c.domains["netflix"], store.CatalogAdminDomain{Pattern: "cdn.foo.example.test", Kind: "domain", Origin: "admin"})
	before := len(r.c.overrides)
	r.delete("/catalog/overrides/"+rm.ID.String()).want(422, "covers_service")
	if len(r.c.overrides) != before {
		t.Fatalf("a refused delete moved: %d overrides, want %d", len(r.c.overrides), before)
	}
	// With no such name the same delete goes through.
	r.c.domains["netflix"] = r.c.domains["netflix"][:len(r.c.domains["netflix"])-1]
	r.delete("/catalog/overrides/"+rm.ID.String()).want(204, "")
}

// A table row of the never-proxied list that an admin gives another scope is written as an add override on top of a row the table still holds. The
// opposite edit then deletes that override and, because the table still holds the row, writes its own override as well: a remove must take the row
// off the list, and an add after a remove must leave the scope the admin asked for. Neither may answer 200 and change nothing (A1C-r1-1, A1C-r1-4).
func TestCatalogListEditKeepsTableRowAcrossScopeChange(t *testing.T) {
	const name = "scoped.example.test"
	setup := func() *catRig {
		r := newCatRig(t)
		r.seedServices()
		r.c.lists["no-redirect"] = []store.CatalogAdminListRow{{Pattern: name, Scope: "host", Origin: "base"}}
		return r
	}
	body := func(op, scope string) map[string]any {
		row := map[string]string{"pattern": name, "note": "x"}
		if scope != "" {
			row["scope"] = scope
		}
		return map[string]any{op: []map[string]string{row}}
	}
	held := func(r *catRig) bool {
		ok, err := r.c.CatalogListHas("no-redirect", name)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}

	// Widen the scope, then remove: the row is off the list and a remove override is pending.
	r := setup()
	r.post("/catalog/lists/no-redirect", body("add", "domain")).want(200, "")
	if o, found, _ := r.c.CatalogOverrideGet("no_redirect", name); !found || o.Op != "add" {
		t.Fatalf("the scope change is not pending: %+v %v", o, found)
	}
	r.post("/catalog/lists/no-redirect", body("remove", "")).want(200, "")
	if o, found, _ := r.c.CatalogOverrideGet("no_redirect", name); !found || o.Op != "remove" || held(r) {
		t.Fatalf("the remove left the row on the list: %+v %v", o, found)
	}
	if len(r.c.overrides) != 1 {
		t.Fatalf("overrides: %d", len(r.c.overrides))
	}

	// The mirror: remove the table row, then add it with another scope. The remove goes and the requested scope is written.
	r = setup()
	r.post("/catalog/lists/no-redirect", body("remove", "")).want(200, "")
	r.post("/catalog/lists/no-redirect", body("add", "domain")).want(200, "")
	if o, found, _ := r.c.CatalogOverrideGet("no_redirect", name); !found || o.Op != "add" || !strings.Contains(string(o.Value), `"domain"`) {
		t.Fatalf("the add lost its scope: %+v %v", o, found)
	}
	// The same scope as the table row has: the remove is only taken back, nothing is left pending.
	r = setup()
	r.post("/catalog/lists/no-redirect", body("remove", "")).want(200, "")
	r.post("/catalog/lists/no-redirect", body("add", "host")).want(200, "")
	if len(r.c.overrides) != 0 || !held(r) {
		t.Fatalf("the add did not restore the row: %d overrides", len(r.c.overrides))
	}
	// One add of one scope, then another scope: the override is replaced, not kept.
	r = setup()
	r.post("/catalog/lists/no-redirect", body("add", "domain")).want(200, "")
	r.post("/catalog/lists/no-redirect", body("add", "host")).want(200, "")
	if len(r.c.overrides) != 0 {
		t.Fatalf("a scope back to the table's left %d overrides", len(r.c.overrides))
	}
}

// A list at its limit takes an edit that adds nothing new: the rows it holds, or one name twice, are no growth (A1C-r1-3).
func TestCatalogListEditLimitCountsOnlyNewRows(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	r.c.lists["protected"] = []store.CatalogAdminListRow{{Pattern: "row.example.test", Origin: "base"}}
	r.c.sizes.Protected = source.MaxProtected
	add := func(pats ...string) *opsResp {
		var rows []map[string]string
		for _, p := range pats {
			rows = append(rows, map[string]string{"pattern": p, "note": "x"})
		}
		return r.post("/catalog/lists/protected", map[string]any{"add": rows})
	}
	add("row.example.test", "row.example.test").want(200, "")
	add("new.example.test").want(422, "pattern_invalid")
	r.c.sizes.Protected = source.MaxProtected - 1
	add("new.example.test", "new.example.test").want(200, "")
}

// The table is the output of the last build. A row of origin `admin` there exists only because an add override made it, so a remove and a re-add after
// a build must write the add override again: reading the built row as held wrote nothing, and the next build dropped the name from the list with a 200
// on both calls (A1C-r2-3). The same after a delete of the add override by its id.
func TestCatalogListEditAfterABuildKeepsAnAdminRow(t *testing.T) {
	const name = "built.example.test"
	for _, list := range []string{"no-redirect", "protected", "infra-denylist"} {
		target := strings.ReplaceAll(list, "-", "_")
		body := func(op string) map[string]any {
			return map[string]any{op: []map[string]string{{"pattern": name, "note": "x"}}}
		}
		// builds is what a worker run does: it puts the row of the pending add in the table, with origin admin.
		builds := func(r *catRig) {
			r.c.lists[list] = []store.CatalogAdminListRow{{Pattern: name, Origin: "admin", Scope: "domain"}}
		}
		pending := func(r *catRig, op string) {
			t.Helper()
			if o, found, _ := r.c.CatalogOverrideGet(target, name); !found || o.Op != op {
				t.Fatalf("%s: want a pending %s, have %+v %v", list, op, o, found)
			}
		}

		r := newCatRig(t)
		r.seedServices()
		r.post("/catalog/lists/"+list, body("add")).want(200, "")
		builds(r)
		r.post("/catalog/lists/"+list, body("remove")).want(200, "")
		// The origin is the first of base, admin and import, so the import (or a service) may give the row too: the remove is written, and it
		// changes no build when nothing else gives the row (A1C-r3-1).
		pending(r, "remove")
		if len(r.c.overrides) != 1 {
			t.Fatalf("%s: a remove of a built admin row left %d overrides", list, len(r.c.overrides))
		}
		r.post("/catalog/lists/"+list, body("add")).want(200, "")
		pending(r, "add") // the undo has to be written, or the next build drops the row

		// The override taken back by its id, then the name added again.
		r = newCatRig(t)
		r.seedServices()
		r.post("/catalog/lists/"+list, body("add")).want(200, "")
		builds(r)
		o, _, _ := r.c.CatalogOverrideGet(target, name)
		r.delete("/catalog/overrides/"+o.ID.String()).want(204, "")
		r.post("/catalog/lists/"+list, body("add")).want(200, "")
		pending(r, "add")
	}
}

// A row of scope domain that the base gives cannot be narrowed to scope host: the build merges the rows into scope domain, so the 200 would leave
// every name under it never-proxied (A1C-r2-1). The table's origin is only the first source, so a row of origin admin is refused too: the import or an
// Iranian service may give it as domain beside the admin's add (A1C-r3-2, r3-4), and a base host row that an admin add widened is refused with it
// (A1C-r3-3). The way out is to delete or remove the row and add it again after the next build.
func TestCatalogListEditRefusesToNarrowABaseDomainRow(t *testing.T) {
	const name = "wide.example.test"
	host := map[string]any{"add": []map[string]string{{"pattern": name, "scope": "host", "note": "x"}}}
	for _, origin := range []string{"base", "import", "admin"} {
		r := newCatRig(t)
		r.seedServices()
		r.c.lists["no-redirect"] = []store.CatalogAdminListRow{{Pattern: name, Scope: "domain", Origin: origin}}
		r.post("/catalog/lists/no-redirect", host).want(422, "pattern_invalid")
		// Taking the row off first does not make room: the override table holds one override per key, and the add drops the remove.
		r.post("/catalog/lists/no-redirect", map[string]any{"remove": []map[string]string{{"pattern": name, "note": "x"}}}).want(200, "")
		r.post("/catalog/lists/no-redirect", host).want(422, "pattern_invalid")
		if len(r.c.overrides) != 1 {
			t.Fatalf("%s: a refused narrowing changed the overrides: %d", origin, len(r.c.overrides))
		}
	}
	// A row the table holds as host takes the narrower add: nothing widens it.
	r := newCatRig(t)
	r.seedServices()
	r.c.lists["no-redirect"] = []store.CatalogAdminListRow{{Pattern: name, Scope: "host", Origin: "admin"}}
	r.c.overrides = append(r.c.overrides, store.CatalogOverride{ID: uuid.New(), Target: "no_redirect", Key: name, Op: "add", Value: []byte(`{"scope":"domain"}`)})
	r.post("/catalog/lists/no-redirect", host).want(200, "")
	if o, _, _ := r.c.CatalogOverrideGet("no_redirect", name); !strings.Contains(string(o.Value), `"host"`) {
		t.Fatalf("the narrower add was not written: %s", o.Value)
	}
}

// The table's scope is the widest of the sources and its origin the first, so a row of origin base and scope domain may be a base host row that the
// import widened. An add of domain over it is written, or the import dropping the name would leave the base's host row and make names under it
// proxyable against the admin's edit (A1C-r3-5). A row that is host in the table is host in every source, so its add of host writes nothing.
func TestCatalogListEditWritesAnAddOfDomainOverABaseRow(t *testing.T) {
	const name = "widened.example.test"
	r := newCatRig(t)
	r.seedServices()
	r.c.lists["no-redirect"] = []store.CatalogAdminListRow{{Pattern: name, Scope: "domain", Origin: "base"}}
	r.post("/catalog/lists/no-redirect", map[string]any{"add": []map[string]string{{"pattern": name, "scope": "domain", "note": "x"}}}).want(200, "")
	if o, found, _ := r.c.CatalogOverrideGet("no_redirect", name); !found || o.Op != "add" || !strings.Contains(string(o.Value), `"domain"`) {
		t.Fatalf("the add of domain was not written: %+v %v", o, found)
	}
}

// A change of the scope of a row the list holds adds no row, so a list at its limit takes it (A1C-r2-2).
func TestCatalogListEditScopeChangeAtTheLimitIsNoGrowth(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	r.c.lists["no-redirect"] = []store.CatalogAdminListRow{{Pattern: "row.example.test", Scope: "host", Origin: "base"}}
	r.c.sizes.NoRedirect = source.MaxNoRedirect
	r.post("/catalog/lists/no-redirect", map[string]any{"add": []map[string]string{{"pattern": "row.example.test", "scope": "domain", "note": "x"}}}).want(200, "")
	r.post("/catalog/lists/no-redirect", map[string]any{"add": []map[string]string{{"pattern": "new.example.test", "note": "x"}}}).want(422, "pattern_invalid")
}

// A remove override of a row the table no longer holds hides what the base or the import gives, so the table cannot show its scope. A host add would
// drop that remove (one override per key) and the next build would merge the returned domain row with it, with a 200: the way out the message used to
// give (remove, wait for the build, add again) ended there (A1C2-r1-1, r1-3). It is refused, with nothing written.
func TestCatalogListEditRefusesAHostAddOverARemovedDomainRow(t *testing.T) {
	const name = "gone.example.test"
	host := map[string]any{"add": []map[string]string{{"pattern": name, "scope": "host", "note": "x"}}}
	r := newCatRig(t)
	r.seedServices()
	r.c.lists["no-redirect"] = []store.CatalogAdminListRow{{Pattern: name, Scope: "domain", Origin: "base"}}
	r.post("/catalog/lists/no-redirect", map[string]any{"remove": []map[string]string{{"pattern": name, "note": "x"}}}).want(200, "")
	r.c.lists["no-redirect"] = nil // the build ran: the remove hid the base's row
	r.post("/catalog/lists/no-redirect", host).want(422, "pattern_invalid")
	if o, found, _ := r.c.CatalogOverrideGet("no_redirect", name); !found || o.Op != "remove" || len(r.c.overrides) != 1 {
		t.Fatalf("a refused narrowing changed the overrides: %+v %v %d", o, found, len(r.c.overrides))
	}
	// A domain add is no narrowing and is taken; a name nothing holds or hides takes the host add.
	r.post("/catalog/lists/no-redirect", map[string]any{"add": []map[string]string{{"pattern": name, "scope": "domain", "note": "x"}}}).want(200, "")
	r = newCatRig(t)
	r.seedServices()
	r.post("/catalog/lists/no-redirect", host).want(200, "")
}

// A host add over a removal that a build has applied is refused whatever scope the removal recorded: the removal hides the key from every source,
// so a release or an import run may have made the name domain since, and the add would drop the removal and let the next build widen the row
// (A1C2-r1-1, r3-2). The removal records no scope: nothing could trust it later (A1C3-r1-1).
func TestCatalogListEditHostAddOverARemovedRow(t *testing.T) {
	const name = "h.example.test"
	host := map[string]any{"add": []map[string]string{{"pattern": name, "scope": "host", "note": "x"}}}
	for _, origin := range []string{"base", "admin"} {
		r := newCatRig(t)
		r.seedServices()
		r.c.lists["no-redirect"] = []store.CatalogAdminListRow{{Pattern: name, Scope: "host", Origin: origin}}
		r.post("/catalog/lists/no-redirect", map[string]any{"remove": []map[string]string{{"pattern": name, "note": "x"}}}).want(200, "")
		if o, found, _ := r.c.CatalogOverrideGet("no_redirect", name); !found || o.Op != "remove" || len(o.Value) != 0 {
			t.Fatalf("%s: the removal is not a plain removal: %+v %v", origin, o, found)
		}
		r.c.lists["no-redirect"] = nil // the build ran
		// The import now gives the name as domain: nothing the route reads can see it, and the recorded host must not let the add through.
		r.post("/catalog/lists/no-redirect", host).want(422, "pattern_invalid")
		if o, found, _ := r.c.CatalogOverrideGet("no_redirect", name); !found || o.Op != "remove" || len(r.c.overrides) != 1 {
			t.Fatalf("%s: a refused host add changed the overrides: %+v %v %d", origin, o, found, len(r.c.overrides))
		}
	}
	// A removal of a domain row records domain, and one written before the scope was recorded has no value and reads as domain: both refuse too.
	for _, val := range [][]byte{nil, []byte(`{"scope":"domain"}`), []byte(`{"scope":"host"}`)} {
		r := newCatRig(t)
		r.seedServices()
		r.c.overrides = append(r.c.overrides, store.CatalogOverride{ID: uuid.New(), Target: "no_redirect", Key: name, Op: "remove", Value: val})
		r.post("/catalog/lists/no-redirect", host).want(422, "pattern_invalid")
	}
	// A removal the build has not applied leaves the table row, which says host: the add changes nothing and is taken.
	r := newCatRig(t)
	r.seedServices()
	r.c.lists["no-redirect"] = []store.CatalogAdminListRow{{Pattern: name, Scope: "host", Origin: "admin"}}
	r.post("/catalog/lists/no-redirect", map[string]any{"remove": []map[string]string{{"pattern": name, "note": "x"}}}).want(200, "")
	r.post("/catalog/lists/no-redirect", host).want(200, "")
	r = newCatRig(t)
	r.seedServices()
	r.c.lists["no-redirect"] = []store.CatalogAdminListRow{{Pattern: name, Scope: "domain", Origin: "admin"}}
	r.post("/catalog/lists/no-redirect", map[string]any{"remove": []map[string]string{{"pattern": name, "note": "x"}}}).want(200, "")
}

// A build that applied a removal leaves the table without the row, so the delete of the removal reads nothing to judge. The scope of the
// returning row is judged as scope domain, as the host add does over a built removal, because a release or an import run may give it as domain
// since the removal was written (A1C2-r2-2, A1C3-r1-1, r1-3).
func TestCatalogDeletingABuiltNeverProxiedRemoveIsJudged(t *testing.T) {
	setup := func(scope string) (*catRig, store.CatalogOverride) {
		r := newCatRig(t)
		r.seedServices()
		r.c.lists["no-redirect"] = []store.CatalogAdminListRow{{Pattern: "foo.example.test", Scope: scope, Origin: "base"}}
		r.post("/catalog/lists/no-redirect", map[string]any{"remove": []map[string]string{{"pattern": "foo.example.test", "note": "x"}}}).want(200, "")
		r.c.lists["no-redirect"] = nil // the build ran: the removal dropped the row
		rm, found, _ := r.c.CatalogOverrideGet("no_redirect", "foo.example.test")
		if !found {
			t.Fatal("the removal was not written")
		}
		return r, rm
	}
	// A row of scope domain covers a name under it.
	r, rm := setup("domain")
	r.c.domains["netflix"] = append(r.c.domains["netflix"], store.CatalogAdminDomain{Pattern: "cdn.foo.example.test", Kind: "domain", Origin: "admin"})
	before := len(r.c.overrides)
	r.delete("/catalog/overrides/"+rm.ID.String()).want(422, "covers_service")
	if len(r.c.overrides) != before {
		t.Fatalf("a refused delete moved: %d overrides, want %d", len(r.c.overrides), before)
	}
	// A removal that hid a host row is judged as domain too: a later release may give the name as domain, and the returning row would then drop the
	// service domain at the next build (A1C3-r1-1, r1-3).
	r, rm = setup("host")
	r.c.domains["netflix"] = append(r.c.domains["netflix"], store.CatalogAdminDomain{Pattern: "cdn.foo.example.test", Kind: "domain", Origin: "admin"})
	r.delete("/catalog/overrides/"+rm.ID.String()).want(422, "covers_service")
	// A removal that no build has applied leaves the table row, whose scope host covers the one name only.
	r = newCatRig(t)
	r.seedServices()
	r.c.lists["no-redirect"] = []store.CatalogAdminListRow{{Pattern: "foo.example.test", Scope: "host", Origin: "base"}}
	r.post("/catalog/lists/no-redirect", map[string]any{"remove": []map[string]string{{"pattern": "foo.example.test", "note": "x"}}}).want(200, "")
	rm, _, _ = r.c.CatalogOverrideGet("no_redirect", "foo.example.test")
	r.c.domains["netflix"] = append(r.c.domains["netflix"], store.CatalogAdminDomain{Pattern: "cdn.foo.example.test", Kind: "domain", Origin: "admin"})
	r.delete("/catalog/overrides/"+rm.ID.String()).want(204, "")
	r, rm = setup("host")
	r.c.domains["netflix"] = append(r.c.domains["netflix"], store.CatalogAdminDomain{Pattern: "foo.example.test", Kind: "domain", Origin: "admin"})
	r.delete("/catalog/overrides/"+rm.ID.String()).want(422, "covers_service")
	// A stale removal (it hid only the admin's own add) is refused as well, because the table cannot tell it from one that hid a base row. That is the
	// cost of failing closed (A1C2-r3-1); once the covering service domain is gone the delete goes through.
	r, rm = setup("domain")
	r.c.domains["netflix"] = append(r.c.domains["netflix"], store.CatalogAdminDomain{Pattern: "cdn.foo.example.test", Kind: "domain", Origin: "admin"})
	r.delete("/catalog/overrides/"+rm.ID.String()).want(422, "covers_service")
	r.c.domains["netflix"] = r.c.domains["netflix"][:len(r.c.domains["netflix"])-1]
	r.delete("/catalog/overrides/"+rm.ID.String()).want(204, "")
}

// The sizes count the table less the pending removes, so a row that a build has already dropped is not in them: taking its removal back must add it
// (A1C2-r2-2). A removal that no build has applied is still in the table and is counted once.
func TestCatalogDeletingABuiltRemoveCountsTheReturningRow(t *testing.T) {
	for _, list := range []string{"protected", "no-redirect", "infra-denylist"} {
		target := map[string]string{"protected": "protected", "no-redirect": "no_redirect", "infra-denylist": "infra_denylist"}[list]
		r := newCatRig(t)
		r.seedServices()
		r.c.lists[list] = []store.CatalogAdminListRow{{Pattern: "old.example.test", Origin: "base"}}
		r.post("/catalog/lists/"+list, map[string]any{"remove": []map[string]string{{"pattern": "old.example.test", "note": "x"}}}).want(200, "")
		rm, _, _ := r.c.CatalogOverrideGet(target, "old.example.test")
		r.c.lists[list] = nil // the build ran
		// The tables hold the limit: the dropped row is one more.
		r.c.sizes = store.CatalogSizes{Protected: source.MaxProtected, NoRedirect: source.MaxNoRedirect, Denylist: int64(source.MaxDenylist)}
		r.delete("/catalog/overrides/"+rm.ID.String()).want(422, "pattern_invalid")
		// With a place free it goes through.
		r.c.sizes = store.CatalogSizes{}
		r.delete("/catalog/overrides/"+rm.ID.String()).want(204, "")
	}
}

// The remove of a request frees the place of a held row, so a swap on a list at its limit is no growth, and an add alone is still refused (A1C2-r1-2).
func TestCatalogListEditSwapAtTheLimit(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	r.c.lists["protected"] = []store.CatalogAdminListRow{{Pattern: "old.example.test", Origin: "base"}}
	r.c.sizes.Protected = source.MaxProtected
	row := func(p string) []map[string]string { return []map[string]string{{"pattern": p, "note": "x"}} }
	r.post("/catalog/lists/protected", map[string]any{"add": row("new.example.test")}).want(422, "pattern_invalid")
	r.post("/catalog/lists/protected", map[string]any{"remove": row("absent.example.test"), "add": row("new.example.test")}).want(422, "pattern_invalid")
	r.post("/catalog/lists/protected", map[string]any{"remove": row("old.example.test"), "add": row("new.example.test")}).want(200, "")
}

// ---- the admin's writes against the build's reads ---------------------------------------------------------------------------------------

// TestCatalogOverridesAreReadByTheBuild joins the two sides that used to pass alone (INT19-r1-1, r1-2, r1-4): every override row below is written by
// a route, and the stored rows are read by the importer's own reader. A row the build cannot read is an issue, so the test fails on the first
// key or value the two disagree on. It needs no database: the fake store keeps the rows the routes insert.
func TestCatalogOverridesAreReadByTheBuild(t *testing.T) {
	r := newCatRig(t)
	r.seedServices()
	r.s.d.LogoKnown = func(string) bool { return true }
	r.c.denylist = nil
	r.post("/catalog/services", r.serviceBody("fresh", "fresh.example.test", "cdn.fresh.example.test")).want(201, "")
	r.post("/catalog/services", r.serviceBody("second", "second.example.test")).want(201, "")
	r.post("/catalog/services/netflix/domains", map[string]any{"add": []map[string]string{{"pattern": "nflx.example.test", "kind": "full"}}, "remove": []string{"nflxvideo.net"}}).want(200, "")
	r.post("/catalog/lists/no-redirect", map[string]any{"add": []map[string]string{{"pattern": "nr.example.test", "note": "x"}}}).want(200, "")
	r.post("/catalog/lists/protected", map[string]any{"add": []map[string]any{{"pattern": "prot.example.test", "note": "x"}}}).want(200, "")
	r.post("/catalog/lists/infra-denylist", map[string]any{"add": []map[string]any{{"pattern": "deny.example.test", "note": "x"}}}).want(200, "")

	rows, _ := r.c.CatalogOverrides()
	o, issues := importer.ReadOverrides(rows, nil)
	if len(issues) != 0 {
		t.Fatalf("the build cannot read rows the routes wrote: %v", issues)
	}
	ids := map[string]uint32{}
	for _, s := range o.Services {
		ids[s.Slug] = s.WireID
		if s.Origin != "admin" {
			t.Errorf("%s has origin %s", s.Slug, s.Origin)
		}
	}
	if ids["fresh"] != check.FirstAdminID || ids["second"] != check.FirstAdminID+1 || len(ids) != 2 {
		t.Errorf("admin ids = %v, want fresh and second at %d and the next", ids, check.FirstAdminID)
	}
	for _, s := range o.Services {
		if s.Slug == "fresh" && len(s.Domains) != 2 {
			t.Errorf("the created service has %d domains, want its two", len(s.Domains))
		}
	}
	if got := o.DomainAdd["netflix"]; len(got) != 1 || got[0].Pattern != "nflx.example.test" || got[0].Kind != check.KindFull {
		t.Errorf("domain add: %+v", o.DomainAdd)
	}
	if got := o.DomainRemove["netflix"]; len(got) != 1 || got[0] != "nflxvideo.net" {
		t.Errorf("domain remove: %+v", o.DomainRemove)
	}
	if len(o.NoRedirectAdd) != 1 || o.NoRedirectAdd[0].Pattern != "nr.example.test" || len(o.ProtectedAdd) != 1 || len(o.DenylistAdd) != 1 {
		t.Errorf("lists: no-redirect %+v, protected %v, denylist %v", o.NoRedirectAdd, o.ProtectedAdd, o.DenylistAdd)
	}

	// A built service keeps its id, and a later one takes the next, whatever the order of the rows.
	o2, _ := importer.ReadOverrides(rows, map[string]uint32{"fresh": check.FirstAdminID + 7})
	for _, s := range o2.Services {
		if s.Slug == "fresh" && s.WireID != check.FirstAdminID+7 || s.Slug == "second" && s.WireID != check.FirstAdminID+8 {
			t.Errorf("after a build: %s has id %d", s.Slug, s.WireID)
		}
	}
	// A patch rewrites the add row and must not lose anything the build needs.
	r.patch("/catalog/services/fresh", map[string]any{"name_en": "Renamed"}).want(200, "")
	rows, _ = r.c.CatalogOverrides()
	if o3, issues := importer.ReadOverrides(rows, nil); len(issues) != 0 || len(o3.Services) != 2 {
		t.Errorf("after a patch: %d services, issues %v", len(o3.Services), issues)
	}
}

// TestCatalogCountsOfTheWorkerAreReadByTheAdmin writes counts through the worker's own type and reads them through the admin's decoder: the number a
// person sees before a restore is the one the worker stored (INT19-r1-3).
func TestCatalogCountsOfTheWorkerAreReadByTheAdmin(t *testing.T) {
	leaves, added, removed, lacks := int64(37), int64(5), int64(40000), int64(11)
	raw, err := json.Marshal(importer.Counts{Entries: 900, Leaves: &leaves, Added: &added, Removed: &removed, Lacks: &lacks})
	if err != nil {
		t.Fatal(err)
	}
	c := decodeCounts(raw)
	if c.Entries != 900 || c.NeverProxiedLeaving == nil || *c.NeverProxiedLeaving != leaves || c.Added == nil || *c.Added != added {
		t.Fatalf("decoded %+v from %s", c, raw)
	}
	// Distinct values for every number, so a key that is read into the wrong field is seen. Mutation: a changed json tag on importer.Counts.Removed or
	// .Lacks (for example `removed_names`): the route would answer removed_count null for every churn hold and never_proxied_lacking null for every
	// uncompared one, and only this join sees it (the route tests write the keys by hand, the worker tests read them with the same struct).
	if c.Removed == nil || *c.Removed != removed {
		t.Errorf("removed decoded as %v from %s, want %d", c.Removed, raw, removed)
	}
	if c.NeverProxiedLacking == nil || *c.NeverProxiedLacking != lacks {
		t.Errorf("lacks decoded as %v from %s, want %d", c.NeverProxiedLacking, raw, lacks)
	}
	var keys map[string]any
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"removed", "lacks", "added", "leaves"} {
		if _, ok := keys[k]; !ok {
			t.Errorf("the worker writes no `%s` key: %s", k, raw)
		}
	}
}

// TestCatalogRevisionUnknownCountsAreNull is p6-catalog 6.8 item 6: a count that was never made answers null and not 0, so the page can say "not known". Each
// case fails on the mutation named beside it.
func TestCatalogRevisionUnknownCountsAreNull(t *testing.T) {
	r := newCatRig(t)
	r.seedSources()
	r.c.sources = append(r.c.sources, store.CatalogSource{ID: "bootmortis", Class: "filters", Enabled: true, State: "held"})
	detail := func(rev store.CatalogRevision) map[string]any {
		var m map[string]any
		r.get("/catalog/revisions/"+rev.ID.String()).want(200, "").into(&m)
		return m
	}
	// want checks that the key is in the answer (never omitted) and holds the number, or null when n is -1.
	want := func(m map[string]any, key string, n int64) {
		t.Helper()
		v, ok := m[key]
		if !ok {
			t.Fatalf("%s is missing from the answer: %v", key, m)
		}
		switch {
		case n < 0 && v != nil:
			t.Fatalf("%s = %v, want null", key, v)
		case n >= 0 && (v == nil || int64(v.(float64)) != n):
			t.Fatalf("%s = %v, want %d", key, v, n)
		}
	}

	// An `uncompared` hold: no sample, so added and removed are unknown. Fails on a fallback of the count to len(sample), which would show "0 added".
	unc := r.revision("bootmortis", "held", `{"entries": 900, "lacks": 7}`, "", "uncompared")
	m := detail(unc)
	want(m, "added_count", -1)
	want(m, "removed_count", -1)
	want(m, "never_proxied_lacking", 7) // fails if the route drops counts.lacks

	// The same hold with the other source's files gone: lacks was not written, and the answer says unknown, not 0.
	unk := r.revision("bootmortis", "held", `{"entries": 900}`, "", "uncompared")
	m = detail(unk)
	want(m, "never_proxied_lacking", -1)
	want(m, "added_count", -1)

	// A compared hold with no name changed has the counts the worker wrote: that is a real 0, and fails on a rule that reads written zeros as unknown.
	cmp := r.revision("hagezi/light", "held", `{"entries": 900, "added": 0, "removed": 0}`, `{}`, "licence")
	m = detail(cmp)
	want(m, "added_count", 0)
	want(m, "removed_count", 0)
	want(m, "never_proxied_lacking", -1)

	// The sample `{}` with no counts is also what a failed name pass leaves, so it is not a 0 (R1-A1): fails on a fallback that reads `{}` as none.
	legacy := r.revision("hagezi/light", "held", `{"entries": 900}`, `{}`, "licence")
	m = detail(legacy)
	want(m, "added_count", -1)
	want(m, "removed_count", -1)

	// A churn hold of 40000 removed names: the worker's count is the answer, and the cut sample (100 names) must not become "removed 100". Fails on a
	// fallback that prefers the sample's length to the written count.
	names := make([]string, sampleListMax)
	for i := range names {
		names[i] = fmt.Sprintf("n%d.example.test", i)
	}
	nb, _ := json.Marshal(map[string]any{"added": names[:3], "removed": names})
	churn := r.revision("hagezi/light", "held", `{"entries": 900, "added": 3, "removed": 40000}`, string(nb), "churn")
	m = detail(churn)
	want(m, "added_count", 3)
	want(m, "removed_count", 40000)

	// The same sample with no written counts (a row from before): a list cut at the sample size is not a count, a shorter one is. Fails on a fallback that
	// answers the length of a list at the cut.
	old := r.revision("hagezi/light", "held", `{"entries": 900}`, string(nb), "churn")
	m = detail(old)
	want(m, "added_count", 3)
	want(m, "removed_count", -1)

	// A sample that kept its counts and dropped its rows says nothing about how many names changed: fails on counting its empty lists.
	trunc := r.revision("hagezi/light", "held", `{"entries": 900}`, `{"truncated": true}`, "churn")
	m = detail(trunc)
	want(m, "added_count", -1)
	want(m, "removed_count", -1)

	// An accepted row with no counts and no sample (a first revision) is unknown too.
	first := r.revision("hagezi/light", "accepted", `{"entries": 900}`, "")
	m = detail(first)
	want(m, "added_count", -1)
	want(m, "removed_count", -1)

	// A written added count wins over the sample, and a removed one that was not written falls to the sample's length.
	both := r.revision("hagezi/light", "held", `{"entries": 900, "added": 5}`, `{"added": ["a.example.test"], "removed": ["b.example.test", "c.example.test"]}`, "churn")
	m = detail(both)
	want(m, "added_count", 5)
	want(m, "removed_count", 2)
}

// TestCatalogRevisionBaseHoldAnswersBothCounts is p6-catalog 6.8 item 6 for a held base (R2-3). The sample of a base names no `added` or `removed` list
// (it has added_services, removed_services, files and the never-proxied counts), so the route can only read the counts the worker wrote: a base hold writes
// both, and `removed_count` is the number of never-proxied rows the new base lacks, not null.
//
// Mutation: a base hold that writes counts.added only: removed_count answers null beside a sample that says removed_no_redirect 4. Mutation: the route
// reads the sample's lists for a base: both counts answer null.
func TestCatalogRevisionBaseHoldAnswersBothCounts(t *testing.T) {
	r := newCatRig(t)
	r.seedSources()
	smp := `{"failed_lines": ["limits"], "added_services": ["svc-a"], "removed_services": ["svc-b"], "added_no_redirect": 6, "removed_no_redirect": 4}`
	held := r.revision("base", "held", `{"entries": 90, "lines": 400, "added": 6, "removed": 4}`, smp, "base")
	var m map[string]any
	r.get("/catalog/revisions/"+held.ID.String()).want(200, "").into(&m)
	if v, ok := m["added_count"].(float64); !ok || v != 6 {
		t.Errorf("added_count = %v, want 6", m["added_count"])
	}
	if v, ok := m["removed_count"].(float64); !ok || v != 4 {
		t.Errorf("removed_count = %v, want 4", m["removed_count"])
	}
	if v, ok := m["never_proxied_lacking"]; !ok || v != nil {
		t.Errorf("never_proxied_lacking = %v, want null (a base hold has no lacks)", v)
	}
}

// The route reads a sample list of the worker's cut length as "at least this many" (knownCount), so its copy of the cut must be the worker's number.
// Mutation: either constant changed alone (a pre-P6G4 row whose list is exactly the worker's cut would be read as a count, or a shorter list dropped).
func TestSampleListMaxIsTheWorkersCut(t *testing.T) {
	if sampleListMax != importer.SampleMax {
		t.Fatalf("sampleListMax %d, importer.SampleMax %d: the route and the worker cut the sample at different lengths", sampleListMax, importer.SampleMax)
	}
}
