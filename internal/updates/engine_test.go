package updates_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// request adds an open request of an operator and returns its id.
func (k *kit) request(action, kind, class string, version int64) uuid.UUID {
	k.t.Helper()
	id := uuid.New()
	k.db.requests = append(k.db.requests, store.BundleRequest{ID: id, Action: action, Kind: kind, Class: class, Version: version, CreatedAt: k.clock.Now()})
	return id
}

func (k *kit) result(id uuid.UUID) string {
	k.t.Helper()
	for _, r := range k.db.requests {
		if r.ID == id {
			if r.DoneAt == nil {
				return "open"
			}
			return r.ResultCode
		}
	}
	k.t.Fatal("no such request")
	return ""
}

func ptr[T any](v T) *T { return &v }

func TestActivateRequestNamesAStagedVersionAndInstallsNothing(t *testing.T) {
	k := newKit(t, nil)
	k.put(k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "x"}, 0, 1))
	k.tick()
	id := k.request("activate", "node", "node", 202612041200)
	k.tick()
	if got := k.result(id); got != "ok" {
		t.Fatalf("result %q, want ok", got)
	}
	b, _ := k.db.bundle("node", 202612041200)
	if b.State != "active" {
		t.Fatalf("row %+v, want active", b)
	}
	if st := k.db.class("node"); st.ActiveVersion == nil || *st.ActiveVersion != 202612041200 {
		t.Fatalf("class row %+v, want the active version", st)
	}
}

func TestActivateRequestAnswers(t *testing.T) {
	k := newKit(t, nil)
	k.db.bundles = []store.Bundle{
		{ID: uuid.New(), Kind: "node", Version: 5, State: "active", MinVersion: ptr(int64(4))},
		{ID: uuid.New(), Kind: "node", Version: 3, State: "staged"},
		{ID: uuid.New(), Kind: "node", Version: 4, State: "failed"},
		{ID: uuid.New(), Kind: "filters", Version: 8, State: "staged"},
	}
	// The rows have their files, or the start of the engine would fail them as files_missing.
	for _, d := range []string{"node/5", "node/3", "node/4", "filters/8"} {
		if err := os.MkdirAll(filepath.Join(k.bundles, filepath.FromSlash(d)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name, kind string
		version    int64
		want       string
	}{
		{"below what the active one lets a rollback reach", "node", 3, "below_min_version"},
		{"a failed row", "node", 4, "bundle_state"},
		{"no such version", "node", 77, "bundle_state"},
		{"the active one is already there", "node", 5, "ok"},
		{"a data kind goes to use by import", "filters", 8, "kind_refused"},
		{"the panel's own bundle is the host tool's", "panel", 1, "kind_refused"},
		{"a kind that is not one", "nonsense", 1, "kind_refused"},
	} {
		id := k.request("activate", c.kind, "", c.version)
		k.tick()
		if got := k.result(id); got != c.want {
			t.Errorf("%s: result %q, want %q", c.name, got, c.want)
		}
	}
	if b, _ := k.db.bundle("node", 3); b.State != "staged" {
		t.Fatalf("a refused request changed a row: %+v", b)
	}
}

func TestRollbackRequestGoesToTheImporter(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, rb: updates.Activated(41)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	ok := k.request("rollback", "filters", "", 0)
	noImp := k.request("rollback", "geoip", "", 0)
	services := k.request("rollback", "services", "", 0)
	root := k.request("rollback", "dnsroot", "", 0)
	k.tick()
	if got := k.result(ok); got != "ok" || imp.rbn != 1 {
		t.Fatalf("result %q after %d rollbacks, want ok after 1", got, imp.rbn)
	}
	if st := k.db.class("filters"); st.ActiveVersion == nil || *st.ActiveVersion != 41 {
		t.Fatalf("class row %+v", st)
	}
	if got := k.result(noImp); got != "no_importer" {
		t.Fatalf("result %q, want no_importer", got)
	}
	// The answer is all the page needs (GET /updates reads it); the class's own state does not change.
	if st := k.db.class("geoip"); st.LastError != "" || st.Failures != 0 {
		t.Fatalf("class row %+v: a rollback nothing could do", st)
	}
	// Services goes back source by source, by a person (p6-catalog 6.5): the importer would change nothing.
	if got := k.result(services); got != "kind_refused" {
		t.Fatalf("result %q for services, want kind_refused", got)
	}
	if got := k.result(root); got != "kind_refused" {
		t.Fatalf("result %q: the root zone has no previous content to go back to", got)
	}
}

// hookImporter is a geoip importer whose rollback does what a test says while the worker holds the claim.
type hookImporter struct {
	rollbacks int
	during    func() (updates.Result, error)
}

func (h *hookImporter) Kind() updates.Kind { return signv1.Kind_KIND_GEOIP }
func (h *hookImporter) Import(context.Context, fs.FS, *updates.Manifest, updates.Origin) (updates.Result, error) {
	return updates.Unchanged(), nil
}
func (h *hookImporter) Rollback(context.Context) (updates.Result, error) {
	h.rollbacks++
	return h.during()
}

// While the importer runs, the request says `running` and no failure word: GET /updates reads the row during the whole run, which is a
// full build and can take minutes (P6FIX-C2-1). Mutation: the claim writes import_failed, so a healthy rollback is shown as failed.
func TestARollbackSaysRunningWhileTheImporterRuns(t *testing.T) {
	imp := &hookImporter{}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	id := k.request("rollback", "geoip", "", 0)
	var during string
	imp.during = func() (updates.Result, error) {
		k.db.mu.Lock()
		defer k.db.mu.Unlock()
		during = k.result(id)
		return updates.Activated(41), nil
	}
	k.tick()
	if during != store.RollbackRunning {
		t.Fatalf("the request said %q while the importer ran, want %q", during, store.RollbackRunning)
	}
	if got := k.result(id); got != "ok" {
		t.Fatalf("result %q, want ok", got)
	}
}

// A worker stopped inside the importer leaves the claim. The next pass answers it import_failed and does not run it again: a second
// rollback goes back a second step. Mutations: nothing closes the claim (the page says running until the row is deleted); the claim is
// taken up again (two rollbacks).
func TestARollbackLeftByAStoppedWorkerIsClosedAndNotRunAgain(t *testing.T) {
	imp := &hookImporter{}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	id := k.request("rollback", "geoip", "", 0)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	imp.during = func() (updates.Result, error) {
		stop()
		return updates.Result{}, context.Canceled
	}
	_ = k.eng.Tick(ctx)
	if got := k.result(id); got != store.RollbackRunning {
		t.Fatalf("a stopping worker wrote %q", got)
	}
	k.build(func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	k.tick()
	if got := k.result(id); got != "import_failed" || imp.rollbacks != 1 {
		t.Fatalf("result %q after %d rollbacks, want import_failed after 1", got, imp.rollbacks)
	}
}

// A worker that takes the lease while the first one's importer still runs closes the claim; the first one's answer is the true one and
// replaces it. Mutation: the answer is written only over `running`, so a rollback that went back stays `import_failed`.
func TestARollbackThatFinishedAfterItsClaimWasClosedSaysWhatItDid(t *testing.T) {
	imp := &hookImporter{}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	id := k.request("rollback", "geoip", "", 0)
	imp.during = func() (updates.Result, error) {
		k.db.mu.Lock()
		defer k.db.mu.Unlock()
		for i := range k.db.requests {
			if k.db.requests[i].ID == id {
				k.db.requests[i].ResultCode = "import_failed"
			}
		}
		return updates.Activated(41), nil
	}
	k.tick()
	if got := k.result(id); got != "ok" {
		t.Fatalf("result %q, want ok", got)
	}
}

// Signing the active content again changes no content, so the new version keeps the time the content went into use. GET /updates drops the
// note of a rollback that did not go back when a bundle went into use after it (6.2 item 5): with a new time here, a geoip rollback that
// failed would look done as soon as the worker signed the same bad month again (P6FIX-S2-2). Mutation: the signing activates at now.
func TestSigningAgainAfterAFailedRollbackKeepsTheTimeOfTheContent(t *testing.T) {
	imp := &hookImporter{during: func() (updates.Result, error) { return updates.Failed(updates.CodeFilesMissing), nil }}
	k := newKit(t, func(c *updates.Config) {
		c.Importers = []updates.Importer{imp}
		c.Resign = map[updates.Kind]updates.ResignCheck{signv1.Kind_KIND_GEOIP: func(context.Context, updates.Kind, string) error { return nil }}
	})
	v1, err := k.eng.Publish(t.Context(), signv1.Kind_KIND_GEOIP, publishDir(t, map[string]string{"country.mmdb": "one"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := k.db.bundle("geoip", int64(v1))
	k.clock.Add(time.Hour)
	id := k.request("rollback", "geoip", "", 0)
	k.tick()
	if got := k.result(id); got != "files_missing" {
		t.Fatalf("result %q, want files_missing", got)
	}
	k.clock.Add(46 * 24 * time.Hour)
	k.tick()
	again, ok := k.db.bundle("geoip", int64(v1)+1)
	if !ok || again.State != "active" {
		t.Fatalf("rows %+v, want the content signed again", k.db.bundlesOf("geoip"))
	}
	if first.ActivatedAt == nil || again.ActivatedAt == nil || !again.ActivatedAt.Equal(*first.ActivatedAt) {
		t.Fatalf("activated_at %v after the signing, want %v", again.ActivatedAt, first.ActivatedAt)
	}
}

// A rollback that did not go back is the request's answer, which GET /updates reads (6.2 item 5). The class's row holds the state of the
// class, so the rollback writes nothing on it, whatever it holds. It fails when the failure goes into last_error: over a version that waits
// for a person (the page loses held_reason and the decision no longer clears the row), over the failure of a publish (the repair no longer
// clears it and update_failed stays open), or when the failures, the age of the source or the version in use move.
func TestARollbackThatDidNotGoBackLeavesTheClassRowAlone(t *testing.T) {
	answers := map[string]struct {
		rb     updates.Result
		rbErr  error
		answer string
	}{
		"failed":               {rb: updates.Failed(updates.CodeFilesMissing), answer: "files_missing"},
		"publish refused":      {rb: updates.Failed(updates.CodeRootExpired), answer: "root_expired"},
		"nothing to go back":   {rb: updates.Held("nothing_to_restore"), answer: "held"},
		"the importer errored": {rbErr: errors.New("importer down"), answer: "import_failed"},
	}
	starts := map[string]store.UpdateClass{
		"a clean class":    {},
		"a held version":   {LastError: "held", AvailableNote: "size"},
		"a failed publish": {Failures: 1, LastError: "import_failed"},
	}
	for name, c := range answers {
		for from, start := range starts {
			t.Run(name+" over "+from, func(t *testing.T) {
				imp := &recImporter{kind: signv1.Kind_KIND_GEOIP, rb: c.rb, rbErr: c.rbErr}
				k := newKit(t, func(cfg *updates.Config) { cfg.Importers = []updates.Importer{imp} })
				st := k.db.status["geoip"]
				st.LastError, st.AvailableNote, st.Failures = start.LastError, start.AvailableNote, start.Failures
				k.db.status["geoip"] = st
				id := k.request("rollback", "geoip", "", 0)
				_ = k.eng.Tick(t.Context())
				if got := k.result(id); got != c.answer {
					t.Fatalf("result %q, want %q", got, c.answer)
				}
				got := k.db.class("geoip")
				if got.LastError != start.LastError || got.AvailableNote != start.AvailableNote || got.Failures != start.Failures || got.LastOKAt != nil || got.ActiveVersion != nil {
					t.Fatalf("class row %+v, want it as it was: %+v", got, start)
				}
				// What the row waits for still reaches it: the person's decision, or the repair of the publish.
				if err := k.eng.SettleDecided(t.Context(), signv1.Kind_KIND_GEOIP, 0, ""); err != nil {
					t.Fatal(err)
				}
				if err := k.eng.SettleRepaired(t.Context(), signv1.Kind_KIND_GEOIP, 7, false); err != nil {
					t.Fatal(err)
				}
				if got := k.db.class("geoip"); got.LastError != "" || got.AvailableNote != "" || got.Failures != 0 || got.ActiveVersion == nil || *got.ActiveVersion != 7 {
					t.Fatalf("class row after the decision and the repair: %+v", got)
				}
			})
		}
	}
}

func TestFetchRequestAnswers(t *testing.T) {
	var calls int
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(3)}
	k := newKit(t, func(c *updates.Config) {
		c.Importers = []updates.Importer{imp}
		c.Catalog = &fakeGetter{}
		c.Fetchers = map[updates.Class]updates.FetchFunc{updates.ClassFilters: func(_ context.Context, _ fetch.Getter, dir string) error {
			calls++
			return os.WriteFile(filepath.Join(dir, "sources.json"), []byte("{}"), 0o644)
		}}
	})
	ok := k.request("fetch", "", "filters", 0)
	cert := k.request("fetch", "", "certificate", 0)
	none := k.request("fetch", "", "geoip", 0)
	k.tick()
	if got := k.result(ok); got != "ok" || calls != 1 {
		t.Fatalf("result %q after %d fetches", got, calls)
	}
	if len(imp.calls) != 1 || imp.calls[0].origin != updates.OriginOnline || imp.calls[0].m != nil || imp.calls[0].files["sources.json"] != "{}" {
		t.Fatalf("importer calls %+v: an online run reads the staging directory with no manifest", imp.calls)
	}
	if got := k.result(cert); got != "class_offline_only" {
		t.Fatalf("certificate: %q", got)
	}
	if got := k.result(none); got != "class_offline_only" {
		t.Fatalf("a class with no source on this host: %q", got)
	}
	if !k.stagingEmpty() {
		t.Fatal("the fetch left its staging directory")
	}
}

func TestFetchRequestRunsEvenWhenTheClassIsSwitchedOff(t *testing.T) {
	var calls int
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(3)}
	k := newKit(t, func(c *updates.Config) {
		c.Importers = []updates.Importer{imp}
		c.Catalog = &fakeGetter{}
		c.Fetchers = map[updates.Class]updates.FetchFunc{updates.ClassFilters: func(context.Context, fetch.Getter, string) error { calls++; return nil }}
	})
	st := k.db.status["filters"]
	st.Enabled = false
	k.db.status["filters"] = st
	k.tick()
	if calls != 0 {
		t.Fatal("the clock tried a class that is off")
	}
	id := k.request("fetch", "", "filters", 0)
	k.tick()
	if calls != 1 || k.result(id) != "ok" {
		t.Fatalf("%d calls, result %q: an operator's fetch is a person's word and the switch only stops the clock", calls, k.result(id))
	}
	if got := k.db.class("filters"); got.Enabled || got.State != "off" {
		t.Fatalf("class row %+v: the worker must not write the admin's switch", got)
	}
}

func TestScheduledFailuresBackOffAndRaiseThenCloseTheAlert(t *testing.T) {
	var calls int
	var failWith error = &fetch.Error{Code: fetch.CodeUnreachable}
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(9)}
	k := newKit(t, func(c *updates.Config) {
		c.Importers = []updates.Importer{imp}
		c.Catalog = &fakeGetter{}
		c.Fetchers = map[updates.Class]updates.FetchFunc{updates.ClassFilters: func(context.Context, fetch.Getter, string) error { calls++; return failWith }}
	})
	k.tick()
	if calls != 1 {
		t.Fatalf("%d tries on the first pass, want 1", calls)
	}
	st := k.db.class("filters")
	if st.Failures != 1 || st.LastError != "unreachable" || st.State != "failing" || st.NextTryAt == nil || !st.NextTryAt.Equal(epoch.Add(15*time.Minute)) {
		t.Fatalf("after 1 failure %+v", st)
	}
	k.tick()
	if calls != 1 {
		t.Fatal("the class was tried again before its backoff ended")
	}
	for i, step := range []struct{ wait, next time.Duration }{{16 * time.Minute, time.Hour}, {61 * time.Minute, 6 * time.Hour}, {6*time.Hour + time.Minute, 24 * time.Hour}} {
		k.clock.Add(step.wait)
		k.tick()
		st = k.db.class("filters")
		if st.Failures != i+2 || !st.NextTryAt.Equal(k.clock.Now().Add(step.next)) {
			t.Fatalf("failure %d: row %+v, want the next try in %s", i+2, st, step.next)
		}
	}
	al := k.db.openAlerts("update_failed")
	if len(al) != 1 || al[0].Severity != "warning" || al[0].Key != "filters" {
		t.Fatalf("alerts %+v, want one warning for filters after a streak", al)
	}
	for _, other := range []string{"update_stale", "update_available"} {
		if len(k.db.openAlerts(other)) != 0 {
			t.Fatalf("an alert of kind %s was raised", other)
		}
	}
	// A success ends the streak, the alert and the backoff.
	failWith = nil
	k.clock.Add(25 * time.Hour)
	k.tick()
	st = k.db.class("filters")
	if st.Failures != 0 || st.LastError != "" || st.State != "ok" || st.ActiveVersion == nil || *st.ActiveVersion != 9 {
		t.Fatalf("after success %+v", st)
	}
	if len(k.db.openAlerts("update_failed")) != 0 {
		t.Fatal("the alert stays open after the class recovered")
	}
}

func TestAlertIsRaisedOnceAndAnAcknowledgedOneComesBackWhileTheFailureLasts(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Failed(updates.CodeBadFile)}
	k := newKit(t, func(c *updates.Config) {
		c.Importers = []updates.Importer{imp}
		c.Catalog = &fakeGetter{}
		c.Fetchers = map[updates.Class]updates.FetchFunc{updates.ClassFilters: func(context.Context, fetch.Getter, string) error { return nil }}
	})
	// Fail past the 24-hour arm with two failures only: the interval is a day, so two tries a day apart.
	k.tick()
	k.clock.Add(16 * time.Minute)
	k.tick()
	if len(k.db.openAlerts("update_failed")) != 0 {
		t.Fatal("an alert after two failures within the hour")
	}
	k.clock.Add(25 * time.Hour)
	for i := 0; i < 3; i++ {
		k.tick()
		k.clock.Add(25 * time.Hour)
	}
	if n := len(k.db.openAlerts("update_failed")); n != 1 {
		t.Fatalf("%d open alerts, want exactly one however many passes ran", n)
	}
	// An operator's acknowledgement closes it; the next sync of a still-failing class raises a new one.
	for i := range k.db.alerts {
		k.db.alerts[i].Open = false
	}
	k.clock.Add(11 * time.Minute)
	k.tick()
	if n := len(k.db.openAlerts("update_failed")); n != 1 {
		t.Fatalf("%d open alerts after an acknowledgement of a failure that lasts, want 1", n)
	}
}

func TestStaleClassRaisesCriticalUntilASuccess(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(2)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	st := k.db.status["filters"]
	old := epoch.Add(-8 * 24 * time.Hour)
	st.LastOKAt, st.State = &old, "ok"
	k.db.status["filters"] = st
	k.tick()
	if got := k.db.class("filters"); got.State != "stale" {
		t.Fatalf("class row %+v, want stale: 8 days without a success is past the 7 of the matrix", got)
	}
	al := k.db.openAlerts("update_stale")
	if len(al) != 1 || al[0].Severity != "critical" || al[0].Key != "filters" {
		t.Fatalf("alerts %+v", al)
	}
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	k.tick()
	if got := k.db.class("filters"); got.State != "ok" {
		t.Fatalf("class row %+v after a good import", got)
	}
	if len(k.db.openAlerts("update_stale")) != 0 {
		t.Fatal("the critical alert stays after the class is fresh")
	}
}

func TestAClassThatNeverSucceededIsNotStale(t *testing.T) {
	k := newKit(t, nil)
	k.clock.Add(400 * 24 * time.Hour)
	k.tick()
	for _, c := range updates.Classes() {
		if got := k.db.class(string(c)); got.State == "stale" {
			t.Fatalf("class %s is stale with no success to age", c)
		}
	}
	if len(k.db.openAlerts("update_stale")) != 0 {
		t.Fatal("a critical alert on a fresh install")
	}
}

func TestMirrorFileIsImportedAsOriginMirrorAndTheAvailableNoteClears(t *testing.T) {
	k := newKit(t, nil)
	a := k.archive(signv1.Kind_KIND_NODE, 202612050000, map[string]string{"ctrlz-node": "bin"}, 0, 1)
	g := &fakeGetter{bodies: map[string][]byte{
		"https://mirror.test/index.json":                              []byte(`{"node":{"version":202612050000,"file":"node-202612050000.ctrlz","size":` + strconv.Itoa(len(a)) + `}}`),
		"https://mirror.test/node-202612050000.ctrlz":                 a,
		"https://api.github.com/repos/XTLS/Xray-core/releases/latest": []byte(`{"tag_name":"v26.10.31"}`),
	}}
	k.build(func(c *updates.Config) { c.Release, c.MirrorBase = g, "https://mirror.test/" })
	k.tick()
	b, ok := k.db.bundle("node", 202612050000)
	if !ok || b.State != "staged" || b.Origin != "mirror" || b.Signer != "offline" {
		t.Fatalf("row %+v (%v): a mirror file is staged, never activated, and verified like any other", b, ok)
	}
	st := k.db.class("node")
	if st.State != "ok" || st.Failures != 0 || st.AvailableVersion != "" {
		t.Fatalf("class row %+v", st)
	}
	if len(k.inboxNames()) != 0 || !k.stagingEmpty() {
		t.Fatalf("the inbox %v or staging holds leftovers", k.inboxNames())
	}
	// Xray: a tag that no bundle has is an available release, reported and never installed.
	xr := k.db.class("xray")
	if xr.AvailableVersion != "v26.10.31" {
		t.Fatalf("xray row %+v, want the tag as available", xr)
	}
	al := k.db.openAlerts("update_available")
	if len(al) != 1 || al[0].Key != "xray" || al[0].Severity != "info" {
		t.Fatalf("alerts %+v", al)
	}
	// The mirror cannot make the panel's bundle available through the inbox: it only names it.
	if _, ok := k.db.bundle("panel", 1); ok {
		t.Fatal("a panel bundle was imported")
	}
}

func TestMirrorFileThatFailsItsSignatureCountsOnceAndStagesNothing(t *testing.T) {
	k := newKit(t, nil)
	a := k.archive(signv1.Kind_KIND_NODE, 202612050000, map[string]string{"ctrlz-node": "bin"}, 0)
	g := &fakeGetter{bodies: map[string][]byte{
		"https://mirror.test/index.json":                              []byte(`{"node":{"version":202612050000,"file":"n.ctrlz","size":` + strconv.Itoa(len(a)) + `}}`),
		"https://mirror.test/n.ctrlz":                                 a,
		"https://api.github.com/repos/XTLS/Xray-core/releases/latest": []byte(`{"tag_name":"v1.2"}`),
	}}
	k.build(func(c *updates.Config) { c.Release, c.MirrorBase = g, "https://mirror.test" })
	k.tick()
	if len(k.db.bundlesOf("node")) != 0 {
		t.Fatal("a forged mirror file was staged")
	}
	st := k.db.class("node")
	if st.Failures != 1 || st.LastError != "signature" {
		t.Fatalf("class row %+v, want exactly one failure with signature", st)
	}
	if len(k.inboxNames()) != 0 || !k.stagingEmpty() {
		t.Fatal("leftovers")
	}
}

func TestMirrorIndexIsOnlyAHint(t *testing.T) {
	for _, c := range []struct {
		name, index, want string
	}{
		{"a file name that is a path", `{"node":{"version":202612050000,"file":"../x.ctrlz","size":100}}`, "bad_file"},
		{"no size", `{"node":{"version":202612050000,"file":"x.ctrlz","size":0}}`, "bad_file"},
		{"a version that is not a number", `{"node":{"version":"abc","file":"x.ctrlz","size":10}}`, "bad_file"},
		{"not json", `<html>`, "bad_file"},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := newKit(t, nil)
			g := &fakeGetter{bodies: map[string][]byte{
				"https://mirror.test/index.json":                              []byte(c.index),
				"https://api.github.com/repos/XTLS/Xray-core/releases/latest": []byte(`{"tag_name":"v1.2"}`),
			}}
			k.build(func(cfg *updates.Config) { cfg.Release, cfg.MirrorBase = g, "https://mirror.test" })
			k.tick()
			if st := k.db.class("node"); st.LastError != c.want || st.Failures != 1 {
				t.Fatalf("class row %+v, want %s", st, c.want)
			}
			for _, u := range g.got {
				if u != "https://mirror.test/index.json" && u != "https://api.github.com/repos/XTLS/Xray-core/releases/latest" {
					t.Fatalf("fetched %q: a refused hint must not cause a download", u)
				}
			}
		})
	}
}

func TestPanelBundleOnTheMirrorIsOnlyNamed(t *testing.T) {
	k := newKit(t, nil)
	// The version the panel runs is the row's: the host tool writes it, and the hint is newer than that.
	running := k.db.status["panel"]
	running.ActiveVersion = ptr(int64(202612040000))
	k.db.status["panel"] = running
	g := &fakeGetter{bodies: map[string][]byte{
		"https://mirror.test/index.json":                              []byte(`{"panel":{"version":202612050000,"file":"p.ctrlz","size":10}}`),
		"https://api.github.com/repos/XTLS/Xray-core/releases/latest": []byte(`{"tag_name":"v1.2"}`),
	}}
	k.build(func(c *updates.Config) { c.Release, c.MirrorBase = g, "https://mirror.test" })
	k.tick()
	st := k.db.class("panel")
	if st.AvailableVersion != "202612050000" || st.State == "failing" {
		t.Fatalf("class row %+v", st)
	}
	for _, u := range g.got {
		if u == "https://mirror.test/p.ctrlz" {
			t.Fatal("the panel's bundle was downloaded: only the host tool takes it")
		}
	}
	al := k.db.openAlerts("update_available")
	found := false
	for _, a := range al {
		found = found || a.Key == "panel"
	}
	if !found {
		t.Fatalf("alerts %+v, want update_available for panel", al)
	}
}

func TestOfflineInstallHasNoOnlineClasses(t *testing.T) {
	k := newKit(t, nil)
	k.tick()
	for _, c := range updates.Classes() {
		if got := k.db.class(string(c)); got.Online {
			t.Fatalf("class %s says it has a source though none is configured", c)
		}
	}
}

func TestRetentionKeepsActivePreviousWantedAndTheNewestThree(t *testing.T) {
	k := newKit(t, nil)
	for v := uint64(1); v <= 6; v++ {
		k.put(k.archive(signv1.Kind_KIND_NODE, 202612040000+v, map[string]string{"f": strconv.Itoa(int(v))}, 0, 1))
		k.tick()
	}
	if got := len(k.db.bundlesOf("node")); got != 6 {
		t.Fatalf("%d rows staged, want 6", got)
	}
	k.request("activate", "node", "", 202612040002)
	k.tick()
	k.db.wants = append(k.db.wants, store.NodeBundleWant{NodeID: uuid.New(), Kind: "node", Version: 202612040003})
	k.clock.Add(61 * time.Minute)
	k.tick()
	have := map[int64]bool{}
	for _, b := range k.db.bundlesOf("node") {
		have[b.Version] = true
	}
	for _, v := range []int64{2, 3, 4, 5, 6} {
		if !have[202612040000+v] {
			t.Errorf("version %d was deleted", v)
		}
	}
	if have[202612040001] {
		t.Error("version 1 is not active, previous, wanted or among the newest three, and stays")
	}
	if k.exists("node/202612040001") || !k.exists("node/202612040002") || !k.exists("node/202612040003") {
		t.Fatal("the tree does not follow the rows")
	}
	if k.db.swept == 0 {
		t.Fatal("the sweeps of requests and uploads did not run")
	}
}

func TestRestartRemovesWhatNoRowNamesAndOnlyThat(t *testing.T) {
	k := newKit(t, nil)
	k.put(k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "x"}, 0, 1))
	k.tick()
	for _, d := range []string{"node/999", "geoip/5", ".staging/old-import", "node/not-a-version"} {
		if err := os.MkdirAll(filepath.Join(k.bundles, filepath.FromSlash(d)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	k.build(nil)
	k.tick()
	for _, gone := range []string{"node/999", "geoip/5", ".staging/old-import", "node/not-a-version"} {
		if k.exists(gone) {
			t.Errorf("%s is still there after a start", gone)
		}
	}
	if !k.exists("node/202612041200/f") {
		t.Fatal("a directory a row names was removed")
	}
	if b, _ := k.db.bundle("node", 202612041200); b.State != "staged" {
		t.Fatalf("row %+v", b)
	}
}

func TestOldStagingDirectoriesAreCleanedAfterSixHours(t *testing.T) {
	k := newKit(t, nil)
	k.tick()
	dir := filepath.Join(k.bundles, ".staging", "dead")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	k.clock.Add(61 * time.Minute)
	if err := os.Chtimes(dir, k.clock.Now(), k.clock.Now()); err != nil {
		t.Fatal(err)
	}
	k.tick()
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("a young staging directory was removed: %v", err)
	}
	k.clock.Add(7 * time.Hour)
	k.tick()
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("a staging directory over six hours old stays")
	}
}

func TestOnlyOneWorkerRunsAtATime(t *testing.T) {
	k := newKit(t, nil)
	first := k.eng
	first.Tick(t.Context())
	k.build(func(c *updates.Config) { c.Holder = "w2" })
	second := k.eng
	name := k.put(k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "x"}, 0, 1))
	if err := second.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(k.db.bundles) != 0 || len(k.inboxNames()) != 1 || k.inboxNames()[0] != name {
		t.Fatal("a worker without the lease imported a file")
	}
	k.clock.Add(301 * time.Second)
	if err := second.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(k.db.bundles) != 1 {
		t.Fatal("the lease of a dead worker was not taken after its time")
	}
	// The first worker, back, finds the lease taken and does nothing.
	k.put(k.archive(signv1.Kind_KIND_NODE, 202612041300, map[string]string{"f": "y"}, 0, 1))
	if err := first.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(k.db.bundles) != 1 {
		t.Fatal("two workers ran at once")
	}
}

func TestAFailedStoreIsReportedAndNothingIsHalfWritten(t *testing.T) {
	k := newKit(t, nil)
	k.db.failStage = errors.New("store down")
	name := k.put(k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "x"}, 0, 1))
	if err := k.eng.Tick(t.Context()); err == nil {
		t.Fatal("a store that is down is not reported")
	}
	if len(k.db.bundles) != 0 || k.exists("node/202612041200") || !k.stagingEmpty() {
		t.Fatal("a failed row left files or a row")
	}
	found := false
	for _, n := range k.inboxNames() {
		found = found || n == name
	}
	if !found {
		t.Fatal("the file was thrown away although the store, not the file, failed")
	}
	k.db.failStage = nil
	k.tick()
	if len(k.db.bundles) != 1 {
		t.Fatal("the file was not imported once the store was back")
	}
}

// publishKit is a kit that can publish geoip.
func publishDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestPublishSignsActivatesAndEveryVersionIsHigher(t *testing.T) {
	k := newKit(t, nil)
	dir := publishDir(t, map[string]string{"country.mmdb": "one", "asn.mmdb": "two"})
	v1, err := k.eng.Publish(t.Context(), signv1.Kind_KIND_GEOIP, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v1 != manifest.VersionNumber(epoch.Unix()) {
		t.Fatalf("version %d, want the digits of the clock", v1)
	}
	b, ok := k.db.bundle("geoip", int64(v1))
	if !ok || b.State != "active" || b.Signer != "panel" || b.Origin != "built" {
		t.Fatalf("row %+v (%v)", b, ok)
	}
	// The manifest in the tree verifies against the installed root, with the panel's key only.
	raw, err := os.ReadFile(filepath.Join(k.bundles, "geoip", strconv.FormatUint(v1, 10), "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	env, err := trust.DecodeEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.VerifyManifest(env, k.root, signv1.Kind_KIND_GEOIP, epoch.Unix())
	if err != nil || len(m.Files) != 2 || m.Version != v1 {
		t.Fatalf("manifest %+v: %v", m, err)
	}
	// A second publish in the same minute takes the highest plus one, so it can never repeat.
	v2, err := k.eng.Publish(t.Context(), signv1.Kind_KIND_GEOIP, dir, &updates.Manifest{})
	if err != nil || v2 != v1+1 {
		t.Fatalf("second version %d (%v), want %d", v2, err, v1+1)
	}
	if b, _ := k.db.bundle("geoip", int64(v1)); b.State != "previous" {
		t.Fatalf("the old active row is %q, want previous", b.State)
	}
	if !k.stagingEmpty() {
		t.Fatal("staging left behind")
	}
}

func TestPublishRefusesWhatItMustNotSign(t *testing.T) {
	k := newKit(t, nil)
	good := map[string]string{"country.mmdb": "one"}
	for _, c := range []struct {
		name  string
		kind  signv1.Kind
		files map[string]string
		want  error
	}{
		{"a kind the panel does not sign", signv1.Kind_KIND_FILTERS, good, updates.ErrPublishKind},
		{"a node kind", signv1.Kind_KIND_NODE, good, updates.ErrPublishKind},
		{"a file a node never fetches of the kind", signv1.Kind_KIND_GEOIP, map[string]string{"evil.sh": "x"}, nil},
		{"an empty directory", signv1.Kind_KIND_GEOIP, map[string]string{}, nil},
	} {
		_, err := k.eng.Publish(t.Context(), c.kind, publishDir(t, c.files), nil)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s: error %v", c.name, err)
		}
	}
	if len(k.db.bundles) != 0 || !k.stagingEmpty() || k.exists("geoip") && dirNotEmpty(filepath.Join(k.bundles, "geoip")) {
		t.Fatal("a refused publish left a row or files")
	}
}

func dirNotEmpty(p string) bool {
	es, err := os.ReadDir(p)
	return err == nil && len(es) > 0
}

func TestPublishWithAKeyTheRootDoesNotNameSignsNothing(t *testing.T) {
	k := newKit(t, nil)
	// The catalog_key is replaced by a key that no grant of the root names, as after a rotation that was not installed.
	other := newKit(t, nil)
	raw, err := os.ReadFile(other.keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(k.keyFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = k.eng.Publish(t.Context(), signv1.Kind_KIND_GEOIP, publishDir(t, map[string]string{"country.mmdb": "x"}), nil)
	if err == nil {
		t.Fatal("published with a key the root does not accept")
	}
	if len(k.db.bundles) != 0 || !k.stagingEmpty() || dirNotEmpty(filepath.Join(k.bundles, "geoip")) {
		t.Fatal("a failed signature left a row or files")
	}
}

func TestPublishWithNoCatalogKeyIsRefused(t *testing.T) {
	k := newKit(t, nil)
	if err := os.Remove(k.keyFile); err != nil {
		t.Fatal(err)
	}
	_, err := k.eng.Publish(t.Context(), signv1.Kind_KIND_GEOIP, publishDir(t, map[string]string{"country.mmdb": "x"}), nil)
	if !errors.Is(err, updates.ErrNoCatalogKey) {
		t.Fatalf("error %v, want ErrNoCatalogKey", err)
	}
}

func TestActiveDataIsSignedAgainAtHalfItsLifeOnlyWhenItsOwnerAgrees(t *testing.T) {
	var verdict error
	var calls int
	k := newKit(t, func(c *updates.Config) {
		c.Resign = map[updates.Kind]updates.ResignCheck{signv1.Kind_KIND_GEOIP: func(_ context.Context, _ updates.Kind, dir string) error {
			calls++
			if _, err := os.Stat(filepath.Join(dir, "country.mmdb")); err != nil {
				return err
			}
			return verdict
		}}
	})
	v1, err := k.eng.Publish(t.Context(), signv1.Kind_KIND_GEOIP, publishDir(t, map[string]string{"country.mmdb": "one"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	k.tick()
	k.clock.Add(40 * 24 * time.Hour)
	k.tick()
	if calls != 0 || len(k.db.bundlesOf("geoip")) != 1 {
		t.Fatal("a manifest under half its life was signed again")
	}
	k.clock.Add(6 * 24 * time.Hour)
	verdict = errors.New("not the content of the active rows")
	k.tick()
	if calls != 1 || len(k.db.bundlesOf("geoip")) != 1 {
		t.Fatalf("%d checks, %d rows: an owner that says no must stop the signing", calls, len(k.db.bundlesOf("geoip")))
	}
	verdict = nil
	k.clock.Add(61 * time.Minute)
	k.tick()
	rows := k.db.bundlesOf("geoip")
	if len(rows) != 2 || rows[1].Version != int64(v1)+1 || rows[1].State != "active" || rows[0].State != "previous" {
		t.Fatalf("rows %+v, want the same content active at version %d", rows, v1+1)
	}
	data, err := os.ReadFile(filepath.Join(k.bundles, "geoip", strconv.FormatInt(rows[1].Version, 10), "country.mmdb"))
	if err != nil || string(data) != "one" {
		t.Fatalf("content %q (%v)", data, err)
	}
	// The new manifest is dated from now, so it is not due again.
	k.clock.Add(61 * time.Minute)
	k.tick()
	if len(k.db.bundlesOf("geoip")) != 2 {
		t.Fatal("signed again at once")
	}
}

// A manifest over the bound of a root envelope was read as one that needs signing on every pass. Only an imported set can be that
// large: Publish takes a few files.
func TestALargeActiveManifestIsNotDueForSigning(t *testing.T) {
	var calls int
	k := newKit(t, func(c *updates.Config) {
		c.Importers = []updates.Importer{&recImporter{kind: signv1.Kind_KIND_GEOIP, result: updates.Activated(77)}}
		c.Resign = map[updates.Kind]updates.ResignCheck{signv1.Kind_KIND_GEOIP: func(context.Context, updates.Kind, string) error {
			calls++
			return errors.New("not now")
		}}
	})
	files := map[string]string{}
	for i := range 400 {
		files[fmt.Sprintf("a-long-data-file-name-of-the-set-to-fill-the-manifest-%03d.mmdb", i)] = "x"
	}
	k.put(k.archive(signv1.Kind_KIND_GEOIP, 202612041200, files, 4))
	k.tick()
	if len(k.db.bundles) != 1 || k.db.bundles[0].Kind != "geoip" {
		t.Fatalf("rows %+v, want the imported set", k.db.bundles)
	}
	k.db.bundles[0].State = "active" // what the importer records, which the stub does not
	k.clock.Add(24 * time.Hour)
	k.tick()
	if calls != 0 {
		t.Fatalf("a fresh manifest was judged due for signing %d times", calls)
	}
}

func TestAKindWithNoResignCheckIsNeverSignedAgain(t *testing.T) {
	k := newKit(t, nil)
	if _, err := k.eng.Publish(t.Context(), signv1.Kind_KIND_GEOIP, publishDir(t, map[string]string{"country.mmdb": "one"}), nil); err != nil {
		t.Fatal(err)
	}
	k.tick()
	k.clock.Add(60 * 24 * time.Hour)
	k.tick()
	if len(k.db.bundlesOf("geoip")) != 1 {
		t.Fatal("the worker decided by itself what the content of a data kind must be")
	}
}

func TestEngineRefusesWhatCannotWork(t *testing.T) {
	k := newKit(t, nil)
	good := updates.Config{DB: k.db, BundlesDir: k.bundles, InboxDir: k.inbox, TrustDir: k.trust}
	for name, mut := range map[string]func(*updates.Config){
		"no database":                   func(c *updates.Config) { c.DB = nil },
		"no inbox":                      func(c *updates.Config) { c.InboxDir = "" },
		"an importer for a binary kind": func(c *updates.Config) { c.Importers = []updates.Importer{&recImporter{kind: signv1.Kind_KIND_NODE}} },
		"two importers of one kind": func(c *updates.Config) {
			c.Importers = []updates.Importer{&recImporter{kind: signv1.Kind_KIND_FILTERS}, &recImporter{kind: signv1.Kind_KIND_FILTERS}}
		},
		"a fetch function with no importer": func(c *updates.Config) {
			c.Fetchers = map[updates.Class]updates.FetchFunc{updates.ClassFilters: func(context.Context, fetch.Getter, string) error { return nil }}
		},
	} {
		cfg := good
		mut(&cfg)
		if _, err := updates.New(cfg); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := updates.New(good); err != nil {
		t.Fatal(err)
	}
}
