package updates_test

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// Tests of the first review round of O3b: each plants the case the finding names and fails on the code before the fix.

// O3b-r1-1: a fetch the operator asks for on a binary class that has no mirror is not a try. It answers class_offline_only and leaves the
// class's age, its failures and its error where they were.
func TestFetchRequestOnABinaryClassWithNoMirrorIsOfflineAndChangesNothing(t *testing.T) {
	k := newKit(t, func(c *updates.Config) { c.Release = &fakeGetter{} })
	old := k.clock.Now().Add(-200 * 24 * time.Hour)
	st := k.db.status["node"]
	st.LastOKAt, st.Failures, st.LastError = &old, 2, "unreachable"
	k.db.status["node"] = st
	id := k.request("fetch", "", "node", 0)
	k.tick()
	if got := k.result(id); got != "class_offline_only" {
		t.Fatalf("result %q, want class_offline_only", got)
	}
	got := k.db.class("node")
	if got.LastOKAt == nil || !got.LastOKAt.Equal(old) || got.Failures != 2 || got.LastError != "unreachable" || got.State != "stale" {
		t.Fatalf("class row %+v: nothing was fetched, so nothing may be recorded", got)
	}
}

// O3b-r1-2: the hint of the panel class is compared with the version the panel runs, not with bundle rows that cannot exist.
func TestPanelHintIsNewerOnlyThanTheVersionThePanelRuns(t *testing.T) {
	for _, c := range []struct {
		name    string
		running *int64
		want    string
	}{
		{"the running version is not written yet: no guess", nil, ""},
		{"the panel runs exactly the hinted release", ptr(int64(202612050000)), ""},
		{"the panel runs a newer one", ptr(int64(202612060000)), ""},
		{"the panel runs an older one", ptr(int64(202612040000)), "202612050000"},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := newKit(t, nil)
			g := &fakeGetter{bodies: map[string][]byte{
				"https://mirror.test/index.json":                              []byte(`{"panel":{"version":202612050000,"file":"p.ctrlz","size":10}}`),
				"https://api.github.com/repos/XTLS/Xray-core/releases/latest": []byte(`{"tag_name":"v1.2"}`),
			}}
			k.build(func(cfg *updates.Config) { cfg.Release, cfg.MirrorBase = g, "https://mirror.test" })
			st := k.db.status["panel"]
			st.ActiveVersion, st.AvailableVersion = c.running, "202612050000"
			k.db.status["panel"] = st
			k.tick()
			if got := k.db.class("panel").AvailableVersion; got != c.want {
				t.Fatalf("available_version %q, want %q", got, c.want)
			}
			open := false
			for _, a := range k.db.openAlerts("update_available") {
				open = open || a.Key == "panel"
			}
			if open != (c.want != "") {
				t.Fatalf("update_available for panel open = %v, want %v", open, c.want != "")
			}
		})
	}
}

// O3b-r1-3: naming a staged version, or rolling back, is not a try of the class.
func TestActivateAndRollbackLeaveTheTrySuccessAndFailureColumnsAlone(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, rb: updates.Activated(41)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	k.put(k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "x"}, 0, 1))
	k.tick()
	tried := k.clock.Now().Add(-time.Hour)
	for _, class := range []string{"node", "filters"} {
		st := k.db.status[class]
		st.Failures, st.LastError, st.LastTryAt, st.LastOKAt = 5, "unreachable", &tried, nil
		k.db.status[class] = st
	}
	act := k.request("activate", "node", "node", 202612041200)
	rb := k.request("rollback", "filters", "", 0)
	k.tick()
	if k.result(act) != "ok" || k.result(rb) != "ok" {
		t.Fatalf("results %q %q", k.result(act), k.result(rb))
	}
	for class, version := range map[string]int64{"node": 202612041200, "filters": 41} {
		st := k.db.class(class)
		if st.ActiveVersion == nil || *st.ActiveVersion != version {
			t.Fatalf("%s row %+v: the version is not written", class, st)
		}
		if st.Failures != 5 || st.LastError != "unreachable" || st.LastOKAt != nil || !st.LastTryAt.Equal(tried) {
			t.Fatalf("%s row %+v: an operator's choice must not reset the failures, the error or the age", class, st)
		}
	}
}

// O3b-r1-4 and r1-12: a rollback has an effect outside the request's transaction, so a request whose answer was lost is never run again,
// and a rollback that fails does not hold up the requests behind it.
func TestARollbackWhoseAnswerIsLostIsNotRunAgain(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, rb: updates.Activated(41)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	id := k.request("rollback", "filters", "", 0)
	k.db.failSettle = errors.New("store down")
	if err := k.eng.Tick(t.Context()); err == nil {
		t.Fatal("the tick hides a lost answer")
	}
	if got := k.result(id); got != "running" {
		t.Fatalf("request is %q: it must be answered when it is taken, and not left open", got)
	}
	k.db.failSettle = nil
	k.tick()
	k.tick()
	if got := k.result(id); got != "import_failed" {
		t.Fatalf("request is %q after the store came back, want import_failed: the answer was lost", got)
	}
	if imp.rbn != 1 {
		t.Fatalf("Rollback ran %d times for one request", imp.rbn)
	}
}

func TestARollbackThatFailsDoesNotBlockTheNextRequest(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, rbErr: errors.New("importer down")}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	k.put(k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "x"}, 0, 1))
	k.tick()
	bad := k.request("rollback", "filters", "", 0)
	next := k.request("activate", "node", "node", 202612041200)
	_ = k.eng.Tick(t.Context())
	_ = k.eng.Tick(t.Context())
	if k.result(bad) != "import_failed" || k.result(next) != "ok" || imp.rbn != 1 {
		t.Fatalf("results %q %q after %d rollbacks: a failed rollback is answered once and the queue moves on", k.result(bad), k.result(next), imp.rbn)
	}
}

// O3b-r1-5 and r1-13: a staged data row whose importer never ran is offered to the importer again, and the file is not taken as "unchanged".
func TestAStagedDataVersionWhoseImporterNeverRanIsImportedByTheSameFile(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(7)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	a := k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4)
	name := k.put(a)
	// The worker stops inside the importer: the row is committed, the file is still in the inbox.
	imp.onImport = func() { panic("the worker stopped") }
	func() {
		defer func() { _ = recover() }()
		_ = k.eng.Tick(t.Context())
	}()
	imp.onImport = nil
	if b, ok := k.db.bundle("filters", 202612041200); !ok || b.State != "staged" {
		t.Fatalf("row %+v: the test did not reach the state it plants", b)
	}
	k.build(func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	k.tick()
	if b, _ := k.db.bundle("filters", 202612041200); b.State != "active" {
		t.Fatalf("row %+v: the content was never applied", b)
	}
	if len(imp.calls) != 2 {
		t.Fatalf("the importer ran %d times, want the interrupted one and the second", len(imp.calls))
	}
	for _, n := range k.inboxNames() {
		if n == name {
			t.Fatal("the file is still in the inbox after its import")
		}
	}
}

// O3b-r1-6, r1-14: a signed manifest whose fields the table cannot hold is a bad file, and the file behind it is read.
func TestATagTheTableCannotHoldIsRefusedAndTheNextFileIsRead(t *testing.T) {
	for name, tag := range map[string]string{"too long": strings.Repeat("a", 65), "a NUL": "a\x00b"} {
		t.Run(name, func(t *testing.T) {
			k := newKit(t, nil)
			k.tag = tag
			bad := k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "x"}, 0, 1)
			k.tag = ""
			good := k.archive(signv1.Kind_KIND_NODE, 202612041300, map[string]string{"f": "y"}, 0, 1)
			badName := k.put(bad)
			old := k.clock.Now().Add(-time.Hour)
			if err := os.Chtimes(filepath.Join(k.inbox, badName), old, old); err != nil {
				t.Fatal(err)
			}
			k.put(good)
			up := store.BundleUpload{ID: uuid.New(), SHA256: sum(bad), State: "received"}
			k.db.uploads = append(k.db.uploads, up)
			k.tick()
			k.tick()
			if _, ok := k.db.bundle("node", 202612041200); ok {
				t.Fatal("a manifest the table refuses was staged")
			}
			if _, ok := k.db.bundle("node", 202612041300); !ok {
				t.Fatal("the file behind the bad one was never read")
			}
			if got := k.db.uploads[0]; got.State != "failed" || got.ErrorCode != "bad_file" {
				t.Fatalf("upload row %+v, want failed with bad_file", got)
			}
		})
	}
}

func TestAFileThatKeepsFailingInTheMachineryLetsTheOthersGoFirst(t *testing.T) {
	k := newKit(t, nil)
	// The held file has the higher version, so reading it after the other is no replay.
	first := k.put(k.archive(signv1.Kind_KIND_NODE, 202612041300, map[string]string{"f": "x"}, 0, 1))
	old := k.clock.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(k.inbox, first), old, old); err != nil {
		t.Fatal(err)
	}
	k.put(k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "y"}, 0, 1))
	k.db.failStage = errors.New("the store refuses this row")
	for i := 0; i < 3; i++ {
		if err := k.eng.Tick(t.Context()); err == nil {
			t.Fatal("a failing file is not reported")
		}
	}
	k.db.failStage = nil
	k.tick()
	if _, ok := k.db.bundle("node", 202612041200); !ok {
		t.Fatal("the file behind the one that kept failing is still waiting")
	}
	if _, ok := k.db.bundle("node", 202612041300); ok {
		t.Fatal("the held file was read before its hold ended")
	}
	k.clock.Add(16 * time.Minute)
	k.tick()
	if _, ok := k.db.bundle("node", 202612041300); !ok {
		t.Fatal("the held file is never read again")
	}
}

// O3b-r1-7: the same data file a second time is no change, though the panel has published a higher version since.
func TestTheSameGeoipFileAgainIsNotAFailure(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_GEOIP, result: updates.Activated(202612041201)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	a := k.archive(signv1.Kind_KIND_GEOIP, 202612041201, map[string]string{"country.mmdb": "c"}, 4)
	k.put(a)
	k.tick()
	// Publish wrote its own row above the file's.
	k.db.bundles = append(k.db.bundles, store.Bundle{ID: uuid.New(), Kind: "geoip", Version: 202612041202, State: "active"})
	k.put(a)
	up := store.BundleUpload{ID: uuid.New(), SHA256: sum(a), State: "received"}
	k.db.uploads = append(k.db.uploads, up)
	k.tick()
	if st := k.db.class("geoip"); st.Failures != 0 || st.LastError != "" {
		t.Fatalf("class row %+v: the same file again is no change and no failure", st)
	}
	if got := k.db.uploads[0]; got.State != "taken" {
		t.Fatalf("upload row %+v, want taken", got)
	}
}

// O3b-r1-8: a failed alert write is logged by its own stage.
func TestAFailedAlertIsLoggedByItsStage(t *testing.T) {
	var buf bytes.Buffer
	k := newKit(t, func(c *updates.Config) { c.Log = slog.New(slog.NewTextHandler(&buf, nil)) })
	st := k.db.status["node"]
	st.Failures = 3
	k.db.status["node"] = st
	k.db.failAlert = errors.New("store timeout")
	_ = k.eng.Tick(t.Context())
	if !strings.Contains(buf.String(), "stage=alerts") {
		t.Fatalf("log %q: the stage of a failed alert is not named", buf.String())
	}
}

// O3b-r1-11: the signer is judged by the signatures that verify. A garbage signature under the offline key's id, put before the panel's own
// good one, must not turn a panel-signed bundle into an offline one. Since CB1 a filters bundle under the panel's key alone is refused outright
// (p6-catalog 13), so the garbage would pass for an offline signature exactly when such a bundle is taken: the filters case proves it is not, the
// geoip case (a kind the panel's key may sign) shows the column says panel.
func TestAGarbageSignatureUnderAnOfflineKeyIdDoesNotMakeABundleOffline(t *testing.T) {
	t.Run("geoip is staged and the signer is panel", func(t *testing.T) {
		imp := &recImporter{kind: signv1.Kind_KIND_GEOIP, result: updates.Activated(7)}
		k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
		k.garbage = []int{4}
		k.put(k.archive(signv1.Kind_KIND_GEOIP, 202612041200, map[string]string{"country.mmdb": "c"}, 3))
		k.tick()
		b, ok := k.db.bundle("geoip", 202612041200)
		if !ok || b.Signer != "panel" {
			t.Fatalf("row %+v (%v): signed by the panel's key alone, so the signer is panel", b, ok)
		}
	})
	t.Run("filters is refused, not taken as offline", func(t *testing.T) {
		imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(7)}
		k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
		k.garbage = []int{4}
		k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 3))
		k.tick()
		if len(imp.calls) != 0 {
			t.Fatal("a garbage signature under the offline key's id let the panel's own filters bundle reach its importer")
		}
		if b, ok := k.db.bundle("filters", 202612041200); ok {
			t.Fatalf("row %+v: the refused bundle must leave no row", b)
		}
		if st := k.db.class("filters"); st.LastError != "signature" {
			t.Fatalf("class row %+v: want the code signature", st)
		}
	})
}

func TestABundleWithOnlyAGarbageOfflineSignatureIsRefused(t *testing.T) {
	k := newKit(t, nil)
	k.garbage = []int{4}
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}))
	k.tick()
	if len(k.db.bundles) != 0 {
		t.Fatal("a bundle with no valid signature was staged")
	}
}

// O3b-r1-16: the file a hint brings is of the hint's kind.
func TestAMirrorHintOfOneKindCannotDeliverAnotherKind(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(7)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	a := k.archive(signv1.Kind_KIND_FILTERS, 202612050000, map[string]string{"sources.json": "{}"}, 4)
	g := &fakeGetter{bodies: map[string][]byte{
		"https://mirror.test/index.json":                              []byte(`{"node":{"version":202612050000,"file":"n.ctrlz","size":` + strconv.Itoa(len(a)) + `}}`),
		"https://mirror.test/n.ctrlz":                                 a,
		"https://api.github.com/repos/XTLS/Xray-core/releases/latest": []byte(`{"tag_name":"v1.2"}`),
	}}
	k.build(func(c *updates.Config) {
		c.Importers = []updates.Importer{imp}
		c.Release, c.MirrorBase = g, "https://mirror.test"
	})
	k.tick()
	if len(imp.calls) != 0 || len(k.db.bundlesOf("filters")) != 0 {
		t.Fatal("a filters bundle came in through the hint of the node class")
	}
	if st := k.db.class("node"); st.Failures != 1 || st.LastError != "signature" {
		t.Fatalf("node row %+v, want one failure", st)
	}
}

// O3b-r1-15: a tree that holds none of the versions the store names, and has never been marked as the tree, is not read as every file lost.
func TestAnEmptyTreeThatWasNeverTheTreeFailsNoRow(t *testing.T) {
	k := newKit(t, nil)
	k.db.bundles = []store.Bundle{
		{ID: uuid.New(), Kind: "geoip", Version: 4, State: "previous"},
		{ID: uuid.New(), Kind: "geoip", Version: 5, State: "active"},
		{ID: uuid.New(), Kind: "filters", Version: 9, State: "active"},
	}
	// The start fails on this tree, every pass, and does no work (O3b-r2-5; the retention never runs).
	if err := k.eng.Tick(t.Context()); err == nil {
		t.Fatal("the pass over a tree that is not the tree reports nothing")
	}
	k.clock.Add(2 * time.Hour)
	if err := k.eng.Tick(t.Context()); err == nil {
		t.Fatal("the second pass went on")
	}
	for _, b := range k.db.bundles {
		if b.State == "failed" {
			t.Fatalf("row %+v was failed because its directory was not there", b)
		}
	}
	if len(k.db.bundles) != 3 {
		t.Fatalf("%d rows left of 3: the retention deleted what the start failed", len(k.db.bundles))
	}
}

func TestATreeThatLostOneDirectoryStillFailsItsRow(t *testing.T) {
	k := newKit(t, nil)
	k.put(k.archive(signv1.Kind_KIND_NODE, 202612041200, map[string]string{"f": "x"}, 0, 1))
	k.put(k.archive(signv1.Kind_KIND_NODE, 202612041300, map[string]string{"f": "y"}, 0, 1))
	k.tick()
	k.tick()
	if err := os.RemoveAll(filepath.Join(k.bundles, "node", "202612041200")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(k.bundles, "node", "202612041300")); err != nil {
		t.Fatal(err)
	}
	k.build(nil)
	k.tick()
	if b, _ := k.db.bundle("node", 202612041200); b.State != "failed" || b.ErrorCode != "files_missing" {
		t.Fatalf("row %+v: the tree is the one the worker marked, so a missing directory is a failed row", b)
	}
}
