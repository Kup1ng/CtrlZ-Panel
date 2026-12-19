package updates_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// T-361: the scheduled failures of a class are tested above with no active version, so nothing there asks whether the version that is
// already active survives them. It must: a source that is down for a week is an alert and a status page, never a loss of what the nodes
// are being told. The row, its files, the class's active version and the files' bytes are the same after every failure, the alert rises
// once however many failures follow, and a success closes it without touching the version.
func TestAnActiveVersionSurvivesScheduledFailuresOfItsClass(t *testing.T) {
	const version = 202612041200
	var failWith error = &fetch.Error{Code: fetch.CodeUnreachable}
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(version)}
	k := newKit(t, func(c *updates.Config) {
		c.Importers = []updates.Importer{imp}
		c.Catalog = &fakeGetter{}
		c.Fetchers = map[updates.Class]updates.FetchFunc{updates.ClassFilters: func(context.Context, fetch.Getter, string) error { return failWith }}
	})
	files := map[string]string{"sources.json": `{"v":1}`}
	k.put(k.archive(signv1.Kind_KIND_FILTERS, version, files, 4))
	k.tick() // the file is imported and made active; the class's first scheduled try fails in the same pass

	rows := k.db.bundlesOf("filters")
	if len(rows) != 1 || rows[0].State != "active" || rows[0].Version != version {
		t.Fatalf("rows after the import: %+v", rows)
	}
	before := rows[0]
	dir := filepath.Join(k.bundles, "filters", "202612041200")
	bytesOf := func() map[string]string {
		t.Helper()
		got := map[string]string{}
		for _, n := range []string{"sources.json", "manifest.json"} {
			b, err := os.ReadFile(filepath.Join(dir, n))
			if err != nil {
				t.Fatalf("a file of the active version is gone: %v", err)
			}
			got[n] = string(b)
		}
		return got
	}
	filesBefore := bytesOf()
	if filesBefore["sources.json"] != files["sources.json"] {
		t.Fatalf("the file on disk is not the one imported: %q", filesBefore["sources.json"])
	}

	// survives holds what must not move; imports is how many times the importer was reached (the inbox file, and a fetch that worked).
	survives := func(step string, imports int) {
		t.Helper()
		now := k.db.bundlesOf("filters")
		if len(now) != 1 || !reflect.DeepEqual(now[0], before) {
			t.Fatalf("%s: the rows of the kind changed: %+v, was %+v", step, now, before)
		}
		if got := bytesOf(); !reflect.DeepEqual(got, filesBefore) {
			t.Fatalf("%s: the files of the active version changed", step)
		}
		if st := k.db.class("filters"); st.ActiveVersion == nil || *st.ActiveVersion != version {
			t.Fatalf("%s: the class no longer names the active version: %+v", step, st)
		}
		if len(imp.calls) != imports {
			t.Fatalf("%s: the importer ran %d times, want %d: a failed fetch must never reach it", step, len(imp.calls), imports)
		}
		if !k.stagingEmpty() {
			t.Fatalf("%s: a try left its staging directory", step)
		}
	}

	if st := k.db.class("filters"); st.Failures != 1 || st.LastError != "unreachable" {
		t.Fatalf("after the first failure %+v", st)
	}
	survives("first failure", 1)
	if n := len(k.db.openAlerts("update_failed")); n != 0 {
		t.Fatalf("%d alerts after one failure, want none", n)
	}
	for i, wait := range []time.Duration{16 * time.Minute, 61 * time.Minute, 6*time.Hour + time.Minute} {
		k.clock.Add(wait)
		k.tick()
		if st := k.db.class("filters"); st.Failures != i+2 {
			t.Fatalf("failure %d: %+v", i+2, st)
		}
		survives("a failure in the streak", 1)
	}
	if al := k.db.openAlerts("update_failed"); len(al) != 1 || al[0].Key != "filters" {
		t.Fatalf("alerts %+v after the streak, want exactly one for filters", al)
	}
	// More failures past the first alert add no second one.
	for i := 0; i < 2; i++ {
		k.clock.Add(25 * time.Hour)
		k.tick()
		survives("a failure after the alert", 1)
	}
	if al := k.db.openAlerts("update_failed"); len(al) != 1 {
		t.Fatalf("alerts %+v after more failures, want still one", al)
	}

	// The source comes back: the streak, the alert and the backoff end, and the active version is the one it was.
	failWith = nil
	k.clock.Add(25 * time.Hour)
	k.tick()
	if st := k.db.class("filters"); st.Failures != 0 || st.LastError != "" || st.State != "ok" {
		t.Fatalf("after the success %+v", st)
	}
	survives("success", 2)
	if n := len(k.db.openAlerts("update_failed")); n != 0 {
		t.Fatalf("%d alerts stay open after the class recovered", n)
	}
}
