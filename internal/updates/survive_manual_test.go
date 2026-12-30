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
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// activeFilters is what a failed update must leave as it was: the rows of the kind, the bytes of the active version's files and the version
// the class names. It is read through the fake database and the real tree, so a mutation of either side of the engine shows.
type activeFilters struct {
	rows    []store.Bundle
	files   map[string]string
	version int64
}

// readActive takes the state of the `filters` kind for the version that is active now.
func readActive(t *testing.T, k *kit, version int64) activeFilters {
	t.Helper()
	got := map[string]string{}
	dir := filepath.Join(k.bundles, "filters", "202612041200")
	for _, n := range []string{"sources.json", "manifest.json"} {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatalf("a file of the active version is gone: %v", err)
		}
		got[n] = string(b)
	}
	st := k.db.class("filters")
	if st.ActiveVersion == nil {
		t.Fatalf("the class names no active version: %+v", st)
	}
	return activeFilters{rows: k.db.bundlesOf("filters"), files: got, version: *st.ActiveVersion}
}

// same fails the test when anything the snapshot holds has moved. Only the rows with a version in `keep` are compared, because a refused file
// may add a `failed` row of its own (the importer said no); that row is checked where a test expects it.
func (a activeFilters) same(t *testing.T, step string, now activeFilters, keep int64) {
	t.Helper()
	pick := func(rows []store.Bundle) []store.Bundle {
		var out []store.Bundle
		for _, r := range rows {
			if r.Version == keep {
				out = append(out, r)
			}
		}
		return out
	}
	if !reflect.DeepEqual(pick(a.rows), pick(now.rows)) {
		t.Fatalf("%s: the row of the active version changed: %+v, was %+v", step, pick(now.rows), pick(a.rows))
	}
	for _, r := range now.rows {
		if r.State == "active" && r.Version != keep {
			t.Fatalf("%s: another row is active: %+v", step, r)
		}
	}
	if !reflect.DeepEqual(a.files, now.files) {
		t.Fatalf("%s: the files of the active version changed", step)
	}
	if a.version != now.version {
		t.Fatalf("%s: the class names version %d, was %d", step, now.version, a.version)
	}
}

// manualKit is a filters class with one imported version, whose online source answers what failWith says (nil is a success). The first tick
// imports the file; its class try runs in the same pass and succeeds, so the class starts ok with its next try a day away and the scheduler
// takes no part in what the test does afterwards: every try below is the operator's `:fetch`.
func manualKit(t *testing.T, failWith *error) (k *kit, imp *recImporter, v1 int64, before activeFilters) {
	t.Helper()
	const version = 202612041200
	imp = &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(version)}
	k = newKit(t, func(c *updates.Config) {
		c.Importers = []updates.Importer{imp}
		c.Catalog = &fakeGetter{}
		c.Fetchers = map[updates.Class]updates.FetchFunc{updates.ClassFilters: func(context.Context, fetch.Getter, string) error { return *failWith }}
	})
	k.put(k.archive(signv1.Kind_KIND_FILTERS, version, map[string]string{"sources.json": `{"v":1}`}, 4))
	k.tick()
	if st := k.db.class("filters"); st.Failures != 0 || st.State != "ok" || st.ActiveVersion == nil || *st.ActiveVersion != version {
		t.Fatalf("the first import did not leave an ok class on %d: %+v", version, st)
	}
	return k, imp, version, readActive(t, k, version)
}

// T-361 (f), p6-ops 6.2 item 5 and 6.6: a manual `:fetch` that fails is a failed try of the class like a scheduled one. The request answers the
// code, the class row counts it, the active version, its rows and its file bytes stay, the importer is never reached, and three of them in a
// row raise exactly one update_failed that a good manual fetch closes. Mutations that fail it: runClass recording nothing for a requested try;
// a fetch request that clears the active row or its directory; an alert raised before the third failure, twice, or not closed by a success; a
// fetch request that reaches the importer with a directory the fetch function did not write.
func TestManualFetchFailuresKeepTheActiveVersionAndRaiseOneAlert(t *testing.T) {
	var failWith error
	k, imp, version, before := manualKit(t, &failWith)
	calls := len(imp.calls)
	failWith = &fetch.Error{Code: fetch.CodeUnreachable}

	manual := func() string {
		t.Helper()
		id := k.request("fetch", "", "filters", 0)
		k.tick()
		return k.result(id)
	}
	for i := 1; i <= 4; i++ {
		if got := manual(); got != "unreachable" {
			t.Fatalf("manual failure %d: the request says %q, want the failure code unreachable", i, got)
		}
		st := k.db.class("filters")
		if st.Failures != i || st.LastError != "unreachable" || st.State != "failing" || st.LastTryAt == nil {
			t.Fatalf("manual failure %d: class row %+v, want %d failures with unreachable", i, st, i)
		}
		before.same(t, "a manual failure", readActive(t, k, version), version)
		if len(imp.calls) != calls {
			t.Fatalf("manual failure %d: the importer ran %d times, want %d: a failed fetch must never reach it", i, len(imp.calls), calls)
		}
		if !k.stagingEmpty() {
			t.Fatalf("manual failure %d: the try left its staging directory", i)
		}
		wantAlerts := 0
		if i >= 3 {
			wantAlerts = 1
		}
		if al := k.db.openAlerts("update_failed"); len(al) != wantAlerts || (wantAlerts == 1 && al[0].Key != "filters") {
			t.Fatalf("manual failure %d: alerts %+v, want %d for filters", i, al, wantAlerts)
		}
	}

	// A good manual fetch is a success: the failures and the alert go, and the version is still the one it was.
	failWith = nil
	if got := manual(); got != "ok" {
		t.Fatalf("the good manual fetch says %q, want ok", got)
	}
	if st := k.db.class("filters"); st.Failures != 0 || st.LastError != "" || st.State != "ok" {
		t.Fatalf("after the good manual fetch %+v", st)
	}
	before.same(t, "a good manual fetch", readActive(t, k, version), version)
	if len(imp.calls) != calls+1 {
		t.Fatalf("the good fetch ran the importer %d times, want one more than %d", len(imp.calls), calls)
	}
	if n := len(k.db.openAlerts("update_failed")); n != 0 {
		t.Fatalf("%d update_failed alerts stay open after a good manual fetch", n)
	}
}

// The other way in to update_failed (6.6: 24 hours of failures, whatever the count) holds for tries an operator asks for too: two manual
// failures a day and an hour apart raise the one alert, and the active version is untouched. Mutation: a streak start that a manual try does not
// keep (noteStreak skipped for a requested try) leaves this at no alert.
func TestManualFetchFailuresOver24HoursRaiseTheAlert(t *testing.T) {
	var failWith error
	k, _, version, before := manualKit(t, &failWith)
	failWith = &fetch.Error{Code: fetch.CodeUnreachable}
	id := k.request("fetch", "", "filters", 0)
	k.tick()
	if got := k.result(id); got != "unreachable" {
		t.Fatalf("first manual failure says %q", got)
	}
	if n := len(k.db.openAlerts("update_failed")); n != 0 {
		t.Fatalf("%d alerts after one failure", n)
	}
	k.clock.Add(25 * time.Hour)
	id = k.request("fetch", "", "filters", 0)
	k.tick()
	if got := k.result(id); got != "unreachable" {
		t.Fatalf("second manual failure says %q", got)
	}
	if st := k.db.class("filters"); st.Failures != 2 {
		t.Fatalf("class row %+v, want two failures", st)
	}
	if al := k.db.openAlerts("update_failed"); len(al) != 1 || al[0].Key != "filters" {
		t.Fatalf("alerts %+v after 25 hours of failures, want exactly one for filters", al)
	}
	before.same(t, "two manual failures 25 hours apart", readActive(t, k, version), version)
}
