package updates_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// A run that fetched nothing (p6-ops 6.7). The same rules are held over real Postgres, with the real fetcher and the embedded registry, in
// internal/app/emptyrun_e2e_test.go.

// emptyKit is an engine whose filters fetch answers *answer, and whose importer would activate version 9 if it were ever run.
func emptyKit(t *testing.T, answer *error) (*kit, *recImporter) {
	t.Helper()
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(9)}
	k := newKit(t, func(c *updates.Config) {
		c.Importers = []updates.Importer{imp}
		c.Catalog = &fakeGetter{}
		c.Fetchers = map[updates.Class]updates.FetchFunc{updates.ClassFilters: func(context.Context, fetch.Getter, string) error { return *answer }}
	})
	return k, imp
}

// lastGood puts a last success ago before the epoch into the filters row.
func lastGood(k *kit, ago time.Duration) time.Time {
	at := epoch.Add(-ago)
	st := k.db.status["filters"]
	st.LastOKAt, st.State = &at, "ok"
	k.db.status["filters"] = st
	return at
}

// Every source off: the run is no success and no failure, and the class turns stale at the matrix's age with update_stale naming why.
//
// Mutations: the sentinel recorded as a success (last_ok_at moves, the importer runs, no alert at 8 days); recorded as a failure (failures
// counts and update_failed follows); next_try_at not moved (the class is tried at every pass); the fetch request answered ok.
func TestARunWithNoSourceOnIsNoSuccessAndTheClassTurnsStale(t *testing.T) {
	answer := updates.ErrNoSource
	k, imp := emptyKit(t, &answer)
	const day = 24 * time.Hour
	ok := lastGood(k, time.Hour)
	k.tick()
	st := k.db.class("filters")
	if st.LastError != "no_source" || st.Failures != 0 || st.State != "ok" || !st.LastOKAt.Equal(ok) {
		t.Fatalf("row %+v, want no_source with the last success unmoved and no failure", st)
	}
	if st.LastTryAt == nil || !st.LastTryAt.Equal(epoch) || st.NextTryAt == nil || !st.NextTryAt.Equal(epoch.Add(24*time.Hour)) {
		t.Fatalf("row %+v, want this try recorded and the next one an interval later", st)
	}
	if len(imp.calls) != 0 {
		t.Fatalf("the importer was run for a fetch that asked no source: %d calls", len(imp.calls))
	}
	for i := 0; i < 8; i++ {
		k.clock.Add(24*time.Hour + time.Minute)
		k.tick()
	}
	st = k.db.class("filters")
	if st.State != "stale" || st.Failures != 0 || !st.LastOKAt.Equal(ok) {
		t.Fatalf("row %+v after 8 days with no source, want stale", st)
	}
	if al := k.db.openAlerts("update_stale"); len(al) != 1 || al[0].Key != "filters" || !strings.Contains(string(al[0].Params), `"code":"no_source"`) {
		t.Fatalf("update_stale alerts %+v, want one for filters that names no_source", al)
	}
	if al := k.db.openAlerts("update_failed"); len(al) != 0 {
		t.Fatalf("update_failed for a run that failed at nothing: %+v", al)
	}
	id := k.request("fetch", "", "filters", 0)
	k.tick()
	if got := k.result(id); got != "no_source" {
		t.Fatalf("the fetch request answered %q, want no_source", got)
	}
}

// A source on and not yet due: only the times move. Mutations: the run recorded as a success (last_ok_at moves and the failures go);
// a code written for a healthy class; the request answered ok.
func TestARunWithNothingDueMovesOnlyTheTimes(t *testing.T) {
	answer := updates.ErrNothingDue
	k, imp := emptyKit(t, &answer)
	ok := lastGood(k, 3*time.Hour)
	st := k.db.status["filters"]
	st.Failures, st.LastError, st.State = 2, "unreachable", "failing"
	k.db.status["filters"] = st
	k.tick()
	st = k.db.class("filters")
	if st.Failures != 2 || st.LastError != "unreachable" || st.State != "failing" || !st.LastOKAt.Equal(ok) {
		t.Fatalf("row %+v, want the failures, the code and the last success as they were", st)
	}
	if st.LastTryAt == nil || !st.LastTryAt.Equal(epoch) || !st.NextTryAt.Equal(epoch.Add(24*time.Hour)) || len(imp.calls) != 0 {
		t.Fatalf("row %+v with %d importer calls, want the try times moved and no import", st, len(imp.calls))
	}
	id := k.request("fetch", "", "filters", 0)
	k.tick()
	if got := k.result(id); got != "nothing_due" {
		t.Fatalf("the fetch request answered %q, want nothing_due", got)
	}
}

// The word about the switches ends when a source is on again, and it never covers a version that waits for a person.
//
// Mutations: no_source kept on a row whose sources are on; no_source written over held, which hides the reason from the page.
func TestTheNoSourceWordEndsAndNeverCoversAHeldVersion(t *testing.T) {
	answer := updates.ErrNoSource
	k, _ := emptyKit(t, &answer)
	k.tick()
	if st := k.db.class("filters"); st.LastError != "no_source" || st.State != "never" {
		t.Fatalf("row %+v, want never with no_source", st)
	}
	answer = updates.ErrNothingDue
	k.clock.Add(24*time.Hour + time.Minute)
	k.tick()
	if st := k.db.class("filters"); st.LastError != "" {
		t.Fatalf("row %+v: a source is on again and the page still says none is", st)
	}

	st := k.db.status["filters"]
	st.LastError, st.AvailableNote = "held", "licence"
	k.db.status["filters"] = st
	answer = updates.ErrNoSource
	k.clock.Add(24*time.Hour + time.Minute)
	k.tick()
	if st := k.db.class("filters"); st.LastError != "held" || st.AvailableNote != "licence" {
		t.Fatalf("row %+v, want the held version and its reason kept", st)
	}
}

// The dates an empty run wrote are repaired once, at the start where filters and services stop being online (rule 3).
//
// Mutations: no repair (the class stays fresh for ever); the last success not taken from the active bundle; the state not judged again;
// the repair run at every start (the later bundle import's time is thrown away); geoip repaired too, whose fetches were real.
func TestAStartThatTakesAClassOfflineRepairsItsFalseSuccess(t *testing.T) {
	falseOK := epoch.Add(-time.Hour)
	activated := epoch.Add(-20 * 24 * time.Hour)
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(9)}
	services := &recImporter{kind: signv1.Kind_KIND_SERVICES, result: updates.Activated(9)}
	geoip := &recImporter{kind: signv1.Kind_KIND_GEOIP, result: updates.Activated(9)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp, services, geoip} })
	for _, class := range []string{"filters", "services", "geoip"} {
		st := k.db.status[class]
		at := falseOK
		st.Online, st.LastOKAt, st.State = true, &at, "ok"
		k.db.status[class] = st
	}
	at := activated
	k.db.bundles = append(k.db.bundles, store.Bundle{Kind: "filters", Version: 4, State: "active", ActivatedAt: &at})
	// The tree must hold what the rows name, or the start waits for a mount.
	if err := os.MkdirAll(filepath.Join(k.bundles, "filters", "4"), 0o755); err != nil {
		t.Fatal(err)
	}
	k.tick()
	st := k.db.class("filters")
	if st.Online || st.LastOKAt == nil || !st.LastOKAt.Equal(activated) || st.State != "stale" {
		t.Fatalf("filters %+v, want offline, last success the active bundle's and stale", st)
	}
	if al := k.db.openAlerts("update_stale"); len(al) != 1 || al[0].Key != "filters" {
		t.Fatalf("update_stale alerts %+v, want one for filters", al)
	}
	if st := k.db.class("services"); st.Online || st.LastOKAt != nil || st.State != "never" {
		t.Fatalf("services %+v with no active bundle, want no last success", st)
	}
	if st := k.db.class("geoip"); st.LastOKAt == nil || !st.LastOKAt.Equal(falseOK) {
		t.Fatalf("geoip %+v: its fetches were real and its date must stay", st)
	}

	later := epoch.Add(-time.Minute)
	st = k.db.status["filters"]
	st.LastOKAt = &later
	k.db.status["filters"] = st
	k.build(func(c *updates.Config) { c.Importers = []updates.Importer{imp, services, geoip} })
	k.clock.Add(time.Minute)
	k.tick()
	if st := k.db.class("filters"); !st.LastOKAt.Equal(later) {
		t.Fatalf("a second start moved the last success to %v", st.LastOKAt)
	}
}
