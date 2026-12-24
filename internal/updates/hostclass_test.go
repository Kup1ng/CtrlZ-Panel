package updates_test

import (
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// The worker writes the manifest version of the newest good host run of the classes panel and os into update_status.active_version, and only
// when it differs; the other classes and the rest of the row are left alone (p7-admin-ops 10.9 item 8).
// Mutation: dropping the line in Tick leaves both rows nil; folding another class's run into a row, or a version of 0, fails the last checks.
func TestHostClassFoldSetsActiveVersion(t *testing.T) {
	k := newKit(t, nil)
	active := func(class string) *int64 { return k.db.status[class].ActiveVersion }
	k.tick()
	if active("panel") != nil || active("os") != nil {
		t.Fatalf("no run, yet panel %v os %v", active("panel"), active("os"))
	}
	k.db.hostRuns = map[string]int64{"panel": 202612011200, "os": 202611201200, "filters": 5, "node": 9}
	k.tick()
	if v := active("panel"); v == nil || *v != 202612011200 {
		t.Fatalf("panel active_version %v", v)
	}
	// The os column names the set the nodes are offered, which the importer writes; the host's own set is judged apart from it, so the fold
	// does not write it (two writers of one column made it flip).
	if v := active("os"); v != nil {
		t.Fatalf("os active_version %v was written from the host's run", *v)
	}
	// A run record for a class the host does not run is no news: filters and node keep what they had.
	if active("filters") != nil || active("node") != nil {
		t.Errorf("filters %v node %v were written from a host run", active("filters"), active("node"))
	}
	// The class row is otherwise as it was: the try, the failures and the error belong to the scheduler.
	if st := k.db.status["panel"]; st.Failures != 0 || st.LastError != "" || st.LastTryAt != nil {
		t.Errorf("the fold changed more than active_version: %+v", st)
	}
	// A later good panel run moves it.
	k.db.hostRuns["panel"] = 202612151200
	k.tick()
	if v := active("panel"); v == nil || *v != 202612151200 {
		t.Fatalf("after a later upgrade: %v", active("panel"))
	}
	// A version of zero or less never reaches the row (a record without one).
	k.db.hostRuns["panel"] = 0
	k.tick()
	if v := active("panel"); v == nil || *v != 202612151200 {
		t.Errorf("a zero version overwrote panel: %v", active("panel"))
	}
}

const (
	relV1 = int64(202612010000)
	relV2 = int64(202612050000)
)

func hasOpen(k *kit, kind, class string) bool {
	for _, a := range k.db.openAlerts(kind) {
		if a.Key == class {
			return true
		}
	}
	return false
}

// A panel host that took the release the mirror named: the class row and its info alert follow the upgrade in the same pass, not at the next
// daily try of the mirror (T-360, 10.9 item 8). Before it, the hint is newer than the host's run and the alert is open.
// Mutation: dropping the clearing of available_version in foldHostRun leaves both the row and the alert for up to a day.
func TestPanelHostRunToTheHintedReleaseClosesTheAvailableAlert(t *testing.T) {
	k := newKit(t, nil)
	g := &fakeGetter{bodies: map[string][]byte{
		"https://mirror.test/index.json":                              []byte(`{"panel":{"version":202612050000,"file":"p.ctrlz","size":10}}`),
		"https://api.github.com/repos/XTLS/Xray-core/releases/latest": []byte(`{"tag_name":"v1.2"}`),
	}}
	k.db.hostRuns = map[string]int64{"panel": relV1}
	k.build(func(c *updates.Config) { c.Release, c.MirrorBase = g, "https://mirror.test" })
	k.tick()
	if st := k.db.class("panel"); st.ActiveVersion == nil || *st.ActiveVersion != relV1 {
		t.Fatalf("the run of the host is not folded in before the first try: %+v", st)
	}
	if st := k.db.class("panel"); st.AvailableVersion != "202612050000" || st.ActiveVersion == nil || *st.ActiveVersion != relV1 || !hasOpen(k, "update_available", "panel") {
		t.Fatalf("before the upgrade: %+v, alerts %+v", st, k.db.openAlerts("update_available"))
	}
	// `ctrlz upgrade` to that release ends ok; the worker has the run and no daily try is due.
	k.db.hostRuns["panel"] = relV2
	k.tick()
	if st := k.db.class("panel"); st.AvailableVersion != "" || st.ActiveVersion == nil || *st.ActiveVersion != relV2 {
		t.Errorf("after the upgrade the row is %+v", st)
	}
	if hasOpen(k, "update_available", "panel") {
		t.Error("the alert stayed open after the host took the release")
	}
	// A hint that is newer again opens it again at the next try.
	g.bodies["https://mirror.test/index.json"] = []byte(`{"panel":{"version":202612090000,"file":"p.ctrlz","size":10}}`)
	k.clock.Add(25 * time.Hour)
	k.tick()
	if st := k.db.class("panel"); st.AvailableVersion != "202612090000" || !hasOpen(k, "update_available", "panel") {
		t.Errorf("a newer hint: %+v", st)
	}
}

// The os class has two facts: the set the panel stages for the nodes (update_status.active_version, written by the importer) and the set the
// panel host runs (its newest os run). A hint that the bundles hold but the host has not installed is available; the host's number never
// overwrites the column of the bundles; and the host taking the set closes the alert (T-360, 10.9 item 8).
// Mutation: comparing the hint with the bundles only (the old haveOf) never opens the alert; writing the host's run to active_version flips
// the column back and forth with the importer's.
func TestOSHintIsJudgedAgainstTheHostAndNotAgainstTheStagedBundles(t *testing.T) {
	g := &fakeGetter{bodies: map[string][]byte{
		"https://mirror.test/index.json":                              []byte(`{"os_debs":{"version":202612050000,"file":"o.ctrlz","size":10}}`),
		"https://api.github.com/repos/XTLS/Xray-core/releases/latest": []byte(`{"tag_name":"v1.2"}`),
	}}
	k := newKit(t, nil)
	// The set was staged for the nodes (an operator imported the file and activated it), and the panel host runs the older one.
	k.put(k.archive(signv1.Kind_KIND_OS_DEBS, uint64(relV2), map[string]string{"apply-debs.sh": "x"}, 0, 1))
	k.tick()
	k.request("activate", "os_debs", "", relV2)
	k.tick()
	if st := k.db.class("os"); st.ActiveVersion == nil || *st.ActiveVersion != relV2 {
		t.Fatalf("the staged set is not the active one of the class: %+v", st)
	}
	k.db.hostRuns = map[string]int64{"os": relV1}
	k.db.hostEnd = map[string]time.Time{"os": epoch.Add(-time.Hour)}
	k.build(func(c *updates.Config) { c.Release, c.MirrorBase = g, "https://mirror.test" })
	for i := 0; i < 3; i++ {
		k.tick()
		k.clock.Add(time.Minute)
	}
	st := k.db.class("os")
	if st.AvailableVersion != "202612050000" || !hasOpen(k, "update_available", "os") {
		t.Fatalf("the host runs %d and the hint is %d: %+v, alerts %+v", relV1, relV2, st, k.db.openAlerts("update_available"))
	}
	if st.ActiveVersion == nil || *st.ActiveVersion != relV2 {
		t.Errorf("the column of the staged set moved to %v", st.ActiveVersion)
	}
	// The host installs it.
	k.db.hostRuns["os"] = relV2
	k.tick()
	st = k.db.class("os")
	if st.AvailableVersion != "" || hasOpen(k, "update_available", "os") {
		t.Errorf("the host took the set: %+v, alerts %+v", st, k.db.openAlerts("update_available"))
	}
	if st.ActiveVersion == nil || *st.ActiveVersion != relV2 {
		t.Errorf("active_version %v", st.ActiveVersion)
	}
}

// A host that is offline has no online success, so its last upgrade is the success that gives the class an age: an os set 46 days old is stale
// (45), a panel release of the same age is not (180), and a newer run closes it (T-360 alerts, update_stale after host runs).
// Mutation: not folding the end of the run into last_ok_at leaves both classes at `never` and the alert never opens.
func TestHostRunGivesAnOfflineClassItsAgeAndStaleFollowsIt(t *testing.T) {
	k := newKit(t, nil)
	k.db.hostRuns = map[string]int64{"panel": relV1, "os": relV1}
	k.db.hostEnd = map[string]time.Time{"panel": epoch.Add(-46 * 24 * time.Hour), "os": epoch.Add(-46 * 24 * time.Hour)}
	k.tick()
	if st := k.db.class("os"); st.State != "stale" || st.LastOKAt == nil || !st.LastOKAt.Equal(epoch.Add(-46*24*time.Hour)) || !hasOpen(k, "update_stale", "os") {
		t.Errorf("os after 46 days: %+v, alerts %+v", st, k.db.openAlerts("update_stale"))
	}
	if st := k.db.class("panel"); st.State != "ok" || hasOpen(k, "update_stale", "panel") {
		t.Errorf("panel after 46 days: %+v", st)
	}
	// The panel crosses its own age: 181 days.
	k.clock.Add(135 * 24 * time.Hour)
	k.tick()
	if !hasOpen(k, "update_stale", "panel") {
		t.Errorf("panel after 181 days: %+v", k.db.class("panel"))
	}
	// An upgrade of the os that ended now ends the staleness in the same pass.
	k.db.hostRuns["os"] = relV2
	k.db.hostEnd["os"] = k.clock.Now()
	k.tick()
	if st := k.db.class("os"); st.State != "ok" || hasOpen(k, "update_stale", "os") {
		t.Errorf("os after a fresh run: %+v", st)
	}
}

// F4 of W22 C3: a host that never ran `ctrlz os upgrade` has no os run, so its set is unknown and the hint raises no update_available on a
// guess (10.9 as-built 17(b)); the first run makes it known, and a hint above that run is available. Pinned so a change to "unknown is 0"
// is a decision and not an accident.
// Mutation: treating an unknown host as version 0 opens update_available on the first pass.
func TestOSHintOnAHostWithNoOSRunRaisesNoAlertUntilItsFirstRun(t *testing.T) {
	g := &fakeGetter{bodies: map[string][]byte{
		"https://mirror.test/index.json":                              []byte(`{"os_debs":{"version":202612050000,"file":"o.ctrlz","size":10}}`),
		"https://api.github.com/repos/XTLS/Xray-core/releases/latest": []byte(`{"tag_name":"v1.2"}`),
	}}
	k := newKit(t, nil)
	k.put(k.archive(signv1.Kind_KIND_OS_DEBS, uint64(relV2), map[string]string{"apply-debs.sh": "x"}, 0, 1))
	k.tick()
	k.request("activate", "os_debs", "", relV2)
	k.tick()
	k.build(func(c *updates.Config) { c.Release, c.MirrorBase = g, "https://mirror.test" })
	for i := 0; i < 3; i++ {
		k.tick()
		k.clock.Add(time.Minute)
	}
	if st := k.db.class("os"); st.AvailableVersion != "" || hasOpen(k, "update_available", "os") {
		t.Fatalf("a host with no os run: %+v, alerts %+v", st, k.db.openAlerts("update_available"))
	}
	// Its first run, at an older set: the hint is above it and the host is behind.
	k.db.hostRuns = map[string]int64{"os": relV1}
	k.db.hostEnd = map[string]time.Time{"os": k.clock.Now().Add(-time.Hour)}
	k.clock.Add(25 * time.Hour) // the next daily try of the mirror
	for i := 0; i < 3; i++ {
		k.tick()
		k.clock.Add(time.Minute)
	}
	if !hasOpen(k, "update_available", "os") {
		t.Errorf("after the first run the host lags the hint: %+v", k.db.class("os"))
	}
}
