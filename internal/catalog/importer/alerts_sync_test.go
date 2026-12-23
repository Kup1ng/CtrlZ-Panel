package importer

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
)

// T-361 (p6-catalog 5.5 and 6.6): the alerts that follow rows (a source past its age, a filter that is unavailable, a sentinel drop) and the alert of a
// build that failed, on the in-memory database. Each test names the mutation it fails on.

func (r *rig) sync() {
	r.t.Helper()
	r.cat.syncAlerts(context.Background())
}

func (r *rig) sourceState(id string) string {
	r.t.Helper()
	s, ok := r.db.sources[id]
	if !ok {
		r.t.Fatalf("no source row %s", id)
	}
	return s.State
}

func (r *rig) staleOpen(id string) bool { return r.db.alertOpen(AlertSourceStale, srcKey(id)) }

func (r *rig) buildFailedOpen() bool {
	return r.db.alertOpen(AlertBuildFailed, closed.NewKey(scopeBuild))
}

// alertCount reads the count an open alert of a source or filter carries.
func (r *rig) alertCount(kind, id string) int {
	r.t.Helper()
	r.db.mu.Lock()
	defer r.db.mu.Unlock()
	raw, ok := r.db.alertParams[kind+"|"+srcKey(id).String()]
	if !ok {
		r.t.Fatalf("no open %s for %s", kind, id)
	}
	var p paramsOf
	if err := json.Unmarshal(raw, &p); err != nil {
		r.t.Fatalf("params of %s: %v", kind, err)
	}
	if p.Subject != AlertID(id) {
		r.t.Fatalf("the alert names subject %v, want %v", p.Subject, AlertID(id))
	}
	return p.Count
}

// ageOf is the instant the age of an accepted revision is measured from (its upstream time, else its fetch).
func ageOf(rev *fakeRev) time.Time {
	if rev.UpstreamTime != nil {
		return *rev.UpstreamTime
	}
	return rev.FetchedAt
}

// A source whose accepted revision is older than its max_age gets the state `stale` and the warning, exactly past the age and not at it; a fresh accepted
// revision puts both back (5.5 row 2, 6.6). The registry gives nocoin 365 days.
//
// Mutations that fail it: the alert raised at the age itself (>= for >); no state written (the row stays `ok` beside an open alert); the state never put
// back (the row stays `stale` after the fresh revision); the alert raised for a source that is fresh or has no accepted revision; the age read from the
// registry's other source.
func TestASourcePastItsMaxAgeIsStaleAndAFreshRevisionClearsIt(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 100)))
	acc := r.acceptedOf("nocoin")
	src, _ := r.reg.Get("nocoin")
	maxAge := src.MaxAge.Std()
	if acc == nil || maxAge != 365*24*time.Hour {
		t.Fatalf("setup: accepted %v, max_age %v", acc, maxAge)
	}
	at := ageOf(acc)

	r.db.now = at.Add(maxAge)
	r.sync()
	if r.staleOpen("nocoin") || r.sourceState("nocoin") != stateOK {
		t.Fatalf("a source exactly at its max_age is stale: alert %v, state %s", r.staleOpen("nocoin"), r.sourceState("nocoin"))
	}
	r.db.now = at.Add(maxAge + time.Second)
	r.sync()
	if !r.staleOpen("nocoin") || r.sourceState("nocoin") != stateStale {
		t.Fatalf("a source past its max_age: alert %v, state %s, want an open alert and `stale`", r.staleOpen("nocoin"), r.sourceState("nocoin"))
	}
	if r.staleOpen("hagezi/light") || r.sourceState("hagezi/light") != stateOK {
		t.Errorf("a source with no accepted revision is stale: alert %v, state %s", r.staleOpen("hagezi/light"), r.sourceState("hagezi/light"))
	}
	// A second sync changes nothing: the alert stays one and the state stays.
	r.sync()
	if !r.staleOpen("nocoin") || r.sourceState("nocoin") != stateStale {
		t.Errorf("a second sync undid the stale state")
	}

	// A fresh accepted revision (5% more names, no hold) closes the alert and the state is `ok` again.
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, r.db.now, hosts("a", 100)+hosts("b", 5)))
	if fresh := r.acceptedOf("nocoin"); fresh == nil || fresh.ID == acc.ID {
		t.Fatalf("setup: the fresh revision was not accepted")
	}
	if r.staleOpen("nocoin") || r.sourceState("nocoin") != stateOK {
		t.Fatalf("after a fresh revision: alert %v, state %s, want none and `ok`", r.staleOpen("nocoin"), r.sourceState("nocoin"))
	}
}

// New Domains goes stale after 72 hours and any other source after 30 days when its registry entry says nothing (5.5, 6.6). The limit is the registry's
// max_age, read for both ids as the rig's real registry gives it (the parse test of the registry owns the default itself); the edges are exact: the age
// itself is not stale, a second more is.
//
// Mutations that fail it: the limit read from another source's entry or a constant that differs from the registry's (the sync is checked at the
// registry's value, a second either side); >= for >.
func TestStaleEdgesOfNewDomainsAndOfTheDefaultAge(t *testing.T) {
	for _, c := range []struct {
		id    string
		limit time.Duration
	}{{"hagezi-nrd", 72 * time.Hour}, {"hagezi/light", 30 * 24 * time.Hour}} {
		t.Run(c.id, func(t *testing.T) {
			r := newRig(t, baseMap())
			r.step()
			if s, ok := r.reg.Get(c.id); !ok || s.MaxAge.Std() != c.limit {
				t.Fatalf("setup: the registry gives %s the age %v, want %v", c.id, s.MaxAge.Std(), c.limit)
			}
			if _, ok := r.db.sources[c.id]; !ok {
				t.Fatalf("setup: no row for %s", c.id)
			}
			rev := r.putRev(c.id, revAccepted, nil, "")
			r.db.now = rev.FetchedAt.Add(c.limit - time.Second)
			r.sync()
			if r.staleOpen(c.id) || r.sourceState(c.id) != stateOK {
				t.Fatalf("stale a second before its age")
			}
			r.db.now = rev.FetchedAt.Add(c.limit)
			r.sync()
			if r.staleOpen(c.id) || r.sourceState(c.id) != stateOK {
				t.Fatalf("stale at its age")
			}
			r.db.now = rev.FetchedAt.Add(c.limit + time.Second)
			r.sync()
			if !r.staleOpen(c.id) || r.sourceState(c.id) != stateStale {
				t.Fatalf("not stale a second past its age: alert %v, state %s", r.staleOpen(c.id), r.sourceState(c.id))
			}
		})
	}
}

// A stale source keeps the state of a failed check or a held revision, which the admin must see first (5.5: the alert says the rest), a source turned off
// is not stale, and the sync never rewrites the state of a check it did not read (the compare-and-set).
//
// Mutations that fail it: the switch that moves a source whatever state the sync read (a `failing` or `held` source becomes `stale`, and the failure the
// admin must see first is hidden); a disabled source left `stale`; an alert raised for a disabled source. The compare-and-set of the statement itself
// (`AND state = $2`) cannot be seen here, since the sync only emits a move from the state it read: TestCatalogSourceStateMoveIsGuardedAndACheckKeepsStale
// owns it over Postgres.
func TestStaleNeverOverridesFailingOrHeldAndASourceOffIsNotStale(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 100)))
	r.db.now = ageOf(r.acceptedOf("nocoin")).Add(366 * 24 * time.Hour)

	for _, st := range []string{stateFailing, stateHeld} {
		r.db.sources["nocoin"].State = st
		r.sync()
		if !r.staleOpen("nocoin") || r.sourceState("nocoin") != st {
			t.Fatalf("a stale source in state %s: alert %v, state %s, want the alert and the state kept", st, r.staleOpen("nocoin"), r.sourceState("nocoin"))
		}
	}
	r.db.sources["nocoin"].State = stateOK
	r.sync()
	if r.sourceState("nocoin") != stateStale {
		t.Fatalf("an ok source past its age is %s", r.sourceState("nocoin"))
	}
	r.db.sources["nocoin"].Enabled = false
	r.sync()
	if r.staleOpen("nocoin") || r.sourceState("nocoin") != stateOK {
		t.Fatalf("a source that is off: alert %v, state %s, want none and `ok`", r.staleOpen("nocoin"), r.sourceState("nocoin"))
	}
}

// A source that is checked daily and brings the same bytes stays stale while its upstream file is older than max_age: a 304 or an unchanged body does not
// make it fresh (6.3: only last_success_at moves), and the sync after the check marks it again, so the admin's page does not show `ok` for a source whose
// file stopped changing.
//
// The row is never written `ok` in between (F1 of the P6G5 review): the check of a stale source that brings the same bytes, or a 304, keeps `stale`, so the
// source does not flap stale, ok, stale on every period and the badge never reads `ok` for the rest of the step. The writes of the state are counted.
//
// Mutations that fail it: the age read from last_success_at; the check's `ok` left on the row after the step; the check's `ok` written over a `stale` row
// even when the sync marks it again afterwards (the count of `ok` writes below).
//
// The fake in fakedb_test.go mirrors the store's CASE (`ok` over `stale` stays `stale`), so this test proves the importer's calls and the sync. Removing
// the CASE from qCatalogSourceChecked is owned by TestCatalogSourceStateMoveIsGuardedAndACheckKeepsStale in internal/store (a container test), which stays
// in the required GitHub run so that mutation has a gate.
func TestAnUnchangedBodyDoesNotMakeAStaleSourceFresh(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	body := hosts("a", 100)
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, body))
	r.db.now = ageOf(r.acceptedOf("nocoin")).Add(366 * 24 * time.Hour)
	r.sync()
	if r.sourceState("nocoin") != stateStale {
		t.Fatalf("setup: %s", r.sourceState("nocoin"))
	}
	r.db.stateWrites["nocoin"] = nil
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, r.db.now, body))
	if !r.staleOpen("nocoin") || r.sourceState("nocoin") != stateStale {
		t.Fatalf("the same body again: alert %v, state %s, want it still stale", r.staleOpen("nocoin"), r.sourceState("nocoin"))
	}
	r.importFilters(notModifiedOf(t, "nocoin", testLicence, r.db.now))
	if !r.staleOpen("nocoin") || r.sourceState("nocoin") != stateStale {
		t.Fatalf("a 304: alert %v, state %s, want it still stale", r.staleOpen("nocoin"), r.sourceState("nocoin"))
	}
	if w := r.db.stateWrites["nocoin"]; len(w) < 2 {
		t.Fatalf("setup: the two checks wrote the state %d times, want one write each", len(w))
	}
	for i, st := range r.db.stateWrites["nocoin"] {
		if st != stateStale {
			t.Errorf("write %d of the state of a stale source whose check brought nothing new is %q, want it kept stale (writes %v)", i, st, r.db.stateWrites["nocoin"])
		}
	}
}

// notModifiedOf is the directory of a fetch run whose answer for a source was 304: the entry and the licence, no data file (6.2).
func notModifiedOf(t *testing.T, id, licence string, at time.Time) fstest.MapFS {
	t.Helper()
	dir := strings.ReplaceAll(id, "/", "~")
	e := fetcher.Entry{ID: id, Result: fetcher.ResultNotModified, FetchedAt: at, ETag: `"v1"`,
		Licence: &fetcher.Blob{Name: fetcher.LicenceFile, SHA256: zeroSHA, Size: int64(len(licence))}}
	m, err := json.Marshal(fetcher.Manifest{Version: 1, Class: source.ClassFilters, Sources: []fetcher.Entry{e}})
	if err != nil {
		t.Fatal(err)
	}
	return fstest.MapFS{
		fetcher.ManifestName:            {Data: m},
		dir + "/" + fetcher.LicenceFile: {Data: gzBytes(t, licence)},
	}
}

// catalog_build_failed (critical, scope build): a build that the floors refuse raises it, the version in force stays current, and a later release closes
// it (6.6, 6.4). The second import runs with the floors on (Lab off), as the worker's wiring has them.
//
// Mutations that fail it: failStaged that does not raise the alert; a refused build that replaces the current version; afterRelease that does not close
// the alert.
func TestARefusedBuildRaisesBuildFailedAndALaterReleaseClosesIt(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 60)))
	before := currentOf(r.db)
	if before == 0 || r.buildFailedOpen() {
		t.Fatalf("setup: current %d, alert %v", before, r.buildFailedOpen())
	}

	r.cat.cfg.Lab = false
	r.db.now = t0.Add(time.Hour)
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, r.db.now, hosts("a", 60)+hosts("b", 3)))
	if !r.buildFailedOpen() {
		t.Fatalf("a refused build raised no catalog_build_failed")
	}
	if cur := currentOf(r.db); cur != before {
		t.Errorf("the current version moved from %d to %d on a refused build", before, cur)
	}
	failed := 0
	for _, v := range r.db.versions {
		if v.State == stateFailed {
			failed++
		}
	}
	if failed != 1 {
		t.Errorf("%d failed versions, want the one refused build", failed)
	}

	// The same inputs are not built again, so the alert stays until something releases (6.6: until a release).
	r.db.now = t0.Add(2 * time.Hour)
	r.step()
	if !r.buildFailedOpen() {
		t.Errorf("the alert closed without a release")
	}

	r.cat.cfg.Lab = true
	r.db.now = t0.Add(3 * time.Hour)
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, r.db.now, hosts("a", 60)+hosts("c", 3)))
	if cur := currentOf(r.db); cur == before || cur == 0 {
		t.Fatalf("the later import released no version (current %d, was %d)", cur, before)
	}
	if r.buildFailedOpen() {
		t.Errorf("a release left catalog_build_failed open")
	}
}

// The second crash of the same build raises the alert and is not retried; a later release closes it (6.4, 6.6). The first crash raises none (that is
// TestStagedVersionAtStartIsFailedAsCrashed).
//
// Mutations that fail it: crashedTwice never set (n >= 2 off by one); the retry built a third time; the alert that stays after a release.
func TestASecondCrashOfTheSameBuildRaisesBuildFailed(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 60)))
	first := currentOf(r.db)
	r.db.versions[first].State = stateStaged
	r.db.versions[first].Trigger = TriggerAdmin
	for _, v := range r.db.versions {
		if v.State == "previous" {
			v.State = "current"
		}
	}
	r.db.now = t0.Add(time.Hour)
	r.step() // the first crash, and the retry
	retry := currentOf(r.db)
	if retry == 0 || retry == first {
		t.Fatalf("setup: the retry was not released (current %d, staged %d)", retry, first)
	}
	if r.buildFailedOpen() {
		t.Fatalf("setup: one crash raised the alert")
	}

	// The retry dies too: its row is found staged at the next start, with the same inputs as the one that crashed before it.
	r.db.versions[retry].State = stateStaged
	versions := len(r.db.versions)
	r.db.now = t0.Add(2 * time.Hour)
	r.step()
	if v := r.db.versions[retry]; v.State != stateFailed || !strings.Contains(string(v.Report), `"crashes":2`) {
		t.Fatalf("the retry after its crash: state %s, report %s", v.State, v.Report)
	}
	if !r.buildFailedOpen() {
		t.Fatalf("a second crash of the same build raised no catalog_build_failed")
	}
	if len(r.db.versions) != versions {
		t.Errorf("the build that crashed twice was built again: %d versions, was %d", len(r.db.versions), versions)
	}

	r.db.now = t0.Add(3 * time.Hour)
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, r.db.now, hosts("a", 60)+hosts("c", 3)))
	if r.buildFailedOpen() {
		t.Errorf("a release left catalog_build_failed open")
	}
}

// A build that misses a raw file of an accepted revision raises the alert and builds nothing (3.3); it stays until a release, and the files coming back is
// not one.
//
// Mutations that fail it: the missing-files branch that returns without the alert; a build that goes on over the missing file.
func TestAMissingRawFileRaisesBuildFailedAndBuildsNothing(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 60)))
	before, versions := currentOf(r.db), len(r.db.versions)
	if r.buildFailedOpen() {
		t.Fatalf("setup: the alert is open")
	}
	r.removeAcceptedFiles("nocoin")
	r.db.now = t0.Add(2 * time.Hour)
	r.step()
	if !r.buildFailedOpen() {
		t.Fatalf("a build with a file missing raised no catalog_build_failed")
	}
	if currentOf(r.db) != before || len(r.db.versions) != versions {
		t.Errorf("a build ran over a missing file: current %d (was %d), %d versions (was %d)", currentOf(r.db), before, len(r.db.versions), versions)
	}
}

// The hourly step finds a table of the current version gone from the disk: it raises catalog_build_failed and builds again (3.3, hourly.go
// rebuildMissingTables). The rebuild releases here (the rig has the floors off), which closes the alert, so the raise is read from the count of alerts
// that were opened; a rebuild that is refused leaves it open, as TestARefusedBuildRaisesBuildFailedAndALaterReleaseClosesIt reads.
//
// Mutations that fail it: rebuildMissingTables that does not raise the alert (raised stays 0); one that raises it and does not build (the table stays
// missing and the current version does not move); one that raises it on every step whatever the disk holds (the first step below).
func TestAMissingTableOfTheCurrentVersionRaisesBuildFailedAndIsBuiltAgain(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 60)))
	before := currentOf(r.db)
	tables := r.db.tables[before]
	if before == 0 || len(tables) == 0 {
		t.Fatalf("setup: current %d with %d tables", before, len(tables))
	}
	key := AlertBuildFailed + "|" + closed.NewKey(scopeBuild).String()
	r.db.now = t0.Add(2 * time.Hour)
	r.step()
	if r.db.raised[key] != 0 || currentOf(r.db) != before {
		t.Fatalf("a step over a complete disk raised the alert %d times and moved the current version to %d", r.db.raised[key], currentOf(r.db))
	}

	if err := r.cat.cfg.Disk.RemoveTable(hexOf(tables[0].Hash)); err != nil {
		t.Fatal(err)
	}
	if r.cat.cfg.Disk.HasTable(tables[0].Hash, tables[0].Size) {
		t.Fatalf("setup: the table is still on the disk")
	}
	r.db.now = t0.Add(4 * time.Hour)
	r.step()
	if r.db.raised[key] != 1 {
		t.Fatalf("a missing table raised catalog_build_failed %d times, want once", r.db.raised[key])
	}
	if cur := currentOf(r.db); cur == before || cur == 0 {
		t.Errorf("the missing table was not built again: current %d, was %d", cur, before)
	}
	for _, tb := range r.db.tables[currentOf(r.db)] {
		if !r.cat.cfg.Disk.HasTable(tb.Hash, tb.Size) {
			t.Errorf("a table of the rebuilt version is missing from the disk")
		}
	}
	if r.buildFailedOpen() {
		t.Errorf("the release of the rebuild left catalog_build_failed open")
	}
}

// catalog_filter_unavailable (warning, per filter): a filter whose default mode has no entries is unavailable at the release, and the alert follows it and
// closes when a source of the mode is accepted (5.5 row 5, 6.6, 6.5 item 6). crypto/standard is fed by nocoin among others.
//
// Mutations that fail it: the release that never writes `unavailable` (the state stays `available` with no source); the alert read from another filter's
// state; the alert that stays after a source is accepted; the state that stays `unavailable` after it.
func TestAFilterWithoutASourceIsUnavailableWithItsAlertUntilOneIsAccepted(t *testing.T) {
	r := newRig(t, baseMap())
	r.step() // the base alone: no filter has a source with an accepted revision
	if st := r.filterState("crypto"); st != "unavailable" {
		t.Fatalf("crypto with no accepted source is %q, want unavailable", st)
	}
	if !r.db.alertOpen(AlertFilterUnavailable, srcKey("crypto")) {
		t.Fatalf("an unavailable filter raised no alert")
	}
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 60)))
	if st := r.filterState("crypto"); st != "available" {
		t.Fatalf("crypto with an accepted source is %q, want available", st)
	}
	if r.db.alertOpen(AlertFilterUnavailable, srcKey("crypto")) {
		t.Errorf("the alert stayed after a source was accepted")
	}
	// A filter whose source is turned off again is unavailable after the next release: the alert comes back.
	r.db.sources["nocoin"].Enabled = false
	r.db.now = t0.Add(2 * time.Hour)
	r.step()
	if st := r.filterState("crypto"); st != "unavailable" || !r.db.alertOpen(AlertFilterUnavailable, srcKey("crypto")) {
		t.Errorf("a filter whose only source is off: state %q, alert %v, want unavailable with its alert", st, r.db.alertOpen(AlertFilterUnavailable, srcKey("crypto")))
	}
}

func (r *rig) filterState(id string) string {
	r.t.Helper()
	for _, f := range r.db.filters {
		if f.ID == id {
			return f.State
		}
	}
	r.t.Fatalf("no filter %s", id)
	return ""
}

// catalog_sentinel (warning, per filter): the current version's report says how many entries a filter dropped for a sentinel host, the alert carries the
// count, and the next report with none closes it (6.4 item 1, 6.6). The base's sentinels name google.com, which crypto may not block.
//
// Mutations that fail it: the alert never raised from the report; a count of 1 whatever the report says; the alert read from an older version's report;
// the alert that stays after a report without the line.
func TestASentinelDropRaisesItsAlertWithTheCountAndTheNextReportClosesIt(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 60)))
	if r.db.alertOpen(AlertSentinel, srcKey("crypto")) {
		t.Fatalf("setup: a list with no sentinel host raised the alert")
	}

	r.db.now = t0.Add(time.Hour)
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, r.db.now, hosts("a", 60)+"0.0.0.0 google.com\n"))
	want := reportSentinelCount(t, r, "crypto")
	if want < 1 {
		t.Fatalf("setup: the report of the current version counts %d sentinel drops for crypto", want)
	}
	if !r.db.alertOpen(AlertSentinel, srcKey("crypto")) {
		t.Fatalf("a sentinel drop raised no alert")
	}
	if got := r.alertCount(AlertSentinel, "crypto"); got != want {
		t.Errorf("the alert carries the count %d, the report says %d", got, want)
	}

	r.db.now = t0.Add(2 * time.Hour)
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, r.db.now, hosts("a", 60)+hosts("b", 3)))
	if reportSentinelCount(t, r, "crypto") != 0 {
		t.Fatalf("setup: the next report still counts a sentinel drop")
	}
	if r.db.alertOpen(AlertSentinel, srcKey("crypto")) {
		t.Errorf("the alert stayed after a report with no sentinel line")
	}
}

// reportSentinelCount is what the report of the current version says, read the way syncAlerts reads it.
func reportSentinelCount(t *testing.T, r *rig, filter string) int {
	t.Helper()
	cur := currentOf(r.db)
	if cur == 0 {
		t.Fatalf("no current version")
	}
	var rep struct {
		Alerts []struct {
			Kind   string
			Filter string
			Count  int
		}
	}
	if err := json.Unmarshal(r.db.versions[cur].Report, &rep); err != nil {
		t.Fatalf("report of version %d: %v", cur, err)
	}
	n := 0
	for _, a := range rep.Alerts {
		if a.Kind == AlertSentinel && a.Filter == filter {
			n += a.Count
		}
	}
	return n
}
