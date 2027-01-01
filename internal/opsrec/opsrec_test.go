package opsrec

import (
	"strings"
	"testing"
	"time"
)

const goodRun = `{"v":1,"run":{"id":"0192f0a0-1111-7222-8333-444455556666","kind":"base","state":"ok","started_at":"2026-12-01T01:30:00Z","finished_at":"2026-12-01T01:41:00Z","version":"1.2.3","detail":{"bytes":123456,"objects":1,"timeline":1,"note":"two checks"}}}`

func TestDecodeAcceptsTheClosedShape(t *testing.T) {
	rec, err := Decode(strings.NewReader(goodRun))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Run == nil || rec.Run.Kind != KindBase || rec.Status != nil {
		t.Fatalf("decoded %+v", rec)
	}
	st := `{"v":1,"status":{"at":"2026-12-01T10:00:00Z","initialised":true,"waiting":0,"free_bytes":5,"total_bytes":10,"newest":{"base":{"at":"2026-12-01T01:41:00Z","size":9}},"recipients":["0123456789abcdef"]}}`
	if _, err := Decode(strings.NewReader(st)); err != nil {
		t.Fatal(err)
	}
}

func TestDecodeRefusesWhatTheShapeDoesNotAllow(t *testing.T) {
	cases := map[string]string{
		"unknown field":          strings.Replace(goodRun, `"v":1`, `"v":1,"x":1`, 1),
		"a second value":         goodRun + goodRun,
		"text after":             goodRun + " junk",
		"both":                   `{"v":1,"run":{},"status":{}}`,
		"neither":                `{"v":1}`,
		"wrong version":          strings.Replace(goodRun, `"v":1`, `"v":2`, 1),
		"unknown kind":           strings.Replace(goodRun, `"base"`, `"wal"`, 1),
		"not a uuid":             strings.Replace(goodRun, "0192f0a0-1111-7222-8333-444455556666", "not-a-uuid", 1),
		"finished while running": strings.Replace(goodRun, `"state":"ok"`, `"state":"running"`, 1),
		"no finish":              strings.Replace(goodRun, `"finished_at":"2026-12-01T01:41:00Z",`, "", 1),
		"free text":              strings.Replace(goodRun, "two checks", "a phone 09123456789; drop table\\n", 1),
		"a nested value":         strings.Replace(goodRun, `"objects":1`, `"objects":{"a":1}`, 1),
		"a float":                strings.Replace(goodRun, `"objects":1`, `"objects":1.5`, 1),
		"a bad key":              strings.Replace(goodRun, `"objects"`, `"Objects"`, 1),
		"a bad version":          strings.Replace(goodRun, "1.2.3", "1 2", 1),
		"a bad status time":      `{"v":1,"status":{"at":"yesterday"}}`,
		"a bad newest kind":      `{"v":1,"status":{"at":"2026-12-01T10:00:00Z","newest":{"repo":{"at":"2026-12-01T10:00:00Z","size":1}}}}`,
		"a key in a fingerprint": `{"v":1,"status":{"at":"2026-12-01T10:00:00Z","recipients":["age1abcdefghijklmnopqrstuvwxyz"]}}`,
		"over the cap":           `{"v":1,"run":{"id":"0192f0a0-1111-7222-8333-444455556666","kind":"base","state":"ok","started_at":"2026-12-01T01:30:00Z","finished_at":"2026-12-01T01:41:00Z","detail":{"a":"` + strings.Repeat("x", MaxRecord) + `"}}}`,
	}
	for name, in := range cases {
		if _, err := Decode(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func ptr(b bool) *bool { return &b }

var t0 = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

func healthy() Facts {
	return Facts{
		Now: t0, StatusAt: t0.Add(-time.Minute),
		Status: &Status{
			At: "2026-12-10T11:59:00Z", Initialised: true, RecipientHash: strings.Repeat("a", 64), ArmedAt: "2026-11-01T00:00:00Z",
			WindowTo: "2026-12-10T11:59:00Z", FreeBytes: 60, TotalBytes: 100, AckedAt: "2026-12-10T11:50:00Z", CompleteSetAt: "2026-12-10T02:00:00Z",
			VerifyOK: ptr(true), AuditOK: ptr(true),
		},
		LastGood: map[Kind]time.Time{KindBase: t0.Add(-10 * time.Hour), KindClickHouse: t0.Add(-8 * time.Hour), KindRehearsal: t0.Add(-5 * 24 * time.Hour)},
	}
}

func TestConditionsHealthyHoldsNothing(t *testing.T) {
	if got := Conditions(healthy()); len(got) != 0 {
		t.Fatalf("a healthy host holds %v", got)
	}
}

// Each row of the table of 9.5 has its own case, and each case plants one fault in a healthy host, so a condition that never fires, or fires
// for the next one's fault, fails here.
func TestConditionsOneFaultOneAlert(t *testing.T) {
	cases := []struct {
		name  string
		plant func(*Facts)
		want  AlertKind
	}{
		{"the status row is old", func(f *Facts) { f.StatusAt = t0.Add(-16 * time.Minute) }, AlertStatusStale},
		{"a segment waits", func(f *Facts) { f.Status.OldestWaitingAt = "2026-12-10T11:40:00Z" }, AlertWALLate},
		{"the window ended", func(f *Facts) { f.Status.WindowTo = "2026-12-10T11:30:00Z" }, AlertWALLate},
		{"no good base", func(f *Facts) { f.LastGood[KindBase] = t0.Add(-27 * time.Hour) }, AlertBaseLate},
		{"no base ever, armed long ago", func(f *Facts) { delete(f.LastGood, KindBase) }, AlertBaseLate},
		{"no clickhouse run", func(f *Facts) { f.LastGood[KindClickHouse] = t0.Add(-27 * time.Hour) }, AlertClickHouseLate},
		{"a gap", func(f *Facts) { f.Status.GapAt = "2026-12-10T10:00:00Z" }, AlertGap},
		{"no recipient", func(f *Facts) { f.Status.RecipientHash = "" }, AlertNoRecipient},
		{"recipients changed", func(f *Facts) { f.Status.RecipientsChangedAt = "2026-12-10T01:00:00Z" }, AlertRecipientsChanged},
		{"verify failed", func(f *Facts) { f.Status.VerifyOK = ptr(false) }, AlertVerifyFailed},
		{"a segment differs", func(f *Facts) { f.Status.Conflicts = 1 }, AlertVerifyFailed},
		{"retention held back", func(f *Facts) { f.Status.RetentionHeld = true }, AlertVerifyFailed},
		{"the audit chain broke", func(f *Facts) { f.Status.AuditOK = ptr(false) }, AlertAuditChainBroken},
		{"a head was not signed", func(f *Facts) { f.Status.HeadUnsigned = true }, AlertAuditChainBroken},
		{"never acknowledged", func(f *Facts) { f.Status.AckedAt, f.Status.CompleteSetAt = "", "" }, AlertNoOffsite},
		{"the ack is old", func(f *Facts) { f.Status.AckedAt = "2026-12-09T10:00:00Z" }, AlertOffsiteLate},
		{"the complete set is old", func(f *Facts) { f.Status.CompleteSetAt = "2026-12-08T00:00:00Z" }, AlertOffsiteLate},
		{"the disk is full", func(f *Facts) { f.Status.FreeBytes = 19 }, AlertDisk},
		{"the old volume goes", func(f *Facts) { f.Status.OldVolumeEndsAt = "2026-12-11T12:00:00Z" }, AlertOldDataVolume},
		{"no rehearsal", func(f *Facts) { f.LastGood[KindRehearsal] = t0.Add(-33 * 24 * time.Hour) }, AlertRehearsalLate},
		{"an upgrade failed", func(f *Facts) { f.UpgradeFailed = true }, AlertUpgradeFailed},
	}
	for _, tc := range cases {
		f := healthy()
		tc.plant(&f)
		got := Conditions(f)
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("%s: got %v, want [%s]", tc.name, got, tc.want)
		}
	}
}

func TestConditionsBoundaries(t *testing.T) {
	f := healthy()
	f.StatusAt = t0.Add(-StaleAfter) // exactly 15 minutes is not older than 15 minutes
	if got := Conditions(f); len(got) != 0 {
		t.Errorf("15 minutes: %v", got)
	}
	f = healthy()
	f.Status.FreeBytes = 20 // exactly 20 percent is not under 20 percent
	if got := Conditions(f); len(got) != 0 {
		t.Errorf("20 percent: %v", got)
	}
	f = healthy()
	f.Status.RecipientsChangedAt = "2026-12-09T12:00:00Z" // exactly 24 hours ago: the window is over
	if got := Conditions(f); len(got) != 0 {
		t.Errorf("24 hours: %v", got)
	}
}

func TestStaleStatusHidesTheRest(t *testing.T) {
	f := healthy()
	f.StatusAt = t0.Add(-time.Hour)
	f.Status.GapAt = "2026-12-10T10:00:00Z"
	f.Status.Conflicts = 3
	if got := Conditions(f); len(got) != 1 || got[0] != AlertStatusStale {
		t.Fatalf("an old row judges only its age: %v", got)
	}
}

func TestNoRowAndNoInitHoldNoBackupAlert(t *testing.T) {
	if got := Conditions(Facts{Now: t0}); len(got) != 0 {
		t.Fatalf("a host with no row: %v", got)
	}
	// An upgrade that failed shows without any status row.
	if got := Conditions(Facts{Now: t0, UpgradeFailed: true}); len(got) != 1 || got[0] != AlertUpgradeFailed {
		t.Fatalf("%v", got)
	}
	f := healthy()
	f.Status.Initialised = false
	f.LastGood = nil
	if got := Conditions(f); len(got) != 0 {
		t.Fatalf("before init nothing is late: %v", got)
	}
}

func TestEveryAlertHasASeverityAndAKindThatIsValid(t *testing.T) {
	seen := map[AlertKind]bool{}
	for _, k := range AllAlerts() {
		if !k.Valid() || seen[k] {
			t.Fatalf("%s repeats or is invalid", k)
		}
		seen[k] = true
		if s := k.Severity(); s != "warning" && s != "critical" {
			t.Fatalf("%s severity %q", k, s)
		}
	}
	if AlertKind("backup_other").Valid() || len(seen) != 15 {
		t.Fatal("the closed set is the 15 kinds of 9.5")
	}
}

func TestRehearsalDue(t *testing.T) {
	f := healthy()
	if got, want := RehearsalDueAt(f), f.LastGood[KindRehearsal].Add(28*24*time.Hour); !got.Equal(want) {
		t.Fatalf("due %v want %v", got, want)
	}
	delete(f.LastGood, KindRehearsal)
	if RehearsalDueAt(f).IsZero() {
		t.Fatal("a host that never rehearsed is due from the time it was armed")
	}
}

func TestPageFoldsAlertsToProblemsWorstFirst(t *testing.T) {
	got := Problems([]AlertKind{AlertNoOffsite, AlertBaseLate, AlertWALLate, AlertGap, AlertAuditChainBroken, AlertRecipientsChanged, AlertOldDataVolume})
	want := []Problem{ProblemAuditChainBroken, ProblemGap, ProblemLate, ProblemNoOffSite}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%v", got)
		}
	}
	if PageState(got, true) != "audit_chain_broken" || PageState(nil, false) != "never_run" || PageState(nil, true) != "ok" {
		t.Fatal("state")
	}
	// Every alert of the table is either a problem of the page or named as one the page leaves to another place.
	leave := map[AlertKind]bool{AlertRecipientsChanged: true, AlertOldDataVolume: true, AlertUpgradeFailed: true}
	for _, a := range AllAlerts() {
		if _, ok := ProblemOf(a); !ok && !leave[a] {
			t.Errorf("%s is on no page problem and not on the left-out list", a)
		}
	}
}

func TestARowThatDoesNotDecodeHoldsTheStaleAlertAtOnce(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if got := Conditions(Facts{Now: now, StatusAt: now.Add(-time.Hour)}); len(got) != 1 || got[0] != AlertStatusStale {
		t.Fatalf("%v", got)
	}
	// A fresh row that does not read is not silence either: its age is the age of the last write (P7B6-r1-18).
	if got := Conditions(Facts{Now: now, StatusAt: now}); len(got) != 1 || got[0] != AlertStatusStale {
		t.Fatalf("%v", got)
	}
}

// A window that ends later than now (the end of a base a clock running ahead dated, when there is no other) is not believed: the newest
// wal line says whether WAL still comes. Mutations: the future window taken as fresh; always late.
func TestAWindowDatedAheadIsNotBelieved(t *testing.T) {
	f := healthy()
	f.Status.WindowTo = "2027-02-01T00:00:00Z"
	f.Status.Newest = map[string]Newest{"wal": {At: "2026-12-10T11:55:00Z"}}
	if got := Conditions(f); len(got) != 0 {
		t.Errorf("WAL that comes: %v", got)
	}
	for _, at := range []string{"2026-12-08T11:55:00Z", "2027-02-01T00:00:00Z"} {
		f.Status.Newest = map[string]Newest{"wal": {At: at}}
		if got := Conditions(f); len(got) != 1 || got[0] != AlertWALLate {
			t.Errorf("the newest wal line of %s: %v", at, got)
		}
	}
	f.Status.Newest = nil
	if got := Conditions(f); len(got) != 1 || got[0] != AlertWALLate {
		t.Errorf("no wal line: %v", got)
	}
}
