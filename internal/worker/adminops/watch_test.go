package adminops

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// memDB is the rows the watch reads and the alerts it leaves, in memory. It enforces what the real table does: one open alert of a kind and
// a key, and a close only for a kind on the list of the function.
type memDB struct {
	now     time.Time
	at      time.Time
	status  *opsrec.Status
	raw     []byte
	good    map[string]time.Time
	upgrade bool
	failRead,
	failRaise bool
	open     map[string]string // kind to key
	raised   map[string]int
	closeAsk []string
}

func (m *memDB) Do(_ context.Context, fn func(Tx) error) error { return fn(m) }

func (m *memDB) OpsStatusGet() (time.Time, time.Time, []byte, bool, error) {
	if m.failRead {
		return time.Time{}, time.Time{}, nil, false, errors.New("read")
	}
	if m.status == nil && m.raw == nil {
		return time.Time{}, m.now, nil, false, nil
	}
	b := m.raw
	if m.status != nil {
		b, _ = json.Marshal(m.status)
	}
	return m.at, m.now, b, true, nil
}
func (m *memDB) OpsLastGood() ([]store.OpsGood, error) {
	var out []store.OpsGood
	for k, t := range m.good {
		out = append(out, store.OpsGood{Kind: k, FinishedAt: t})
	}
	return out, nil
}
func (m *memDB) OpsUpgradeFailed() (bool, error) { return m.upgrade, nil }
func (m *memDB) AlertOnce(sev, kind string, key closed.Key, p closed.Params) (bool, error) {
	if m.failRaise {
		return false, errors.New("raise")
	}
	if key.String() != "panel" || sev == "" {
		return false, errors.New("bad key or severity")
	}
	var params struct{ Reason string }
	if err := json.Unmarshal(p.JSON(), &params); err != nil || params.Reason != kind {
		return false, errors.New("params do not name the kind")
	}
	if _, open := m.open[kind]; open {
		return false, nil
	}
	m.open[kind] = key.String()
	m.raised[kind]++
	return true, nil
}
func (m *memDB) WorkerAlertClose(kind string, key closed.Key) (int, error) {
	m.closeAsk = append(m.closeAsk, kind)
	if _, ok := m.open[kind]; ok && m.open[kind] == key.String() {
		delete(m.open, kind)
		return 1, nil
	}
	return 0, nil
}

func rig(t *testing.T) (*Watch, *memDB) {
	t.Helper()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	m := &memDB{now: now, at: now, good: map[string]time.Time{}, open: map[string]string{}, raised: map[string]int{}}
	w, err := New(Config{DB: m, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return w, m
}

func healthy(now time.Time) *opsrec.Status {
	ts := func(d time.Duration) string { return now.Add(-d).Format(opsrec.TimeLayout) }
	return &opsrec.Status{
		At: ts(0), Initialised: true, RecipientHash: "ab" + "cdef0123456789", Recipients: []string{"abcdef0123456789"}, ArmedAt: ts(30 * 24 * time.Hour),
		WindowFrom: ts(24 * time.Hour), WindowTo: ts(time.Minute), FreeBytes: 90, TotalBytes: 100,
		AckedAt: ts(time.Hour), CompleteSetAt: ts(2 * time.Hour), AckedLine: 5,
	}
}

func (m *memDB) goodNow() {
	for _, k := range []string{"base", "clickhouse", "rehearsal"} {
		m.good[k] = m.now.Add(-time.Hour)
	}
}

func TestAHealthyHostRaisesNothing(t *testing.T) {
	w, m := rig(t)
	m.status = healthy(m.now)
	m.goodNow()
	if err := w.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(m.open) != 0 {
		t.Fatalf("open %v", m.open)
	}
	if len(m.closeAsk) != len(opsrec.AllAlerts())-1 {
		t.Fatalf("%d close asks: every kind but backup_recipients_changed is closed when its condition is gone", len(m.closeAsk))
	}
}

func TestADeadTimerRaisesStaleAndKeepsWhatWasOpen(t *testing.T) {
	w, m := rig(t)
	m.status = healthy(m.now)
	m.status.GapAt = m.now.Add(-time.Hour).Format(opsrec.TimeLayout)
	m.goodNow()
	if err := w.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.open["backup_gap"]; !ok {
		t.Fatal("the gap is not raised")
	}
	// The host goes quiet for 20 minutes: only the stale alert is added, and the gap is not ended.
	m.at = m.now.Add(-20 * time.Minute)
	m.closeAsk = nil
	if err := w.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.open["backup_status_stale"]; !ok {
		t.Fatal("no stale alert")
	}
	if _, ok := m.open["backup_gap"]; !ok {
		t.Fatal("a quiet host ended the gap alert")
	}
	if len(m.closeAsk) != 0 {
		t.Fatalf("closes asked while the row is stale: %v", m.closeAsk)
	}
	// The host is back and the gap is over: the stale alert and the gap alert end.
	m.at, m.status = m.now, healthy(m.now)
	if err := w.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(m.open) != 0 {
		t.Fatalf("open %v", m.open)
	}
}

func TestEachConditionRaisesItsKindOnceWithItsSeverity(t *testing.T) {
	w, m := rig(t)
	st := healthy(m.now)
	st.GapAt = m.now.Add(-time.Hour).Format(opsrec.TimeLayout)
	f := false
	st.AuditOK = &f
	st.FreeBytes = 5
	st.AckedAt, st.CompleteSetAt = "", ""
	m.status = st
	m.goodNow()
	m.upgrade = true
	for i := 0; i < 3; i++ {
		if err := w.Step(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	for _, k := range []string{"backup_gap", "audit_chain_broken", "backup_disk", "backup_no_offsite", "upgrade_failed"} {
		if m.raised[k] != 1 {
			t.Errorf("%s raised %d times", k, m.raised[k])
		}
	}
	if len(m.open) != 5 {
		t.Fatalf("open %v", m.open)
	}
}

func TestOnlyBaseAndClickHouseLateComeFromTheRuns(t *testing.T) {
	w, m := rig(t)
	m.status = healthy(m.now)
	m.good["base"] = m.now.Add(-27 * time.Hour)
	m.good["clickhouse"] = m.now.Add(-27 * time.Hour)
	m.good["rehearsal"] = m.now.Add(-33 * 24 * time.Hour)
	if err := w.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"backup_base_late", "backup_clickhouse_late", "rehearsal_late"} {
		if m.raised[k] != 1 {
			t.Errorf("%s: %d", k, m.raised[k])
		}
	}
}

// An alert that only an ack ends is raised once per change and the watch never closes it, even when the 24 hours are over.
func TestRecipientsChangedIsRaisedOncePerChangeAndNeverClosed(t *testing.T) {
	w, m := rig(t)
	st := healthy(m.now)
	st.RecipientsChangedAt = m.now.Add(-time.Hour).Format(opsrec.TimeLayout)
	m.status = st
	m.goodNow()
	ctx := context.Background()
	if err := w.Step(ctx); err != nil {
		t.Fatal(err)
	}
	// The admin acks it (the row is closed by their own path); the next looks must not raise the same change again.
	delete(m.open, "backup_recipients_changed")
	if err := w.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if m.raised["backup_recipients_changed"] != 1 {
		t.Fatalf("raised %d times for one change", m.raised["backup_recipients_changed"])
	}
	// A second change raises again.
	st.RecipientsChangedAt = m.now.Add(-time.Minute).Format(opsrec.TimeLayout)
	if err := w.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if m.raised["backup_recipients_changed"] != 2 {
		t.Fatalf("raised %d times for two changes", m.raised["backup_recipients_changed"])
	}
	for _, k := range m.closeAsk {
		if k == "backup_recipients_changed" {
			t.Fatal("the watch asked to close an alert that only an ack ends")
		}
	}
}

func TestNoStatusRowMeansNoBackupAlerts(t *testing.T) {
	w, m := rig(t)
	if err := w.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(m.open) != 0 {
		t.Fatalf("a host that was never installed raised %v", m.open)
	}
	// A row that does not read is judged by its age alone.
	m.raw, m.at = []byte(`{"at": 5`), m.now.Add(-time.Hour)
	if err := w.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.open["backup_status_stale"]; !ok || len(m.open) != 1 {
		t.Fatalf("open %v", m.open)
	}
}

func TestAFailedReadRaisesAndClosesNothing(t *testing.T) {
	w, m := rig(t)
	m.open["backup_gap"] = "panel"
	m.failRead = true
	if err := w.Step(context.Background()); err == nil {
		t.Fatal("a failed read is silent")
	}
	if len(m.closeAsk) != 0 || len(m.open) != 1 {
		t.Fatalf("a failed read changed alerts: %v %v", m.closeAsk, m.open)
	}
}

func TestEveryAlertKindOfTheTableIsAKindOfTheMigration(t *testing.T) {
	// The migration teaches worker_alert_close these names (0169, 0170) except backup_recipients_changed, which only an ack ends; a kind the watch raises and ends itself, and not on the list, could never be closed.
	want := []string{"backup_status_stale", "backup_wal_late", "backup_base_late", "backup_clickhouse_late", "backup_gap", "backup_no_recipient",
		"backup_recipients_changed", "backup_verify_failed", "audit_chain_broken", "backup_no_offsite", "backup_offsite_late", "backup_disk",
		"old_data_volume", "rehearsal_late", "upgrade_failed"}
	got := opsrec.AllAlerts()
	if len(got) != len(want) {
		t.Fatalf("%d kinds", len(got))
	}
	for i, k := range got {
		if string(k) != want[i] {
			t.Errorf("kind %d is %s, the migration lists %s", i, k, want[i])
		}
	}
}

// A fresh row that does not decode raises the stale alert and ends nothing: its age is the age of the last write, so waiting for it to age
// would leave a broken writer silent for ever (P7B6-r1-18).
func TestAFreshRowThatDoesNotDecodeRaisesStaleAndKeepsWhatWasOpen(t *testing.T) {
	w, m := rig(t)
	m.status = healthy(m.now)
	m.status.GapAt = m.now.Add(-time.Hour).Format(opsrec.TimeLayout)
	m.goodNow()
	if err := w.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	m.status, m.raw = nil, []byte(`{"waiting":"not a number"}`)
	m.closeAsk = nil
	if err := w.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.open["backup_status_stale"]; !ok {
		t.Fatal("a fresh row that cannot be read raised nothing")
	}
	if _, ok := m.open["backup_gap"]; !ok || len(m.closeAsk) != 0 {
		t.Fatalf("the unreadable row ended an alert: open %v, closes %v", m.open, m.closeAsk)
	}
}
