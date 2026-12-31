package hubingest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
)

// P5F: the ingest ends the alerts of a state that is over (migration 0120), and only those.

func (w *world) resolved(kind store.HubAlertKind, key string) int {
	w.amu.Lock()
	defer w.amu.Unlock()
	n := 0
	for _, r := range w.res {
		if r == string(kind)+"/"+key {
			n++
		}
	}
	return n
}

func (w *world) raised(kind store.HubAlertKind) int {
	w.amu.Lock()
	defer w.amu.Unlock()
	n := 0
	for _, a := range w.alert {
		if a == kind {
			n++
		}
	}
	return n
}

// A stream that was delayed and caught up has its alert ended once, and a delay that follows is a new alert at once: the hour that
// fire keeps between two raises of a key is forgotten when the state ends, or the second delay would be silent for an hour.
func TestADelayedStreamThatCaughtUpEndsItsAlertAndALaterDelayRaisesAgain(t *testing.T) {
	w := newWorld(t, nil)
	ctx := context.Background()
	w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil)))
	w.in.stateOnce(ctx) // the first look at the backlog; the first look of a process also ends what an earlier one left open
	ended := w.resolved(store.HubAlertIngestDelayed, "logs")
	w.clk.add(11 * time.Minute)
	w.in.stateOnce(ctx)
	if w.db.states["logs"].State != "delayed" || w.raised(store.HubAlertIngestDelayed) != 1 {
		t.Fatalf("state %+v, raised %d", w.db.states["logs"], w.raised(store.HubAlertIngestDelayed))
	}
	if n := w.resolved(store.HubAlertIngestDelayed, "logs"); n != ended {
		t.Fatalf("the alert of a stream that is delayed was ended %d times", n-ended)
	}
	w.step(streamLogs)
	w.in.stateOnce(ctx)
	if st := w.db.states["logs"].State; st != "ok" {
		t.Fatalf("state after the catch-up: %q", st)
	}
	if n := w.resolved(store.HubAlertIngestDelayed, "logs"); n != ended+1 {
		t.Fatalf("the alert of a stream that caught up was ended %d times, want 1", n-ended)
	}
	w.in.stateOnce(ctx)
	if n := w.resolved(store.HubAlertIngestDelayed, "logs"); n != ended+1 {
		t.Fatalf("a second look of a calm stream asked again: %d", n-ended)
	}
	w.sendLogs(node1, w.logBatch(2, w.row(epA, ago(w, time.Minute), nil)))
	w.in.stateOnce(ctx)
	w.clk.add(11 * time.Minute)
	w.in.stateOnce(ctx)
	if w.db.states["logs"].State != "delayed" || w.raised(store.HubAlertIngestDelayed) != 2 {
		t.Fatalf("a second delay: state %+v, raised %d, want 2", w.db.states["logs"], w.raised(store.HubAlertIngestDelayed))
	}
	// Each stream has its own key: the alert of the counters stream was never the logs stream's.
	if n := w.resolved(store.HubAlertIngestDelayed, "counters"); n != 1 {
		t.Errorf("the first look of the counters stream: %d resolutions, want 1", n)
	}
}

// ingest_stopped ends when ClickHouse answers again, for both streams the gate stopped, and not while it fails.
func TestIngestStoppedIsEndedWhenTheGateOpensAgain(t *testing.T) {
	w := newWorld(t, nil)
	ctx := context.Background()
	w.in.gate.Store(false)
	w.sink.vErr = authFailed()
	for i := 1; i <= StopAfterTries; i++ {
		w.clk.add(61 * time.Second)
		w.in.gateOpen(ctx)
	}
	w.in.stateOnce(ctx)
	if w.raised(store.HubAlertIngestStopped) != 2 {
		t.Fatalf("ingest_stopped raised %d times, want one for each stream", w.raised(store.HubAlertIngestStopped))
	}
	for _, s := range []string{"logs", "counters"} {
		if n := w.resolved(store.HubAlertIngestStopped, s); n != 0 {
			t.Fatalf("the alert of the stopped stream %s was ended %d times while the gate fails", s, n)
		}
	}
	w.sink.vErr = nil
	w.clk.add(61 * time.Second)
	if !w.in.gateOpen(ctx) {
		t.Fatal("the gate stayed closed after a good answer")
	}
	w.in.stateOnce(ctx)
	w.in.stateOnce(ctx)
	for _, s := range []string{"logs", "counters"} {
		if n := w.resolved(store.HubAlertIngestStopped, s); n != 1 {
			t.Errorf("the alert of stream %s was ended %d times after the gate opened, want 1", s, n)
		}
	}
}

// clickhouse_disk ends when the disk is clear of the line by DiskCloseMargin, not when it is back on it: a disk that crosses 20 percent
// every few seconds is one alert.
func TestClickHouseDiskIsEndedOnlyAboveItsMargin(t *testing.T) {
	w := newWorld(t, nil)
	ctx := context.Background()
	w.sink.pct = DiskLowPct - 5
	w.in.stateOnce(ctx)
	if w.raised(store.HubAlertClickHouseDisk) != 1 {
		t.Fatalf("clickhouse_disk raised %d times at %d percent free", w.raised(store.HubAlertClickHouseDisk), w.sink.pct)
	}
	for _, pct := range []int{DiskLowPct - 1, DiskLowPct, DiskLowPct + DiskCloseMargin - 1} {
		w.sink.pct = pct
		w.in.stateOnce(ctx)
		if n := w.resolved(store.HubAlertClickHouseDisk, "hub"); n != 0 {
			t.Fatalf("the alert was ended at %d percent free, inside the margin (%d times)", pct, n)
		}
	}
	w.sink.pct = DiskLowPct + DiskCloseMargin
	w.in.stateOnce(ctx)
	w.in.stateOnce(ctx)
	if n := w.resolved(store.HubAlertClickHouseDisk, "hub"); n != 1 {
		t.Fatalf("the alert was ended %d times at %d percent free, want 1", n, w.sink.pct)
	}
	w.sink.pct = DiskLowPct - 5
	w.in.stateOnce(ctx)
	if w.raised(store.HubAlertClickHouseDisk) != 2 {
		t.Fatalf("a second shortage raised %d times in all, want 2", w.raised(store.HubAlertClickHouseDisk))
	}
}

// The first look at a key after a start ends what an earlier process left open, once: the flags of a stopped or delayed stream are not
// kept over a restart, so the row would otherwise stay until an admin acknowledged it.
func TestTheFirstLookAfterAStartEndsAnAlertAnEarlierProcessLeft(t *testing.T) {
	w := newWorld(t, nil)
	ctx := context.Background()
	w.in.stateOnce(ctx)
	w.in.stateOnce(ctx)
	for _, k := range []store.HubAlertKind{store.HubAlertIngestDelayed, store.HubAlertIngestStopped} {
		for _, s := range []string{"logs", "counters"} {
			if n := w.resolved(k, s); n != 1 {
				t.Errorf("%s/%s resolved %d times by two looks of a healthy stream, want 1", k, s, n)
			}
		}
	}
	if n := w.resolved(store.HubAlertClickHouseDisk, "hub"); n != 1 {
		t.Errorf("clickhouse_disk resolved %d times by two looks of a healthy disk, want 1", n)
	}
}

// A kind that records a loss, or that is about a node's own condition and has no closer in the hub, is never resolved by the ingest.
func TestAKindWithNoEndIsNeverResolvedByTheIngest(t *testing.T) {
	w := newWorld(t, nil)
	for _, k := range []store.HubAlertKind{store.HubAlertIngestBlockDropped, store.HubAlertIngestCheckpointLost, store.HubAlertIngestWALDropped,
		store.HubAlertLogBatchRefused, store.HubAlertNodeSpoolDropping} {
		w.in.alert.fire("warning", k, "x")
		w.in.alert.ok(k, "x")
		if n := len(w.res); n != 0 {
			t.Fatalf("%s: ok asked for %d resolutions (%v)", k, n, w.res)
		}
	}
}

// A hub with no resolver (no telemetry pool) raises as it did before and never panics on the end of a state.
func TestAnIngestWithNoResolverStillRunsItsStateLoop(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.Resolve = nil })
	ctx := context.Background()
	w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil)))
	w.in.stateOnce(ctx)
	w.clk.add(11 * time.Minute)
	w.in.stateOnce(ctx)
	w.step(streamLogs)
	w.in.stateOnce(ctx)
	if w.db.states["logs"].State != "ok" || w.raised(store.HubAlertIngestDelayed) != 1 {
		t.Fatalf("state %+v, raised %d", w.db.states["logs"], w.raised(store.HubAlertIngestDelayed))
	}
}

// The kinds the ingest ends are the kinds hub_alert_close accepts. The function is the migration's text, read here, so a kind added to the
// alerter and not to a migration (a resolution that closes nothing, silently) fails this test and not a night of an open alert.
func TestTheKindsTheIngestEndsAreInTheMigrationsList(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "migrations", "postgres", "src", "0120_p5_hub_alert_close_ingest.sql"))
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	i := strings.Index(body, "ARRAY['node_stream_lost'")
	if i < 0 {
		t.Fatal("the list of hub_alert_close is not in 0120")
	}
	list := body[i : i+strings.Index(body[i:], "]::")]
	var accepted []string
	for _, m := range regexp.MustCompile(`'([a-z_]+)'`).FindAllStringSubmatch(list, -1) {
		accepted = append(accepted, m[1])
	}
	w := newWorld(t, nil)
	var ends []string
	for k := range w.in.alert.open {
		ends = append(ends, string(k))
		if !slices.Contains(accepted, string(k)) {
			t.Errorf("the ingest ends %s and hub_alert_close does not accept it", k)
		}
	}
	if len(ends) != 5 {
		t.Errorf("the ingest ends %v, want ingest_stopped, ingest_delayed, clickhouse_disk, hub_wal_full and node_log_budget", ends)
	}
	// The four records of a loss stay with an admin's ack: the function must not close them either.
	for _, k := range []store.HubAlertKind{store.HubAlertIngestBlockDropped, store.HubAlertIngestCheckpointLost, store.HubAlertIngestWALDropped, store.HubAlertLogBatchRefused} {
		if slices.Contains(accepted, string(k)) {
			t.Errorf("hub_alert_close accepts %s, a record that an admin acknowledges", k)
		}
	}
}

// hub_wal_full is keyed by the node and raised by either of its streams, so it ends only when an append has been taken and the node's other
// stream would take one too.
func TestWALFullIsEndedOnlyWhenBothStreamsOfTheNodeTakeAppends(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.LogsQuota = 2000 })
	key := node1.String()
	start := (w.clk.now().Unix() - 900) / 300 * 300
	var refused bool
	for i := uint64(10); i < 60 && !refused; i++ {
		refused = w.sendLogs(node1, w.logBatch(i, w.row(epA, ago(w, time.Minute), nil))).Refused != 0
	}
	if !refused || !w.alerted(store.HubAlertWALFull) {
		t.Fatal("the logs WAL never filled")
	}
	ns := w.in.logs.get(node1)
	ns.mu.Lock()
	ns.quota = ns.log.Size() // exactly full, whatever the size of a batch
	ns.mu.Unlock()
	base := w.resolved(store.HubAlertWALFull, key)
	// The counters stream takes an append, the logs stream is still full: the node is not clear.
	if a := w.sendCounters(node1, w.counterBatch(1, start, 300, counterRows(epA))); !a.Durable {
		t.Fatalf("counters: %+v", a)
	}
	if n := w.resolved(store.HubAlertWALFull, key) - base; n != 0 {
		t.Fatalf("the alert was ended %d times while the logs WAL is full", n)
	}
	ns.mu.Lock()
	ns.quota = 1 << 30
	ns.mu.Unlock()
	if a := w.sendCounters(node1, w.counterBatch(2, start+300, 300, counterRows(epA))); !a.Durable {
		t.Fatalf("counters: %+v", a)
	}
	if n := w.resolved(store.HubAlertWALFull, key) - base; n != 1 {
		t.Fatalf("the alert was ended %d times once both streams take appends, want 1", n)
	}
	if a := w.sendLogs(node1, w.logBatch(500, w.row(epA, ago(w, time.Minute), nil))); !a.Durable {
		t.Fatalf("logs: %+v", a)
	}
	if n := w.resolved(store.HubAlertWALFull, key) - base; n != 1 {
		t.Fatalf("a later append asked again: %d", n)
	}
	// Another node's key is not this node's.
	if n := w.resolved(store.HubAlertWALFull, node2.String()); n != 0 {
		t.Fatalf("node 2 never sent and has %d resolutions", n)
	}
	// The same state returning is a new alert at once.
	before := w.raised(store.HubAlertWALFull)
	ns.mu.Lock()
	ns.quota = ns.log.Size()
	ns.mu.Unlock()
	w.sendLogs(node1, w.logBatch(501, w.row(epA, ago(w, time.Minute), nil)))
	if w.raised(store.HubAlertWALFull) != before+1 {
		t.Fatalf("a second fill raised %d times, want 1", w.raised(store.HubAlertWALFull)-before)
	}
}

// A WAL that could not append for a cause that is gone (a failed segment create) is ended by the append that then works.
func TestWALFullFromAFailedAppendIsEndedByTheNextAppend(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.SegmentBytes = 1 })
	key := node1.String()
	if a := w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil))); !a.Durable {
		t.Fatalf("the first batch: %+v", a)
	}
	blocker := filepath.Join(w.in.logs.root, node1.String(), "000000000002.seg")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	second := w.logBatch(2, w.row(epA, ago(w, 2*time.Minute), nil))
	if a := w.sendLogs(node1, second); a.Durable {
		t.Fatalf("a batch the WAL could not take: %+v", a)
	}
	base := w.resolved(store.HubAlertWALFull, key)
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if a := w.sendLogs(node1, second); !a.Durable {
		t.Fatalf("the resend: %+v", a)
	}
	if n := w.resolved(store.HubAlertWALFull, key) - base; n != 1 {
		t.Fatalf("the alert was ended %d times by the append that worked, want 1", n)
	}
}

// node_log_budget ends with the UTC day that resets the budget, for a node that has gone quiet as well as for one that sends again.
func TestNodeLogBudgetIsEndedByTheNewDayAndNotBefore(t *testing.T) {
	w := newWorld(t, nil)
	key := node1.String()
	if !w.in.caps.intakeBudget(node1, w.clk.now(), 1, NodeDayLogBytes-10, false) {
		t.Fatal("the first charge fits")
	}
	if a := w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil))); a.Durable || !w.alerted(store.HubAlertNodeLogBudget) {
		t.Fatalf("ack %+v", a)
	}
	ctx := context.Background()
	w.in.stateOnce(ctx)
	if n := w.resolved(store.HubAlertNodeLogBudget, key); n != 0 {
		t.Fatalf("the alert was ended %d times on the day of the refusal", n)
	}
	w.clk.add(24 * time.Hour)
	w.in.stateOnce(ctx) // a node that has gone quiet is ended by the look of the state loop
	if n := w.resolved(store.HubAlertNodeLogBudget, key); n != 1 {
		t.Fatalf("the alert was ended %d times by the new day, want 1", n)
	}
	w.in.stateOnce(ctx)
	if n := w.resolved(store.HubAlertNodeLogBudget, key); n != 1 {
		t.Fatalf("a second look asked again: %d", n)
	}
	// A node that sends on the new day: the batch ends it, and the sweep after finds nothing more.
	w2 := newWorld(t, nil)
	w2.in.caps.intakeBudget(node1, w2.clk.now(), 1, NodeDayLogBytes-10, false)
	w2.sendLogs(node1, w2.logBatch(1, w2.row(epA, ago(w2, time.Minute), nil)))
	w2.clk.add(24 * time.Hour)
	if a := w2.sendLogs(node1, w2.logBatch(2, w2.row(epA, ago(w2, time.Minute), nil))); !a.Durable {
		t.Fatalf("the batch of the new day: %+v", a)
	}
	w2.in.stateOnce(ctx)
	if n := w2.resolved(store.HubAlertNodeLogBudget, key); n != 1 {
		t.Fatalf("the alert was ended %d times, want 1", n)
	}
	// Another node's refusal is its own key.
	if n := w2.resolved(store.HubAlertNodeLogBudget, node2.String()); n != 0 {
		t.Fatalf("node 2 was never refused and has %d resolutions", n)
	}
}

// After a restart the stopped flag is false while ClickHouse may still be failing: the row an earlier process raised is ended only once this
// process has seen ClickHouse answer, and not at the first look.
func TestIngestStoppedIsNotEndedAtTheFirstLookOfARestartWhileClickHouseIsUnproven(t *testing.T) {
	ctx := context.Background()
	// The gate has not opened: ClickHouse has not answered since the start.
	w := newWorld(t, nil)
	w.in.gate.Store(false)
	w.in.stateOnce(ctx)
	for _, s := range []string{"logs", "counters"} {
		if n := w.resolved(store.HubAlertIngestStopped, s); n != 0 {
			t.Fatalf("%s: ended %d times with the gate closed", s, n)
		}
	}
	// The gate is open and a stream holds a batch it has not inserted: ClickHouse has answered the schema, but not an insert.
	w2 := newWorld(t, nil)
	w2.sendLogs(node1, w2.logBatch(1, w2.row(epA, ago(w2, time.Minute), nil)))
	w2.in.stateOnce(ctx)
	if n := w2.resolved(store.HubAlertIngestStopped, "logs"); n != 0 {
		t.Fatalf("logs: ended %d times with a backlog and no insert", n)
	}
	if n := w2.resolved(store.HubAlertIngestStopped, "counters"); n != 1 {
		t.Fatalf("counters has nothing to insert and a gate that answered: ended %d times, want 1", n)
	}
	w2.step(streamLogs)
	w2.in.stateOnce(ctx)
	if n := w2.resolved(store.HubAlertIngestStopped, "logs"); n != 1 {
		t.Fatalf("logs: ended %d times after an insert, want 1", n)
	}
}

// A disk that takes writes and fails every fsync must not end hub_wal_full at each append: the end waits for a successful fsync, so the
// alert stays one row for as long as the fsync fails (P5F-r2-1), and ends once an fsync works again.
func TestWALFullIsNotEndedWhileEveryFsyncFails(t *testing.T) {
	// The disk is pinned clear so the test does not depend on the free space of the runner's temp filesystem (P5F-r3-2).
	w := newWorld(t, func(c *Config) {
		c.LogsQuota = 2000
		c.DiskFree = func(string) float64 { return 1 }
	})
	var failSync atomic.Bool
	w.in.logs.opt.SyncFile = func(f *os.File) error {
		if failSync.Load() {
			return errors.New("injected fsync failure")
		}
		return f.Sync()
	}
	key := node1.String()
	var refused bool
	for i := uint64(10); i < 60 && !refused; i++ {
		refused = w.sendLogs(node1, w.logBatch(i, w.row(epA, ago(w, time.Minute), nil))).Refused != 0
	}
	if !refused || !w.alerted(store.HubAlertWALFull) {
		t.Fatal("the logs WAL never filled")
	}
	ns := w.in.logs.get(node1)
	ns.mu.Lock()
	ns.quota = 1 << 30
	ns.mu.Unlock()
	raised, base := w.raised(store.HubAlertWALFull), w.resolved(store.HubAlertWALFull, key)
	failSync.Store(true)
	var last *telemetryv1.LogBatch
	for i := uint64(100); i < 110; i++ {
		last = w.logBatch(i, w.row(epA, ago(w, time.Minute), nil))
		if a := w.sendLogs(node1, last); a.Durable {
			t.Fatalf("batch %d was acknowledged with its fsync failing: %+v", i, a)
		}
	}
	if n := w.resolved(store.HubAlertWALFull, key) - base; n != 0 {
		t.Fatalf("the alert was ended %d times while every fsync failed, want 0", n)
	}
	if n := w.raised(store.HubAlertWALFull) - raised; n != 0 {
		t.Fatalf("the alert was raised %d more times while every fsync failed, want 0", n)
	}
	if w.in.Stats()["wal_sync_failed"] != 10 {
		t.Fatalf("sync failures counted: %v", w.in.Stats())
	}
	failSync.Store(false)
	if a := w.sendLogs(node1, last); !a.Durable {
		t.Fatalf("the resend once the fsync works: %+v", a)
	}
	if n := w.resolved(store.HubAlertWALFull, key) - base; n != 1 {
		t.Fatalf("the alert was ended %d times by the append that was made durable, want 1", n)
	}
}

// The free-space half of the end has a margin above the floor, as the quota half has: a disk sitting at the floor is taking a batch and
// refusing the next, and that is one alert and not a row for each (P5F-r2-2).
func TestWALFullDiskHalfNeedsAMarginAboveTheFloor(t *testing.T) {
	for _, c := range []struct {
		free float64
		want bool
	}{{MinFreeFraction - 0.01, false}, {MinFreeFraction, false}, {MinFreeFraction + walCloseFreeMargin - 0.001, false}, {MinFreeFraction + walCloseFreeMargin, true}, {1, true}} {
		if got := walDiskClear(c.free); got != c.want {
			t.Errorf("walDiskClear(%v) = %v, want %v", c.free, got, c.want)
		}
	}
}
