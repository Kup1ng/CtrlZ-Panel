package hubingest

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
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
	w.clk.add(11 * time.Minute)
	w.in.stateOnce(ctx)
	if w.db.states["logs"].State != "delayed" || w.raised(store.HubAlertIngestDelayed) != 1 {
		t.Fatalf("state %+v, raised %d", w.db.states["logs"], w.raised(store.HubAlertIngestDelayed))
	}
	if n := w.resolved(store.HubAlertIngestDelayed, "logs"); n != 0 {
		t.Fatalf("the alert of a stream that is delayed was ended %d times", n)
	}
	w.step(streamLogs)
	w.in.stateOnce(ctx)
	if st := w.db.states["logs"].State; st != "ok" {
		t.Fatalf("state after the catch-up: %q", st)
	}
	if n := w.resolved(store.HubAlertIngestDelayed, "logs"); n != 1 {
		t.Fatalf("the alert of a stream that caught up was ended %d times, want 1", n)
	}
	w.in.stateOnce(ctx)
	if n := w.resolved(store.HubAlertIngestDelayed, "logs"); n != 1 {
		t.Fatalf("a second look of a calm stream asked again: %d", n)
	}
	w.sendLogs(node1, w.logBatch(2, w.row(epA, ago(w, time.Minute), nil)))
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
		store.HubAlertLogBatchRefused, store.HubAlertWALFull, store.HubAlertNodeLogBudget, store.HubAlertNodeSpoolDropping} {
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
	if len(ends) != 3 {
		t.Errorf("the ingest ends %v, want ingest_stopped, ingest_delayed and clickhouse_disk", ends)
	}
	// The four records of a loss stay with an admin's ack: the function must not close them either.
	for _, k := range []store.HubAlertKind{store.HubAlertIngestBlockDropped, store.HubAlertIngestCheckpointLost, store.HubAlertIngestWALDropped, store.HubAlertLogBatchRefused} {
		if slices.Contains(accepted, string(k)) {
			t.Errorf("hub_alert_close accepts %s, a record that an admin acknowledges", k)
		}
	}
}
