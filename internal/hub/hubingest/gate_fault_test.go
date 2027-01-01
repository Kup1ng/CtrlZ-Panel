package hubingest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	clickhouse "github.com/ClickHouse/clickhouse-go/v2"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// lockedBuf is a log sink that the writer goroutines and the test may use together.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := strings.TrimSpace(l.b.String())
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// authFailed is what the live hub got for hours: the server's AUTHENTICATION_FAILED. Its message names the user, which a line must not carry.
func authFailed() error {
	return &clickhouse.Exception{Code: 516, Name: "DB::Exception", Message: "ctrlz_ingest: Authentication failed: password is incorrect"}
}

// A gate that keeps failing is logged and raises ingest_stopped after StopAfterTries tries, and the first good answer ends the state.
func TestAGateThatKeepsFailingIsLoggedAndRaisesIngestStopped(t *testing.T) {
	buf := &lockedBuf{}
	w := newWorld(t, func(c *Config) { c.Log = slog.New(slog.NewJSONHandler(buf, nil)) })
	w.in.gate.Store(false)
	w.sink.vErr = authFailed()
	w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil)))
	ctx := context.Background()
	for i := 1; i <= StopAfterTries; i++ {
		w.clk.add(61 * time.Second)
		if w.in.gateOpen(ctx) {
			t.Fatal("the gate opened on an error")
		}
		if i < StopAfterTries && w.alerted(store.HubAlertIngestStopped) {
			t.Fatalf("ingest_stopped after %d tries", i)
		}
	}
	if !w.alerted(store.HubAlertIngestStopped) {
		t.Fatalf("no ingest_stopped after %d failed tries of the gate", StopAfterTries)
	}
	w.in.stateOnce(ctx)
	for _, s := range []string{"logs", "counters"} {
		if st := w.db.states[s].State; st != "stopped" {
			t.Errorf("state of %s while the gate fails: %q", s, st)
		}
	}
	lines := buf.lines()
	if len(lines) == 0 {
		t.Fatal("a gate that failed ten times wrote no line")
	}
	first := lines[0]
	for _, want := range []string{`"op":"schema_version"`, `"ch_code":516`, `"ch_name":"AUTHENTICATION_FAILED"`, `"error_class":"other"`} {
		if !strings.Contains(first, want) {
			t.Errorf("first line lacks %s: %s", want, first)
		}
	}
	for _, l := range lines {
		if strings.Contains(l, "ctrlz_ingest") || strings.Contains(l, "password") {
			t.Fatalf("a line carries the error text: %s", l)
		}
	}
	// ClickHouse answers again, and says the migrations are done: the state ends and one line says so.
	w.sink.vErr = nil
	w.clk.add(61 * time.Second)
	if !w.in.gateOpen(ctx) {
		t.Fatal("the gate stayed closed after a good answer")
	}
	w.in.stateOnce(ctx)
	for _, s := range []string{"logs", "counters"} {
		if st := w.db.states[s].State; st == "stopped" {
			t.Errorf("state of %s after recovery is still stopped", s)
		}
	}
	all := strings.Join(buf.lines(), " | ")
	if !strings.Contains(all, "works again") || !strings.Contains(all, "ClickHouse accepted the hub") {
		t.Errorf("no line for the recovery and the open gate: %s", all)
	}
}

// While the gate fails and a WAL holds data, the state is delayed and ingest_delayed is raised once the gate has not stopped the stream:
// the case of the live hub, shown with a gate that fails before ten tries.
func TestAFailingGateWithAWALThatHoldsDataIsDelayedAndAlerted(t *testing.T) {
	w := newWorld(t, nil)
	w.in.gate.Store(false)
	w.sink.vErr = authFailed()
	w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil)))
	w.in.stateOnce(context.Background())
	w.clk.add(11 * time.Minute)
	w.in.gateOpen(context.Background()) // one try only, so the stream is delayed and not stopped
	w.in.stateOnce(context.Background())
	if st := w.db.states["logs"]; st.State != "delayed" || !w.alerted(store.HubAlertIngestDelayed) {
		t.Fatalf("state %+v", st)
	}
}

// The disk-free read fails the same way and is logged at a limited rate; one line says it works again.
func TestAFailingDiskReadIsLoggedOnceAMinute(t *testing.T) {
	buf := &lockedBuf{}
	w := newWorld(t, func(c *Config) { c.Log = slog.New(slog.NewJSONHandler(buf, nil)) })
	w.sink.dErr = authFailed()
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		w.in.stateOnce(ctx)
		w.clk.add(10 * time.Second)
	}
	if n := len(buf.lines()); n != 1 {
		t.Fatalf("%d lines in 50 s: %v", n, buf.lines())
	}
	w.clk.add(20 * time.Second)
	w.in.stateOnce(ctx)
	lines := buf.lines()
	if len(lines) != 2 || !strings.Contains(lines[1], `"left_out":4`) || !strings.Contains(lines[1], `"op":"disk_free"`) {
		t.Fatalf("after a minute: %v", lines)
	}
	w.sink.dErr = nil
	w.in.stateOnce(ctx)
	lines = buf.lines()
	if len(lines) != 3 || !strings.Contains(lines[2], "works again") {
		t.Fatalf("recovery: %v", lines)
	}
}

// A new error class is a line at once, and an insert that keeps failing is logged too.
func TestADifferentErrorClassIsLoggedAtOnce(t *testing.T) {
	buf := &lockedBuf{}
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	f := newFaultLog(slog.New(slog.NewJSONHandler(buf, nil)), func() time.Time { return now })
	f.failed(opInsertLogs, authFailed())
	f.failed(opInsertLogs, authFailed())
	f.failed(opInsertLogs, context.DeadlineExceeded)
	if n := len(buf.lines()); n != 2 {
		t.Fatalf("%d lines: %v", n, buf.lines())
	}
	if !strings.Contains(buf.lines()[1], `"error_class":"timeout"`) {
		t.Fatalf("%v", buf.lines())
	}
}

// An old schema version is the migrator's business: it never counts toward ingest_stopped, it is logged with class retry, and it ends a
// stopped state that earlier errors had set (spec 5.4).
func TestAGateBehindTheMigrationsNeverStopsTheStreamsAndEndsAStoppedState(t *testing.T) {
	buf := &lockedBuf{}
	w := newWorld(t, func(c *Config) { c.Log = slog.New(slog.NewJSONHandler(buf, nil)) })
	ctx := context.Background()
	w.in.gate.Store(false)
	w.sink.vErr = authFailed()
	for i := 0; i < StopAfterTries; i++ {
		w.clk.add(61 * time.Second)
		w.in.gateOpen(ctx)
	}
	if !w.alerted(store.HubAlertIngestStopped) || !w.in.stopped[0].Load() {
		t.Fatal("the failing gate did not stop the streams")
	}
	// ClickHouse answers, with a version that is behind: the streams are no longer stopped and the answer is not a failure.
	w.sink.vErr, w.sink.version = nil, SchemaVersionNeeded-1
	for i := 0; i < 3*StopAfterTries; i++ {
		w.clk.add(61 * time.Second)
		if w.in.gateOpen(ctx) {
			t.Fatal("the gate opened on a version that is behind")
		}
		if w.in.gateTries.Load() != 0 || w.in.stopped[0].Load() || w.in.stopped[1].Load() {
			t.Fatalf("a version that is behind counts as a failure (try %d)", i)
		}
	}
	all := strings.Join(buf.lines(), "\n")
	if !strings.Contains(all, `"op":"schema_behind"`) || !strings.Contains(all, `"error_class":"retry"`) {
		t.Errorf("no line of class retry for the old version: %s", all)
	}
	w.sink.version = SchemaVersionNeeded
	w.clk.add(61 * time.Second)
	if !w.in.gateOpen(ctx) {
		t.Fatal("the gate stayed closed on the version it needs")
	}
}

// After an error the ask interval doubles from 5 s up to a minute, and a good answer puts it back to 5 s.
func TestTheGateAskIntervalDoublesAfterAnErrorUpToAMinute(t *testing.T) {
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute, time.Minute}
	for tries, d := range want {
		if got := gateWait(int32(tries)); got != d {
			t.Errorf("gateWait(%d) = %v, want %v", tries, got, d)
		}
	}
	// The same through the gate: a failed ask is not repeated before its wait is over.
	w := newWorld(t, nil)
	ctx := context.Background()
	w.in.gate.Store(false)
	w.sink.vErr = authFailed()
	w.clk.add(time.Minute)
	w.in.gateOpen(ctx) // fails: the next ask is 10 s away
	base := w.sink.vCalls
	w.clk.add(6 * time.Second)
	w.in.gateOpen(ctx)
	if w.sink.vCalls != base {
		t.Fatal("the gate asked again 6 s after an error")
	}
	w.clk.add(5 * time.Second)
	w.in.gateOpen(ctx)
	if w.sink.vCalls != base+1 {
		t.Fatal("the gate did not ask once its wait was over")
	}
	// A good answer (here an old version) puts the interval back to 5 s.
	w.sink.vErr, w.sink.version = nil, SchemaVersionNeeded-1
	w.clk.add(time.Minute)
	w.in.gateOpen(ctx)
	base = w.sink.vCalls
	w.clk.add(6 * time.Second)
	w.in.gateOpen(ctx)
	if w.sink.vCalls != base+1 {
		t.Fatal("the interval did not return to 5 s after an answer")
	}
}

// A gate cut short by the shutdown is neither logged nor counted toward the stop.
func TestAGateCutByTheShutdownIsNotAFailure(t *testing.T) {
	buf := &lockedBuf{}
	w := newWorld(t, func(c *Config) { c.Log = slog.New(slog.NewJSONHandler(buf, nil)) })
	w.in.gate.Store(false)
	w.sink.vErr = context.Canceled
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 2*StopAfterTries; i++ {
		w.clk.add(61 * time.Second)
		w.in.gateOpen(ctx)
	}
	if w.in.gateTries.Load() != 0 || w.alerted(store.HubAlertIngestStopped) || len(buf.lines()) != 0 {
		t.Fatalf("a cancelled gate counted: tries %d, lines %v", w.in.gateTries.Load(), buf.lines())
	}
}

// A ClickHouse with no ctrlz_meta database yet (the migrator is late) is version 0, like one with no table, and never an error; any
// other exception is one, and the code is read, not the text.
func TestAServerNotMigratedYetIsNotAnError(t *testing.T) {
	for _, code := range []int32{60, 81} {
		if !isNotMigratedYet(&clickhouse.Exception{Code: code, Message: "worded as the server likes"}) {
			t.Errorf("code %d is not read as not migrated", code)
		}
	}
	if !isNotMigratedYet(fmt.Errorf("query: %w", &clickhouse.Exception{Code: 81})) {
		t.Error("a wrapped exception is not read")
	}
	for _, err := range []error{authFailed(), &clickhouse.Exception{Code: 497}, errors.New("UNKNOWN_TABLE in the text only"), context.Canceled} {
		if isNotMigratedYet(err) {
			t.Errorf("%v is read as not migrated", err)
		}
	}
	if _, c, n := faultOf(&clickhouse.Exception{Code: 81}); c != 81 || n != chUnknownDB || !n.Valid() {
		t.Errorf("fault of 81: %d %s", c, n)
	}
	if _, _, n := faultOf(&clickhouse.Exception{Code: 99999}); n != chOther {
		t.Errorf("fault of an unknown code: %s", n)
	}
}
