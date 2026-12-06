package hubingest

import (
	"bytes"
	"context"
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
