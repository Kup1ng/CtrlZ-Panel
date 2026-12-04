package hubingest

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubwal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// A piece whose file is lost is judged again, and what its first judging charged is taken back: the same rows are not refused for a
// ceiling their own earlier charge filled (B2-r3-1, B2-r3-2).
func TestALostPieceFileTakesBackItsChargesBeforeTheRecordsAreJudgedAgain(t *testing.T) {
	w := newWorld(t, nil)
	row := w.row(epA, ago(w, time.Minute), nil)
	cost := uint32(wire.LogRowCost(row))
	day := row.Ts / dayLen
	// Room for two rows of three: the first judging stores two and refuses one.
	seed := newCapsDelta()
	seed.log[slotKey{node1, tenA, day}] = TenantDayLogCost - 2*cost
	w.in.caps.apply(seed)
	w.sendLogs(node1, w.logBatch(1, row, w.row(epA, ago(w, time.Minute), nil), w.row(epA, ago(w, time.Minute), nil)))

	w.sink.mu.Lock()
	w.sink.failN, w.sink.failErr = 1_000_000, errServer
	w.sink.mu.Unlock()
	wr := newWriter(w, streamLogs)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _, _ = wr.step(ctx); close(done) }()
	testwait.Until(t, 10*time.Second, "the piece to be named in the checkpoint", func() bool {
		named := false
		w.in.cp.read(func(d *cpFile) { named = d.stream("logs").Piece != nil })
		return named
	})
	cancel()
	testwait.Receive(t, done, 10*time.Second, "the pass to stop")
	w.sink.mu.Lock()
	w.sink.failN = 0
	w.sink.mu.Unlock()
	if got := w.in.caps.peek(node1, tenA, day).log; got != TenantDayLogCost {
		t.Fatalf("the slot holds %d once the piece is named, want it full (%d)", got, TenantDayLogCost)
	}
	var file string
	w.in.cp.read(func(d *cpFile) { file = pieceFile(streamLogs, d.stream("logs").Piece.FirstSeq) })
	if err := os.Remove(join(w.dir, "pieces", file)); err != nil {
		t.Fatal(err)
	}
	stepAll(t, wr, 8) // finds the piece lost, then judges the records again
	if n := len(w.sink.raws()); n != 2 {
		t.Fatalf("%d rows stored after the reread, want the 2 that fit (refused: %d)", n, w.in.Stats()["refused_"+rCeiling])
	}
	if got := w.in.caps.peek(node1, tenA, day).log; got != TenantDayLogCost {
		t.Fatalf("the slot holds %d after the reread, want %d: one charge for two stored rows", got, TenantDayLogCost)
	}
	if n := w.in.Stats()["refused_"+rCeiling]; n != 1 {
		t.Fatalf("%d rows counted refused for the ceiling, want 1 (the first judging's count is taken back)", n)
	}
}

// While the checkpoint file cannot be written when the piece is named, the piece's charges wait: a hub that dies then sweeps the piece and
// judges its records again, and must find the ceilings as they were. They are made when a save has gone through (B2-r3-2).
func TestAPieceNamedWhileTheCheckpointIsBehindChargesAfterTheSave(t *testing.T) {
	w := newWorld(t, nil)
	row := w.row(epA, ago(w, time.Minute), nil)
	cost := uint32(wire.LogRowCost(row))
	day := row.Ts / dayLen
	w.sendLogs(node1, w.logBatch(1, row, w.row(epA, ago(w, time.Minute), nil), w.row(epA, ago(w, time.Minute), nil)))
	cpPath := join(w.dir, "checkpoint.json")
	_ = os.Remove(cpPath)
	if err := os.Mkdir(cpPath, 0o700); err != nil {
		t.Fatal(err)
	}
	wr := newWriter(w, streamLogs)
	if errs := stepAll(t, wr, 1); errs != 1 {
		t.Fatal("the save of the checkpoint did not fail")
	}
	if got := w.in.caps.peek(node1, tenA, day).log; got != 0 {
		t.Fatalf("the slot holds %d while the file does not name the piece, want 0", got)
	}
	if err := os.Remove(cpPath); err != nil {
		t.Fatal(err)
	}
	stepAll(t, wr, 8)
	if n := len(w.sink.raws()); n != 3 {
		t.Fatalf("%d rows stored, want 3", n)
	}
	if got := w.in.caps.peek(node1, tenA, day).log; got != 3*cost {
		t.Fatalf("the slot holds %d after the save, want %d", got, 3*cost)
	}
}

// The attempts of a record the position has passed are dropped, so the checkpoint does not grow with every panic over the hub's life (B2-r3-3).
func TestAttemptsOfRecordsThePositionPassedAreDropped(t *testing.T) {
	var d cpFile
	pos := hubwal.Pos{Seg: 2, Off: 100}
	d.Attempts = map[string]int{
		attemptKey(streamLogs, node1, hubwal.Pos{Seg: 1, Off: 900}):   1, // an older segment
		attemptKey(streamLogs, node1, hubwal.Pos{Seg: 2, Off: 40}):    2, // before the position
		attemptKey(streamLogs, node1, hubwal.Pos{Seg: 2, Off: 100}):   1, // at the position: not read yet
		attemptKey(streamLogs, node1, hubwal.Pos{Seg: 3, Off: 0}):     1,
		attemptKey(streamCounters, node1, hubwal.Pos{Seg: 1, Off: 0}): 1, // another stream
		attemptKey(streamLogs, node2, hubwal.Pos{Seg: 1, Off: 0}):     1, // another node
	}
	d.pruneAttempts("logs", node1.String(), pos, false)
	if len(d.Attempts) != 4 {
		t.Fatalf("%d attempts left, want 4: %v", len(d.Attempts), d.Attempts)
	}
	d.pruneAttempts("logs", node1.String(), hubwal.Pos{}, true)
	if len(d.Attempts) != 2 {
		t.Fatalf("%d attempts left after the node's WAL was dropped, want the other stream's and the other node's", len(d.Attempts))
	}
}

func TestTheAttemptsOfASkippedRecordLeaveTheCheckpointWithTheNextPiece(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.View = &panicView{fakeView: c.View.(*fakeView), ep: epB} })
	w.sendLogs(node1, w.logBatch(1, w.row(epB, ago(w, time.Minute), nil)))
	w.sendLogs(node1, w.logBatch(2, w.row(epA, ago(w, time.Minute), nil)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.in.writer(ctx, streamLogs); close(done) }()
	defer func() { cancel(); testwait.Receive(t, done, 10*time.Second, "the writer to stop") }()
	testwait.Until(t, 30*time.Second, "the row behind the record that panics", func() bool { return len(w.sink.raws()) >= 1 })
	testwait.Until(t, 10*time.Second, "the attempts to be dropped", func() bool {
		n := -1
		w.in.cp.read(func(d *cpFile) { n = len(d.Attempts) })
		return n == 0
	})
}
