package hubingest

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// stepAll runs passes the way the writer loop does: a failed pass is followed by afterFailure. It returns the errors it met.
func stepAll(t *testing.T, wr *streamWriter, passes int) (errs int) {
	t.Helper()
	for i := 0; i < passes; i++ {
		did, err := wr.step(context.Background())
		if err != nil {
			errs++
			wr.afterFailure()
			continue
		}
		if !did {
			return errs
		}
	}
	return errs
}

func newWriter(w *world, s streamKind) *streamWriter {
	wr := &streamWriter{in: w.in, s: s}
	w.in.cp.read(func(d *cpFile) { wr.seq = d.stream(s.name()).LastSeq })
	return wr
}

// breakPieces makes every write of a piece file fail; fixPieces undoes it.
func breakPieces(t *testing.T, w *world) {
	t.Helper()
	dir := join(w.dir, "pieces")
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func fixPieces(t *testing.T, w *world) {
	t.Helper()
	dir := join(w.dir, "pieces")
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
}

// A pass that is thrown away and judged again charges the ceilings once, not once for each try: the rows of a tenant near its ceiling are
// all stored when the volume comes back (B2-r2-1, B2-r2-3).
func TestAPieceJudgedAgainChargesTheCeilingsOnce(t *testing.T) {
	w := newWorld(t, nil)
	row := w.row(epA, ago(w, time.Minute), nil)
	cost := uint32(wire.LogRowCost(row))
	day := row.Ts / dayLen
	// Room for exactly three rows: a fourth meets a key at its ceiling.
	seed := newCapsDelta()
	seed.log[slotKey{node1, tenA, day}] = TenantDayLogCost - 3*cost
	w.in.caps.apply(seed)

	w.sendLogs(node1, w.logBatch(1, row, w.row(epA, ago(w, time.Minute), nil), w.row(epA, ago(w, time.Minute), nil)))
	// Another tenant's row behind the same node: its key is charged on its own, and never by the failed passes either.
	w.sendLogs(node1, w.logBatch(2, w.row(epB, ago(w, time.Minute), nil)))
	breakPieces(t, w)
	wr := newWriter(w, streamLogs)
	if errs := stepAll(t, wr, 12); errs != 12 {
		t.Fatalf("%d of 12 passes failed, want all (the piece file cannot be written)", errs)
	}
	if got := w.in.caps.peek(node1, tenA, day).log; got != TenantDayLogCost-3*cost {
		t.Fatalf("the slot holds %d after passes that stored nothing, want it as it was (%d)", got, TenantDayLogCost-3*cost)
	}
	fixPieces(t, w)
	stepAll(t, wr, 12)
	if n := len(w.sink.raws()); n != 4 {
		t.Fatalf("%d rows stored, want the 3 of tenant A that fit under its ceiling and the 1 of tenant B (refused: %d)", n, w.in.Stats()["refused_"+rCeiling])
	}
	if got := w.in.caps.peek(node1, tenB, day).log; got != cost {
		t.Fatalf("tenant B's slot holds %d, want its own row's cost %d", got, cost)
	}
	if got := w.in.caps.peek(node1, tenA, day).log; got != TenantDayLogCost {
		t.Fatalf("the slot holds %d after the stored piece, want %d", got, TenantDayLogCost)
	}
	if w.in.Stats()["refused_"+rCeiling] != 0 {
		t.Fatalf("rows refused for a ceiling that the failed passes spent")
	}
}

// The same for the counters: a fold decision and the day count of the node are made once.
func TestACountersPieceJudgedAgainCountsTheRowsOnce(t *testing.T) {
	w := newWorld(t, nil)
	start := (w.clk.now().Unix() - 7200) / 300 * 300
	w.sendCounters(node1, w.counterBatch(1, start, 300, counterRows(epA)))
	breakPieces(t, w)
	wr := newWriter(w, streamCounters)
	if errs := stepAll(t, wr, 6); errs != 6 {
		t.Fatalf("%d of 6 passes failed", errs)
	}
	day := start / dayLen
	if got := w.in.caps.peek(node1, tenA, day).ctr; got != 0 {
		t.Fatalf("the counter slot holds %d after passes that stored nothing", got)
	}
	fixPieces(t, w)
	stepAll(t, wr, 6)
	rows := len(w.sink.counts()) + len(w.sink.cats())
	if rows == 0 {
		t.Fatal("nothing stored")
	}
	if got := w.in.caps.peek(node1, tenA, day).ctr; int(got) != rows {
		t.Fatalf("the counter slot holds %d for %d stored rows", got, rows)
	}
}

// The piece file the checkpoint names is gone: the records are read again from the positions, not stepped over by the readers that stand at
// the piece's ends (B2-r2-2, B2-r2-4).
func TestALostPieceFileMakesTheNextPieceReadItsRecordsAgain(t *testing.T) {
	w := newWorld(t, nil)
	w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil), w.row(epA, ago(w, time.Minute), nil), w.row(epA, ago(w, time.Minute), nil)))
	// The insert fails, so the piece is named in the checkpoint and its file is on disk when the pass is cut off.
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
	var file string
	w.in.cp.read(func(d *cpFile) { file = pieceFile(streamLogs, d.stream("logs").Piece.FirstSeq) })
	if err := os.Remove(join(w.dir, "pieces", file)); err != nil {
		t.Fatal(err)
	}
	w.step(streamLogs) // finds the piece lost, then reads the records again
	if n := len(w.sink.raws()); n != 3 {
		t.Fatalf("%d rows stored after the piece file was lost, want the 3 that were acknowledged", n)
	}
	if w.in.Stats()["piece_lost"] != 1 {
		t.Fatal("the lost piece was not counted")
	}
}

// hookSink runs a function after the first insert that works.
type hookSink struct {
	*fakeSink
	after func()
}

func (s *hookSink) Insert(ctx context.Context, b *block, token string) error {
	err := s.fakeSink.Insert(ctx, b, token)
	if err == nil && s.after != nil {
		f := s.after
		s.after = nil
		f()
	}
	return err
}

// While the checkpoint file cannot be written, no further piece is built or inserted: a restart would find them under a file that names the
// old positions and store them again under new tokens (B2-r2-5).
func TestNothingIsInsertedWhileTheCheckpointCannotBeSaved(t *testing.T) {
	var hs *hookSink
	w := newWorld(t, func(c *Config) {
		hs = &hookSink{fakeSink: c.Sink.(*fakeSink)}
		c.Sink = hs
	})
	cpPath := join(w.dir, "checkpoint.json")
	hs.after = func() { // the first piece is stored, and then the file can no longer be replaced
		_ = os.Remove(cpPath)
		_ = os.Mkdir(cpPath, 0o700)
	}
	w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil), w.row(epA, ago(w, time.Minute), nil), w.row(epA, ago(w, time.Minute), nil)))
	wr := newWriter(w, streamLogs)
	if errs := stepAll(t, wr, 1); errs != 1 {
		t.Fatal("the save of the checkpoint after the piece did not fail")
	}
	w.sendLogs(node1, w.logBatch(2, w.row(epA, ago(w, time.Minute), nil), w.row(epA, ago(w, time.Minute), nil)))
	if errs := stepAll(t, wr, 4); errs != 4 {
		t.Fatalf("%d of 4 passes failed while the file cannot be written", errs)
	}
	if n := len(w.sink.raws()); n != 3 {
		t.Fatalf("%d rows stored while the checkpoint is behind, want only the first piece's 3", n)
	}
	if err := os.Remove(cpPath); err != nil {
		t.Fatal(err)
	}
	stepAll(t, wr, 8)
	if n := len(w.sink.raws()); n != 5 {
		t.Fatalf("%d rows stored after the file could be written again, want 5", n)
	}
	seen := map[uint64]bool{}
	for _, r := range w.sink.raws() {
		if seen[r.rowID] {
			t.Fatalf("row %x stored twice", r.rowID)
		}
		seen[r.rowID] = true
	}
	if !newCheckpoint(cpPath).load() {
		t.Fatal("the checkpoint was not written when the volume came back")
	}
}

// panicView panics when judging asks the pair rule for one Endpoint, as a bug in the rules would for one record.
type panicView struct {
	*fakeView
	ep uuid.UUID
}

func (v *panicView) Allowed(ep, node uuid.UUID, at time.Time) bool {
	if ep == v.ep {
		panic("a record that judging cannot take")
	}
	return v.fakeView.Allowed(ep, node, at)
}

// A record that makes judging panic every time is skipped after MaxOpeningTry passes, and the records behind it are stored: one record
// does not stop the stream for every node (B2-r2-6).
func TestARecordThatAlwaysPanicsInJudgingIsSkippedAndTheStreamGoesOn(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.View = &panicView{fakeView: c.View.(*fakeView), ep: epB} })
	w.sendLogs(node1, w.logBatch(1, w.row(epB, ago(w, time.Minute), nil)))
	w.sendLogs(node1, w.logBatch(2, w.row(epA, ago(w, time.Minute), nil), w.row(epA, ago(w, time.Minute), nil)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.in.writer(ctx, streamLogs); close(done) }()
	defer func() { cancel(); testwait.Receive(t, done, 10*time.Second, "the writer to stop") }()
	testwait.Until(t, 30*time.Second, "the rows behind the record that panics", func() bool { return len(w.sink.raws()) >= 2 })
	if n := w.in.Stats()["writer_panic"]; n != uint64(w.in.cfg.MaxOpeningTry) {
		t.Fatalf("%d panics, want %d (the record is skipped at the next pass)", n, w.in.cfg.MaxOpeningTry)
	}
	if w.in.Stats()["refused_"+rSkipped] == 0 {
		t.Fatal("the record that panicked was not counted as skipped")
	}
}
