package hubingest

import (
	"context"
	"encoding/binary"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubwal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// A piece file that cannot be written (the volume is full, an I/O error) must cost nothing: the records it held are read again by the
// next piece. Before the fix the readers had run on and the next piece's positions stepped over them, so rows that were acknowledged
// durable were never judged (B2-r1-1).
func TestAPieceThatCannotBeWrittenIsReadAgainAndNothingIsLost(t *testing.T) {
	w := newWorld(t, nil)
	piecesDir := join(w.dir, "pieces")
	if err := os.RemoveAll(piecesDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(piecesDir, []byte("not a directory"), 0o600); err != nil { // every write of a piece file now fails
		t.Fatal(err)
	}
	w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil), w.row(epA, ago(w, time.Minute), nil), w.row(epA, ago(w, time.Minute), nil)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.in.writer(ctx, streamLogs); close(done) }()
	defer func() { cancel(); testwait.Receive(t, done, 10*time.Second, "the writer to stop") }()
	testwait.Until(t, 10*time.Second, "the writer to fail on the piece file", func() bool { return w.in.Stats()["writer_error_logs"] >= 1 })
	// A second batch arrives while the volume is still full, so the failed piece's records are not the last ones read.
	w.sendLogs(node1, w.logBatch(2, w.row(epA, ago(w, time.Minute), nil), w.row(epA, ago(w, time.Minute), nil)))
	if err := os.Remove(piecesDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(piecesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	w.in.wake(kindLogs)
	testwait.Until(t, 10*time.Second, "the five rows of both batches", func() bool { return len(w.sink.raws()) >= 5 })
	seen := map[uint64]bool{}
	for _, r := range w.sink.raws() {
		if seen[r.rowID] {
			t.Fatalf("row %x stored twice", r.rowID)
		}
		seen[r.rowID] = true
	}
	if len(seen) != 5 {
		t.Fatalf("%d rows stored, want the 5 of both batches", len(seen))
	}
}

// A panic in a pass of the writer is the same case: the records stay where they were.
func TestAPanicInAPassLeavesTheReadersWhereThePositionsAre(t *testing.T) {
	w := newWorld(t, nil)
	w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil)))
	wr := &streamWriter{in: w.in, s: streamLogs}
	p := wr.build(context.Background()) // the reader of node 1 has run on past its record, as in a pass that then panics
	if p == nil || w.in.logs.get(node1).rd == nil {
		t.Fatal("the build read nothing")
	}
	wr.afterFailure()
	if w.in.logs.get(node1).rd != nil {
		t.Fatal("the reader still stands past records that no piece holds")
	}
	w.step(streamLogs)
	if len(w.sink.raws()) != 1 {
		t.Fatalf("%d rows after the pass that was thrown away", len(w.sink.raws()))
	}
}

// A node whose records are all refused still fills pieces: its backlog is not read to its end in one piece while the other nodes' rows wait
// in the builder (B2-r1-2).
func TestARefusedBacklogDoesNotHoldBackTheRowsOfOtherNodes(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.PieceRows = 10 })
	// node2 is in no pair of epA, so every row it sends is refused.
	for i := uint64(1); i <= 40; i++ {
		w.sendLogs(node2, w.logBatch(i, w.row(epA, ago(w, time.Minute), nil)))
	}
	w.sendLogs(node1, w.logBatch(100, w.row(epA, ago(w, time.Minute), nil), w.row(epA, ago(w, time.Minute), nil)))
	wr := &streamWriter{in: w.in, s: streamLogs}
	if did, err := wr.step(context.Background()); !did || err != nil {
		t.Fatalf("step %v %v", did, err)
	}
	if len(w.sink.raws()) != 2 {
		t.Fatalf("%d rows of the honest node after one piece", len(w.sink.raws()))
	}
	if w.in.backlog(streamLogs) == 0 {
		t.Fatal("one piece read the whole refused backlog of node 2")
	}
}

// Records that cost nothing to judge (a lost marker) count too: a flood of them neither fills one piece unseen nor starves the other node,
// and the gaps of a piece are written once for each node and bucket (B2-r1-11).
func TestAFloodOfLostMarkersIsBoundedByThePieceAndWritesEachBucketOnce(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.PieceRows = 10 })
	start := (w.clk.now().Unix() - 7200) / 1800 * 1800
	for i := uint64(1); i <= 60; i++ {
		w.sendCounters(node2, &telemetryv1.CountersBatch{BatchId: i, BucketStart: start, Window: 1800, Lost: true}) // the same six buckets each time
	}
	w.sendCounters(node1, w.counterBatch(100, start+1800, 300, counterRows(epA)))
	wr := &streamWriter{in: w.in, s: streamCounters}
	if did, err := wr.step(context.Background()); !did || err != nil {
		t.Fatalf("step %v %v", did, err)
	}
	if len(w.sink.counts()) == 0 {
		t.Fatal("node 1's counters waited behind the markers of node 2")
	}
	if w.in.backlog(streamCounters) == 0 {
		t.Fatal("one piece read every marker of node 2")
	}
	if got := len(w.db.gaps); got != 1 || w.db.gapBuckets() != 6 {
		t.Fatalf("%d gap calls and %d buckets for a piece of the same six buckets sent again and again", got, w.db.gapBuckets())
	}
}

// The state rows say delayed when the hub starts while ClickHouse is away and the WAL fills, though nothing was ever inserted in this
// process; and a stream that has stored everything is ok however long it is quiet (B2-r1-3).
func TestAStreamThatNeverInsertedSinceTheStartIsDelayedWhileTheWALHoldsData(t *testing.T) {
	w := newWorld(t, nil)
	w.in.gate.Store(false)
	w.sink.version = 0
	w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil)))
	w.step(streamLogs)
	w.in.stateOnce(context.Background())
	if st := w.db.states["logs"]; st.State != "ok" || st.BacklogBytes == 0 {
		t.Fatalf("two seconds after the start: %+v", st)
	}
	w.clk.add(11 * time.Minute)
	w.in.stateOnce(context.Background())
	if st := w.db.states["logs"]; st.State != "delayed" || !w.alerted(store.HubAlertIngestDelayed) {
		t.Fatalf("a WAL that has held data for 11 minutes with no insert: %+v", st)
	}
	// ClickHouse comes back and the backlog is stored: a quiet hour afterwards is not a delay.
	w.sink.version = SchemaVersionNeeded
	w.clk.add(10 * time.Second)
	w.step(streamLogs)
	w.clk.add(time.Hour)
	w.in.stateOnce(context.Background())
	if st := w.db.states["logs"]; st.State != "ok" || st.BacklogBytes != 0 {
		t.Fatalf("a stream that stored everything and has been quiet: %+v", st)
	}
}

// One stream's disk pause or failing insert is not cleared by the other stream's pass (B2-r1-4).
func TestThePauseAndTheStopOfOneStreamAreNotClearedByTheOther(t *testing.T) {
	w := newWorld(t, nil)
	w.sink.pct = 11
	w.in.stateOnce(context.Background())
	w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil)))
	w.step(streamLogs)
	w.step(streamCounters) // the counters writer runs every pass and used to clear the pause of the logs
	w.in.stateOnce(context.Background())
	if w.db.states["logs"].State != "stopped" || w.db.states["counters"].State != "ok" {
		t.Fatalf("logs %+v, counters %+v", w.db.states["logs"], w.db.states["counters"])
	}
	w.in.stopped[1].Store(true) // the counters' inserts fail; the logs' success must not clear it
	w.in.stopped[0].Store(false)
	w.in.stateOnce(context.Background())
	if w.db.states["counters"].State != "stopped" {
		t.Fatalf("counters %+v", w.db.states["counters"])
	}
}

// A hub restarted before its first piece has WALs and no checkpoint of its own making; that is not a lost checkpoint (B2-r1-5).
func TestARestartBeforeTheFirstPieceIsNotALostCheckpoint(t *testing.T) {
	w := newWorld(t, nil)
	w.in.gate.Store(false)
	w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil)))
	w.in.Close()
	w.start(nil)
	if w.alerted(store.HubAlertIngestCheckpointLost) {
		t.Fatal("a critical alert for a checkpoint nobody lost")
	}
	if _, err := os.Stat(join(w.dir, "checkpoint.json")); err != nil {
		t.Fatalf("the first start wrote no checkpoint: %v", err)
	}
}

type recordingMapsStore struct {
	clk    *clock
	during time.Duration
	at     time.Time
}

func (m *recordingMapsStore) HubIngestMaps(context.Context) (store.HubIngestMapsRows, error) {
	m.clk.add(m.during) // the read takes this long
	return store.HubIngestMapsRows{}, nil
}

// maps_at names the time the read began (B2-r1-6).
func TestMapsAtIsTakenBeforeTheRead(t *testing.T) {
	clk := &clock{t: time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)}
	began := clk.now()
	src := StoreSource(&recordingMapsStore{clk: clk, during: 5 * time.Second}, clk.now)
	m, err := src.ReadMaps(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !m.At.Equal(began) {
		t.Fatalf("maps_at %v, the read began at %v", m.At, began)
	}
}

// hookView runs a function once, the first time judging asks the pair rule, which is in the middle of a build.
type hookView struct {
	*fakeView
	hook func()
}

func (v *hookView) Allowed(ep, node uuid.UUID, at time.Time) bool {
	if f := v.hook; f != nil {
		v.hook = nil
		f()
	}
	return v.fakeView.Allowed(ep, node, at)
}

// judged_from is the maps_at of the piece being judged, not of the maps in use: a refresh that lands during a build must not move it
// (B2-r1-10).
func TestJudgedFromStaysAtTheMapsOfThePieceBeingBuilt(t *testing.T) {
	var hv *hookView
	w := newWorld(t, func(c *Config) {
		hv = &hookView{fakeView: c.View.(*fakeView)}
		c.View = hv
	})
	built := w.clk.now()
	w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil)))
	var during time.Time
	hv.hook = func() {
		w.clk.add(time.Minute)
		w.maps.mu.Lock()
		w.maps.m = NewMaps(w.clk.now(), w.maps.m.Endpoints, w.maps.m.Tenants, w.maps.m.Nodes, nil)
		w.maps.mu.Unlock()
		if err := w.in.cfg.Maps.Refresh(context.Background()); err != nil {
			t.Error(err)
		}
		w.in.stateOnce(context.Background())
		during = w.db.states["logs"].JudgedFrom
	}
	w.step(streamLogs)
	if !during.Equal(built.Truncate(time.Second)) {
		t.Fatalf("judged_from %v during the build, the piece's maps are from %v", during, built)
	}
	w.in.stateOnce(context.Background())
	if got := w.db.states["logs"].JudgedFrom; !got.After(built) {
		t.Fatalf("judged_from %v after the piece was stored, which should be the maps in use", got)
	}
}

// The file `opening` holds the position of the record being opened while it is opened, and is clear after (5.4).
func TestTheOpeningFileHoldsThePositionOfTheRecordBeingOpened(t *testing.T) {
	w := newWorld(t, nil)
	at := hubwal.Pos{Seg: 7, Off: 4242}
	var inside []byte
	err := w.in.opening(streamLogs, node1, at, func(*openers) error {
		var rerr error
		inside, rerr = os.ReadFile(join(w.dir, "opening"))
		return rerr
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(inside) < openingLen || inside[0] != 1 || streamKind(inside[1]) != streamLogs || idOf(inside[2:18]) != node1 ||
		binary.BigEndian.Uint64(inside[18:26]) != 7 || binary.BigEndian.Uint64(inside[26:34]) != 4242 {
		t.Fatalf("the file during the opening: %x", inside)
	}
	after, err := os.ReadFile(join(w.dir, "opening"))
	if err != nil || after[0] != 0 {
		t.Fatalf("the file after the opening: %x %v", after, err)
	}
}

// A start that finds the file set adds an attempt for that record; after MaxOpening such starts the record is skipped and counted, and the
// rows around it are stored (5.4).
func TestARecordThatKilledThreeStartsIsSkippedAndTheNextOneIsStored(t *testing.T) {
	w := newWorld(t, nil)
	w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil)))
	w.sendLogs(node1, w.logBatch(2, w.row(epA, ago(w, time.Minute), nil), w.row(epA, ago(w, time.Minute), nil)))
	first := hubwal.Pos{Seg: 1, Off: 0}
	for i := 1; i <= MaxOpening; i++ {
		w.in.markOpening(streamLogs, node1, first) // the process dies here: the position stays in the file
		w.in.Close()
		w.start(nil)
		if got := w.in.attempts(streamLogs, node1, first); got != i {
			t.Fatalf("after %d killed starts the record has %d attempts", i, got)
		}
	}
	w.step(streamLogs)
	if w.in.Stats()["refused_"+rSkipped] == 0 {
		t.Fatal("the record that killed three starts was opened again")
	}
	if len(w.sink.raws()) != 2 {
		t.Fatalf("%d rows; the second batch's two rows should be stored", len(w.sink.raws()))
	}
}
