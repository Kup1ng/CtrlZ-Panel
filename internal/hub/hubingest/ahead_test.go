package hubingest

import (
	"context"
	"maps"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The tests of the piece made ahead (P5 5.4 One piece ahead, ahead.go). The pieces here hold four rows and so does every batch, so one batch
// is one piece and a WAL of several batches is a backlog: the writer cuts a piece with records left and makes the next one while it
// inserts. Every batch holds rows of two tenants.

// stepSink runs a function before an insert reaches the fake, which is where a test makes something happen while a piece inserts. It keeps
// the token of every try, the failed ones too.
type stepSink struct {
	*fakeSink
	during func(call int) error
	// after runs once the fake has stored the block: the hub does not hear the answer, or dies on it.
	after func(call int) error
	tries []string
}

func (s *stepSink) Insert(ctx context.Context, b *block, token string) error {
	s.tries = append(s.tries, token)
	if s.during != nil {
		if err := s.during(len(s.tries)); err != nil {
			return err
		}
	}
	if err := s.fakeSink.Insert(ctx, b, token); err != nil || s.after == nil {
		return err
	}
	return s.after(len(s.tries))
}

// aheadWorld is a hub whose pieces hold four rows, with a stepSink, and with batches 1 to n of node1 in its WAL: two rows of tenant A's
// Endpoint and two of tenant B's in each, with the number of the batch in config_seq.
func aheadWorld(t *testing.T, batches int, tune func(*Config)) (*world, *stepSink) {
	t.Helper()
	var s *stepSink
	w := newWorld(t, func(c *Config) {
		c.PieceRows = 4
		s = &stepSink{fakeSink: c.Sink.(*fakeSink)}
		c.Sink = s
		if tune != nil {
			tune(c)
		}
	})
	for n := 1; n <= batches; n++ {
		w.aheadBatch(node1, uint64(n), epA, epA, epB, epB)
	}
	return w, s
}

func clientOf(ep uuid.UUID) uuid.UUID {
	if ep == epA {
		return id(0xc1)
	}
	return id(0xc2)
}

func (w *world) aheadRow(ep uuid.UUID, batch uint64) *telemetryv1.LogRow {
	return w.row(ep, ago(w, time.Minute), func(r *telemetryv1.LogRow) {
		c := clientOf(ep)
		r.ConfigSeq, r.ClientId = batch, c[:]
	})
}

func (w *world) aheadBatch(node uuid.UUID, batch uint64, eps ...uuid.UUID) {
	w.t.Helper()
	rows := make([]*telemetryv1.LogRow, len(eps))
	for i, ep := range eps {
		rows[i] = w.aheadRow(ep, batch)
	}
	if a := w.sendLogs(node, w.logBatch(batch, rows...)); !a.Durable {
		w.t.Fatalf("batch %d: %+v", batch, a)
	}
}

// pieceFiles is the piece files on disk, without the temporary one of a write in progress.
func (w *world) pieceFiles() (out []string) {
	ents, err := os.ReadDir(join(w.dir, "pieces"))
	if err != nil {
		return nil
	}
	for _, e := range ents {
		if !strings.Contains(e.Name(), ".tmp") {
			out = append(out, e.Name())
		}
	}
	return out
}

// namedFile is the file of the piece the checkpoint names, or "".
func (w *world) namedFile() (name string) {
	w.in.cp.read(func(d *cpFile) {
		if p := d.stream(streamLogs.name()).Piece; p != nil {
			name = pieceFile(streamLogs, p.FirstSeq)
		}
	})
	return name
}

// waitAhead waits until a piece file lies beside the named one: the next piece is judged, encoded and written.
func (w *world) waitAhead() {
	w.t.Helper()
	w.waitAheadWithin(10 * time.Second)
}

func (w *world) waitAheadWithin(d time.Duration) {
	w.t.Helper()
	testwait.Until(w.t, d, "the next piece to be made while this one inserts", func() bool {
		named := w.namedFile()
		for _, f := range w.pieceFiles() {
			if f != named {
				return true
			}
		}
		return false
	})
}

// batchRows counts the stored rows of a batch by tenant.
func (w *world) batchRows(batch uint64) (a, b int) {
	for _, r := range w.sink.raws() {
		switch {
		case r.configSeq != batch:
		case r.tenant == tenA:
			a++
		case r.tenant == tenB:
			b++
		}
	}
	return a, b
}

// everyRowOnce fails unless the sink holds want rows, none twice, in the order of seq.
func (w *world) everyRowOnce(want int) {
	w.t.Helper()
	seen := map[uint64]bool{}
	var last uint64
	for _, r := range w.sink.raws() {
		if seen[r.rowID] {
			w.t.Errorf("row %x stored twice", r.rowID)
		}
		seen[r.rowID] = true
		if r.ingestSeq < last {
			w.t.Errorf("a block of seq %d was inserted after one of seq %d", r.ingestSeq, last)
		}
		last = r.ingestSeq
	}
	if len(seen) != want {
		w.t.Errorf("%d rows stored, want %d", len(seen), want)
	}
}

// remap puts new maps in use, as the refresh loop does: the ones in use with mut applied and with the given floors.
func (w *world) remap(floors []Floor, mut func(m *Maps)) {
	w.t.Helper()
	cur := w.in.cfg.Maps.Current()
	m := NewMaps(w.clk.now(), maps.Clone(cur.Endpoints), maps.Clone(cur.Tenants), maps.Clone(cur.Nodes), floors)
	if mut != nil {
		mut(m)
	}
	w.maps.mu.Lock()
	w.maps.m = m
	w.maps.mu.Unlock()
	if err := w.in.cfg.Maps.Refresh(context.Background()); err != nil {
		w.t.Fatal(err)
	}
}

func (v *fakeView) setPair(ep uuid.UUID, nodes ...uuid.UUID) {
	v.mu.Lock()
	v.pair[ep] = nodes
	v.mu.Unlock()
}

func (v *fakeView) setClient(ep, client uuid.UUID, l commonv1.AnalyticsLevel) {
	v.mu.Lock()
	v.client[[2]uuid.UUID{ep, client}] = l
	v.mu.Unlock()
}

// In a backlog the next piece is read, judged, encoded and written while the one before inserts, and each piece is inserted from memory:
// its file is taken away as soon as the checkpoint names it, and nothing misses it.
//
// Mutations: no piece is made while one inserts; the blocks are read back from the piece file; a piece made ahead is inserted twice or
// out of order; a step of the writer is not timed.
func TestTheNextPieceIsMadeWhileTheOneBeforeInsertsAndEachIsInsertedFromMemory(t *testing.T) {
	var w *world
	w, s := aheadWorld(t, 3, func(c *Config) {
		// Ready is asked between the naming of a piece and its first insert, which is where a read of its file would come.
		c.Ready = func() bool {
			if f := w.namedFile(); f != "" {
				_ = os.Remove(join(w.dir, "pieces", f))
			}
			return true
		}
	})
	var ticks atomic.Int64
	w.in.stages.clock = func() time.Time { return time.Unix(0, ticks.Add(int64(time.Millisecond))) }
	// A piece holds two blocks here, because the two tenants keep their rows for different times: the first four inserts are of the first
	// two pieces, and each of those has a next piece to make.
	s.during = func(call int) error {
		if call <= 4 {
			w.waitAhead()
		}
		return nil
	}
	w.step(streamLogs)
	w.everyRowOnce(12)
	if len(s.tries) != 6 || w.in.Stats()["piece_lost"] != 0 {
		t.Errorf("%d inserts and %d lost pieces for the six blocks of three pieces in memory", len(s.tries), w.in.Stats()["piece_lost"])
	}
	logs := w.in.stages.of(streamLogs)
	if p, a, d := logs.pieces.Load(), logs.ahead.Load(), logs.dropped.Load(); p != 3 || a != 2 || d != 0 {
		t.Errorf("pieces %d, made ahead %d, dropped %d; want 3, 2, 0", p, a, d)
	}
	for _, st := range []stage{stageRead, stageOpen, stageJudge, stageEncode, stageWrite, stageWait, stageCheck, stageCheckpoint} {
		if logs.ns[st].Load() <= 0 {
			t.Errorf("stage %d was not timed", st)
		}
	}
	if w.in.judging[0].Load() != 0 || len(w.pieceFiles()) != 0 || w.in.backlog(streamLogs) != 0 {
		t.Errorf("left after the drain: judging %d, files %v, backlog %d", w.in.judging[0].Load(), w.pieceFiles(), w.in.backlog(streamLogs))
	}
}

// A piece made ahead is not named before it is asked again whether the state of now would store each of its rows. One no drops all of
// it, and the same pass judges its records anew: what is stored is what the writer alone would have stored, the refusals and the ceilings
// are counted once, and the other tenant's rows are stored as they were.
//
// Mutations: stillStands does not ask what a case changes, or asks the floor of the counters and not that of the raw rows; the charges or
// the refusals of the dropped judging are kept; its records are stepped over.
func TestAPieceMadeAheadIsAskedAgainBeforeItIsNamed(t *testing.T) {
	tenantA := func(mut func(*TenantInfo)) func(*world) {
		return func(w *world) {
			w.remap(nil, func(m *Maps) {
				ti := m.Tenants[tenA]
				mut(&ti)
				m.Tenants[tenA] = ti
			})
		}
	}
	// refuse makes the next n inserts fail, and lets the given time pass meanwhile.
	refuse := func(n int, takes time.Duration) func(*world) {
		return func(w *world) {
			w.sink.mu.Lock()
			w.sink.failN, w.sink.failErr = n, errServer
			w.sink.mu.Unlock()
			w.clk.add(takes)
		}
	}
	for _, c := range []struct {
		name    string
		change  func(w *world)
		a, b    int    // the rows of batch 2 stored for each tenant
		refused string // why the second judging refuses the rows of tenant A it does not store
		dropped uint64
		chargeB uint32 // the rows of batches 1 and 2 charged to tenant B's ceiling
		days    uint8  // the retention of tenant A's stored rows of batch 2
		months  uint8
	}{
		{"nothing changed", func(*world) {}, 2, 2, "", 0, 4, 7, 12},
		{"ClickHouse refusing for a moment", refuse(3, 0), 2, 2, "", 0, 4, 7, 12},
		{"ClickHouse refusing for longer than a refresh of the maps", refuse(3, MapsEvery+time.Second), 2, 2, "", 1, 4, 7, 12},
		{"the level of an Endpoint lowered", func(w *world) { w.view.setLevel(epA, commonv1.AnalyticsLevel_ANALYTICS_LEVEL_SOME) }, 0, 2, rLevel, 1, 4, 0, 0},
		{"the level of one client lowered", func(w *world) { w.view.setClient(epA, clientOf(epA), commonv1.AnalyticsLevel_ANALYTICS_LEVEL_NONE) },
			0, 2, rLevel, 1, 4, 0, 0},
		{"the pair of an Endpoint changed", func(w *world) { w.view.setPair(epA, node2) }, 0, 2, rPair, 1, 4, 0, 0},
		{"Clear Analytics of an account", func(w *world) { w.remap([]Floor{{Tenant: tenA, Scope: "all", ClearedAt: w.clk.now()}}, nil) },
			0, 2, rFloor, 1, 4, 0, 0},
		{"the raw retention of one Endpoint lowered", func(w *world) {
			w.remap([]Floor{{Tenant: tenA, Endpoint: epA, Scope: "raw", ClearedAt: w.clk.now()}}, nil)
		}, 0, 2, rFloor, 1, 4, 0, 0},
		{"an account being deleted", tenantA(func(ti *TenantInfo) { ti.Status = "deleting" }), 0, 2, rStatus, 1, 4, 0, 0},
		{"another raw retention", tenantA(func(ti *TenantInfo) { ti.RawRetentionDay = 30 }), 2, 2, "", 1, 4, 30, 12},
		{"another aggregate retention", tenantA(func(ti *TenantInfo) { ti.AggMonths = 6 }), 2, 2, "", 1, 4, 7, 6},
		{"an Endpoint of another account", func(w *world) { w.remap(nil, func(m *Maps) { m.Endpoints[epA] = tenB }) }, 0, 4, "", 1, 6, 0, 0},
		{"the node revoked", func(w *world) { w.remap(nil, func(m *Maps) { m.Nodes[node1] = "revoked" }) }, 0, 0, "", 1, 2, 0, 0},
		{"the ClickHouse disk turned low", func(w *world) { w.in.diskLow.Store(true) }, 2, 2, "", 1, 4, 7, 12},
		{"a judging older than a refresh of the maps", func(w *world) { w.clk.add(MapsEvery + time.Second) }, 2, 2, "", 1, 4, 7, 12},
		{"the clock set back", func(w *world) { w.clk.add(-time.Second) }, 2, 2, "", 1, 4, 7, 12},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, s := aheadWorld(t, 2, nil)
			sample := w.aheadRow(epB, 1)
			cost, day := uint32(wire.LogRowCost(sample)), sample.Ts/dayLen
			s.during = func(call int) error {
				if call == 1 {
					w.waitAhead()
					c.change(w)
				}
				return nil
			}
			w.step(streamLogs)
			if a, b := w.batchRows(1); a != 2 || b != 2 {
				t.Errorf("batch 1 was judged before the change: %d and %d rows", a, b)
			}
			if a, b := w.batchRows(2); a != c.a || b != c.b {
				t.Errorf("batch 2: %d rows of tenant A and %d of tenant B, want %d and %d", a, b, c.a, c.b)
			}
			w.everyRowOnce(4 + c.a + c.b)
			w.chargedOnce()
			for _, r := range w.sink.raws() {
				if r.configSeq == 2 && r.tenant == tenA && (r.ttlDays != c.days || r.ttlMonths != c.months) {
					t.Errorf("a row of tenant A is kept %d days and %d months, want %d and %d", r.ttlDays, r.ttlMonths, c.days, c.months)
				}
			}
			logs := w.in.stages.of(streamLogs)
			if n := w.in.Stats()["piece_rejudged"]; n != c.dropped || logs.dropped.Load() != c.dropped || logs.ahead.Load() != 1-c.dropped {
				t.Errorf("piece_rejudged %d, dropped %d, made ahead %d; want %d dropped", n, logs.dropped.Load(), logs.ahead.Load(), c.dropped)
			}
			var refused, want uint64
			for k, v := range w.in.Stats() {
				if strings.HasPrefix(k, "refused_") {
					refused += v
				}
			}
			if c.refused != "" {
				want = 2
			}
			if refused != want || c.refused != "" && w.in.Stats()["refused_"+c.refused] != want {
				t.Errorf("%d refusals, want %d as %q: %v", refused, want, c.refused, w.in.Stats())
			}
			if got := w.in.caps.peek(node1, tenB, day).log; got != c.chargeB*cost {
				t.Errorf("tenant B's ceiling holds %d, want the cost of %d rows (%d)", got, c.chargeB, c.chargeB*cost)
			}
		})
	}
}

// A pass that finds the disk pause on, or the hub not ready, drops the piece made ahead and does not keep it: a kept piece would hold
// judged_from back, and with it the purges that free the disk.
//
// Mutations: the piece is kept through the pause; judged_from stays at the dropped piece; its records are stepped over.
func TestAPieceMadeAheadIsDroppedByAPassThatMayNotNameIt(t *testing.T) {
	var ready atomic.Bool
	for _, c := range []struct {
		name        string
		stop, start func(w *world)
	}{
		{"the disk pause", func(w *world) { w.in.diskPct.Store(DiskPausePct - 1) }, func(w *world) { w.in.diskPct.Store(90) }},
		{"the hub not ready", func(*world) { ready.Store(false) }, func(*world) { ready.Store(true) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			ready.Store(true)
			w, s := aheadWorld(t, 2, func(cfg *Config) { cfg.Ready = ready.Load })
			s.during = func(call int) error {
				if call == 1 {
					w.waitAhead()
					c.stop(w)
				}
				return nil
			}
			w.step(streamLogs)
			w.everyRowOnce(4)
			if w.in.Stats()["piece_rejudged"] != 1 || w.in.judging[0].Load() != 0 || len(w.pieceFiles()) != 0 {
				t.Errorf("piece_rejudged %d, judging %d, files %v; want the piece gone", w.in.Stats()["piece_rejudged"], w.in.judging[0].Load(), w.pieceFiles())
			}
			c.start(w)
			w.step(streamLogs)
			w.everyRowOnce(8)
		})
	}
}

// A hub that stops while a piece inserts and the next is made: after the restart the named piece is read from its file and sent under the
// token of the first try, the other one's file is swept and its records are judged again.
//
// Mutations: the token made in memory differs from that of the file; the file of the piece made ahead is kept or taken for the named one;
// its records are stepped over.
func TestAHubStoppedWithAPieceMadeAheadSendsTheSameTokenAgainAndStoresEveryRowOnce(t *testing.T) {
	w, s := aheadWorld(t, 3, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.during = func(int) error {
		w.waitAhead()
		cancel()
		return errServer
	}
	if _, err := newWriter(w, streamLogs).step(ctx); err == nil {
		t.Fatal("the insert cannot succeed, so the step must not")
	}
	first := s.tries[0]
	w.in.Close()
	var again *stepSink
	w.start(func(c *Config) {
		c.PieceRows = 4
		again = &stepSink{fakeSink: c.Sink.(*fakeSink)}
		c.Sink = again
	})
	w.in.sweepPieces(streamLogs)
	if f := w.pieceFiles(); len(f) != 1 || f[0] != w.namedFile() {
		t.Errorf("the start kept %v, want only the named piece %q", f, w.namedFile())
	}
	w.step(streamLogs)
	if len(again.tries) == 0 || again.tries[0] != first {
		t.Errorf("after the restart the tokens are %v, the first try had %q", again.tries, first)
	}
	w.everyRowOnce(12)
}

// A pass that dies while a piece inserts, with the next one made, goes on from the disk: the named piece from its file, and then the
// records of the other one again.
//
// Mutation: the readers are left at the ends of the dropped piece, so its records are stepped over.
func TestAPassThatDiesWithAPieceMadeAheadReadsItsRecordsAgain(t *testing.T) {
	w, s := aheadWorld(t, 3, nil)
	s.during = func(call int) error {
		if call == 1 {
			w.waitAhead()
			panic("an insert that panics")
		}
		return nil
	}
	wr := newWriter(w, streamLogs)
	if !safego.Run(nil, unitWriterPass, func() { _, _ = wr.step(context.Background()) }) {
		t.Fatal("the pass did not die")
	}
	wr.afterFailure()
	if f := w.pieceFiles(); len(f) != 1 || f[0] != w.namedFile() {
		t.Errorf("after the pass that died: files %v, want only the named piece %q", f, w.namedFile())
	}
	if errs := stepAll(t, wr, 10); errs != 0 {
		t.Fatalf("%d passes failed", errs)
	}
	w.everyRowOnce(12)
}

// A piece made ahead whose file cannot be written is given up: the pass that follows meets the same disk, and no record is stepped over.
//
// Mutation: the readers stay where the given up piece left them.
func TestAPieceAheadThatCannotBeWrittenIsGivenUpAndItsRecordsAreReadAgain(t *testing.T) {
	var w *world
	broken := false
	w, _ = aheadWorld(t, 2, func(c *Config) {
		c.Ready = func() bool {
			// Asked after the first piece is named and before the next one is made: from here no piece file can be written.
			if !broken && w.namedFile() != "" {
				broken = true
				breakPieces(t, w)
			}
			return true
		}
	})
	wr := newWriter(w, streamLogs)
	if did, err := wr.step(context.Background()); !did || err != nil {
		t.Fatalf("the piece in memory needs no file: %v %v", did, err)
	}
	w.everyRowOnce(4)
	if errs := stepAll(t, wr, 1); errs != 1 {
		t.Fatal("the pass after it did not meet the disk: its records were stepped over")
	}
	fixPieces(t, w)
	stepAll(t, wr, 10)
	w.everyRowOnce(8)
	if n := w.in.Stats()["piece_rejudged"]; n != 0 {
		t.Errorf("piece_rejudged %d for a piece that was never made", n)
	}
}

// flakyView is a view whose pair rule panics for one Endpoint for a number of calls, as a row that makes the judging panic does.
type flakyView struct {
	*fakeView
	ep   uuid.UUID
	left atomic.Int32 // the calls that still panic
}

func (v *flakyView) Allowed(ep, node uuid.UUID, now time.Time) bool {
	if ep == v.ep && v.left.Add(-1) >= 0 {
		panic("a judging that panics")
	}
	return v.fakeView.Allowed(ep, node, now)
}

// A judging that panics in the piece made ahead costs that piece and no attempt of the record: the serial pass meets the record again and
// counts it as it always did, until the record is skipped.
//
// Mutations: the panic is not recovered in the goroutine; it counts an attempt, so a record is skipped after fewer serial passes; the
// records of the given up piece are stepped over.
func TestAJudgingThatPanicsInThePieceMadeAheadIsLeftToTheSerialPass(t *testing.T) {
	for _, c := range []struct {
		name                    string
		panics                  int32
		counted, skipped, lines uint64
	}{
		{"once", 1, 1, 0, 12},
		{"every time", 1 << 30, 1 + MaxOpening, 4, 8},
	} {
		t.Run(c.name, func(t *testing.T) {
			view := &flakyView{ep: epB}
			w, _ := aheadWorld(t, 0, func(cfg *Config) {
				view.fakeView = cfg.View.(*fakeView)
				cfg.View = view
			})
			for n, ep := range []uuid.UUID{epA, epB, epA} {
				w.aheadBatch(node1, uint64(n+1), ep, ep, ep, ep)
			}
			view.left.Store(c.panics)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { w.in.writer(ctx, streamLogs); close(done) }()
			defer func() { cancel(); testwait.Receive(t, done, 10*time.Second, "the writer to stop") }()
			testwait.Until(t, 20*time.Second, "the rows that can be judged", func() bool {
				return uint64(len(w.sink.raws())) >= c.lines && w.in.backlog(streamLogs) == 0
			})
			w.everyRowOnce(int(c.lines))
			st := w.in.Stats()
			if st["writer_panic"] != c.counted || st["refused_"+rSkipped] != c.skipped || st["piece_rejudged"] != 0 {
				t.Errorf("writer_panic %d, skipped rows %d, piece_rejudged %d; want %d, %d, 0", st["writer_panic"], st["refused_"+rSkipped], st["piece_rejudged"], c.counted, c.skipped)
			}
		})
	}
}

// judged_from is the oldest maps_at of the pieces that can still be stored: while a piece inserts with the next one made, it is that of
// the inserting one, though the next was judged by newer maps.
//
// Mutations: judged_from reads the piece made ahead before the one in the checkpoint; it reads the maps in use while a piece can still be
// stored.
func TestJudgedFromIsTheOlderOfTheInsertingPieceAndTheOneMadeAhead(t *testing.T) {
	var w *world
	var second time.Time
	w, s := aheadWorld(t, 2, func(c *Config) {
		c.Ready = func() bool {
			// New maps come into use after the first piece is named and before the next one is judged.
			if second.IsZero() && w.namedFile() != "" {
				w.clk.add(10 * time.Second)
				second = w.clk.now()
				w.remap(nil, nil)
			}
			return true
		}
	})
	first := w.in.cfg.Maps.Current().At
	judgedFrom := func() time.Time {
		w.in.stateOnce(context.Background())
		w.db.mu.Lock()
		defer w.db.mu.Unlock()
		return w.db.states[streamLogs.name()].JudgedFrom
	}
	// Each piece holds two blocks, one for each tenant's retention: inserts 1 and 2 are of the first piece, 3 and 4 of the one made ahead.
	s.during = func(call int) error {
		want := first
		switch {
		case call == 1:
			w.waitAhead()
		case call > 2:
			want = second
			// Newer maps still, while the piece that was made ahead inserts: judged_from stays its own.
			w.clk.add(10 * time.Second)
			w.remap(nil, nil)
		}
		if got := judgedFrom(); !got.Equal(want) {
			t.Errorf("insert %d: judged_from %s, want %s", call, got, want)
		}
		return nil
	}
	w.step(streamLogs)
	if len(s.tries) != 4 || w.in.stages.of(streamLogs).ahead.Load() != 1 {
		t.Fatalf("%d inserts, %d made ahead", len(s.tries), w.in.stages.of(streamLogs).ahead.Load())
	}
	if got, want := judgedFrom(), w.in.cfg.Maps.Current().At; !got.Equal(want) {
		t.Errorf("with no piece judged_from is %s, want that of the maps in use, %s", got, want)
	}
}

// Pieces made ahead give each node with a backlog its share, as those the writer builds itself do (5.4 step 1).
//
// Mutation: a piece made ahead is read from one node until it is full.
func TestAPieceMadeAheadGivesEachNodeItsShare(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.PieceRows = 8 })
	w.view.setPair(epA, node1, node2)
	for n := uint64(1); n <= 3; n++ {
		w.aheadBatch(node1, n, epA, epA, epA, epA)
		w.aheadBatch(node2, n, epA, epA, epA, epA)
	}
	w.step(streamLogs)
	if a := w.in.stages.of(streamLogs).ahead.Load(); a != 2 || len(w.sink.blocks) != 3 {
		t.Fatalf("%d pieces made ahead of %d blocks, want 2 of 3", a, len(w.sink.blocks))
	}
	for i, b := range w.sink.blocks {
		by := map[uuid.UUID]int{}
		for _, r := range b.raw {
			by[r.node]++
		}
		if by[node1] != 4 || by[node2] != 4 {
			t.Errorf("piece %d holds %d rows of node 1 and %d of node 2", i, by[node1], by[node2])
		}
	}
}

// blockNodes counts the rows of each block the sink was given by the node that sent them: for pieces of one account's rows, which are one
// block each, what each node had of each piece.
func (w *world) blockNodes() (out []map[uuid.UUID]int) {
	w.sink.mu.Lock()
	defer w.sink.mu.Unlock()
	for _, b := range w.sink.blocks {
		by := map[uuid.UUID]int{}
		for _, r := range b.raw {
			by[r.node]++
		}
		out = append(out, by)
	}
	return out
}

// One record can fill a piece alone, as 3,000 rows of the longest names do, and the next piece then begins with the other node, which has
// as much of it as the piece's size allows and not one record (5.4 step 1; review round 2, INGEST-S2-1). Node 1 has the lower id, which a
// tie goes to, and more records than there are pieces in the test's first two.
//
// Mutations: every piece begins level, so the id decides who goes first in each; only the order of the turns is carried and not how much
// was taken (node 2 has one record in the second piece); the turns are kept only after a piece's inserts, so the piece made ahead begins
// level; they are kept as a piece is judged, so a piece that is dropped costs its nodes their turn.
func TestARecordThatFillsAPieceAloneDoesNotTakeEveryPiece(t *testing.T) {
	text := textBytes(&rawRow{qname: "example.com", decisionRef: "filter:7"})
	for _, size := range []struct {
		name string
		tune func(*Config)
	}{
		{"over the text of a piece", func(c *Config) { c.PieceText = 3 * text }},
		{"over the memory of a piece", func(c *Config) { c.PieceHeld = 3 * rowHeldHere() }},
	} {
		for _, mode := range []string{"one piece at a time", "with a piece made ahead", "the piece made ahead does not stand"} {
			t.Run(size.name+", "+mode, func(t *testing.T) {
				w, s := aheadWorld(t, 0, func(c *Config) {
					c.PieceRows = 1000
					size.tune(c)
				})
				w.view.setPair(epA, node1, node2)
				for n := uint64(1); n <= 4; n++ {
					w.aheadBatch(node1, n, epA, epA, epA, epA)
				}
				for n := uint64(1); n <= 6; n++ {
					w.aheadBatch(node2, n, epA)
				}
				wr := newWriter(w, streamLogs)
				switch mode {
				case "one piece at a time":
					wr.noAhead = w.clk.now().Add(aheadPause)
				case "the piece made ahead does not stand":
					s.during = func(call int) error {
						if call == 1 {
							w.waitAhead()
							w.remap(nil, func(m *Maps) {
								ti := m.Tenants[tenA]
								ti.AggMonths--
								m.Tenants[tenA] = ti
							})
						}
						return nil
					}
				}
				stepAll(t, wr, 20)
				w.everyRowOnce(22)
				got := w.blockNodes()
				if len(got) < 2 || got[1][node1] != 0 || got[1][node2] < 2 {
					t.Fatalf("the rows of each node in each piece: %v; want the second piece to be node 2's, more than one record of it", got)
				}
				logs := w.in.stages.of(streamLogs)
				if a, d := logs.ahead.Load(), logs.dropped.Load(); (a > 0) == (mode == "one piece at a time") || (d > 0) != (mode == "the piece made ahead does not stand") {
					t.Errorf("%d pieces made ahead and %d dropped", a, d)
				}
			})
		}
	}
}

// A node's part of a piece is what it takes of the size that fills it, and not its rows: beside a node of short names, one of long names or
// of long chains has fewer rows of a piece cut by its text or by its memory (5.4 step 1).
//
// Mutations: the parts are counted in rows alone; the text or the memory of a row is left out of its node's part.
func TestANodesShareOfAPieceIsOfTheSizeThatCutsIt(t *testing.T) {
	long := func(r *telemetryv1.LogRow) { r.QnameWire = wireName(strings.Repeat("a", 60), strings.Repeat("b", 60)) }
	chain := func(r *telemetryv1.LogRow) {
		for i := 0; i < 32; i++ {
			r.CnameChain = append(r.CnameChain, wireName("a", "b"))
		}
	}
	for _, c := range []struct {
		name  string
		heavy func(*telemetryv1.LogRow)
		tune  func(*Config)
	}{
		{"long names, cut by text", long, func(c *Config) { c.PieceText = 600 }},
		{"long chains, cut by memory", chain, func(c *Config) { c.PieceHeld = 6000 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, _ := aheadWorld(t, 0, func(cfg *Config) {
				cfg.PieceRows = 1000
				c.tune(cfg)
			})
			w.view.setPair(epA, node1, node2)
			for n := uint64(1); n <= 20; n++ {
				if a := w.sendLogs(node1, w.logBatch(n, w.row(epA, ago(w, time.Minute), c.heavy))); !a.Durable {
					t.Fatalf("batch %d: %+v", n, a)
				}
				w.aheadBatch(node2, n, epA)
			}
			wr := newWriter(w, streamLogs)
			wr.noAhead = w.clk.now().Add(aheadPause)
			if did, err := wr.step(context.Background()); !did || err != nil {
				t.Fatalf("step %v %v", did, err)
			}
			got := w.blockNodes()
			if len(got) != 1 || got[0][node1] == 0 || got[0][node2] < 2*got[0][node1] {
				t.Errorf("the rows of each node: %v; want node 2's short rows to be at least twice node 1's", got)
			}
		})
	}
}

// A block is compressed a chunk of rows at a time, as frames one after the other: it reads back as it was, under the token it was given.
//
// Mutations: a chunk left out or written twice; a decoder that stops after the first frame.
func TestABlockCompressedAChunkAtATimeReadsBackAsItWas(t *testing.T) {
	c, err := newCodec()
	if err != nil {
		t.Fatal(err)
	}
	raw := bigRawBlock(tenA, epA, 1_800_000_000, 2*encodeChunk+3, 7)
	cnt := &block{tbl: tableCounts, part: "20270115", seq: 8, counts: make([]countRow, encodeChunk+1)}
	for i := range cnt.counts {
		cnt.counts[i] = countRow{tenant: tenB, queries: uint64(i)}
	}
	file, tokens := c.encode("logs", []*block{raw, cnt})
	got, again, err := c.decode("logs", file)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !reflect.DeepEqual(tokens, again) {
		t.Fatalf("%d blocks, tokens %v and %v", len(got), tokens, again)
	}
	if !reflect.DeepEqual(got[0].raw, raw.raw) || !reflect.DeepEqual(got[1].counts, cnt.counts) {
		t.Errorf("read back %d and %d rows, not the %d and %d written", len(got[0].raw), len(got[1].counts), len(raw.raw), len(cnt.counts))
	}
}

// pieceRows is the rows of each piece the sink was given, for pieces of one account's rows, which are one block each.
func (w *world) pieceRows() (out []int) {
	w.sink.mu.Lock()
	defer w.sink.mu.Unlock()
	for _, b := range w.sink.blocks {
		out = append(out, len(b.raw))
	}
	return out
}

// rowHeldHere is what heldBytes counts for a row of aheadRow.
func rowHeldHere() int { return heldBytes(&rawRow{qname: "example.com", decisionRef: "filter:7"}) }

// A backlog cut by its size and not by its rows has the next piece made ahead as any other: whether a piece's names are long or short,
// and however far its last record took it over, the overlap goes on. Both pieces are cut at the same text, and the one made ahead gives
// back what the one before took over its memory.
//
// Mutations: a piece is made ahead only of a piece under some size; the piece made ahead has no text or memory limit, or half of one; it
// is not cut at what the one before leaves it; with nothing left to it nothing is read, so no piece is made.
func TestAPieceCutByItsSizeHasTheNextMadeAheadAsAnyOther(t *testing.T) {
	text := 4 * textBytes(&rawRow{qname: "example.com", decisionRef: "filter:7"}) // of one batch
	held := 4 * rowHeldHere()
	for _, c := range []struct {
		name string
		tune func(*Config)
		want []int
	}{
		{"by its text", func(c *Config) { c.PieceText = text }, []int{4, 4, 4, 4, 4, 4}},
		{"by two batches of text", func(c *Config) { c.PieceText = 2 * text }, []int{8, 8, 8}},
		{"far over its text", func(c *Config) { c.PieceText = 1 }, []int{4, 4, 4, 4, 4, 4}},
		{"by its memory", func(c *Config) { c.PieceHeld = held }, []int{4, 4, 4, 4, 4, 4}},
		// The first takes two batches and is half a batch over, so the next is cut at one batch; it went over nothing, so the one after it
		// may take two again.
		{"giving back what the one before went over", func(c *Config) { c.PieceHeld = held + held/2 }, []int{8, 4, 8, 4}},
		// Over by as much as a whole piece: a quarter is still left, and a record is read into it.
		{"over by a whole piece", func(c *Config) { c.PieceHeld = held / 2 }, []int{4, 4, 4, 4, 4, 4}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, _ := aheadWorld(t, 0, func(cfg *Config) {
				cfg.PieceRows = 1000
				c.tune(cfg)
			})
			for n := uint64(1); n <= 6; n++ {
				w.aheadBatch(node1, n, epA, epA, epA, epA)
			}
			w.step(streamLogs)
			w.everyRowOnce(24)
			if got := w.pieceRows(); !reflect.DeepEqual(got, c.want) {
				t.Errorf("pieces of %v rows, want %v", got, c.want)
			}
			if a, want := w.in.stages.of(streamLogs).ahead.Load(), uint64(len(c.want)-1); a != want {
				t.Errorf("%d pieces made ahead, want every one but the first (%d)", a, want)
			}
		})
	}
}

// One account can make every piece made ahead not stand, by changing a level or a floor while its rows are in it. After aheadDrops such
// pieces in a row none is made for aheadPause, so that the work of the others is not done twice over and over; then it is tried again.
//
// Mutations: no pause; a pause for ever; a piece that stood does not end the row of drops.
func TestAfterPiecesThatDidNotStandNoneIsMadeAheadForAWhile(t *testing.T) {
	w, s := aheadWorld(t, 8, nil)
	logs := w.in.stages.of(streamLogs)
	named := ""
	months := uint8(12)
	s.during = func(int) error {
		// The first insert of each piece: wait for the next one and give the maps another retention, which it was not judged by.
		if f := w.namedFile(); f != named && logs.dropped.Load() < aheadDrops {
			named = f
			w.waitAhead()
			months--
			w.remap(nil, func(m *Maps) {
				ti := m.Tenants[tenA]
				ti.AggMonths = int(months)
				m.Tenants[tenA] = ti
			})
		}
		return nil
	}
	wr := newWriter(w, streamLogs)
	step := func(n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			if did, err := wr.step(context.Background()); !did || err != nil {
				t.Fatalf("step: %v %v", did, err)
			}
		}
	}
	step(1 + aheadDrops + 1)
	if d, a := logs.dropped.Load(), logs.ahead.Load(); d != aheadDrops || a != 0 || wr.next != nil || len(w.pieceFiles()) != 0 {
		t.Fatalf("%d dropped, %d made ahead, a piece in hand %t; want %d dropped and no more made", d, a, wr.next != nil, aheadDrops)
	}
	w.clk.add(aheadPause)
	stepAll(t, wr, 10)
	w.everyRowOnce(32)
	if d, a := logs.dropped.Load(), logs.ahead.Load(); d != aheadDrops || a == 0 {
		t.Errorf("after the pause: %d dropped, %d made ahead; want pieces made ahead again", d, a)
	}
}
