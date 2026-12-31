package hubingest

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The faults of the overlap (P5 11.5 item 12). ahead_test.go shows what the writer does with a piece made ahead and what it asks before it
// names one; these show that a death, a refusing server, a disk rule, a revoked node or a panic in that window leaves every row stored once
// and charged once. They hold what the writer decides. What the server decides, which is that a block resent under its token adds nothing,
// is in ch_fault_test.go. As in ahead_test.go a batch is one piece, with rows of two tenants.

// chargedOnce fails unless each ceiling holds the cost of the rows stored under its node and account and not one more: nothing of a piece
// that was dropped, and nothing twice of one that was judged or sent again.
func (w *world) chargedOnce() {
	w.t.Helper()
	cost := uint32(wire.LogRowCost(w.aheadRow(epB, 1)))
	stored := map[slotKey]uint32{}
	for _, r := range w.sink.raws() {
		stored[slotKey{r.node, r.tenant, r.ts / dayLen}] += cost
	}
	day := w.clk.now().Unix() / dayLen
	for _, n := range []uuid.UUID{node1, node2} {
		for _, tenant := range []uuid.UUID{tenA, tenB} {
			k := slotKey{n, tenant, day}
			if got := w.in.caps.peek(n, tenant, day); got.log != stored[k] || got.split != stored[k] {
				w.t.Errorf("the ceiling of node %x and tenant %x holds %d (split %d), want the %d of its stored rows", n[0], tenant[0], got.log, got.split, stored[k])
			}
			delete(stored, k)
		}
	}
	if len(stored) != 0 {
		w.t.Errorf("rows of a node, account or day that no test sends were stored: %v", stored)
	}
}

// disk makes the state loop look at a ClickHouse disk with pct percent free, which is how the hub learns of the low-disk rule and the pause.
func (w *world) disk(pct int) {
	w.sink.mu.Lock()
	w.sink.pct = pct
	w.sink.mu.Unlock()
	w.in.stateOnce(context.Background())
}

// rowsOf counts the stored rows of a batch of one node.
func (w *world) rowsOf(node uuid.UUID, batch uint64) (n int) {
	for _, r := range w.sink.raws() {
		if r.node == node && r.configSeq == batch {
			n++
		}
	}
	return n
}

// A hub that dies while it names, sends or finishes a piece that was made ahead stores every row once and charges it once after the
// restart: the named piece is read from its file and sent under the tokens it had in memory, and the piece judged beside it is judged
// again. The two cases where the checkpoint cannot be written are also run with a hub that lives and goes on when the disk is back.
//
// Four batches make four pieces of two blocks, so inserts 3 and 4 are those of the second piece, the first one that was made ahead, and
// the third is judged while they run.
//
// Mutations: the charges of a piece made ahead are made before the checkpoint names it (caps.bin then holds them at the death, and the
// records are charged again); those of a named piece are made after its inserts; a piece file that nothing names is kept or taken for the
// named one; the tokens of the file differ from those in memory; the records of the piece judged ahead are stepped over.
func TestAHubThatDiesWithAPieceMadeAheadStoresAndChargesEveryRowOnce(t *testing.T) {
	for _, c := range []struct {
		name string
		// atNaming: the checkpoint cannot be written from the pass that is to name the second piece on.
		atNaming bool
		// before and after are the insert the hub dies before, or after the server stored its block; 0 for neither.
		before, after int
		// unsaved: the checkpoint cannot be written after the insert of after, so the hub does not die there but in the save.
		unsaved bool
		// named says whether the checkpoint on disk names the second piece at the death.
		named bool
	}{
		{name: "the second piece not yet named", atNaming: true},
		{name: "between the naming of a piece and its first insert", before: 3, named: true},
		{name: "between the two inserts of a piece", before: 4, named: true},
		{name: "after the last insert of a piece, before its answer", after: 4, named: true},
		{name: "after the last insert of a piece, in the save of the checkpoint", after: 4, unsaved: true, named: true},
	} {
		for _, dies := range []bool{true, false} {
			if !dies && !c.atNaming && !c.unsaved {
				continue // a pass that dies in an insert with the hub alive is TestAPassThatDiesWithAPieceMadeAheadReadsItsRecordsAgain
			}
			name := c.name + ", the hub dies"
			if !dies {
				name = c.name + ", the hub goes on"
			}
			t.Run(name, func(t *testing.T) {
				var w *world
				var s *stepSink
				var onDisk []byte // the checkpoint as the disk keeps it from the moment it cannot be written
				cannotSave := func() {
					path := join(w.dir, "checkpoint.json")
					raw, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					onDisk = raw
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(path, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				w, s = aheadWorld(t, 4, func(cfg *Config) {
					cfg.Ready = func() bool {
						// Asked at the head of each pass: with the first piece finished and none named, this pass names the second.
						if c.atNaming && onDisk == nil && w.namedFile() == "" && len(w.sink.blocks) == 2 {
							cannotSave()
						}
						return true
					}
				})
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				faulted := false // set once the fault has happened: the sink then works and no piece is waited for
				s.during = func(call int) error {
					if faulted {
						return nil
					}
					if call <= 4 {
						w.waitAhead()
					}
					if call == c.before {
						cancel()
						return errServer
					}
					return nil
				}
				s.after = func(call int) error {
					switch {
					case faulted || call != c.after:
						return nil
					case c.unsaved:
						cannotSave()
						return nil
					default:
						cancel()
						return errServer
					}
				}
				wr := newWriter(w, streamLogs)
				for {
					did, err := wr.step(ctx)
					if err != nil {
						break
					}
					if !did {
						t.Fatalf("the drain ended after %d inserts, before the fault", len(s.tries))
					}
				}
				faulted = true
				// The worst case for a charge made twice: all that was charged by now is on disk.
				if err := w.in.caps.save(join(w.dir, "caps.bin"), true); err != nil {
					t.Fatal(err)
				}
				if !dies {
					wr.afterFailure()
				}
				if onDisk != nil {
					path := join(w.dir, "checkpoint.json")
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, onDisk, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if dies {
					w.in.Close()
					var again *stepSink
					w.start(func(cfg *Config) {
						cfg.PieceRows = 4
						again = &stepSink{fakeSink: cfg.Sink.(*fakeSink)}
						cfg.Sink = again
					})
					w.in.sweepPieces(streamLogs)
					switch f := w.pieceFiles(); {
					case c.named && (len(f) != 1 || f[0] != w.namedFile()):
						t.Errorf("the start kept %v, want only the named piece %q", f, w.namedFile())
					case !c.named && (len(f) != 0 || w.namedFile() != ""):
						t.Errorf("the start kept %v and names %q, want neither", f, w.namedFile())
					}
					w.step(streamLogs)
					if c.named && (len(again.tries) == 0 || again.tries[0] != s.tries[2]) {
						t.Errorf("after the restart the tokens are %v, the first try of the named piece had %q", again.tries, s.tries[2])
					}
				} else if errs := stepAll(t, wr, 20); errs != 0 {
					t.Fatalf("%d passes failed after the disk was back", errs)
				}
				w.everyRowOnce(16)
				w.chargedOnce()
				if !dies && c.unsaved {
					// A piece whose save failed after its inserts leaves its file behind: nothing names it, and the next start sweeps it.
					w.in.sweepPieces(streamLogs)
				}
				if f := w.pieceFiles(); len(f) != 0 || w.in.backlog(streamLogs) != 0 {
					t.Errorf("left after the drain: files %v, backlog %d", f, w.in.backlog(streamLogs))
				}
			})
		}
	}
}

// ClickHouse refusing for a while with a judged piece waiting: each block is sent from memory again and again under one token, past the
// count that raises ingest_stopped. The waiting piece is stored as it is while it is not older than a refresh of the maps, and judged anew
// when it is, and either way every row is stored and charged once.
//
// Mutations: a retry from memory under another token; the charges made again at each try; the waiting piece kept however old it is, or
// its records stepped over when it is dropped.
func TestClickHouseRefusingForAWhileWithAPieceWaitingStoresAndChargesEveryRowOnce(t *testing.T) {
	for _, c := range []struct {
		name           string
		takes          time.Duration // how long the refusal of the second piece lasts, by the hub's clock
		ahead, dropped uint64
	}{
		{"shorter than a refresh of the maps", 0, 2, 0},
		{"longer than a refresh of the maps", MapsEvery + time.Second, 1, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, s := aheadWorld(t, 3, nil)
			seen := map[string]int{} // token to its tries
			s.during = func(int) error {
				tok := s.tries[len(s.tries)-1]
				if seen[tok] == 0 {
					block := len(seen) + 1
					if block <= 4 {
						w.waitAhead()
					}
					if block == 3 {
						w.clk.add(c.takes) // the first block of the second piece, with the third one judged
					}
				}
				seen[tok]++
				if seen[tok] <= StopAfterTries+1 {
					return errServer
				}
				return nil
			}
			w.step(streamLogs)
			w.everyRowOnce(12)
			w.chargedOnce()
			if len(seen) != 6 || len(s.tries) != 6*(StopAfterTries+2) {
				t.Errorf("%d tokens in %d tries for six blocks refused %d times each", len(seen), len(s.tries), StopAfterTries+1)
			}
			if !w.alerted(store.HubAlertIngestStopped) || w.in.stopped[0].Load() {
				t.Errorf("ingest_stopped raised %t, stream still stopped %t", w.alerted(store.HubAlertIngestStopped), w.in.stopped[0].Load())
			}
			logs := w.in.stages.of(streamLogs)
			if a, d := logs.ahead.Load(), logs.dropped.Load(); a != c.ahead || d != c.dropped {
				t.Errorf("made ahead %d and dropped %d, want %d and %d", a, d, c.ahead, c.dropped)
			}
		})
	}
}

// The low-disk rule coming on or ending while a piece waits: the waiting piece is judged again by the rules of now, so nothing is stored
// that the writer alone would have refused then, nothing is lost that it would have stored, and the day is marked as cut only for a
// refusal that stands. Tenant A's plan is small enough that its first batch fills what a low disk leaves of it.
//
// Mutations: stillStands does not compare the low-disk state, or only sees it come on; the charges or the cut marks of the dropped judging
// are kept.
func TestTheLowDiskRuleChangingWhileAPieceWaitsIsAppliedToIt(t *testing.T) {
	for _, c := range []struct {
		name     string
		from, to int    // percent free before the first pass, and while the first piece inserts
		a        int    // the rows of tenant A stored from the second batch
		cut      int    // the marks of cut days written
		refused  uint64 // the rows refused for the ceiling
	}{
		{"the disk turns low", 90, DiskLowPct - 1, 0, 1, 2},
		{"the disk is no longer low", DiskLowPct - 1, 90, 2, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, s := aheadWorld(t, 2, nil)
			w.remap(nil, func(m *Maps) {
				ti := m.Tenants[tenA]
				ti.LogRowsPerDay = uint32(20 * wire.LogRowCost(w.aheadRow(epA, 1))) // a tenth of it is the two rows of one batch
				m.Tenants[tenA] = ti
			})
			w.disk(c.from)
			s.during = func(call int) error {
				if call == 1 {
					w.waitAhead()
					w.disk(c.to)
				}
				return nil
			}
			w.step(streamLogs)
			if a, b := w.batchRows(1); a != 2 || b != 2 {
				t.Errorf("batch 1: %d rows of tenant A and %d of tenant B, want 2 and 2", a, b)
			}
			if a, b := w.batchRows(2); a != c.a || b != 2 {
				t.Errorf("batch 2: %d rows of tenant A and %d of tenant B, want %d and 2", a, b, c.a)
			}
			w.everyRowOnce(6 + c.a)
			w.chargedOnce()
			if n := w.in.Stats()["refused_"+rCeiling]; n != c.refused || w.in.Stats()["piece_rejudged"] != 1 {
				t.Errorf("%d rows refused for the ceiling and piece_rejudged %d, want %d and 1", n, w.in.Stats()["piece_rejudged"], c.refused)
			}
			w.in.stateOnce(context.Background()) // writes the marks that wait
			w.db.mu.Lock()
			defer w.db.mu.Unlock()
			if len(w.db.cuts) != c.cut || c.cut == 1 && w.db.cuts[0].Tenant != tenA {
				t.Errorf("cut days written: %v, want %d of tenant A", w.db.cuts, c.cut)
			}
		})
	}
}

// The disk pause coming on while a piece waits and the server refuses the one before it: the named piece was judged and goes on being sent,
// the waiting one is dropped and holds back neither judged_from nor anything else, and its records are stored once when the disk has room.
// The disk is low from the start, so that the waiting piece was judged under the low-disk rule of the pause and only the pause drops it.
//
// Mutations: the waiting piece is named during the pause; judged_from stays at it; its charges are kept; its records are stepped over.
func TestTheDiskPauseComingOnWhileAPieceWaitsHoldsItsRecordsOnly(t *testing.T) {
	w, s := aheadWorld(t, 2, nil)
	w.disk(DiskLowPct - 1)
	s.during = func(call int) error {
		if call == 1 {
			w.waitAhead()
			w.disk(DiskPausePct - 1)
		}
		if call <= 3 {
			return errServer
		}
		return nil
	}
	w.step(streamLogs)
	w.everyRowOnce(4)
	w.chargedOnce()
	if w.in.Stats()["piece_rejudged"] != 1 || len(w.pieceFiles()) != 0 {
		t.Errorf("piece_rejudged %d, files %v; want the waiting piece gone", w.in.Stats()["piece_rejudged"], w.pieceFiles())
	}
	w.clk.add(10 * time.Second)
	w.remap(nil, nil)
	w.in.stateOnce(context.Background())
	w.db.mu.Lock()
	st := w.db.states[streamLogs.name()]
	w.db.mu.Unlock()
	if want := w.in.cfg.Maps.Current().At; st.State != "stopped" || !st.JudgedFrom.Equal(want) || st.BacklogBytes == 0 {
		t.Errorf("in the pause: state %q, judged_from %s, backlog %d; want stopped, the maps in use (%s) and a backlog", st.State, st.JudgedFrom, st.BacklogBytes, want)
	}
	w.disk(90)
	w.step(streamLogs)
	w.everyRowOnce(8)
	w.chargedOnce()
}

// A node revoked while its rows are in the waiting piece: none of them is stored or charged, and the other node's rows of the same piece
// are stored once. A node that only one read of `nodes` missed is not read for that piece and loses nothing.
//
// Two nodes send two batches each, and a piece holds one batch of each.
//
// Mutations: stillStands asks only the Endpoints and not the nodes, or only one of a revoked node and a node whose WAL was dropped; the
// whole backlog of the other node goes with the dropped piece; the records of the missed node are stepped over.
func TestANodeRevokedWhileItsRowsWaitInAPieceMadeAhead(t *testing.T) {
	revoke := func(w *world) { w.remap(nil, func(m *Maps) { m.Nodes[node1] = "revoked" }) }
	for _, c := range []struct {
		name    string
		change  func(w *world)
		dropped bool // the WAL of node 1 is gone when the drain ends
	}{
		{"revoked, its WAL not yet dropped", revoke, false},
		{"revoked, and its WAL dropped before the piece is asked", func(w *world) {
			revoke(w)
			w.clk.add(6 * time.Second) // past the pause between two looks for gone nodes
		}, true},
		{"missed by one read of nodes", func(w *world) { w.remap(nil, func(m *Maps) { delete(m.Nodes, node1) }) }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, s := aheadWorld(t, 0, func(cfg *Config) { cfg.PieceRows = 8 })
			w.view.setPair(epA, node1, node2)
			w.view.setPair(epB, node1, node2)
			for n := uint64(1); n <= 2; n++ {
				w.aheadBatch(node1, n, epA, epA, epB, epB)
				w.aheadBatch(node2, n, epA, epA, epB, epB)
			}
			s.during = func(call int) error {
				if call == 1 {
					w.waitAhead()
					c.change(w)
				}
				return nil
			}
			w.step(streamLogs)
			w.everyRowOnce(12)
			w.chargedOnce()
			got := [4]int{w.rowsOf(node1, 1), w.rowsOf(node1, 2), w.rowsOf(node2, 1), w.rowsOf(node2, 2)}
			if got != [4]int{4, 0, 4, 4} {
				t.Errorf("rows of node 1's two batches and node 2's: %v, want 4, 0, 4, 4", got)
			}
			for k, v := range w.in.Stats() {
				if strings.HasPrefix(k, "refused_") && v != 0 {
					t.Errorf("%s %d: a node that is not read refuses nothing", k, v)
				}
			}
			if n := w.in.Stats()["piece_rejudged"]; n != 1 {
				t.Errorf("piece_rejudged %d, want 1", n)
			}
			wal := join(w.dir, "logs", node1.String())
			if gone := !exists(wal); gone != c.dropped {
				t.Errorf("WAL of node 1 gone %t, want %t", gone, c.dropped)
			}
			if _, known := w.in.cfg.Maps.Current().Nodes[node1]; known {
				// Revoked for good: the next writer's first look drops what is left, unread.
				w.step(streamLogs)
				w.everyRowOnce(12)
				w.chargedOnce()
				if exists(wal) || w.in.Stats()["wal_dropped_records"] != 1 {
					t.Errorf("the WAL of the revoked node is still there, or %d records were counted dropped, want 1", w.in.Stats()["wal_dropped_records"])
				}
				return
			}
			w.remap(nil, func(m *Maps) { m.Nodes[node1] = "active" }) // the next read has it again
			w.step(streamLogs)
			w.everyRowOnce(16)
			w.chargedOnce()
			if n := w.rowsOf(node1, 2); n != 4 {
				t.Errorf("%d rows of the missed node's second batch, want 4", n)
			}
		})
	}
}

// A judging that panics halfway through the piece made ahead, with rows of one account already judged: nothing of it is charged, and the
// serial pass that follows judges the whole batch and charges it once.
//
// Mutations: the charges are made as a row is judged and not with the checkpoint; the piece is named with the rows it had at the panic.
func TestAPanicHalfwayThroughAPieceMadeAheadLeavesNoChargeOfIt(t *testing.T) {
	view := &flakyView{ep: epB}
	var w *world
	armed := false
	w, _ = aheadWorld(t, 3, func(cfg *Config) {
		view.fakeView = cfg.View.(*fakeView)
		cfg.View = view
		cfg.Ready = func() bool {
			// Asked once the first piece is named and before the next one is judged: from here the next row of tenant B panics.
			if !armed && w.namedFile() != "" {
				armed = true
				view.left.Store(1)
			}
			return true
		}
	})
	w.step(streamLogs)
	w.everyRowOnce(12)
	w.chargedOnce()
	if st := w.in.Stats(); st["writer_panic"] != 1 || st["piece_rejudged"] != 0 {
		t.Errorf("writer_panic %d and piece_rejudged %d, want 1 and 0", st["writer_panic"], st["piece_rejudged"])
	}
}
