package hubingest

import (
	"context"
	"errors"
	"io"
	"os"
	"sort"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubwal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type streamKind uint8

const (
	streamLogs     streamKind = 1
	streamCounters streamKind = 2
)

func (s streamKind) name() string {
	if s == streamLogs {
		return "logs"
	}
	return "counters"
}

func (in *Ingest) set(s streamKind) *walSet {
	if s == streamLogs {
		return in.logs
	}
	return in.counters
}

func (in *Ingest) wakeCh(s streamKind) wakeSig {
	if s == streamLogs {
		return in.wakeLogs
	}
	return in.wakeCounters
}

// streamWriter is the writer of a stream (5.4). It alone inserts the stream's blocks, one after the other, so they are stored in order.
type streamWriter struct {
	in     *Ingest
	s      streamKind
	goneAt time.Time
	last   atomic.Int64 // when the last insert finished, unix nanoseconds, for the idle cut
	// seq is the last seq handed out.
	seq uint64
	// cur is the record being judged: a panic in judging counts an attempt against it, so a record that always panics is skipped after
	// MaxOpeningTry passes as one that kills the opening is, and does not stop the stream for every node (B2-r2-6).
	cur curRecord
	// held is the piece this writer has named in the checkpoint and not yet finished. It keeps the piece's charges so they can be taken back
	// when the piece file is lost and the records are judged again (B2-r3-2). A piece found in the checkpoint at start has none: that case
	// is a restart, and a charge a lost caps.bin forgot is the accepted direction.
	held *heldPiece
	// next is the piece made ahead, encoded and on disk and not yet named (ahead.go).
	next *sealed
	// drops counts the pieces made ahead that in a row did not stand, and after aheadDrops of them none is made before noAhead.
	drops   int
	noAhead time.Time
	// taken is what each node with a backlog had taken beyond the others when the last named piece was cut (piece.go takenAfter). Only
	// naming a piece sets it, so a piece that is thrown away or dropped costs no node its turn. The map is not changed once it is here: the
	// piece made ahead reads it from its own goroutine.
	taken map[uuid.UUID]int64
}

// heldPiece is what stays of a named piece's judging. Not its rows: the blocks being inserted are the only copy of them (11.6).
type heldPiece struct {
	caps    *capsDelta
	refused map[string]uint64
	// applied is false while the checkpoint file is behind the memory: the charges wait for a save that has gone through, so a restart that
	// finds the old file (and sweeps the piece) has charged nothing for a piece it will judge again.
	applied bool
}

// sealed is a piece that is judged, encoded and on disk: what is needed to name it, to insert it from memory and, for one made ahead,
// to ask again whether it still stands.
type sealed struct {
	blocks  []*block
	tokens  []string // of the bytes of each block in the file, so a retry from memory, from the file and after a restart send the same
	ends    map[uuid.UUID]hubwal.Pos
	mapsAt  time.Time
	caps    *capsDelta
	refused map[string]uint64
	gaps    []gapReq
	// more is set when a node had records left as the piece was cut, and full when a limit cut it; rows and read are its sizes, and held
	// what its rows take of memory, which the piece made ahead of it gives back (aheadLimit).
	more, full       bool
	rows, read, held int
	// taken is what the writer's own becomes when this piece is named.
	taken map[uuid.UUID]int64
	// For a piece made ahead (stillStands): when it was judged, whether the disk was low then, and the WAL of each node it read from.
	judged time.Time
	low    bool
	wals   map[uuid.UUID]*nodeStream
}

type curRecord struct {
	node uuid.UUID
	at   hubwal.Pos
	set  bool
}

// writer is the loop of one stream. A pass that panics costs that pass.
func (in *Ingest) writer(ctx context.Context, s streamKind) {
	w := &streamWriter{in: in, s: s}
	in.cp.read(func(d *cpFile) { w.seq = d.stream(s.name()).LastSeq })
	in.sweepPieces(s)
	for ctx.Err() == nil {
		progressed := false
		var err error
		if safego.Run(in.cfg.Log, unitWriterPass, func() { progressed, err = w.step(ctx) }) {
			progressed = false
			in.st.add("writer_panic", 1)
			w.notePanic()
			w.afterFailure()
		}
		if err != nil && ctx.Err() == nil {
			in.st.add("writer_error_"+s.name(), 1)
			w.afterFailure()
		}
		if progressed && err == nil {
			continue
		}
		t := time.NewTimer(500 * time.Millisecond)
		select {
		case <-ctx.Done():
		case <-in.wakeCh(s):
		case <-t.C:
		}
		t.Stop()
	}
}

// sweepPieces deletes the piece files of the stream that the checkpoint does not name: none of their rows was inserted, so the records are
// judged afresh (5.4).
func (in *Ingest) sweepPieces(s streamKind) {
	ents, err := os.ReadDir(join(in.cfg.Dir, "pieces"))
	if err != nil {
		return
	}
	var named string
	in.cp.read(func(d *cpFile) {
		if p := d.stream(s.name()).Piece; p != nil {
			named = pieceFile(s, p.FirstSeq)
		}
	})
	for _, e := range ents {
		n := e.Name()
		if len(n) > len(s.name()) && n[:len(s.name())+1] == s.name()+"-" && n != named {
			_ = os.Remove(join(in.cfg.Dir, "pieces", n))
		}
	}
}

func pieceFile(s streamKind, first uint64) string {
	return s.name() + "-" + strconv.FormatUint(first, 10)
}

// StopAfterTries is how many failed tries in a row raise ingest_stopped, for an insert and for the gate alike (5.4).
const StopAfterTries = 10

// gateAskEvery is how often a closed gate asks. After an error of ClickHouse the wait doubles up to a minute, so a ClickHouse that is
// still starting is asked a few times before anything is raised, and one that refuses us is not asked every 5 s for ever.
const gateAskEvery = 5 * time.Second

func gateWait(tries int32) time.Duration {
	if tries <= 0 {
		return gateAskEvery
	}
	return min(gateAskEvery<<min(tries, 4), time.Minute)
}

// gateOpen says whether the ClickHouse migrations have reached SchemaVersionNeeded. It asks at most every 5 s while closed, and a
// server that is down or has no version table yet leaves the batches in the WAL, which is where they are safe. A gate that keeps
// failing is not quiet: each error class is logged (faultLog), and after StopAfterTries errors in a row both streams are stopped, as
// they are by an insert that fails as often, until the first answer (5.4).
func (in *Ingest) gateOpen(ctx context.Context) bool {
	if in.gate.Load() {
		return true
	}
	last, now := in.gateAt.Load(), in.cfg.Now().UnixNano()
	if last != 0 && now-last < int64(gateWait(in.gateTries.Load())) {
		return false
	}
	// The writer that wins the swap asks; the other one finds the answer on its next pass, so no lock is held across the call.
	if !in.gateAt.CompareAndSwap(last, now) {
		return false
	}
	v, err := in.cfg.Sink.SchemaVersion(ctx)
	if err != nil {
		in.st.add("schema_waiting", 1)
		// A cancelled ctx is the hub shutting down, not a ClickHouse that failed: it is neither logged nor counted toward the stop, as the
		// insert and the disk read do.
		if ctx.Err() != nil {
			return false
		}
		n := in.faults.failed(opGate, err)
		in.gateTries.Store(int32(min(n, 1<<20)))
		if n >= StopAfterTries {
			in.gateStopped.Store(true)
			for _, s := range []streamKind{streamLogs, streamCounters} {
				in.stopped[int(s)-1].Store(true)
				in.alert.fire("critical", store.HubAlertIngestStopped, s.name())
			}
		}
		return false
	}
	// ClickHouse answered: what the failing gate had set ends here, also when the answer is "not migrated yet".
	in.faults.ok(opGate)
	in.gateTries.Store(0)
	if in.gateStopped.Swap(false) {
		in.stopped[0].Store(false)
		in.stopped[1].Store(false)
	}
	if v < SchemaVersionNeeded {
		in.st.add("schema_waiting", 1)
		in.faults.failed(opSchemaBehind, errSchemaBehind)
		return false
	}
	in.faults.ok(opSchemaBehind)
	in.gate.Store(true)
	if in.cfg.Log != nil {
		// The one positive line of a working login: the compose smoke test waits for it, since nothing else shows that ctrlz_ingest got in.
		in.cfg.Log.Info("hub ingest: ClickHouse accepted the hub and its migrations are in place")
	}
	return true
}

// step does one unit of work: it finishes the piece in flight, or builds, writes and inserts a new one. It says whether it did anything.
func (w *streamWriter) step(ctx context.Context) (bool, error) {
	in := w.in
	if !in.gateOpen(ctx) || in.cfg.Maps.Current() == nil {
		return false, nil
	}
	// A checkpoint that could not be saved is saved first: while the file is behind, nothing is built or inserted, so a restart cannot find
	// pieces stored under a file that names older positions and store them again under new tokens (B2-r2-5).
	if err := in.cp.flush(); err != nil {
		return false, err
	}
	w.dropGone()
	i := int(w.s) - 1
	if w.diskPaused() {
		in.paused[i].Store(true)
		// A piece kept through the pause would hold judged_from back for as long, and with it the purges that free the disk.
		w.rejudge()
		return false, nil
	}
	in.paused[i].Store(false)
	var inflight *cpPiece
	in.cp.read(func(d *cpFile) {
		if p := d.stream(w.s.name()).Piece; p != nil {
			c := *p
			inflight = &c
		}
	})
	if inflight != nil {
		// A save that failed in commit has gone through now, so the file names the piece and its charges are made (B2-r3-2).
		w.applyHeld()
		// A piece is in flight here only after a restart or a pass that did not finish, and nothing made ahead of it is kept through that.
		w.dropAhead()
		return true, w.insertInFlight(ctx, inflight)
	}
	// Asked after the piece in flight, which was judged already, and before the next one is built: the records wait in the WAL.
	if in.cfg.Ready != nil && !in.cfg.Ready() {
		w.rejudge()
		return false, nil
	}
	w.held = nil
	if w.next != nil {
		if published, err := w.publishAhead(ctx); published || err != nil {
			return true, err
		}
	}
	p := w.build(ctx)
	if p == nil {
		in.judging[i].Store(0)
		return false, nil
	}
	err := w.commit(ctx, p)
	// The piece is named in the checkpoint now, or it is gone: either way its maps_at is the checkpoint's or nobody's. judged_from keeps
	// only that of a piece made ahead.
	if w.next == nil {
		in.judging[i].Store(0)
	}
	return true, err
}

func (w *streamWriter) diskPaused() bool {
	pct := w.in.diskPct.Load()
	return w.s == streamLogs && pct >= 0 && pct < DiskPausePct
}

// afterFailure runs when a pass failed or panicked. The readers of the nodes ran ahead of the positions the checkpoint holds while the
// piece was built, and a piece that was thrown away took its records with it: the readers go back to the positions, so the next piece
// reads the same records again. Without this a failed write of a piece file, or a panic in judging, would let the next piece's positions
// step over records that were acknowledged durable (5.3). It does so also when the checkpoint names a piece, because the readers may
// stand at the ends of the piece made ahead of it, and nothing is built before the named one is stored and the positions have moved.
// What the memory held of the two pieces is dropped, and the pass after this one goes on from the disk as a restart does.
func (w *streamWriter) afterFailure() {
	w.dropAhead()
	w.in.judging[int(w.s)-1].Store(0)
	w.rewind()
}

// notePanic adds an attempt for the record a panic stopped in, the count the opening rule uses (judge.go attempts).
func (w *streamWriter) notePanic() {
	c := w.cur
	w.cur = curRecord{}
	if !c.set {
		return
	}
	_ = w.in.cp.update(func(d *cpFile) {
		if d.Attempts == nil {
			d.Attempts = map[string]int{}
		}
		d.Attempts[attemptKey(w.s, c.node, c.at)]++
	})
}

// live is the nodes whose WAL this stream may read now, with their readers started.
func (w *streamWriter) live() []uuid.UUID {
	in := w.in
	m := in.cfg.Maps.Current()
	var out []uuid.UUID
	for _, ns := range in.set(w.s).all() {
		if st, ok := m.Nodes[ns.node]; !ok || st == "revoked" {
			continue
		}
		if ns.rd == nil {
			ns.rd = ns.log.NewReader(ns.pos)
		}
		out = append(out, ns.node)
	}
	sort.Slice(out, func(i, j int) bool { return string(out[i][:]) < string(out[j][:]) })
	return out
}

// pieceLimit is where a piece is cut besides PieceRows: by the bytes of its names and by the memory its rows take.
type pieceLimit struct{ text, held int }

func (in *Ingest) pieceLimit() pieceLimit { return pieceLimit{in.cfg.PieceText, in.cfg.PieceHeld} }

// build judges records into a piece until it is full or nothing is left, then waits out the idle time when the piece is small (5.4
// step 1). It returns nil when nothing was read.
func (w *streamWriter) build(ctx context.Context) *pieceBuilder {
	p := w.gather(ctx, w.in.pieceLimit())
	if p == nil || w.settle(ctx, p.rows, p.full) != nil {
		return nil
	}
	return p
}

// gather is the judging of build, cut at lim.
func (w *streamWriter) gather(ctx context.Context, lim pieceLimit) *pieceBuilder {
	in := w.in
	// judged_from (5.5) must never be newer than the maps of a piece that can still be stored. So a lower bound is said before the maps are
	// taken: a state loop that does not yet see it has read the maps in use before them, which are no newer than the ones taken here.
	if m := in.cfg.Maps.Current(); m != nil {
		in.judging[int(w.s)-1].Store(m.At.Unix())
	}
	j := in.newJudge()
	in.caps.Roll(j.now)
	// A node's part of a piece is measured against the hub's own sizes, not lim, so that it means the same in every piece.
	p := newPiece(w.s, j.maps.At, pieceSize{in.cfg.PieceRows, in.cfg.PieceText, in.cfg.PieceHeld}, w.taken)
	// From here until the checkpoint names the piece, its maps_at is the one judged_from reports (5.5).
	in.judging[int(w.s)-1].Store(p.mapsAt.Unix())
	nodes := w.live()
	set := in.set(w.s)
	var reading, judging time.Duration
	// The piece is cut by the records read, not only by the rows that were stored: a node whose records are all refused still costs the
	// writer the time to open and judge them, and without this count its backlog would be read to the end in one piece while every other
	// node's rows waited in the builder (5.4 step 1).
	full := func() bool { return p.read >= in.cfg.PieceRows || p.text >= lim.text || p.held >= lim.held }
	for !full() && ctx.Err() == nil {
		n, ok := p.nextNode(nodes)
		if !ok {
			break
		}
		ns := set.get(n)
		if ns == nil || ns.rd == nil {
			p.done[n] = true
			continue
		}
		from := in.stages.now()
		rec, err := ns.rd.Next()
		reading += in.stages.since(from)
		switch {
		case errors.Is(err, io.EOF):
			p.done[n] = true
			continue
		case errors.Is(err, hubwal.ErrCorrupt):
			in.st.add("wal_record_corrupt", 1)
			in.alert.fire("warning", store.HubAlertIngestWALDropped, n.String())
			p.ends[n] = ns.rd.Pos()
			continue
		case err != nil:
			p.done[n] = true
			in.st.add("wal_read_failed", 1)
			continue
		}
		start := hubwal.Pos{Seg: rec.End.Seg, Off: rec.End.Off - int64(17+len(rec.Batch))}
		before := p.use(n).rows
		w.cur = curRecord{node: n, at: start, set: true}
		from = in.stages.now()
		if w.s == streamLogs {
			_ = j.logBatch(ctx, n, start, &rec, p)
		} else {
			_ = j.counterBatch(ctx, n, start, &rec, p)
		}
		judging += in.stages.since(from)
		w.cur = curRecord{}
		if p.use(n).rows == before {
			p.charge(n, 1) // a record that cost nothing to judge still counts once, so it can neither starve the others nor fill the piece unseen
		}
		p.ends[n] = rec.End
	}
	in.stages.put(w.s, stageRead, reading)
	in.stages.put(w.s, stageOpen, j.opened)
	in.stages.put(w.s, stageJudge, judging-j.opened)
	if ctx.Err() != nil || len(p.ends) == 0 {
		return nil
	}
	for _, n := range nodes {
		p.more = p.more || !p.done[n]
	}
	p.low, p.full = j.low, full()
	p.after = p.takenAfter(nodes)
	for n := range p.ends {
		p.wals[n] = set.get(n)
	}
	return p
}

// settle waits, for a piece that came out small, until PieceIdle after the last insert, so a trickle makes few parts (5.4 step 1).
func (w *streamWriter) settle(ctx context.Context, rows int, full bool) error {
	in := w.in
	if rows == 0 || full {
		return nil
	}
	wait := in.cfg.PieceIdle - in.cfg.Now().Sub(time.Unix(0, w.last.Load()))
	if wait <= 0 {
		return nil
	}
	t := time.NewTimer(wait)
	select {
	case <-ctx.Done():
		t.Stop()
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// commit stores a piece the writer has just built: its gaps, its file, its name in the checkpoint, its rows.
func (w *streamWriter) commit(ctx context.Context, p *pieceBuilder) error {
	if err := w.writeGaps(ctx, p.gaps); err != nil {
		return err
	}
	sp, err := w.seal(p)
	if err != nil {
		return err
	}
	return w.publish(ctx, sp)
}

// writeGaps makes one call for each node, each bucket once: a marker is at most 35 days back, so a node has at most about 10,000 distinct
// buckets however many markers it sent, and the writes are idempotent, so a piece that is judged again writes nothing new.
func (w *streamWriter) writeGaps(ctx context.Context, gaps []gapReq) error {
	for _, g := range mergeGaps(gaps) {
		if err := w.retry(ctx, func() error { return w.in.cfg.DB.HubGapsAdd(ctx, g.node, g.buckets) }, nil); err != nil {
			return err
		}
	}
	return nil
}

// seal gives the blocks of a judged piece their seqs, encodes them and writes the piece file. Nothing names the file yet: a file that
// is not named is swept at the next start and its records are judged afresh.
func (w *streamWriter) seal(p *pieceBuilder) (*sealed, error) {
	in := w.in
	next := func() uint64 {
		w.seq = max(w.seq+1, uint64(in.cfg.Now().UnixMilli()))
		return w.seq
	}
	blocks := p.finish(next)
	sp := &sealed{ends: p.ends, mapsAt: p.mapsAt, caps: p.caps, refused: p.refused, gaps: p.gaps,
		more: p.more, full: p.full, rows: p.rows, read: p.read, held: p.held, low: p.low, wals: p.wals, taken: p.after}
	if len(blocks) == 0 {
		return sp, nil
	}
	from := in.stages.now()
	file, tokens := in.codec.encode(w.s.name(), blocks)
	in.stages.add(w.s, stageEncode, from)
	from = in.stages.now()
	err := writeFileAtomic(join(in.cfg.Dir, "pieces", pieceFile(w.s, blocks[0].seq)), file, true)
	in.stages.add(w.s, stageWrite, from)
	if err != nil {
		return nil, err
	}
	sp.blocks, sp.tokens = blocks, tokens
	return sp, nil
}

// publish names a sealed piece in the checkpoint, makes its charges, inserts its blocks from memory with the next piece made meanwhile
// (ahead.go), and moves the positions.
func (w *streamWriter) publish(ctx context.Context, sp *sealed) error {
	in, i := w.in, int(w.s)-1
	if len(sp.blocks) == 0 {
		in.applyCharges(sp.caps, sp.refused) // nothing to store, so the positions move now and the piece's charges are made with them
		w.held, w.taken = nil, sp.taken
		in.judging[i].Store(0)
		return in.finishPiece(w.s, sp.ends, w.seq)
	}
	ends := map[string]hubwal.Pos{}
	for n, e := range sp.ends {
		ends[n.String()] = e
	}
	first := sp.blocks[0].seq
	from := in.stages.now()
	err := in.cp.update(func(d *cpFile) {
		s := d.stream(w.s.name())
		s.LastSeq = w.seq
		s.Piece = &cpPiece{Ends: ends, FirstSeq: first, Blocks: len(sp.blocks), MapsAt: sp.mapsAt.Unix()}
	})
	in.stages.add(w.s, stageCheckpoint, from)
	// The checkpoint speaks for this piece's maps_at now, and the piece made ahead says its own.
	in.judging[i].Store(0)
	// The charges are made once the file names the piece, and only then: a pass that failed before this line is judged again and must find
	// the ceilings as they were (B2-r2-1). When the save failed they wait in held for the flush at the next step, because a hub that dies
	// before the file is saved sweeps the piece and judges its records again, on top of whatever caps.bin had saved (B2-r3-2).
	w.held = &heldPiece{caps: sp.caps, refused: sp.refused}
	// The piece is named: its nodes have had their turn, whether or not the save went through.
	w.taken = sp.taken
	if err != nil {
		return err
	}
	w.applyHeld()
	var ahead *pieceLimit
	if w.looksAhead(sp) {
		l := in.aheadLimit(sp)
		ahead = &l
	}
	looked := ahead != nil
	if err := w.insertPiece(ctx, sp.blocks, sp.tokens, ahead); err != nil {
		return err
	}
	if err := w.moveOn(sp.ends, first, sp.blocks); err != nil {
		return err
	}
	if looked && w.next == nil {
		// Nothing came of the look ahead: whatever it read is read again.
		in.judging[i].Store(0)
		w.rewind()
	}
	return nil
}

// insertPiece inserts the blocks of the named piece in order, and with a limit for the next piece makes it meanwhile. The goroutine is
// waited for on every way out, a panic included, because until then the readers are its own.
func (w *streamWriter) insertPiece(ctx context.Context, blocks []*block, tokens []string, ahead *pieceLimit) error {
	if ahead != nil {
		a := w.startAhead(ctx, *ahead)
		defer func() { w.next = w.join(a) }()
	}
	for i, b := range blocks {
		if err := w.insert(ctx, b, tokens[i]); err != nil {
			return err
		}
	}
	return nil
}

// insertInFlight inserts the blocks of the piece the checkpoint names, from its file, with the same tokens a first try had, so
// ClickHouse drops what an earlier try already stored (5.4 step 3 and the restart rule). It is the way of a restart and of the pass after
// a failed one, and nothing is made ahead of it.
func (w *streamWriter) insertInFlight(ctx context.Context, pc *cpPiece) error {
	in := w.in
	raw, err := os.ReadFile(join(in.cfg.Dir, "pieces", pieceFile(w.s, pc.FirstSeq)))
	var blocks []*block
	var tokens []string
	if err == nil {
		blocks, tokens, err = in.codec.decode(w.s.name(), raw)
	}
	if err != nil {
		// The file the checkpoint names is not there or not readable: its rows cannot be inserted from it. The positions did not move,
		// so the records are judged afresh; a block already inserted may then be stored once more, which is chosen over losing them.
		in.st.add("piece_lost", 1)
		in.alert.fire("critical", store.HubAlertIngestCheckpointLost, "piece")
		// The records are judged again, so what the first judging charged is taken back, or the same rows meet ceilings that already hold
		// their cost (B2-r3-1). The names the piece added to the domain arrays stay: a name already in an array is let through again, so
		// the second judging decides the same way. A piece found at start (a restart) has nothing held, and then a block may be stored twice.
		w.unapplyHeld()
		uerr := in.cp.update(func(d *cpFile) { d.stream(w.s.name()).Piece = nil })
		// The readers stand at the piece's ends. Back to the positions, or the next piece steps over its records for good (B2-r2-2).
		w.afterFailure()
		return uerr
	}
	if err := w.insertPiece(ctx, blocks, tokens, nil); err != nil {
		return err
	}
	ends := map[uuid.UUID]hubwal.Pos{}
	for k, e := range pc.Ends {
		if id, err := uuid.Parse(k); err == nil {
			ends[id] = e
		}
	}
	return w.moveOn(ends, pc.FirstSeq, blocks)
}

// moveOn follows the last insert of a piece: the positions move to its ends, the checkpoint drops it and its file goes (5.4 step 4).
func (w *streamWriter) moveOn(ends map[uuid.UUID]hubwal.Pos, first uint64, blocks []*block) error {
	in := w.in
	var newest int64
	for _, b := range blocks {
		for _, r := range b.raw {
			newest = max(newest, r.ts)
		}
		for _, r := range b.counts {
			newest = max(newest, r.ts)
		}
	}
	if newest > 0 {
		in.newest[w.s-1].Store(newest)
	}
	w.held = nil // the in-memory checkpoint moves on, whether or not the file can be written
	from := in.stages.now()
	err := in.finishPiece(w.s, ends, w.seq)
	in.stages.add(w.s, stageCheckpoint, from)
	if err != nil {
		return err
	}
	_ = os.Remove(join(in.cfg.Dir, "pieces", pieceFile(w.s, first)))
	w.last.Store(in.cfg.Now().UnixNano())
	in.lastInsert[w.s-1].Store(in.cfg.Now().Unix())
	in.stages.of(w.s).pieces.Add(1)
	return nil
}

// applyHeld makes the charges of the piece this writer named, once.
func (w *streamWriter) applyHeld() {
	if h := w.held; h != nil && !h.applied {
		w.in.applyCharges(h.caps, h.refused)
		h.applied = true
	}
}

// unapplyHeld takes back the charges of a piece that is dropped from the checkpoint, when they were made.
func (w *streamWriter) unapplyHeld() {
	if h := w.held; h != nil && h.applied {
		w.in.caps.unapply(h.caps)
		for reason, n := range h.refused {
			w.in.st.sub("refused_"+reason, n)
		}
	}
	w.held = nil
}

// applyCharges makes what judging a piece charged to the ceilings and counted as refused: the piece is named in the checkpoint, so it
// will be stored, and from here it is never judged again.
func (in *Ingest) applyCharges(d *capsDelta, refused map[string]uint64) {
	in.caps.apply(d)
	for reason, n := range refused {
		in.st.add("refused_"+reason, n)
	}
}

// finishPiece moves the positions, clears the piece and writes the checkpoint with the rings (5.4 step 4), then lets the WAL drop the
// segments the positions have passed.
func (in *Ingest) finishPiece(s streamKind, ends map[uuid.UUID]hubwal.Pos, seq uint64) error {
	set := in.set(s)
	type moved struct {
		ns  *nodeStream
		pos hubwal.Pos
		ids []uint64
	}
	var ms []moved
	for n, pos := range ends {
		ns := set.get(n)
		if ns == nil {
			continue
		}
		ns.mu.Lock()
		ids := ns.ring.ids()
		ns.mu.Unlock()
		ms = append(ms, moved{ns, pos, ids})
	}
	err := in.cp.update(func(d *cpFile) {
		st := d.stream(s.name())
		st.Piece, st.LastSeq = nil, max(st.LastSeq, seq)
		for _, m := range ms {
			*d.node(m.ns.node.String()).of(s.name()) = cpPos{Pos: m.pos, Ring: m.ids}
			d.pruneAttempts(s.name(), m.ns.node.String(), m.pos, false)
		}
	})
	// The in-memory checkpoint moved whether or not the file was written, so the positions follow it: a reader that is reset after a failed
	// save must not go back to records this process has already inserted. The segments stay until a save has gone through.
	for _, m := range ms {
		m.ns.pos = m.pos
		if err == nil {
			_, _ = m.ns.log.Release(m.pos)
		}
	}
	return err
}

// insert is one block's INSERT with the retry of 5.4: an error is retried with a back-off of 1 s to 60 s, without end, and raises
// ingest_stopped after 10 tries. Only an error about the block's own data, met 30 times in a row, drops the block.
func (w *streamWriter) insert(ctx context.Context, b *block, tok string) error {
	in := w.in
	dataErrs := 0
	dropped := false
	err := w.retry(ctx, func() error {
		err := in.cfg.Sink.Insert(ctx, b, tok)
		if err == nil {
			in.faults.ok(insertOp(w.s))
			return nil
		}
		if ctx.Err() == nil {
			in.faults.failed(insertOp(w.s), err)
		}
		if in.cfg.Sink.IsDataError(err) {
			if dataErrs++; dataErrs >= in.cfg.DropAfterTries {
				dropped = true
				return nil
			}
		} else {
			dataErrs = 0
		}
		return err
	}, func(tries int) {
		if tries >= StopAfterTries {
			in.stopped[int(w.s)-1].Store(true)
			in.alert.fire("critical", store.HubAlertIngestStopped, w.s.name())
		}
	})
	if err != nil {
		return err
	}
	in.stopped[int(w.s)-1].Store(false)
	if dropped {
		in.st.add("block_dropped", uint64(b.rows()))
		in.alert.fire("critical", store.HubAlertIngestBlockDropped, w.s.name())
		w.gapsOf(ctx, b)
	}
	return nil
}

// gapsOf writes the windows a dropped counter block held to analytics_gaps, for the node of each row, so the reader shows them lost and
// not quiet.
func (w *streamWriter) gapsOf(ctx context.Context, b *block) {
	seen := map[uuid.UUID]map[int64]uint16{}
	note := func(n uuid.UUID, ts int64, win uint16) {
		if seen[n] == nil {
			seen[n] = map[int64]uint16{}
		}
		seen[n][ts] = max(seen[n][ts], win)
	}
	for _, r := range b.counts {
		note(r.node, r.ts, r.win)
	}
	for _, r := range b.cats {
		note(r.node, r.bucket, r.win)
	}
	for n, byTS := range seen {
		var buckets []time.Time
		for ts, win := range byTS {
			buckets = append(buckets, gapBuckets(ts, uint32(win))...)
		}
		_ = w.in.cfg.DB.HubGapsAdd(ctx, n, buckets)
	}
}

// retry runs f until it succeeds or ctx ends, with the back-off of 5.4 (1 s doubling to 60 s). note is told the number of failures so far.
func (w *streamWriter) retry(ctx context.Context, f func() error, note func(tries int)) error {
	in := w.in
	wait := in.cfg.RetryMin
	for tries := 1; ; tries++ {
		err := f()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if note != nil {
			note(tries)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
		wait = min(wait*2, in.cfg.RetryMax)
	}
}
