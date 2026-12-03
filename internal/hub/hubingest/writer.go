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

// streamWriter is the one goroutine of a stream (5.4), so its blocks are inserted in order.
type streamWriter struct {
	in     *Ingest
	s      streamKind
	goneAt time.Time
	last   atomic.Int64 // when the last insert finished, unix nanoseconds, for the idle cut
	// seq is the last seq handed out.
	seq uint64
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
		}
		if err != nil && ctx.Err() == nil {
			in.st.add("writer_error_"+s.name(), 1)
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

// gateOpen says whether the ClickHouse migrations have reached SchemaVersionNeeded. It asks at most every 5 s while closed, and a
// server that is down or has no version table yet leaves the batches in the WAL, which is where they are safe.
func (in *Ingest) gateOpen(ctx context.Context) bool {
	if in.gate.Load() {
		return true
	}
	in.gateMu.Lock()
	defer in.gateMu.Unlock()
	if in.gate.Load() {
		return true
	}
	if now := in.cfg.Now(); !in.gateAt.t.IsZero() && now.Sub(in.gateAt.t) < 5*time.Second {
		return false
	}
	in.gateAt.t = in.cfg.Now()
	v, err := in.cfg.Sink.SchemaVersion(ctx)
	if err != nil || v < SchemaVersionNeeded {
		in.st.add("schema_waiting", 1)
		return false
	}
	in.gate.Store(true)
	return true
}

// step does one unit of work: it finishes the piece in flight, or builds, writes and inserts a new one. It says whether it did anything.
func (w *streamWriter) step(ctx context.Context) (bool, error) {
	in := w.in
	if !in.gateOpen(ctx) || in.cfg.Maps.Current() == nil {
		return false, nil
	}
	w.dropGone()
	if w.s == streamLogs && in.diskPct.Load() >= 0 && in.diskPct.Load() < 12 {
		in.paused.Store(true)
		return false, nil
	}
	in.paused.Store(false)
	var inflight *cpPiece
	in.cp.read(func(d *cpFile) {
		if p := d.stream(w.s.name()).Piece; p != nil {
			c := *p
			inflight = &c
		}
	})
	if inflight != nil {
		return true, w.insertInFlight(ctx, inflight)
	}
	p := w.build(ctx)
	if p == nil {
		return false, nil
	}
	return true, w.commit(ctx, p)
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

// build judges records into a piece until it is full or nothing is left, then waits out the idle time when the piece is small (5.4
// step 1). It returns nil when nothing was read.
func (w *streamWriter) build(ctx context.Context) *pieceBuilder {
	in := w.in
	j := in.newJudge()
	in.caps.Roll(j.now)
	p := newPiece(w.s, j.maps.At)
	nodes := w.live()
	set := in.set(w.s)
	for p.rows < in.cfg.PieceRows && p.text < in.cfg.PieceText && ctx.Err() == nil {
		n, ok := p.nextNode(nodes)
		if !ok {
			break
		}
		ns := set.get(n)
		if ns == nil || ns.rd == nil {
			p.done[n] = true
			continue
		}
		rec, err := ns.rd.Next()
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
		if w.s == streamLogs {
			_ = j.logBatch(ctx, n, start, &rec, p)
		} else {
			_ = j.counterBatch(ctx, n, start, &rec, p)
		}
		p.ends[n] = rec.End
	}
	if ctx.Err() != nil || len(p.ends) == 0 {
		return nil
	}
	// A small piece waits until PieceIdle after the last insert, so a trickle makes few parts (5.4).
	if p.rows > 0 && p.rows < in.cfg.PieceRows && p.text < in.cfg.PieceText {
		if wait := in.cfg.PieceIdle - in.cfg.Now().Sub(time.Unix(0, w.last.Load())); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return nil
			case <-t.C:
			}
		}
	}
	return p
}

// commit writes the piece, then inserts it and moves the positions.
func (w *streamWriter) commit(ctx context.Context, p *pieceBuilder) error {
	in := w.in
	for _, g := range p.gaps {
		if err := w.retry(ctx, func() error { return in.cfg.DB.HubGapsAdd(ctx, g.node, g.buckets) }, nil); err != nil {
			return err
		}
	}
	next := func() uint64 {
		w.seq = max(w.seq+1, uint64(in.cfg.Now().UnixMilli()))
		return w.seq
	}
	blocks := p.finish(next)
	ends := map[string]hubwal.Pos{}
	for n, e := range p.ends {
		ends[n.String()] = e
	}
	if len(blocks) == 0 {
		return in.finishPiece(w.s, p.ends, nil, w.seq)
	}
	file, _ := in.codec.encode(w.s.name(), blocks)
	if err := writeFileAtomic(join(in.cfg.Dir, "pieces", pieceFile(w.s, blocks[0].seq)), file, true); err != nil {
		return err
	}
	err := in.cp.update(func(d *cpFile) {
		s := d.stream(w.s.name())
		s.LastSeq = w.seq
		s.Piece = &cpPiece{Ends: ends, FirstSeq: blocks[0].seq, Blocks: len(blocks), MapsAt: p.mapsAt.Unix()}
	})
	if err != nil {
		return err
	}
	return w.insertInFlight(ctx, &cpPiece{Ends: ends, FirstSeq: blocks[0].seq, Blocks: len(blocks), MapsAt: p.mapsAt.Unix()})
}

// insertInFlight inserts the blocks of the piece the checkpoint names, from its file, with the same tokens a first try had, so
// ClickHouse drops what an earlier try already stored (5.4 step 3 and the restart rule).
func (w *streamWriter) insertInFlight(ctx context.Context, pc *cpPiece) error {
	in := w.in
	path := join(in.cfg.Dir, "pieces", pieceFile(w.s, pc.FirstSeq))
	raw, err := os.ReadFile(path)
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
		return in.cp.update(func(d *cpFile) { d.stream(w.s.name()).Piece = nil })
	}
	for i, b := range blocks {
		if err := w.insert(ctx, b, tokens[i]); err != nil {
			return err
		}
	}
	ends := map[uuid.UUID]hubwal.Pos{}
	for k, e := range pc.Ends {
		if id, err := uuid.Parse(k); err == nil {
			ends[id] = e
		}
	}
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
	if err := in.finishPiece(w.s, ends, blocks, w.seq); err != nil {
		return err
	}
	_ = os.Remove(path)
	w.last.Store(in.cfg.Now().UnixNano())
	in.lastInsert[w.s-1].Store(in.cfg.Now().Unix())
	return nil
}

// finishPiece moves the positions, clears the piece and writes the checkpoint with the rings (5.4 step 4), then lets the WAL drop the
// segments the positions have passed.
func (in *Ingest) finishPiece(s streamKind, ends map[uuid.UUID]hubwal.Pos, _ []*block, seq uint64) error {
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
		}
	})
	if err != nil {
		return err
	}
	for _, m := range ms {
		m.ns.pos = m.pos
		_, _ = m.ns.log.Release(m.pos)
	}
	return nil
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
			return nil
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
		if tries >= 10 {
			in.stopped.Store(true)
			in.alert.fire("critical", store.HubAlertIngestStopped, w.s.name())
		}
	})
	if err != nil {
		return err
	}
	in.stopped.Store(false)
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
