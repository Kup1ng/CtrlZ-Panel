package hubingest

import (
	"sort"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubwal"
)

type blockKey struct {
	tbl  table
	part string
}

// gapReq is a lost stretch of counters to write to analytics_gaps: the 5-minute buckets of one node.
type gapReq struct {
	node    uuid.UUID
	buckets []time.Time
}

type nodeUse struct {
	rows  int
	parts map[string]struct{}
}

type foldKey struct {
	tenant, endpoint uuid.UUID
	ts               int64
	protocol, action uint8
	refusal, ttl     uint8
	traffic          uint16
	cat              bool
}

// pieceBuilder gathers the judged rows of one piece (5.4 step 1) until it is cut. It holds nothing of a node's bytes: rows are already in
// their own form, and a record that was read and not judged waits in pending, so a transient failure loses nothing.
type pieceBuilder struct {
	stream streamKind
	blocks map[blockKey]*block
	keys   []blockKey
	rows   int
	text   int
	// read is the rows the records read stand for, judged or not (a log batch counts its rows, a counters batch its items or buckets, a record
	// that costs nothing counts one). The piece is cut on it, so refused records fill a piece as stored ones do.
	read    int
	nodes   map[uuid.UUID]*nodeUse
	ends    map[uuid.UUID]hubwal.Pos
	foldCnt map[foldKey]*countRow
	foldCat map[foldKey]*catRow
	gaps    []gapReq
	// lost holds the buckets that lose has put into gaps, so that a piece of many refused rows asks for each once.
	lost   map[lostBucket]struct{}
	mapsAt time.Time
	// pending is a record read and not yet judged, for each node; done marks a node with nothing left to read.
	pending map[uuid.UUID]*hubwal.Record
	done    map[uuid.UUID]bool
	// caps is what judging charged to the ceilings, and refused what it counted as refused: both reach the hub only when the checkpoint names
	// the piece, so a piece that is thrown away and judged again is counted once (B2-r2-1).
	caps    *capsDelta
	refused map[string]uint64
}

func newPiece(stream streamKind, mapsAt time.Time) *pieceBuilder {
	return &pieceBuilder{
		stream: stream, blocks: map[blockKey]*block{}, nodes: map[uuid.UUID]*nodeUse{}, ends: map[uuid.UUID]hubwal.Pos{},
		foldCnt: map[foldKey]*countRow{}, foldCat: map[foldKey]*catRow{}, mapsAt: mapsAt,
		pending: map[uuid.UUID]*hubwal.Record{}, done: map[uuid.UUID]bool{}, caps: newCapsDelta(), refused: map[string]uint64{},
	}
}

type lostBucket struct {
	node uuid.UUID
	at   int64
}

// lose puts one bucket of a node into the piece's gaps, and says whether the piece did not hold it yet.
func (p *pieceBuilder) lose(node uuid.UUID, bucket time.Time) bool {
	k := lostBucket{node, bucket.Unix()}
	if _, have := p.lost[k]; have {
		return false
	}
	if p.lost == nil {
		p.lost = map[lostBucket]struct{}{}
	}
	p.lost[k] = struct{}{}
	p.gaps = append(p.gaps, gapReq{node: node, buckets: []time.Time{bucket}})
	return true
}

func (p *pieceBuilder) block(t table, part string) *block {
	k := blockKey{t, part}
	b := p.blocks[k]
	if b == nil {
		b = &block{tbl: t, part: part}
		p.blocks[k] = b
		p.keys = append(p.keys, k)
	}
	return b
}

// charge counts n rows of a record read from a node: toward its share of the piece and toward the cut of the piece.
func (p *pieceBuilder) charge(node uuid.UUID, n int) {
	p.use(node).rows += n
	p.read += n
}

func (p *pieceBuilder) use(node uuid.UUID) *nodeUse {
	u := p.nodes[node]
	if u == nil {
		u = &nodeUse{parts: map[string]struct{}{}}
		p.nodes[node] = u
	}
	return u
}

func (p *pieceBuilder) touch(node uuid.UUID, t table, part string) {
	p.use(node).parts[string(rune('0'+t))+part] = struct{}{}
}

// addRaw takes the row by pointer: a source address is an array in the row, and no function of the repository takes one by value.
func (p *pieceBuilder) addRaw(node uuid.UUID, r *rawRow) {
	part := partitionOf(tableRaw, r.ts, r.ttlDays)
	b := p.block(tableRaw, part)
	b.raw = append(b.raw, *r)
	p.touch(node, tableRaw, part)
	p.rows++
	p.text += len(r.qname) + len(r.decisionRef)
	for _, c := range r.chain {
		p.text += len(c)
	}
}

func (p *pieceBuilder) addCount(node uuid.UUID, r countRow, fold bool) {
	if fold {
		r.client, r.profile, r.profile2 = uuid.Nil, uuid.Nil, uuid.Nil
		k := foldKey{tenant: r.tenant, endpoint: r.endpoint, ts: r.ts, protocol: r.protocol, action: r.action, refusal: r.refusal, ttl: r.ttlMonths}
		if f := p.foldCnt[k]; f != nil {
			f.queries += r.queries
			return
		}
		cp := r
		p.foldCnt[k] = &cp
		p.touch(node, tableCounts, partitionOf(tableCounts, r.ts, 0))
		p.rows++
		return
	}
	part := partitionOf(tableCounts, r.ts, 0)
	b := p.block(tableCounts, part)
	b.counts = append(b.counts, r)
	p.touch(node, tableCounts, part)
	p.rows++
}

func (p *pieceBuilder) addCat(node uuid.UUID, r catRow, fold bool) {
	if fold {
		r.profile, r.profile2 = uuid.Nil, uuid.Nil
		k := foldKey{tenant: r.tenant, endpoint: r.endpoint, ts: r.bucket, action: r.action, traffic: r.trafficCat, ttl: r.ttlMonths, cat: true}
		if f := p.foldCat[k]; f != nil {
			f.queries += r.queries
			return
		}
		cp := r
		p.foldCat[k] = &cp
		p.touch(node, tableCats, partitionOf(tableCats, r.bucket, r.ttlMonths))
		p.rows++
		return
	}
	part := partitionOf(tableCats, r.bucket, r.ttlMonths)
	b := p.block(tableCats, part)
	b.cats = append(b.cats, r)
	p.touch(node, tableCats, part)
	p.rows++
}

// nextNode is the node that gets the next record (5.4 step 1): of the nodes that have something left and may still give this piece
// records, the one with the fewest rows in the piece, counted before judging. A node whose records touch NodePartitions partitions gives
// no more, so one node's rows cannot make a piece slow, and each node with a backlog has its equal share of every piece.
func (p *pieceBuilder) nextNode(live []uuid.UUID) (uuid.UUID, bool) {
	var best uuid.UUID
	found := false
	least := 0
	for _, n := range live {
		if p.done[n] {
			continue
		}
		u := p.use(n)
		if len(u.parts) >= NodePartitions {
			continue
		}
		if !found || u.rows < least || u.rows == least && string(n[:]) < string(best[:]) {
			best, least, found = n, u.rows, true
		}
	}
	return best, found
}

// mergeGaps joins the gap requests of a piece into one for each node, with each bucket once and in time order.
func mergeGaps(in []gapReq) []gapReq {
	by := map[uuid.UUID]map[int64]struct{}{}
	var order []uuid.UUID
	for _, g := range in {
		m := by[g.node]
		if m == nil {
			m = map[int64]struct{}{}
			by[g.node] = m
			order = append(order, g.node)
		}
		for _, b := range g.buckets {
			m[b.Unix()] = struct{}{}
		}
	}
	out := make([]gapReq, 0, len(order))
	for _, n := range order {
		ts := make([]int64, 0, len(by[n]))
		for t := range by[n] {
			ts = append(ts, t)
		}
		sort.Slice(ts, func(i, j int) bool { return ts[i] < ts[j] })
		g := gapReq{node: n, buckets: make([]time.Time, len(ts))}
		for i, t := range ts {
			g.buckets[i] = time.Unix(t, 0).UTC()
		}
		out = append(out, g)
	}
	return out
}

// finish merges the folded rows in, orders the blocks (table, then partition) and gives each the next seq. next is called once per block.
func (p *pieceBuilder) finish(next func() uint64) []*block {
	for _, f := range p.foldCnt {
		b := p.block(tableCounts, partitionOf(tableCounts, f.ts, 0))
		b.counts = append(b.counts, *f)
	}
	for _, f := range p.foldCat {
		b := p.block(tableCats, partitionOf(tableCats, f.bucket, f.ttlMonths))
		b.cats = append(b.cats, *f)
	}
	p.foldCnt, p.foldCat = nil, nil
	keys := make([]blockKey, 0, len(p.blocks))
	for k, b := range p.blocks {
		if b.rows() > 0 {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].tbl != keys[j].tbl {
			return keys[i].tbl < keys[j].tbl
		}
		return keys[i].part < keys[j].part
	})
	out := make([]*block, 0, len(keys))
	for _, k := range keys {
		b := p.blocks[k]
		b.seq = next()
		for i := range b.raw {
			b.raw[i].ingestSeq = b.seq
		}
		out = append(out, b)
	}
	return out
}
