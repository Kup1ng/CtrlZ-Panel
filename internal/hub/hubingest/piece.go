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

// nodeUse is what one node's records have put into a piece: the rows they stand for, the bytes of names and the memory of the stored ones,
// and the partitions they touch.
type nodeUse struct {
	rows, text, held int
	parts            map[string]struct{}
}

// pieceSize is the three sizes a log piece is cut at (5.4 step 1): rows, bytes of names and memory.
type pieceSize struct{ rows, text, held int }

const (
	// wholePiece is one whole piece in the unit a node's part of one is counted in.
	wholePiece = 1 << 30
	// mostTaken is how far behind the node that has taken the most another one may be counted. One record takes less than a piece and a
	// half, so this cuts off no turn that a record earned; it stops a node that is held back by NodePartitions, piece after piece, from
	// pushing all the others to one far number, where they would be level with each other and the lowest id would always go first.
	mostTaken = 2 * wholePiece
)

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
	// text is the bytes of the names of the log rows, and held what those rows take of the hub's memory (heldBytes). A log piece is cut by
	// both (5.4 step 1): a row of many short names has little text and takes much memory. full says the piece was cut by a limit.
	text int
	held int
	full bool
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
	// whole is what a node's part of the piece is measured against. taken is what each node had taken beyond the others when the piece
	// began (nil for none), which the writer keeps and the builder only reads, and after what the next piece starts from (takenAfter).
	whole        pieceSize
	taken, after map[uuid.UUID]int64
	// What the judging saw, for the writer to decide with: more is set when a node had records left as the piece was cut, low is whether
	// the ClickHouse disk was low, and wals holds the WAL of each node the piece read from (ahead.go).
	more, low bool
	wals      map[uuid.UUID]*nodeStream
}

func newPiece(stream streamKind, mapsAt time.Time, whole pieceSize, taken map[uuid.UUID]int64) *pieceBuilder {
	return &pieceBuilder{
		whole: whole, taken: taken,
		stream: stream, blocks: map[blockKey]*block{}, nodes: map[uuid.UUID]*nodeUse{}, ends: map[uuid.UUID]hubwal.Pos{},
		foldCnt: map[foldKey]*countRow{}, foldCat: map[foldKey]*catRow{}, mapsAt: mapsAt,
		pending: map[uuid.UUID]*hubwal.Record{}, done: map[uuid.UUID]bool{}, caps: newCapsDelta(), refused: map[string]uint64{},
		wals: map[uuid.UUID]*nodeStream{},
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

// What a judged log row takes of the hub's memory, so that the two log pieces of a backlog stay within LogPiecesBytes (memory.go).
const (
	// rowHeld is the struct of the row (304 bytes) with the growth slack of the block's slice, and its two country codes.
	rowHeld = 384
	// chainNameHeld is the string header of one name of the chain, beside its bytes.
	chainNameHeld = 16
)

// strHeld is the allocation of a string of n bytes: at least what the size classes of Go round it up to.
func strHeld(n int) int {
	switch {
	case n <= 8:
		return 8
	case n <= 256:
		return (n + 15) &^ 15
	}
	return n + n/8 + 16
}

// heldBytes counts the allocations of a row and not its text alone: 33 one-letter names are 66 bytes of text and about a kilobyte of
// memory. The driver's columns, which copy the row for its insert, take no more than this either.
func heldBytes(r *rawRow) int {
	n := rowHeld + strHeld(len(r.qname)) + strHeld(len(r.decisionRef))
	for _, c := range r.chain {
		n += chainNameHeld + strHeld(len(c))
	}
	return n
}

// textBytes is the bytes of the names of a row: what its text columns send to ClickHouse and its piece file holds.
func textBytes(r *rawRow) int {
	n := len(r.qname) + len(r.decisionRef)
	for _, c := range r.chain {
		n += len(c)
	}
	return n
}

// addRaw takes the row by pointer: a source address is an array in the row, and no function of the repository takes one by value.
func (p *pieceBuilder) addRaw(node uuid.UUID, r *rawRow) {
	part := partitionOf(tableRaw, r.ts, r.ttlDays)
	b := p.block(tableRaw, part)
	b.raw = append(b.raw, *r)
	p.touch(node, tableRaw, part)
	p.rows++
	text, held := textBytes(r), heldBytes(r)
	p.text += text
	p.held += held
	u := p.use(node)
	u.text += text
	u.held += held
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

// share is what a node has taken of this piece: the largest part its records take of any of the three sizes a piece is cut at. Rows alone
// would count a node of long names as taking little while it fills every piece.
func (p *pieceBuilder) share(node uuid.UUID) int64 {
	u := p.use(node)
	part := func(used, whole int) int64 { return int64(used) * wholePiece / int64(max(whole, 1)) }
	return max(part(u.rows, p.whole.rows), part(u.text, p.whole.text), part(u.held, p.whole.held))
}

// nextNode is the node that gets the next record (5.4 step 1): of the nodes that have something left and may still give this piece
// records, the one that has taken the least, over this piece and what it carries from the pieces before (takenAfter), counted before the
// record is read. A node whose records touch NodePartitions partitions gives no more, so one node's rows cannot make a piece slow.
func (p *pieceBuilder) nextNode(live []uuid.UUID) (uuid.UUID, bool) {
	var best uuid.UUID
	found := false
	var least int64
	for _, n := range live {
		if p.done[n] || len(p.use(n).parts) >= NodePartitions {
			continue
		}
		if took := p.taken[n] + p.share(n); !found || took < least || took == least && string(n[:]) < string(best[:]) {
			best, least, found = n, took, true
		}
	}
	return best, found
}

// takenAfter is where the next piece starts: what each node that still has records has taken beyond the one of them that has taken the
// least. One record can fill a whole piece, and if every piece began level the same node would go first each time, so that a node with
// such records and the lowest id would be the only one stored (review round 2, INGEST-S2-1). A node read to its end owes nothing and is
// owed nothing.
func (p *pieceBuilder) takenAfter(live []uuid.UUID) map[uuid.UUID]int64 {
	out := map[uuid.UUID]int64{}
	var least, most int64
	for _, n := range live {
		if p.done[n] {
			continue
		}
		v := p.taken[n] + p.share(n)
		if len(out) == 0 {
			least, most = v, v
		}
		least, most = min(least, v), max(most, v)
		out[n] = v
	}
	floor := max(least, most-mostTaken)
	for n, v := range out {
		out[n] = max(v-floor, 0)
	}
	return out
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
