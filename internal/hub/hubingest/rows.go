package hubingest

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/google/uuid"
)

// The three kinds of row the hub inserts (p5-analytics 3.5), as they sit in a piece file. The enums are their numbers in the
// ClickHouse Enum8 of the table, so the file holds no text for them; the sink turns them into names at the insert.

type rawRow struct {
	tenant, endpoint, client, profile, profile2, window, node uuid.UUID

	ts                    int64
	rowID, ingestSeq      uint64
	configSeq, catalogVer uint64
	qname                 string
	qtype, rcode          uint16
	action, stage         uint8
	refKind, protocol     uint8
	decisionRef           string
	location              uint16
	sourceIP              [16]byte // the column form of the address (see ipv6); it is only copied, never read as an address, until the sink
	sourceCountry         string
	sourceASN             uint32
	answerCountry         string
	asn                   uint32
	chain                 []string
	trafficCat            uint16
	latencyUS             uint32
	inDomains             uint8
	ttlDays, ttlMonths    uint8
}

type countRow struct {
	tenant, endpoint, client, profile, profile2 uuid.UUID
	// node is the node that sent the count. It is not a column: a block that has to be dropped writes the windows it held to analytics_gaps
	// under the node of each row.
	node uuid.UUID

	ts        int64
	protocol  uint8
	action    uint8
	refusal   uint8
	ttlMonths uint8
	queries   uint64
	// win is the length in seconds of the window the count came from. It is not a column: a block that has to be dropped writes
	// the windows it held to analytics_gaps, and the table has no memory of them.
	win uint16
}

type catRow struct {
	tenant, endpoint, profile, profile2 uuid.UUID
	node                                uuid.UUID

	bucket     int64
	action     uint8
	trafficCat uint16
	ttlMonths  uint8
	queries    uint64
	win        uint16
}

// table says which ClickHouse table a block is for.
type table uint8

const (
	tableRaw    table = 1
	tableCounts table = 2
	tableCats   table = 3
)

func (t table) String() string {
	switch t {
	case tableRaw:
		return "dns_raw"
	case tableCounts:
		return "counts_5m"
	case tableCats:
		return "agg_category"
	}
	return "unknown"
}

// The names of the Enum8 values, by number, as functions and not as package-level tables so nothing here can be changed after start.
// Index 0 of the three that start at 1 is unused, and a number past the end names nothing (the column then refuses it, as it must).
func enumName(i uint8, names ...string) string {
	if int(i) < len(names) {
		return names[i]
	}
	return ""
}

func protocolName(i uint8) string {
	return enumName(i, "", "udp", "tcp", "doh", "dot", "doq", "doh3")
}

func actionName(i uint8) string { return enumName(i, "none", "block", "bypass", "redirect") }

func stageName(i uint8) string {
	return enumName(i, "", "rule", "geo", "service", "filter", "default", "system", "soft_disabled")
}

func refKindName(i uint8) string {
	return enumName(i, "none", "rule", "service", "filter", "exfiltration", "default", "system", "degraded")
}

func refusalName(i uint8) string {
	return enumName(i, "none", "hard_disabled", "not_authorized", "revoked")
}

// w is the writer of the compact binary form. Every integer is big endian and every string and array has its length first.
type w struct{ b []byte }

func (w *w) u8(v uint8)     { w.b = append(w.b, v) }
func (w *w) u16(v uint16)   { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *w) u32(v uint32)   { w.b = binary.BigEndian.AppendUint32(w.b, v) }
func (w *w) u64(v uint64)   { w.b = binary.BigEndian.AppendUint64(w.b, v) }
func (w *w) i64(v int64)    { w.u64(uint64(v)) }
func (w *w) id(v uuid.UUID) { w.b = append(w.b, v[:]...) }
func (w *w) str(s string)   { w.u32(uint32(len(s))); w.b = append(w.b, s...) }

// errShort is a block that ends before its rows do. A piece file is the hub's own and CRC-checked by the filesystem only, so a
// short or odd block is reported and the piece is judged afresh from the WAL (5.4), never inserted.
var errShort = errors.New("hubingest: a block is shorter than its rows")

type r struct {
	b   []byte
	err error
}

func (r *r) take(n int) []byte {
	if r.err != nil || n < 0 || len(r.b) < n {
		r.err = errShort
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}
func (r *r) u8() uint8 {
	if v := r.take(1); len(v) == 1 {
		return v[0]
	}
	return 0
}
func (r *r) u16() uint16 {
	if v := r.take(2); len(v) == 2 {
		return binary.BigEndian.Uint16(v)
	}
	return 0
}
func (r *r) u32() uint32 {
	if v := r.take(4); len(v) == 4 {
		return binary.BigEndian.Uint32(v)
	}
	return 0
}
func (r *r) u64() uint64 {
	if v := r.take(8); len(v) == 8 {
		return binary.BigEndian.Uint64(v)
	}
	return 0
}
func (r *r) i64() int64 { return int64(r.u64()) }
func (r *r) id() (u uuid.UUID) {
	if v := r.take(16); len(v) == 16 {
		copy(u[:], v)
	}
	return u
}
func (r *r) str() string {
	n := r.u32()
	if n > math.MaxInt32 {
		r.err = errShort
		return ""
	}
	return string(r.take(int(n)))
}

// The three encoders append to dst. A row delimits itself, so the bytes of rows encoded in pieces and joined are those of the rows
// encoded at once, which lets a block be compressed a chunk at a time (blocks.go).
func encodeRaw(dst []byte, rows []rawRow) []byte {
	o := w{b: dst}
	for i := range rows {
		x := &rows[i]
		for _, u := range [...]uuid.UUID{x.tenant, x.endpoint, x.client, x.profile, x.profile2, x.window, x.node} {
			o.id(u)
		}
		o.i64(x.ts)
		o.u64(x.rowID)
		o.u64(x.ingestSeq)
		o.u64(x.configSeq)
		o.u64(x.catalogVer)
		o.str(x.qname)
		o.u16(x.qtype)
		o.u16(x.rcode)
		o.u8(x.action)
		o.u8(x.stage)
		o.u8(x.refKind)
		o.u8(x.protocol)
		o.str(x.decisionRef)
		o.u16(x.location)
		o.b = append(o.b, x.sourceIP[:]...)
		o.str(x.sourceCountry)
		o.u32(x.sourceASN)
		o.str(x.answerCountry)
		o.u32(x.asn)
		o.u32(uint32(len(x.chain)))
		for _, c := range x.chain {
			o.str(c)
		}
		o.u16(x.trafficCat)
		o.u32(x.latencyUS)
		o.u8(x.inDomains)
		o.u8(x.ttlDays)
		o.u8(x.ttlMonths)
	}
	return o.b
}

func decodeRaw(b []byte, n int) ([]rawRow, error) {
	rd := r{b: b}
	rows := make([]rawRow, 0, min(n, 1<<16))
	for i := 0; i < n && rd.err == nil; i++ {
		var x rawRow
		x.tenant, x.endpoint, x.client, x.profile, x.profile2, x.window, x.node = rd.id(), rd.id(), rd.id(), rd.id(), rd.id(), rd.id(), rd.id()
		x.ts = rd.i64()
		x.rowID, x.ingestSeq, x.configSeq, x.catalogVer = rd.u64(), rd.u64(), rd.u64(), rd.u64()
		x.qname = rd.str()
		x.qtype, x.rcode = rd.u16(), rd.u16()
		x.action, x.stage, x.refKind, x.protocol = rd.u8(), rd.u8(), rd.u8(), rd.u8()
		x.decisionRef = rd.str()
		x.location = rd.u16()
		copy(x.sourceIP[:], rd.take(16))
		x.sourceCountry = rd.str()
		x.sourceASN = rd.u32()
		x.answerCountry = rd.str()
		x.asn = rd.u32()
		if c := rd.u32(); c > 64 {
			rd.err = errShort
		} else {
			if c > 0 {
				x.chain = make([]string, 0, c) // to its length, as judging makes it (heldBytes)
			}
			for j := uint32(0); j < c && rd.err == nil; j++ {
				x.chain = append(x.chain, rd.str())
			}
		}
		x.trafficCat = rd.u16()
		x.latencyUS = rd.u32()
		x.inDomains, x.ttlDays, x.ttlMonths = rd.u8(), rd.u8(), rd.u8()
		rows = append(rows, x)
	}
	if rd.err != nil || len(rd.b) != 0 {
		return nil, fmt.Errorf("hubingest: dns_raw block: %w", errShort)
	}
	return rows, nil
}

func encodeCounts(dst []byte, rows []countRow) []byte {
	o := w{b: dst}
	for i := range rows {
		x := &rows[i]
		for _, u := range [...]uuid.UUID{x.tenant, x.endpoint, x.client, x.profile, x.profile2, x.node} {
			o.id(u)
		}
		o.i64(x.ts)
		o.u8(x.protocol)
		o.u8(x.action)
		o.u8(x.refusal)
		o.u8(x.ttlMonths)
		o.u64(x.queries)
		o.u16(x.win)
	}
	return o.b
}

func decodeCounts(b []byte, n int) ([]countRow, error) {
	rd := r{b: b}
	rows := make([]countRow, 0, min(n, 1<<16))
	for i := 0; i < n && rd.err == nil; i++ {
		var x countRow
		x.tenant, x.endpoint, x.client, x.profile, x.profile2, x.node = rd.id(), rd.id(), rd.id(), rd.id(), rd.id(), rd.id()
		x.ts = rd.i64()
		x.protocol, x.action, x.refusal, x.ttlMonths = rd.u8(), rd.u8(), rd.u8(), rd.u8()
		x.queries = rd.u64()
		x.win = rd.u16()
		rows = append(rows, x)
	}
	if rd.err != nil || len(rd.b) != 0 {
		return nil, fmt.Errorf("hubingest: counts_5m block: %w", errShort)
	}
	return rows, nil
}

func encodeCats(dst []byte, rows []catRow) []byte {
	o := w{b: dst}
	for i := range rows {
		x := &rows[i]
		for _, u := range [...]uuid.UUID{x.tenant, x.endpoint, x.profile, x.profile2, x.node} {
			o.id(u)
		}
		o.i64(x.bucket)
		o.u8(x.action)
		o.u16(x.trafficCat)
		o.u8(x.ttlMonths)
		o.u64(x.queries)
		o.u16(x.win)
	}
	return o.b
}

func decodeCats(b []byte, n int) ([]catRow, error) {
	rd := r{b: b}
	rows := make([]catRow, 0, min(n, 1<<16))
	for i := 0; i < n && rd.err == nil; i++ {
		var x catRow
		x.tenant, x.endpoint, x.profile, x.profile2, x.node = rd.id(), rd.id(), rd.id(), rd.id(), rd.id()
		x.bucket = rd.i64()
		x.action = rd.u8()
		x.trafficCat = rd.u16()
		x.ttlMonths = rd.u8()
		x.queries = rd.u64()
		x.win = rd.u16()
		rows = append(rows, x)
	}
	if rd.err != nil || len(rd.b) != 0 {
		return nil, fmt.Errorf("hubingest: agg_category block: %w", errShort)
	}
	return rows, nil
}
