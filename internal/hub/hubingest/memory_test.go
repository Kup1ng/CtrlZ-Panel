package hubingest

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/column"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	nativeproto "github.com/ClickHouse/clickhouse-go/v2/lib/proto"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/spool"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// What the log pieces of a backlog take of the hub's memory (P5 5.4 One piece ahead item 8, memory.go), with the rows that take the
// most: a compromised node chooses its names, and the hub decides failover and revocation for every account from the same process.

// escapedWire is the wire form of a name of labels of the given lengths made of bytes that the text form writes as four characters.
func escapedWire(labels ...int) []byte {
	var out []byte
	for _, n := range labels {
		out = append(out, byte(n))
		for i := 0; i < n; i++ {
			out = append(out, 0x01)
		}
	}
	return append(out, 0)
}

// The hostile rows of the two shapes. The first is the one whose record takes the most memory: as many rows as a batch may have, each
// with the chain names that take the most memory for their bytes on the wire, four escaped bytes and a plain one. The second has the
// longest names, which have the most text.
func manyNamesRow(w *world) *telemetryv1.LogRow {
	return w.row(epA, ago(w, time.Minute), func(r *telemetryv1.LogRow) {
		r.QnameWire, r.SourceIp, r.SourceCountry, r.TrafficCat = []byte{1, 'a', 0}, nil, "", 0
		r.DecisionStage, r.DecisionRef = commonv1.Stage_STAGE_DEFAULT, []byte("default")
		for i := 0; i < 16; i++ {
			r.CnameChain = append(r.CnameChain, []byte{5, 1, 1, 1, 1, 'a', 0})
		}
	})
}

func longNamesRow(w *world) *telemetryv1.LogRow {
	return w.row(epA, ago(w, time.Minute), func(r *telemetryv1.LogRow) {
		r.QnameWire = escapedWire(63, 63, 63, 61)
		for i := 0; i < wire.MaxLogChainBytes/255; i++ {
			r.CnameChain = append(r.CnameChain, escapedWire(63, 63, 63, 61))
		}
	})
}

// discardBatch is the driver's batch without its server: the columns the sink's rows go into, as clickhouse-go holds them.
type discardBatch struct {
	driver.Batch
	block *nativeproto.Block
}

func (d discardBatch) Append(v ...any) error { return d.block.Append(v...) }

// driverColumns makes the columns of dns_raw from the types of the migration and appends the block to them, and takes the room of the
// connection's send buffer at its largest: a column is encoded whole into it and it is sent once it has passed 10 MiB, so it holds at most
// that and one column of names. What it returns is what stays alive until the insert is answered.
func driverColumns(t *testing.T, b *block) (any, any) {
	t.Helper()
	raw, err := os.ReadFile("../../../migrations/clickhouse/0001_raw_table.sql")
	if err != nil {
		t.Fatal(err)
	}
	_, after, _ := strings.Cut(string(raw), "CREATE TABLE IF NOT EXISTS ctrlz.dns_raw (")
	body, _, _ := strings.Cut(after, "\n) ENGINE")
	block := nativeproto.NewBlock()
	for _, line := range strings.Split(strings.ReplaceAll(body, "\r", ""), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "INDEX") || strings.HasPrefix(line, "--") {
			continue
		}
		name, rest, _ := strings.Cut(line, " ")
		typ, _, _ := strings.Cut(rest, "CODEC(")
		if err := block.AddColumn(name, column.Type(strings.TrimSuffix(strings.TrimSpace(typ), ","))); err != nil {
			t.Fatalf("column %s: %v", name, err)
		}
	}
	if err := appendRows(discardBatch{block: block}, b); err != nil {
		t.Fatal(err)
	}
	names := 0
	for i := range b.raw {
		names += textBytes(&b.raw[i]) + len(b.raw[i].chain)
	}
	send := make([]byte, 10<<20+names)
	return block, send
}

type measureSink struct {
	*fakeSink
	during func(b *block)
}

func (s *measureSink) Insert(ctx context.Context, b *block, token string) error {
	if s.during != nil {
		s.during(b)
	}
	return s.fakeSink.Insert(ctx, b, token)
}

func liveHeap() int {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int(m.HeapAlloc)
}

func heldOf(rows []rawRow) (n int) {
	for i := range rows {
		n += heldBytes(&rows[i])
	}
	return n
}

// Two log pieces of the worst rows, as the writer itself cuts them, with the driver's columns of the one inserting, stay within the log
// part of PiecesBytes. The live heap is measured, so a row that takes more than heldBytes says is found too.
//
// Mutations: a piece cut by its rows and text alone (no second piece, and the first takes everything); heldBytes without the chain's
// names or with a smaller rowHeld; the chain grown by append in judging; a second piece cut at more than the first leaves it.
func TestTwoLogPiecesOfTheWorstRowsStayWithinTheLogPartOfPiecesBytes(t *testing.T) {
	const fileBytes = 10 << 20 // the encoded file of the piece made ahead, which the measure below has already let go
	for _, c := range []struct {
		name string
		row  func(w *world) *telemetryv1.LogRow
		rows int // of one batch, as many as MaxPlaintext holds
	}{
		{"many short names", manyNamesRow, wire.MaxLogRowsPerBatch},
		{"long names", longNamesRow, 3_000},
	} {
		t.Run(c.name, func(t *testing.T) {
			var s *measureSink
			w := newWorld(t, func(cfg *Config) {
				s = &measureSink{fakeSink: cfg.Sink.(*fakeSink)}
				cfg.Sink = s
			})
			one := c.row(w)
			if n := c.rows * (proto.Size(one) + 3); n > spool.MaxPlaintext {
				t.Fatalf("a batch of %d bytes of plaintext cannot be sealed", n)
			}
			rows := make([]*telemetryv1.LogRow, c.rows)
			for i := range rows {
				rows[i] = one
			}
			// One small piece first, so that what the hub makes once (the codec, the decoder of a batch) is not counted as the pieces'.
			if a := w.sendLogs(node1, w.logBatch(1, one)); !a.Durable {
				t.Fatalf("the first batch: %+v", a)
			}
			w.step(streamLogs)
			s.blocks, w.sink.blocks = nil, nil
			for n := uint64(2); n <= 4; n++ {
				if a := w.sendLogs(node1, w.logBatch(n, rows...)); !a.Durable {
					t.Fatalf("batch %d: %+v", n, a)
				}
			}
			rows = nil
			base := liveHeap()
			var pieces, withDriver, first int
			ahead := w.in.stages.of(streamLogs).ahead.Load()
			s.during = func(b *block) {
				if first != 0 {
					return
				}
				first = heldOf(b.raw)
				// The piece made ahead judges hundreds of thousands of names, which under the race detector on a busy runner takes long.
				w.waitAheadWithin(2 * time.Minute)
				pieces = liveHeap() - base
				columns, send := driverColumns(t, b)
				withDriver = liveHeap() - base
				runtime.KeepAlive(columns)
				runtime.KeepAlive(send)
			}
			w.step(streamLogs)
			if len(s.blocks) < 2 || w.in.stages.of(streamLogs).ahead.Load() == ahead {
				t.Fatalf("%d blocks and no piece made ahead of the first", len(s.blocks))
			}
			if one := heldBytes(&s.blocks[0].raw[0]) * c.rows; one > RecordHeld {
				t.Errorf("one batch holds %d bytes, over RecordHeld %d", one, RecordHeld)
			}
			held := first + heldOf(s.blocks[1].raw)
			t.Logf("held %d MiB, live heap of the two pieces %d MiB, with the driver's columns %d MiB", held>>20, pieces>>20, withDriver>>20)
			if pieces > held+8<<20 {
				t.Errorf("the two pieces take %d MiB of heap, more than the %d MiB heldBytes counts for them", pieces>>20, held>>20)
			}
			if withDriver+fileBytes > LogPiecesBytes {
				t.Errorf("the log pieces take %d MiB, over the %d MiB of the table", (withDriver+fileBytes)>>20, LogPiecesBytes>>20)
			}
			for _, r := range s.blocks[0].raw[:1] {
				if cap(r.chain) != len(r.chain) {
					t.Errorf("a chain of %d names holds the headers of %d", len(r.chain), cap(r.chain))
				}
			}
		})
	}
}

// One record adds no more to a piece than RecordHeld, whatever a node writes into it: the most rows a batch may have, and the rest of its
// plaintext in the names whose memory is the most for their bytes on the wire.
//
// Mutations: RecordHeld lowered; rowHeld, chainNameHeld or strHeld raised past it; a larger batch of rows or of plaintext.
func TestOneLogRecordAddsNoMoreThanRecordHeld(t *testing.T) {
	// The most memory for a byte of plaintext, over every name of one label of escaped and plain bytes.
	var most float64
	for escaped := 0; escaped <= 63; escaped++ {
		for plain := 0; escaped+plain <= 63; plain++ {
			if escaped+plain == 0 {
				continue
			}
			label := append(make([]byte, 0, 66), byte(escaped+plain))
			label = append(label, strings.Repeat("\x01", escaped)+strings.Repeat("a", plain)...)
			label = append(label, 0)
			n, err := names.FromCanonicalWire(label)
			if err != nil {
				t.Fatal(err)
			}
			most = max(most, float64(chainNameHeld+strHeld(len(n.String())))/float64(len(label)+2))
		}
	}
	least := &telemetryv1.LogRow{
		Ts: 1_800_000_000, EndpointId: epA[:], QnameWire: []byte{1, 'a', 0}, DecisionRef: []byte("default"),
		Action: commonv1.Action_ACTION_BYPASS, DecisionStage: commonv1.Stage_STAGE_DEFAULT, Protocol: commonv1.Protocol_PROTOCOL_UDP,
	}
	if err := wire.ValidateLogRow(least, least.Ts); err != nil {
		t.Fatal(err)
	}
	rows := wire.MaxLogRowsPerBatch
	worst := rows*(rowHeld+strHeld(2)+strHeld(len("default"))) + int(float64(spool.MaxPlaintext-rows*(proto.Size(least)+2))*most)
	t.Logf("the worst record holds %d MiB, %.2f bytes of memory for a byte of names", worst>>20, most)
	if worst > RecordHeld {
		t.Errorf("one record can add %d bytes to a piece, over RecordHeld %d", worst, RecordHeld)
	}
}

// A chunk of the piece file ends by its bytes of names as well as by its rows, and the chunks together are the block: with the longest
// names, 8,192 rows encoded at once would be tens of MiB beside the piece.
//
// Mutations: a chunk of rows alone; a row left out between two chunks or read twice; a chain decoded by append.
func TestAChunkOfLongNamesEndsByItsBytes(t *testing.T) {
	long := strings.Repeat("n", 4000)
	raw := make([]rawRow, 1000)
	for i := range raw {
		raw[i] = rawRow{qname: long, chain: []string{long}, rowID: uint64(i)}
	}
	chunks := 0
	for lo, hi := 0, 0; lo < len(raw); lo = hi {
		hi = rawChunkEnd(raw, lo)
		if hi <= lo || (hi-lo-1)*2*len(long) > encodeChunkText {
			t.Fatalf("a chunk of the rows %d to %d", lo, hi)
		}
		chunks++
	}
	c, err := newCodec()
	if err != nil {
		t.Fatal(err)
	}
	file, _ := c.encode("logs", []*block{{tbl: tableRaw, part: "7/20261203", seq: 1, raw: raw}})
	got, _, err := c.decode("logs", file)
	if err != nil {
		t.Fatal(err)
	}
	if chunks < 8 || len(got) != 1 || len(got[0].raw) != len(raw) {
		t.Fatalf("%d chunks read back as %d blocks", chunks, len(got))
	}
	for i, r := range got[0].raw {
		if r.rowID != uint64(i) || len(r.chain) != 1 || cap(r.chain) != 1 {
			t.Fatalf("row %d read back as %d with a chain of %d in %d", i, r.rowID, len(r.chain), cap(r.chain))
		}
	}
}
