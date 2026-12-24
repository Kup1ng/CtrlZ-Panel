package hubingest

import (
	"bytes"
	"maps"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestAPieceFileRoundTripsAndTheTokensAreOfTheBytesInTheFile(t *testing.T) {
	c, err := newCodec()
	if err != nil {
		t.Fatal(err)
	}
	tn, ep := id(0xa), id(0xe)
	raw := &block{tbl: tableRaw, part: "7/20261203", seq: 11, raw: []rawRow{
		{tenant: tn, endpoint: ep, ts: 1796292000, rowID: 5, qname: "example.com", chain: []string{"a.example", "b.example"}, decisionRef: "filter:7", action: 1, stage: 4, refKind: 3, protocol: 3, ttlDays: 7, ttlMonths: 12, ingestSeq: 11},
		{tenant: tn, endpoint: ep, ts: 1796292001, rowID: 6, qname: "x.org"},
	}}
	cnt := &block{tbl: tableCounts, part: "20261203", seq: 12, counts: []countRow{{tenant: tn, endpoint: ep, node: id(1), ts: 1796292000, protocol: 3, action: 1, refusal: 0, ttlMonths: 12, queries: 9, win: 300}}}
	cat := &block{tbl: tableCats, part: "12/202612", seq: 13, cats: []catRow{{tenant: tn, endpoint: ep, node: id(1), bucket: 1796292000, action: 1, trafficCat: 5, ttlMonths: 12, queries: 3, win: 1800}}}
	file, tokens := c.encode("logs", []*block{raw, cnt, cat})
	got, tokens2, err := c.decode("logs", file)
	if err != nil || len(got) != 3 {
		t.Fatalf("decode: %v (%d blocks)", err, len(got))
	}
	for i := range tokens {
		if tokens[i] != tokens2[i] {
			t.Errorf("block %d: token %s on the way out, %s on the way back", i, tokens[i], tokens2[i])
		}
	}
	if !regexp.MustCompile(`^logs-11-[0-9a-f]{16}$`).MatchString(tokens[0]) {
		t.Errorf("token %q", tokens[0])
	}
	if g := got[0].raw[0]; g.qname != "example.com" || len(g.chain) != 2 || g.chain[1] != "b.example" || g.decisionRef != "filter:7" || g.ts != 1796292000 || g.tenant != tn {
		t.Errorf("raw row %+v", g)
	}
	if got[1].counts[0].queries != 9 || got[1].counts[0].win != 300 || got[1].counts[0].node != id(1) || got[2].cats[0].trafficCat != 5 {
		t.Errorf("counter blocks %+v %+v", got[1].counts, got[2].cats)
	}
	// Two different blocks never share a token, and a changed byte changes it.
	if tokens[0] == tokens[1] {
		t.Error("two blocks, one token")
	}
	other := bytes.Clone(file)
	other[len(other)-3] ^= 1
	if _, _, err := c.decode("logs", other); err == nil {
		// A flipped byte inside a zstd frame is caught by its checksum or the length check; if neither notices it, the token must.
		_, tk, _ := c.decode("logs", other)
		if tk[len(tk)-1] == tokens[len(tokens)-1] {
			t.Error("a changed byte left the token alone")
		}
	}
	for _, bad := range [][]byte{nil, []byte("nope"), file[:len(file)-5], append([]byte(pieceMagic), 9, 9, 9)} {
		if _, _, err := c.decode("logs", bad); err == nil {
			t.Errorf("a damaged piece file of %d bytes was read", len(bad))
		}
	}
}

// The column lists of the INSERT statements are tied to the CREATE TABLE of the migrations: an added or moved column that the sink does
// not know fails here, not in a block that ClickHouse refuses at 3 a.m.
func TestTheInsertColumnListsAreTheColumnsOfTheTablesInTheMigrations(t *testing.T) {
	cols := func(file, table string) []string {
		raw, err := os.ReadFile("../../../migrations/clickhouse/" + file)
		if err != nil {
			t.Fatal(err)
		}
		_, after, ok := strings.Cut(string(raw), "CREATE TABLE IF NOT EXISTS ctrlz."+table+" (")
		if !ok {
			t.Fatalf("%s: no table %s", file, table)
		}
		body, _, _ := strings.Cut(after, "\n) ENGINE")
		var out []string
		for _, line := range strings.Split(body, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "INDEX") || strings.HasPrefix(line, "--") {
				continue
			}
			out = append(out, strings.Fields(line)[0])
		}
		return out
	}
	list := func(stmt string) []string {
		_, in, _ := strings.Cut(stmt, "(")
		in, _, _ = strings.Cut(in, ")")
		var out []string
		for _, c := range strings.Split(in, ",") {
			out = append(out, strings.TrimSpace(c))
		}
		return out
	}
	for _, c := range []struct{ file, table, stmt string }{
		{"0001_raw_table.sql", "dns_raw", insertRaw},
		{"0002_counters_and_rollups.sql", "counts_5m", insertCounts},
		{"0002_counters_and_rollups.sql", "agg_category", insertCats},
	} {
		want, got := cols(c.file, c.table), list(c.stmt)
		if strings.Join(want, ",") != strings.Join(got, ",") {
			t.Errorf("%s:\n table  %v\n insert %v", c.table, want, got)
		}
	}
}

// What is carried to the next piece: what each node with records left has beyond the one that has the least, never more than mostTaken
// apart, and nothing for a node that was read to its end.
//
// Mutations: a node read to its end keeps its place; what is taken is not measured from the least; the bound is put on each node alone,
// which makes the ones far ahead level with each other.
func TestWhatIsCarriedToTheNextPiece(t *testing.T) {
	a, b, c, d := id(1), id(2), id(3), id(4)
	live := []uuid.UUID{a, b, c, d}
	for _, x := range []struct {
		name        string
		taken, want map[uuid.UUID]int64
	}{
		{"beyond the least", map[uuid.UUID]int64{a: 10, b: 30, c: 10}, map[uuid.UUID]int64{a: 0, b: 20, c: 0}},
		{"no further apart than the bound", map[uuid.UUID]int64{a: 0, b: 5 * wholePiece, c: 4 * wholePiece},
			map[uuid.UUID]int64{a: 0, b: mostTaken, c: mostTaken - wholePiece}},
	} {
		p := newPiece(streamLogs, time.Time{}, pieceSize{1000, 1000, 1000}, x.taken)
		p.done[d] = true
		p.taken[d] = 7 * wholePiece
		if got := p.takenAfter(live); !maps.Equal(got, x.want) {
			t.Errorf("%s: %v, want %v", x.name, got, x.want)
		}
	}
}

func TestPartitionsAreTheOnesOfTheTables(t *testing.T) {
	// dns_raw: (ttl_days, day of ts); counts_5m: day; agg_category: (ttl_months, month of the bucket).
	ts := int64(1796292000) // 2026-12-03 10:00 UTC
	if got := partitionOf(tableRaw, ts, 7); got != "7/20261203" {
		t.Error(got)
	}
	if got := partitionOf(tableCounts, ts, 0); got != "20261203" {
		t.Error(got)
	}
	if got := partitionOf(tableCats, ts, 12); got != "12/202612" {
		t.Error(got)
	}
	_ = uuid.Nil
}
