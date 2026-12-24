package hubingest

import (
	"context"
	"encoding/binary"
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The load generator and the harness of P5 11.6 (T-292, T-375). The generator replays a realistic sample: Zipf names, 30 percent of the
// queries blocked, a mix of query types and protocols, clients spread over the Endpoints, one Endpoint for each tenant. The harness
// sends its batches to the real hub intake (the WAL, the group fsync, the judging, the writer) and the real ClickHouse (the pinned image
// with the real users, views and migrations), at the pace the nodes are held to, and compares what ClickHouse holds with what was sent.
//
// CI runs a few hundred thousand rows, which proves that the harness works and that the hub and the server agree to the row. The numbers
// of the table in 11.6 are the server run: the same test with CTRLZ_LOAD_ROWS and the other CTRLZ_LOAD_* variables set to the scale of
// the target, on the target server (the exact command is in the report of the package, and each target's measure with it).

// envInt reads a whole number from the environment, with the default of a CI-sized run.
func envInt(name string, def int) int {
	if v := os.Getenv(name); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			panic("the variable " + name + " is not a positive whole number")
		}
		return n
	}
	return def
}

// loadGen makes log rows. The same seed makes the same rows, so a run can be repeated and two runs compared.
type loadGen struct {
	rng      *rand.Rand
	zipf     *rand.Zipf
	names    [][]byte // canonical wire names, by rank
	eps      []uuid.UUID
	clients  [][]byte
	blockPct int
}

var loadTLDs = [...]string{"com", "net", "org", "io", "ir"}

// newLoadGen builds a generator of nameCount distinct names with the Zipf exponent 1.1 (the head of real resolver traffic: a few names
// carry a large part of the queries, a long tail is seen once), spread over the given Endpoints.
func newLoadGen(seed int64, nameCount int, eps []uuid.UUID, clients, blockPct int) *loadGen {
	rng := rand.New(rand.NewSource(seed))
	g := &loadGen{rng: rng, zipf: rand.NewZipf(rng, 1.1, 1, uint64(nameCount-1)), eps: eps, blockPct: blockPct}
	g.names = make([][]byte, nameCount)
	for i := range g.names {
		g.names[i] = wireName(fmt.Sprintf("h%x", i), loadTLDs[i%len(loadTLDs)])
	}
	g.clients = make([][]byte, clients)
	for i := range g.clients {
		c := uuid.UUID{0xc1}
		binary.BigEndian.PutUint32(c[12:], uint32(i+1))
		g.clients[i] = c[:]
	}
	return g
}

// pick returns the index of one of weights' entries, by the weights (which add up to 100).
func (g *loadGen) pick(weights ...int) int {
	n := g.rng.Intn(100)
	for i, w := range weights {
		if n < w {
			return i
		}
		n -= w
	}
	return len(weights) - 1
}

// row is one query at ts.
func (g *loadGen) row(ts int64) *telemetryv1.LogRow {
	r := &telemetryv1.LogRow{
		Ts: ts, EndpointId: g.eps[g.rng.Intn(len(g.eps))][:], QnameWire: g.names[g.zipf.Uint64()],
		Qtype:    [...]uint32{1, 28, 65, 5}[g.pick(55, 30, 10, 5)],
		Protocol: [...]commonv1.Protocol{commonv1.Protocol_PROTOCOL_DOH, commonv1.Protocol_PROTOCOL_UDP, commonv1.Protocol_PROTOCOL_DOT, commonv1.Protocol_PROTOCOL_TCP}[g.pick(50, 30, 15, 5)],
		ClientId: g.clients[g.rng.Intn(len(g.clients))], SourceIp: []byte{192, 0, 2, byte(1 + g.rng.Intn(250))},
		SourceCountry: [...]string{"ir", "de", "us", "nl"}[g.pick(88, 6, 4, 2)], LatencyUs: uint32(200 + g.rng.Intn(4000)),
	}
	if g.rng.Intn(100) < g.blockPct {
		r.Action = commonv1.Action_ACTION_BLOCK
		r.DecisionStage = [...]commonv1.Stage{commonv1.Stage_STAGE_FILTER, commonv1.Stage_STAGE_SERVICE, commonv1.Stage_STAGE_RULE}[g.pick(70, 20, 10)]
		r.DecisionRef = []byte([...]string{"filter:7", "service:12", "rule:" + "00112233445566778899aabbccddeeff"}[g.pick(70, 20, 10)])
		r.TrafficCat = 5
	} else {
		r.Action = commonv1.Action_ACTION_BYPASS
		r.DecisionStage = commonv1.Stage_STAGE_DEFAULT
		r.DecisionRef = []byte("default")
		r.AnswerCountry, r.Asn = "us", 13335
	}
	return r
}

func (g *loadGen) rows(ts int64, n int) []*telemetryv1.LogRow {
	out := make([]*telemetryv1.LogRow, n)
	for i := range out {
		out[i] = g.row(ts)
	}
	return out
}

// TestTheLoadGeneratorMakesValidRowsWithTheShapeOfRealTraffic is container-free and runs everywhere: the rows pass the hub's own row
// validator, the block share is the one asked for, the head of the names is heavy and the tail long, and one seed makes one stream.
func TestTheLoadGeneratorMakesValidRowsWithTheShapeOfRealTraffic(t *testing.T) {
	eps := []uuid.UUID{id(1), id(2), id(3)}
	const n, distinctNames = 200_000, 50_000
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC).Unix()
	g := newLoadGen(7, distinctNames, eps, 200, 30)
	byName := map[string]int{}
	blocked := 0
	for i := 0; i < n; i++ {
		r := g.row(now - 1)
		if err := wire.ValidateLogRow(r, now); err != nil {
			t.Fatalf("row %d: %v", i, err)
		}
		byName[string(r.QnameWire)]++
		if r.Action == commonv1.Action_ACTION_BLOCK {
			blocked++
		}
	}
	if share := blocked * 100 / n; share < 29 || share > 31 {
		t.Errorf("%d percent blocked, want 30", share)
	}
	top := 0
	for _, c := range byName {
		top = max(top, c)
	}
	if top < n/50 {
		t.Errorf("the most asked name has %d of %d queries: no Zipf head", top, n)
	}
	if len(byName) < distinctNames/10 || len(byName) > distinctNames {
		t.Errorf("%d distinct names of %d: no long tail", len(byName), distinctNames)
	}
	a, b := newLoadGen(7, distinctNames, eps, 200, 30), newLoadGen(7, distinctNames, eps, 200, 30)
	for i := 0; i < 1000; i++ {
		ra, rb := a.row(now), b.row(now)
		if string(ra.QnameWire) != string(rb.QnameWire) || ra.Action != rb.Action || string(ra.ClientId) != string(rb.ClientId) {
			t.Fatalf("one seed made two streams at row %d", i)
		}
	}
}

// loadEndpoints makes tenants and one Endpoint each in the world's maps and views, and lets every node of nodes report for every
// Endpoint, so the load is spread the way a pair of nodes and 20,000 tenants spread it.
func loadEndpoints(w *world, tenants int, nodes []uuid.UUID) []uuid.UUID {
	eps := make([]uuid.UUID, tenants)
	epToTenant := map[uuid.UUID]uuid.UUID{}
	infos := map[uuid.UUID]TenantInfo{}
	for i := range eps {
		var e, tn uuid.UUID
		e[0], tn[0] = 0xe0, 0xa0
		binary.BigEndian.PutUint32(e[12:], uint32(i+1))
		binary.BigEndian.PutUint32(tn[12:], uint32(i+1))
		eps[i] = e
		epToTenant[e] = tn
		infos[tn] = TenantInfo{Status: "active", RawRetentionDay: 7, AggMonths: 12, LogRowsPerDay: testLogCeiling}
		w.view.pair[e] = nodes
		w.view.level[e] = commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL
	}
	status := map[uuid.UUID]string{}
	for _, n := range nodes {
		status[n] = "active"
		w.view.pairs[n] = true
	}
	w.maps.m = NewMaps(w.clk.now(), epToTenant, infos, status, nil)
	if err := w.in.cfg.Maps.Refresh(context.Background()); err != nil {
		w.t.Fatal(err)
	}
	return eps
}

// TestLoadHarnessSendsAGeneratedStreamThroughTheHubAndEveryRowIsInClickHouseOnce (T-292): CI-sized by default (200,000 rows, 20
// tenants, 2 nodes); the server run sets CTRLZ_LOAD_ROWS, CTRLZ_LOAD_TENANTS, CTRLZ_LOAD_NODES, CTRLZ_LOAD_NAMES and the CH_ numbers of the
// profile under test. The check is exact: the rows ClickHouse holds are the rows the nodes were answered durable for, and each raw-fed
// rollup counts the same rows. The line it logs is what the server run records.
func TestLoadHarnessSendsAGeneratedStreamThroughTheHubAndEveryRowIsInClickHouseOnce(t *testing.T) {
	rows := envInt("CTRLZ_LOAD_ROWS", 200_000)
	tenants := envInt("CTRLZ_LOAD_TENANTS", 20)
	nodeCount := envInt("CTRLZ_LOAD_NODES", 2)
	names := envInt("CTRLZ_LOAD_NAMES", 20_000)
	// CTRLZ_LOAD_BACKLOG=1 holds the writer until every batch is sent, so the WAL holds the whole run, and times only the drain: the hub's
	// rate to ClickHouse with nothing else in the way, which is the "backlog drained at 100,000 rows a second" line of 11.6. Without it the
	// writer runs while the nodes send and the rate is the lower of the two paces.
	backlog := os.Getenv("CTRLZ_LOAD_BACKLOG") == "1"
	hold := make(chan struct{})
	const batchRows = 10_000

	lab := startCHLab(t)
	w := newWorldAt(t, time.Now().UTC(), func(c *Config) {
		c.Sink = &heldSink{Sink: lab.sink(), hold: hold}
		c.PieceIdle = 200 * time.Millisecond
		c.RetryMin, c.RetryMax = 100*time.Millisecond, time.Second
		c.DropAfterTries = DropAfter
	})
	nodes := make([]uuid.UUID, nodeCount)
	for i := range nodes {
		nodes[i] = id(byte(0x40 + i))
	}
	eps := loadEndpoints(w, tenants, nodes)
	gen := newLoadGen(42, names, eps, 50, 30)
	conn := lab.reader()
	runIngest(t, w)
	if !backlog {
		close(hold)
	}

	setClock := func() {
		w.clk.mu.Lock()
		w.clk.t = time.Now().UTC()
		w.clk.mu.Unlock()
	}
	started := time.Now()
	sent, rated := 0, 0
	for batchID := uint64(1); sent < rows; batchID++ {
		n := min(batchRows, rows-sent)
		setClock()
		b := w.logBatch(batchID, gen.rows(w.clk.now().Unix()-1, n)...)
		node := nodes[int(batchID)%len(nodes)]
		// A node that is answered RATE keeps its batch and sends it again a moment later.
		testwait.UntilEvery(t, 10*time.Minute, 50*time.Millisecond, fmt.Sprintf("batch %d to be answered durable", batchID), func() bool {
			setClock()
			a := w.in.Logs(context.Background(), node, b)
			if a.Refused == telemetryv1.AckRefusal_ACK_REFUSAL_RATE {
				rated++
				return false
			}
			if !a.Durable {
				t.Fatalf("batch %d refused: %+v", batchID, a)
			}
			return true
		})
		sent += n
	}
	sentIn := time.Since(started)
	// In backlog mode the writer was held in its first insert while the nodes sent; letting it go starts the drain, timed alone.
	drainFrom := time.Now()
	if backlog {
		close(hold)
	}
	testwait.UntilEvery(t, 30*time.Minute, time.Second, "every row in ClickHouse", func() bool {
		var got uint64
		return conn.QueryRow(context.Background(), "SELECT count() FROM ctrlz.dns_raw").Scan(&got) == nil && got == uint64(rows)
	})
	storedIn := time.Since(started)
	drained := time.Since(drainFrom)

	// A rollup is fed by the view of the INSERT that wrote the raw block, and ClickHouse makes the raw part visible before the views of
	// the same INSERT have written theirs (the first CI run counted 110,000 of 200,000 rows in the rollups at the moment dns_raw held all
	// of them, and the optimized parts then held the rest). So the rollups are waited for like dns_raw, up to the rows and no further: a
	// view that never delivers a block ends in the failure below with the sums it reached, and a view that delivers one twice is caught by
	// the exact comparison that follows.
	rollups := []struct{ name, query string }{
		{"agg_reason", "SELECT sum(queries) FROM ctrlz.agg_reason"},
		{"agg_domain", "SELECT sum(queries) FROM ctrlz.agg_domain"},
		{"agg_geo (src)", "SELECT sumIf(queries, dir = 'src') FROM ctrlz.agg_geo"},
	}
	sums := make([]uint64, len(rollups))
	if !testwait.Holds(10*time.Minute, time.Second, func() bool {
		done := true
		for i, r := range rollups {
			sums[i] = lab.count(conn, r.query)
			done = done && sums[i] >= uint64(rows)
		}
		return done
	}) {
		t.Logf("the rollups did not reach the %d rows of dns_raw in 10 minutes", rows)
	}
	for i, r := range rollups {
		if sums[i] != uint64(rows) {
			t.Errorf("%s counts %d of %d rows", r.name, sums[i], rows)
		}
	}
	blockedRows := lab.count(conn, "SELECT count() FROM ctrlz.dns_raw WHERE action = 'block'")
	if share := blockedRows * 100 / uint64(rows); share < 28 || share > 32 {
		t.Errorf("%d percent of the stored rows are blocks, the generator made 30", share)
	}
	for k, v := range w.in.Stats() {
		if len(k) > 8 && k[:8] == "refused_" || k == "block_dropped" || k == "writer_panic" {
			t.Errorf("the run counted %s = %d", k, v)
		}
	}
	// The size of what was stored, by table: the line the server run reads for "dns_raw about 45 bytes a row" and the rollup sizes of
	// 11.6, taken as ctrlz_janitor (the one user that may read system.parts) after the load and again after a merge to one part. A query
	// that fails fails the test: a run with no PARTS line is a run without the measure.
	logParts(t, lab.janitor(), "load")
	for _, table := range []string{"dns_raw", "counts_5m", "agg_category", "agg_counts", "agg_reason", "agg_geo", "agg_domain"} {
		if err := conn.Exec(context.Background(), "OPTIMIZE TABLE ctrlz."+table+" FINAL"); err != nil {
			t.Errorf("OPTIMIZE TABLE %s FINAL: %v", table, err)
		}
	}
	logParts(t, lab.janitor(), "optimized")
	if backlog {
		t.Logf("LOAD rows=%d tenants=%d nodes=%d names=%d mode=backlog send_s=%.1f drain_s=%.1f send_rows_per_s=%.0f rows_per_s=%.0f rate_answers=%d go_sys_mib=%d",
			rows, tenants, nodeCount, names, sentIn.Seconds(), drained.Seconds(), float64(rows)/sentIn.Seconds(), float64(rows)/drained.Seconds(), rated, goSysMiB())
		return
	}
	t.Logf("LOAD rows=%d tenants=%d nodes=%d names=%d mode=live sent_s=%.1f stored_s=%.1f rows_per_s=%.0f rate_answers=%d go_sys_mib=%d",
		rows, tenants, nodeCount, names, sentIn.Seconds(), storedIn.Seconds(), float64(rows)/storedIn.Seconds(), rated, goSysMiB())
}

// logParts logs one PARTS line for each table that holds rows. It fails the test when the server will not answer, which is the case the
// old harness hid.
func logParts(t *testing.T, conn clickhouse.Conn, when string) {
	t.Helper()
	rs, err := conn.Query(context.Background(), "SELECT table, sum(rows), sum(bytes_on_disk) FROM system.parts WHERE database = 'ctrlz' AND active GROUP BY table ORDER BY table")
	if err != nil {
		t.Errorf("the PARTS query (%s): %v", when, err)
		return
	}
	defer func() { _ = rs.Close() }()
	seen := 0
	for rs.Next() {
		var table string
		var n, bytes uint64
		if err := rs.Scan(&table, &n, &bytes); err != nil {
			t.Errorf("the PARTS row (%s): %v", when, err)
			return
		}
		if n > 0 {
			seen++
			t.Logf("PARTS when=%s table=%s rows=%d bytes=%d bytes_per_row=%.1f", when, table, n, bytes, float64(bytes)/float64(n))
		}
	}
	if err := rs.Err(); err != nil {
		t.Errorf("the PARTS rows (%s): %v", when, err)
	}
	if seen == 0 {
		t.Errorf("no table holds a part (%s)", when)
	}
}

// goSysMiB is the memory the Go runtime of the test process has taken from the system: the hub's share of the run is within it (the
// generator, the batches and the test's own buffers are in the same process, so it is an upper bound, not the hub's own figure).
func goSysMiB() uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.Sys >> 20
}

// heldSink makes a writer wait before its first insert until hold is closed (or the run ends). It is how the harness has the WAL fill with
// the whole run while the intake still works: the intake's group fsync is a loop of Run, so the loops cannot simply be started late.
type heldSink struct {
	Sink
	hold chan struct{}
}

func (s *heldSink) Insert(ctx context.Context, b *block, token string) error {
	select {
	case <-s.hold:
	case <-ctx.Done():
		return ctx.Err()
	}
	return s.Sink.Insert(ctx, b, token)
}
