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
	"github.com/Kup1ng/CtrlZ-Shared/spool"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The load generator and the harness of P5 11.6 (T-292, T-375). The generator replays a realistic sample: Zipf names, 30 percent of the
// queries blocked, a mix of query types and protocols, clients spread over the Endpoints, one Endpoint for each tenant. The harness
// sends its batches to the real hub intake (the WAL, the group fsync, the judging, the writer) and the real ClickHouse (the pinned image
// with the real users, views and migrations), at the pace the nodes are held to, and compares what ClickHouse holds with what was sent.
//
// Beside the log each node of the generator sends the counts of the same rows as a real node does (load_counters_test.go), so
// counts_5m, agg_counts and agg_category are loaded too and checked to the row.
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
	// cdns are the targets of the names that answer with a CNAME.
	cdns [][]byte
}

// loadCDNs is how many CDN names the CNAME chains of a run point into.
const loadCDNs = 512

// wireLabels is the canonical wire form of a name.
func wireLabels(labels ...string) []byte {
	var out []byte
	for _, l := range labels {
		out = append(append(out, byte(len(l))), l...)
	}
	return append(out, 0)
}

// chain is what a node puts into cname_chain of an answered query: the name asked and, for a part of the names, one to three CDN names
// behind it, the same ones every time the name is asked. A node records none for a query it blocked without asking upstream. Without a
// chain a run would leave out the column that costs the hub and ClickHouse the most.
func (g *loadGen) chain(rank uint64) [][]byte {
	out := [][]byte{g.names[rank]}
	if rank%5 < 2 {
		for i := uint64(0); i <= rank%3; i++ {
			out = append(out, g.cdns[(rank*7+i)%uint64(len(g.cdns))])
		}
	}
	return out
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
	g.cdns = make([][]byte, loadCDNs)
	for i := range g.cdns {
		g.cdns[i] = wireLabels(fmt.Sprintf("edge-%x", i), fmt.Sprintf("pop%d", i%17), "example-delivery", "net")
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
	ep := g.eps[g.rng.Intn(len(g.eps))]
	rank := g.zipf.Uint64()
	r := &telemetryv1.LogRow{
		Ts: ts, EndpointId: ep[:], QnameWire: g.names[rank],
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
		r.CnameChain = g.chain(rank)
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
	blocked, aliased, chainBytes := 0, 0, 0
	for i := 0; i < n; i++ {
		r := g.row(now - 1)
		if err := wire.ValidateLogRow(r, now); err != nil {
			t.Fatalf("row %d: %v", i, err)
		}
		byName[string(r.QnameWire)]++
		if r.Action == commonv1.Action_ACTION_BLOCK {
			blocked++
			if len(r.CnameChain) != 0 {
				t.Fatalf("row %d is blocked and has a chain", i)
			}
			continue
		}
		// The chain of a node starts with the name asked.
		if len(r.CnameChain) == 0 || string(r.CnameChain[0]) != string(r.QnameWire) {
			t.Fatalf("row %d: a chain that does not start with the name asked", i)
		}
		if len(r.CnameChain) > 1 {
			aliased++
		}
		for _, c := range r.CnameChain {
			chainBytes += len(c)
		}
	}
	// Enough of the answered queries follow a CNAME, to names of the length CDNs have.
	if share := aliased * 100 / (n - blocked); share < 20 || share > 80 || chainBytes/(n-blocked) < 30 {
		t.Errorf("%d percent of the answered rows follow a CNAME and their chains are %d bytes, want the shape of a node's", share, chainBytes/(n-blocked))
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
// tenants, 2 nodes); the server run sets CTRLZ_LOAD_ROWS, CTRLZ_LOAD_TENANTS, CTRLZ_LOAD_NODES, CTRLZ_LOAD_NAMES CTRLZ_LOAD_WINDOW_ROWS and the CH_
// numbers of the profile under test. The check is exact: the rows ClickHouse holds are the rows the nodes were answered durable for,
// each raw-fed rollup counts the same rows, and the tables fed by counters hold the counts of those rows. The LOAD and STAGES lines it
// logs are what the server run records.
func TestLoadHarnessSendsAGeneratedStreamThroughTheHubAndEveryRowIsInClickHouseOnce(t *testing.T) {
	loadRun(t, loadShape{
		rows: envInt("CTRLZ_LOAD_ROWS", 200_000), tenants: envInt("CTRLZ_LOAD_TENANTS", 20),
		nodes: envInt("CTRLZ_LOAD_NODES", 2), names: envInt("CTRLZ_LOAD_NAMES", 20_000),
		// CTRLZ_LOAD_BACKLOG=1 holds the writer until every batch is sent, so the WAL holds the whole run, and times only the drain: the
		// hub's rate to ClickHouse with nothing else in the way, which is the "backlog drained at 100,000 rows a second" line of 11.6.
		// Without it the writer runs while the nodes send and the rate is the lower of the two paces.
		backlog: os.Getenv("CTRLZ_LOAD_BACKLOG") == "1",
		// CTRLZ_LOAD_SPLIT=1 makes the rows in a child process, so the peak memory of this one is the hub's (load_split_test.go).
		split: os.Getenv("CTRLZ_LOAD_SPLIT") == "1",
	})
}

// TestABacklogIsDrainedWithPiecesMadeAheadAndEveryRowIsInClickHouseOnce (5.4 One piece ahead) is the backlog run that CI makes, with
// pieces small enough that it is about seven of them (a piece takes whole batches, so one of 25,000 rows holds 30,000): the same exact check against the real server, of rows that were inserted from memory
// and judged while the piece before inserted. Its counter windows are small enough that several share one 30-minute bucket of
// agg_counts and that the run crosses into another, so the view's sum over windows is checked. It asserts no rate, which is the
// server's to say.
//
// Mutations: no piece is made ahead, or only the one after a piece built by the writer itself; a piece made ahead is inserted twice, or
// its positions step over records; the sink's two halves are not timed.
func TestABacklogIsDrainedWithPiecesMadeAheadAndEveryRowIsInClickHouseOnce(t *testing.T) {
	// The generator runs in a child here, so that CI runs the split the server run measures with.
	stages := loadRun(t, loadShape{rows: 200_000, tenants: 20, nodes: 2, names: 20_000, backlog: true, pieceRows: 25_000, windowRows: 25_000, split: true})
	logs := stages.of(streamLogs)
	// Every piece but the first is made ahead: the writer cuts its first one only once the whole backlog is in the WAL, and the world's
	// clock stands still through the drain, so none ages out. The bound leaves one spare for a piece that is judged again; an overlap that
	// runs for every second piece only makes about half of them and is under it.
	if ahead, pieces := logs.ahead.Load(), logs.pieces.Load(); pieces < 6 || ahead+2 < pieces {
		t.Errorf("%d of %d pieces were made ahead; want at least six pieces and all but two of them made ahead", ahead, pieces)
	}
	if logs.ns[stageAppend].Load() <= 0 || logs.ns[stageSend].Load() <= 0 {
		t.Errorf("the real sink timed %d ns of appends and %d of sends", logs.ns[stageAppend].Load(), logs.ns[stageSend].Load())
	}
}

type loadShape struct {
	rows, tenants, nodes, names int
	backlog                     bool
	// pieceRows is the writer's piece size; zero takes the hub's own.
	pieceRows int
	// windowRows is the log rows of one counter window; zero takes CTRLZ_LOAD_WINDOW_ROWS or loadWindowRows.
	windowRows int
	// split makes the rows in a child process.
	split bool
}

// loadRun sends one generated stream through a hub and a real ClickHouse, checks the stored rows and returns what the writer timed.
func loadRun(t *testing.T, shape loadShape) *stageTimes {
	t.Helper()
	rows, tenants, nodeCount, names, backlog := shape.rows, shape.tenants, shape.nodes, shape.names, shape.backlog
	hold := make(chan struct{})
	const batchRows = 10_000

	lab := startCHLab(t)
	sink := lab.sink()
	w := newWorldAt(t, time.Now().UTC(), func(c *Config) {
		c.Sink = sink
		// The writer is held before it cuts anything, not in its first insert: a piece cut while the nodes still send is small and has
		// nothing left behind it, so nothing is made ahead of it and the writer builds the next one itself too.
		c.Ready = func() bool {
			select {
			case <-hold:
				return true
			default:
				return false
			}
		}
		c.PieceRows = shape.pieceRows
		c.PieceIdle = 200 * time.Millisecond
		c.RetryMin, c.RetryMax = 100*time.Millisecond, time.Second
		c.DropAfterTries = DropAfter
	})
	// The stopwatch of the STAGES lines: the world's own clock stands still while nothing is sent.
	w.in.stages.clock = time.Now
	sink.stages = &w.in.stages
	nodes := make([]uuid.UUID, nodeCount)
	for i := range nodes {
		nodes[i] = id(byte(0x40 + i))
	}
	eps := loadEndpoints(w, tenants, nodes)
	asked := shape.windowRows
	if asked == 0 {
		asked = envInt("CTRLZ_LOAD_WINDOW_ROWS", loadWindowRows)
	}
	pub, err := spool.PublicKey(w.priv)
	if err != nil {
		t.Fatal(err)
	}
	plan := loadPlan{Seed: 42, Rows: rows, Names: names, Nodes: nodeCount, Window: asked, BatchRows: batchRows, Clients: 50, BlockPct: 30,
		Endpoints: eps, PublicKey: pub}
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
	send := func(f loadFrame) error {
		setClock()
		node := nodes[f.Node]
		if f.Counter != nil {
			if a := w.in.Counters(context.Background(), node, f.Counter); a == nil || !a.Durable {
				t.Fatalf("counter batch %d refused: %+v", f.Counter.BatchId, a)
			}
			return nil
		}
		// A node that is answered RATE keeps its batch and sends it again a moment later.
		testwait.UntilEvery(t, 10*time.Minute, 50*time.Millisecond, fmt.Sprintf("batch %d to be answered durable", f.Log.BatchId), func() bool {
			setClock()
			a := w.in.Logs(context.Background(), node, f.Log)
			if a.Refused == telemetryv1.AckRefusal_ACK_REFUSAL_RATE {
				rated++
				return false
			}
			if !a.Durable {
				t.Fatalf("batch %d refused: %+v", f.Log.BatchId, a)
			}
			return true
		})
		sent += f.Rows
		return nil
	}
	produce := produceLoad
	if shape.split {
		produce = func(p loadPlan, emit func(loadFrame) error) (loadSummary, error) { return produceInChild(t, p, emit) }
	}
	tally, err := produce(plan, send)
	if err != nil {
		t.Fatal(err)
	}
	if sent != rows {
		t.Fatalf("%d of %d rows were sent", sent, rows)
	}
	sentIn := time.Since(started)
	// In backlog mode the writer was held while the nodes sent; letting it go starts the drain, timed alone. It is woken, so the time does
	// not include the wait for its next poll.
	drainFrom := time.Now()
	if backlog {
		close(hold)
		select {
		case w.in.wakeLogs <- struct{}{}:
		default:
		}
	}
	testwait.UntilEvery(t, 30*time.Minute, time.Second, "every row in ClickHouse", func() bool {
		var got uint64
		return conn.QueryRow(context.Background(), "SELECT count() FROM ctrlz.dns_raw").Scan(&got) == nil && got == uint64(rows)
	})
	storedIn := time.Since(started)
	drained := time.Since(drainFrom)
	// The counters drain beside the log, by their own writer. The rate of 11.6 is the log's, above; this is when the counts were in too.
	for _, table := range []string{"counts_5m", "agg_category"} {
		var got uint64
		if !testwait.Holds(30*time.Minute, time.Second, func() bool {
			got = lab.count(conn, "SELECT sum(queries) FROM ctrlz."+table)
			return got >= uint64(rows)
		}) {
			t.Fatalf("%s counts %d of %d queries after 30 minutes", table, got, rows)
		}
	}
	countedIn := time.Since(drainFrom)

	// A rollup is fed by the view of the INSERT that wrote the raw block, and ClickHouse makes the raw part visible before the views of
	// the same INSERT have written theirs (the first CI run counted 110,000 of 200,000 rows in the rollups at the moment dns_raw held all
	// of them, and the optimized parts then held the rest). So the rollups are waited for like dns_raw, up to the rows and no further: a
	// view that never delivers a block ends in the failure below with the sums it reached, and a view that delivers one twice is caught by
	// the exact comparison that follows.
	rollups := []struct{ name, query string }{
		{"agg_reason", "SELECT sum(queries) FROM ctrlz.agg_reason"},
		{"agg_domain", "SELECT sum(queries) FROM ctrlz.agg_domain"},
		{"agg_geo (src)", "SELECT sumIf(queries, dir = 'src') FROM ctrlz.agg_geo"},
		// The counters count the same queries as the log rows do: two tables the hub inserts into and the one a view fills from the first.
		{"counts_5m", "SELECT sum(queries) FROM ctrlz.counts_5m"},
		{"agg_counts", "SELECT sum(queries) FROM ctrlz.agg_counts"},
		{"agg_category", "SELECT sum(queries) FROM ctrlz.agg_category"},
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
	// After the merge every key is one row, so a table holds exactly the distinct keys the generator counted: a window lost, two windows
	// under one bucket or a block stored twice each shows here or in the sums above.
	for _, c := range []struct {
		table string
		want  uint64
	}{{"counts_5m", tally.CountKeys}, {"agg_counts", tally.HalfHourKeys}, {"agg_category", tally.CatKeys}} {
		if got := lab.count(conn, "SELECT count() FROM ctrlz."+c.table); got != c.want {
			t.Errorf("%s holds %d rows after the merge, the generator counted %d distinct keys", c.table, got, c.want)
		}
	}
	// Tenant by tenant, because a count stored under the wrong account leaves every sum above as it was.
	for _, ep := range eps {
		for _, table := range []string{"counts_5m", "agg_category"} {
			got := lab.count(conn, "SELECT sum(queries) FROM ctrlz."+table+" WHERE tenant_id = ? AND endpoint_id = ?", loadTenant(ep), ep)
			if got != tally.PerEndpoint[ep] {
				t.Fatalf("%s: the tenant of Endpoint %v has %d queries, the generator made %d", table, ep, got, tally.PerEndpoint[ep])
			}
		}
	}
	if backlog {
		t.Logf("LOAD rows=%d tenants=%d nodes=%d names=%d mode=backlog send_s=%.1f drain_s=%.1f send_rows_per_s=%.0f rows_per_s=%.0f rate_answers=%d counter_batches=%d counter_rows=%d counted_s=%.1f go_sys_mib=%d split=%t hub_rss_peak_mib=%d",
			rows, tenants, nodeCount, names, sentIn.Seconds(), drained.Seconds(), float64(rows)/sentIn.Seconds(), float64(rows)/drained.Seconds(), rated, tally.CounterBatches, tally.Items, countedIn.Seconds(), goSysMiB(), shape.split, peakResidentMiB())
	} else {
		t.Logf("LOAD rows=%d tenants=%d nodes=%d names=%d mode=live sent_s=%.1f stored_s=%.1f rows_per_s=%.0f rate_answers=%d counter_batches=%d counter_rows=%d go_sys_mib=%d split=%t hub_rss_peak_mib=%d",
			rows, tenants, nodeCount, names, sentIn.Seconds(), storedIn.Seconds(), float64(rows)/storedIn.Seconds(), rated, tally.CounterBatches, tally.Items, goSysMiB(), shape.split, peakResidentMiB())
	}
	// The counts of a piece are written after its last insert, which the rows in ClickHouse do not wait for.
	testwait.UntilEvery(t, time.Minute, 50*time.Millisecond, "the last pieces to be finished", func() bool {
		var named bool
		w.in.cp.read(func(d *cpFile) {
			named = d.stream(streamLogs.name()).Piece != nil || d.stream(streamCounters.name()).Piece != nil
		})
		return !named
	})
	logStages(t, &w.in.stages)
	return &w.in.stages
}

// logStages logs one STAGES line for each stream: the pieces it inserted, how many of them were made ahead, how many made ahead were
// dropped, and where the time of a piece went, in milliseconds. read is the WAL, open the envelope and the batch, judge the rows; encode
// and write make the piece file; wait is the writer waiting for the piece made ahead after its own inserts, and check asking it again;
// append is the rows into the driver's columns and send the server's answer; checkpoint is both saves.
func logStages(t *testing.T, s *stageTimes) {
	t.Helper()
	names := [stageCount]string{
		stageRead: "read", stageOpen: "open", stageJudge: "judge", stageEncode: "encode", stageWrite: "write", stageWait: "wait",
		stageCheck: "check", stageCheckpoint: "checkpoint", stageAppend: "append", stageSend: "send",
	}
	for _, k := range []streamKind{streamLogs, streamCounters} {
		st := s.of(k)
		pieces := st.pieces.Load()
		line := fmt.Sprintf("STAGES stream=%s pieces=%d ahead=%d dropped=%d", k.name(), pieces, st.ahead.Load(), st.dropped.Load())
		for i := range names {
			line += fmt.Sprintf(" %s_ms=%.1f", names[i], float64(st.ns[i].Load())/float64(max(pieces, 1))/float64(time.Millisecond))
		}
		t.Log(line)
	}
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
