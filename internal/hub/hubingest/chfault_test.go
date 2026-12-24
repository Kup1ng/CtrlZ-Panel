package hubingest

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"

	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The faults of a real ClickHouse that P5 11.6 had not made (T-405): a full disk, a memory limit, a part cut short, a migration that
// failed, a server that is down when the hub starts, and names with every byte. Each test says what the node is told, what the admin is
// alerted of, and that every row is stored exactly once when the fault has ended. They run on GitHub only (D69).

// faultWorld is a hub over the lab with short waits, for tests that run its loops in the background as the hub does.
func faultWorld(t *testing.T, lab *chLab) *world {
	t.Helper()
	return newWorldAt(t, time.Now().UTC(), func(c *Config) {
		c.Sink = lab.sink()
		c.PieceIdle, c.StateEvery = 100*time.Millisecond, 100*time.Millisecond
		c.RetryMin, c.RetryMax = 50*time.Millisecond, 500*time.Millisecond
		c.DropAfterTries = DropAfter
	})
}

// ended watches for the end of an alert that is raised now. It counts from here because the hub also asks for a resolution at its
// first good look after a start, raised or not.
func (w *world) ended(kind store.HubAlertKind, key string) func() bool {
	before := w.resolved(kind, key)
	return func() bool { return w.resolved(kind, key) > before }
}

func (w *world) streamState(stream string) string {
	w.db.mu.Lock()
	defer w.db.mu.Unlock()
	return w.db.states[stream].State
}

// sendCounts sends one counter file of 7 queries, 3 of them sorted into a category, and requires the node to be told it is kept.
func (w *world) sendCounts(batchID uint64) {
	w.t.Helper()
	start := (w.clk.now().Unix() - 900) / 300 * 300
	if a := w.sendCounters(node1, w.counterBatch(batchID, start, 300, counterRows(epA))); !a.Durable {
		w.t.Fatalf("counters %d: %+v", batchID, a)
	}
}

func rawRows(l *chLab, conn clickhouse.Conn) uint64 {
	return l.count(conn, fmt.Sprintf("SELECT count() FROM ctrlz.dns_raw WHERE tenant_id = '%s'", tenA))
}

func awaitRaw(t *testing.T, l *chLab, conn clickhouse.Conn, want uint64) {
	t.Helper()
	testwait.UntilEvery(t, 3*time.Minute, 500*time.Millisecond, fmt.Sprintf("%d rows in dns_raw", want), func() bool {
		return rawRows(l, conn) == want
	})
}

// wantCounted checks the three tables that counter files feed: one file of 7 queries, so each holds it once.
func wantCounted(t *testing.T, when string, l *chLab, conn clickhouse.Conn) {
	t.Helper()
	for table, want := range map[string]uint64{"counts_5m": 7, "agg_counts": 7, "agg_category": 3} {
		q := fmt.Sprintf("SELECT sum(queries) FROM ctrlz.%s WHERE tenant_id = '%s'", table, tenA)
		testwait.UntilEvery(t, 3*time.Minute, 500*time.Millisecond, fmt.Sprintf("%s: %d in %s", when, want, table), func() bool {
			return l.count(conn, q) == want
		})
	}
}

func wantNothingDropped(t *testing.T, w *world) {
	t.Helper()
	if n := w.in.Stats()["block_dropped"]; n != 0 || w.alerted(store.HubAlertIngestBlockDropped) {
		t.Errorf("%d rows were dropped for a fault of the server, which is no error in the data", n)
	}
}

// leaveFree fills the data disk of the lab with a file of its own until about pct percent of it is free.
func (l *chLab) leaveFree(pct int) {
	l.t.Helper()
	conn := l.janitor()
	var free, total uint64
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := conn.QueryRow(ctx, "SELECT free_space, total_space FROM system.disks WHERE name = 'default'").Scan(&free, &total); err != nil {
		l.t.Fatalf("read the disk: %v", err)
	}
	keep := total * uint64(pct) / 100
	if total > 4<<30 || free <= keep {
		l.t.Fatalf("the data disk has %d of %d bytes free: it is not the small one of the lab", free, total)
	}
	l.shell("head -c " + strconv.FormatUint(free-keep, 10) + " /dev/zero > /var/lib/clickhouse/ballast-" + strconv.Itoa(pct))
}

// TestAFullClickHouseDiskStoresNothingAndLosesNothing (P5 11.5, a full disk): the data volume is a small file system that a file of
// the test fills. Under 20 percent free the admin gets clickhouse_disk; under 12 the log stream pauses; under 10 the server refuses
// every insert and the stream that still writes raises ingest_stopped. The node is answered "durable" all along, because the hub's WAL
// has what it sent. Reads go on. When the room is back every row is stored once, in the table and in the rollups, and both alerts end
// by themselves.
//
// Mutations: NOT_ENOUGH_SPACE taken for an error of the data (the blocks are dropped after three tries); a paused stream that does not
// resume; an alert that never ends.
func TestAFullClickHouseDiskStoresNothingAndLosesNothing(t *testing.T) {
	// The backup disk gets a file system of its own too, so that the host's disk is not the one the hub reads as the fullest.
	lab := startCHLab(t, withTmpfs("/var/lib/clickhouse", "1g"), withTmpfs("/backups", "64m"))
	w := faultWorld(t, lab)
	conn := lab.reader()
	runIngest(t, w)
	w.sendMixed(node1, 1, 50)
	awaitRaw(t, lab, conn, 50)
	if w.alerted(store.HubAlertClickHouseDisk) {
		t.Fatal("clickhouse_disk on an empty disk")
	}

	lab.leaveFree(15)
	testwait.UntilEvery(t, time.Minute, 100*time.Millisecond, "clickhouse_disk", func() bool { return w.alerted(store.HubAlertClickHouseDisk) })
	w.sendMixed(node1, 2, 50)
	awaitRaw(t, lab, conn, 100) // low is not full: it is still stored

	lab.leaveFree(5)
	testwait.UntilEvery(t, time.Minute, 100*time.Millisecond, "the log stream to pause", func() bool { return w.in.diskPct.Load() < DiskPausePct })
	w.sendMixed(node1, 3, 50)
	w.sendCounts(1)
	testwait.UntilEvery(t, 2*time.Minute, 200*time.Millisecond, "ingest_stopped and both streams shown as stopped", func() bool {
		return w.alerted(store.HubAlertIngestStopped) && w.streamState("logs") == "stopped" && w.streamState("counters") == "stopped"
	})
	if n := rawRows(lab, conn); n != 100 {
		t.Errorf("%d rows in dns_raw on a full disk, want the 100 stored before it was full", n)
	}
	if page, err := firstPage(labScope(t, lab, tenA), ""); err != nil || len(page.Rows) != 25 {
		t.Errorf("the api's reader on a full disk: %d rows, %v; a full disk stops the writer and not the log page", len(page.Rows), err)
	}

	diskEnded, stoppedEnded := w.ended(store.HubAlertClickHouseDisk, "hub"), w.ended(store.HubAlertIngestStopped, "counters")
	lab.shell("rm -f /var/lib/clickhouse/ballast-*")
	awaitRaw(t, lab, conn, 150)
	wantCounted(t, "after the room came back", lab, conn)
	testwait.UntilEvery(t, time.Minute, 200*time.Millisecond, "both alerts to end and both streams to be ok", func() bool {
		return diskEnded() && stoppedEnded() && w.streamState("logs") == "ok" && w.streamState("counters") == "ok"
	})
	wantTotals(t, "after the room came back", lab, conn, 150)
	wantNothingDropped(t, w)
}

// noNames is a Directory with no rows: the reader then shows ids without names, which these tests do not look at.
type noNames struct{}

func (noNames) Access(context.Context, uuid.UUID) (analytics.Access, error) {
	return analytics.Access{}, nil
}
func (noNames) ClientsByID(context.Context, uuid.UUID, []uuid.UUID) (map[uuid.UUID]analytics.ClientRef, error) {
	return nil, nil
}
func (noNames) Names(context.Context, uuid.UUID, analytics.NameQuery) (analytics.Names, error) {
	return analytics.Names{}, nil
}

// labScope is tenant's view through the reader of the api, over connections of its own, so that it has the settings in force now.
func labScope(t *testing.T, lab *chLab, tenant uuid.UUID) *analytics.Scope {
	t.Helper()
	conn, err := analytics.Connect(analytics.ConnConfig{Addr: lab.addr, User: "ctrlz_api", Password: secret.New(lab.pw["api"])})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	r, err := analytics.New(analytics.Config{Conn: conn, Dir: noNames{}, Adm: admission.NewAnalytics(admission.AnalyticsConfig{})})
	if err != nil {
		t.Fatal(err)
	}
	return r.Open(context.Background(), tenant, analytics.Access{RawDays: 30, AggMonths: 12, Now: time.Now()})
}

func firstPage(s *analytics.Scope, search string) (analytics.LogPage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	now := time.Now()
	return s.Logs(ctx, analytics.LogQuery{From: now.Add(-time.Hour), To: now.Add(time.Minute), Q: search, Limit: 25})
}

// The query memory limits of the test. The hub's is under what one block of a batch needs and over what a login needs. The api's is
// smaller still, because a page of the log may need no more than the columns it sorts by.
const (
	ingestMemory = 1_000_000
	apiMemory    = 50_000
)

// ingestLimit reads what a new login of the hub's user gets as its query memory limit; full is the server answering that even this
// did not fit, which is the limit being in force too.
func (l *chLab) ingestLimit() (limit string, full bool) {
	conn, err := clickhouse.Open(&clickhouse.Options{Addr: []string{l.addr}, Auth: clickhouse.Auth{Database: "default", Username: "ctrlz_ingest", Password: l.pw["ingest"]}})
	if err != nil {
		return "", false
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = conn.QueryRow(ctx, "SELECT toString(getSetting('max_memory_usage'))").Scan(&limit)
	var ex *clickhouse.Exception
	return limit, errors.As(err, &ex) && ex.Code == 241
}

// limitMemory puts the limits above on the queries of the hub and of the api, or takes them away. The server reloads the file by
// itself; logins made after that have the new limits.
func (l *chLab) limitMemory(on bool) {
	l.t.Helper()
	const file = "/etc/clickhouse-server/users.d/zz-chfault.xml"
	want := strconv.Itoa(ingestMemory)
	if !on {
		l.shell("rm -f " + file)
	} else {
		profile := func(user string, n int) string {
			return "<" + user + `><max_memory_usage replace="replace">` + strconv.Itoa(n) + "</max_memory_usage><max_untracked_memory>1</max_untracked_memory></" + user + ">"
		}
		l.shell("printf '%s' '<clickhouse><profiles>" + profile("ctrlz_ingest", ingestMemory) + profile("ctrlz_api", apiMemory) + "</profiles></clickhouse>' > " + file)
	}
	testwait.UntilEvery(l.t, time.Minute, 500*time.Millisecond, "the server to reload the users", func() bool {
		limit, full := l.ingestLimit()
		if !on {
			return limit != "" && limit != want
		}
		return full || limit == want
	})
}

// TestClickHouseAtAMemoryLimitStoresNothingAndLosesNothing (P5 11.5, the server at its memory limit): the queries of the hub and of
// the api get so little memory that the server answers MEMORY_LIMIT_EXCEEDED, the code it answers with at its own limit too. The
// nodes go on being answered "durable"; the admin gets ingest_stopped; a reader is told its query is too heavy and not that the data is
// gone. When the memory is back every row is stored once. What this does not try is the server's own ceiling held for an hour under
// load, which belongs to the run on a server.
//
// Mutations: MEMORY_LIMIT_EXCEEDED taken for an error of the data (the blocks are dropped); the reader answering it as an outage or
// with an empty page.
func TestClickHouseAtAMemoryLimitStoresNothingAndLosesNothing(t *testing.T) {
	lab := startCHLab(t)
	conn := lab.reader()
	const before, batch = 50_000, 10_000
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := lab.sink().Insert(ctx, bigRawBlock(tenA, epA, time.Now().UTC().Unix()-60, before, 1), token("logs", 1, []byte("memory-before"))); err != nil {
		t.Fatalf("the rows stored before the limit: %v", err)
	}
	if page, err := firstPage(labScope(t, lab, tenA), ""); err != nil || len(page.Rows) != 25 {
		t.Fatalf("the reader before the limit: %d rows, %v", len(page.Rows), err)
	}

	lab.limitMemory(true)
	w := faultWorld(t, lab)
	runIngest(t, w)
	for i := uint64(1); i <= 3; i++ {
		w.sendMixed(node1, i, batch)
	}
	w.sendCounts(1)
	testwait.UntilEvery(t, 2*time.Minute, 200*time.Millisecond, "ingest_stopped for the log stream", func() bool {
		return w.alerted(store.HubAlertIngestStopped) && w.streamState("logs") == "stopped"
	})
	if n := rawRows(lab, conn); n != before {
		t.Errorf("%d rows in dns_raw, want the %d from before: a block of %d rows fitted the limit, so the test did not make the fault", n, before, batch)
	}
	if _, err := firstPage(labScope(t, lab, tenA), ""); !errors.Is(err, analytics.ErrTooHeavy) {
		t.Errorf("a read at the memory limit answered %v, want the too-heavy answer", err)
	}

	stoppedEnded := w.ended(store.HubAlertIngestStopped, "logs")
	lab.limitMemory(false)
	awaitRaw(t, lab, conn, before+3*batch)
	wantCounted(t, "after the memory came back", lab, conn)
	testwait.UntilEvery(t, time.Minute, 200*time.Millisecond, "ingest_stopped to end", func() bool {
		return stoppedEnded() && w.streamState("logs") == "ok"
	})
	wantTotals(t, "after the memory came back", lab, conn, before+3*batch)
	wantNothingDropped(t, w)
	if page, err := firstPage(labScope(t, lab, tenA), ""); err != nil || len(page.Rows) != 25 {
		t.Errorf("the reader after the limit: %d rows, %v", len(page.Rows), err)
	}
}

// TestARestartWithABrokenLastPartStartsAndKeepsStoring (P5 11.5, a restart with a broken last part): the newest part of the raw log
// is cut short on disk, as a power cut leaves a file the server had not written back, and the server is killed. It has to start by
// itself, put that part aside, and take what waited. What the part held is gone from the log and not from the statistics, whose
// parts are whole: the accepted limit of 5.4, about which the admin is told nothing.
//
// Mutations: an ingest that does not resume after the restart (the batch sent while the server was down is missing); a server that
// does not start with such a part; a lost block sent again (the statistics would count it twice).
func TestARestartWithABrokenLastPartStartsAndKeepsStoring(t *testing.T) {
	lab := startCHLab(t)
	w := faultWorld(t, lab)
	conn := lab.reader()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// Merges off until the restart, so each batch stays a part of its own.
	if err := conn.Exec(ctx, "SYSTEM STOP MERGES ctrlz.dns_raw"); err != nil {
		t.Fatal(err)
	}
	runIngest(t, w)
	for i := uint64(1); i <= 3; i++ {
		w.sendMixed(node1, i, 50)
		awaitRaw(t, lab, conn, 50*i)
	}
	readToEnd := func() bool { return w.in.backlog(streamLogs) == 0 }
	testwait.UntilEvery(t, time.Minute, 100*time.Millisecond, "the WAL to be read to its end", readToEnd)
	var part string
	if err := lab.janitor().QueryRow(ctx, "SELECT path FROM system.parts WHERE database = 'ctrlz' AND table = 'dns_raw' AND active ORDER BY max_block_number DESC LIMIT 1").Scan(&part); err != nil {
		t.Fatalf("find the newest part: %v", err)
	}
	part = strings.TrimSuffix(part, "/")
	lab.shell("truncate -s 10 " + part + "/*.bin")
	lab.kill()
	w.sendMixed(node1, 4, 50) // acknowledged while the server is away

	lab.start()
	awaitRaw(t, lab, conn, 150)
	testwait.UntilEvery(t, time.Minute, 100*time.Millisecond, "the WAL to be read to its end", readToEnd)
	if aside := lab.shell("ls " + path.Dir(part) + "/detached 2>/dev/null; true"); aside == "" {
		t.Error("no part was put aside: the cut file did not make a broken part")
	}
	raw, reason, domain, geo := chTotals(lab, conn, tenA)
	if raw != 150 || reason != 200 || domain != 200 || geo != 200 {
		t.Errorf("dns_raw %d and the rollups %d, %d, %d; want the log without the broken part (150) and the statistics of all four batches (200)", raw, reason, domain, geo)
	}
	wantNothingDropped(t, w)
}

// TestAFailedClickHouseMigrationHoldsEveryBatchUntilItIsDone (a failing ClickHouse migration): the server is as a migration that
// failed after version 2 leaves it, with tables and no views. The hub is up and answers its nodes "durable", inserts nothing, and
// raises ingest_stopped for both streams. When the migrations are applied, which migrate-analytics retries by itself, the hub goes on
// by itself and every row is stored once, in every rollup.
//
// Mutation: a gate that opens below SchemaVersionNeeded (the rows are in no rollup).
func TestAFailedClickHouseMigrationHoldsEveryBatchUntilItIsDone(t *testing.T) {
	lab := startCHLab(t, withSchemaUpTo(2))
	conn := lab.reader()
	w := faultWorld(t, lab)
	w.in.gate.Store(false)
	runIngest(t, w)
	w.sendMixed(node1, 1, 50)
	w.sendCounts(1)
	// A server that answers "version 2" is not an error of ClickHouse: the streams are late, not stopped, and the admin hears of it
	// when the backlog is ten minutes old (the clock of the hub is the test's).
	testwait.UntilEvery(t, 2*time.Minute, 500*time.Millisecond, "ingest_delayed for both streams", func() bool {
		w.clk.add(time.Minute)
		return w.raised(store.HubAlertIngestDelayed) >= 2 && w.streamState("logs") == "delayed"
	})
	if n := rawRows(lab, conn); n != 0 || w.in.Gate() {
		t.Fatalf("%d rows stored and gate open=%v before the views exist", n, w.in.Gate())
	}

	delayEnded := w.ended(store.HubAlertIngestDelayed, "logs")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if err := lab.migrate(ctx); err != nil {
		t.Fatalf("the rest of the migrations: %v", err)
	}
	testwait.UntilEvery(t, 2*time.Minute, 500*time.Millisecond, "the gate to open", func() bool {
		w.clk.add(time.Minute)
		return w.in.Gate()
	})
	awaitRaw(t, lab, conn, 50)
	wantCounted(t, "after the migrations", lab, conn)
	testwait.UntilEvery(t, time.Minute, 200*time.Millisecond, "ingest_delayed to end", func() bool {
		return delayEnded() && w.streamState("logs") == "ok"
	})
	wantTotals(t, "after the migrations", lab, conn, 50)
	wantNothingDropped(t, w)
}

// TestAHubStartedWithClickHouseStoppedResumesByItself (the stack's start with ClickHouse stopped): the hub starts, finds no server,
// keeps what its nodes send, and raises ingest_stopped after ten failed tries. The server is started and nobody touches the hub: every
// row is stored once and the alert ends.
//
// Mutations: a gate that gives up; an ingest_stopped raised by the gate that stays open once the server answers.
func TestAHubStartedWithClickHouseStoppedResumesByItself(t *testing.T) {
	lab := startCHLab(t)
	conn := lab.reader()
	lab.stop()
	w := faultWorld(t, lab)
	w.in.gate.Store(false)
	runIngest(t, w)
	w.sendMixed(node1, 1, 50)
	w.sendCounts(1)
	testwait.UntilEvery(t, 2*time.Minute, 500*time.Millisecond, "ingest_stopped", func() bool {
		w.clk.add(time.Minute) // the gate waits longer after each failed ask, by the hub's clock
		return w.alerted(store.HubAlertIngestStopped) && w.streamState("logs") == "stopped"
	})

	logsEnded, countersEnded := w.ended(store.HubAlertIngestStopped, "logs"), w.ended(store.HubAlertIngestStopped, "counters")
	lab.start()
	testwait.UntilEvery(t, 2*time.Minute, 500*time.Millisecond, "the gate to open", func() bool {
		w.clk.add(time.Minute)
		return w.in.Gate()
	})
	awaitRaw(t, lab, conn, 50)
	wantCounted(t, "after the start", lab, conn)
	testwait.UntilEvery(t, time.Minute, 200*time.Millisecond, "ingest_stopped to end for both streams", func() bool {
		return logsEnded() && countersEnded()
	})
	wantTotals(t, "after the start", lab, conn, 50)
	wantNothingDropped(t, w)
}

// TestNamesWithEveryByteReachTheServerAndAreFoundAgain (names with every byte): one label of every byte value, the longest name
// there can be, and a chain of long names go through the intake, the judging and the insert. The real server holds the escaped
// text, the export of the reader gives it back, and an exact search for it finds its row, which depends on how the driver writes a
// backslash into a parameter. Tenant B has the longest name too, and tenant A's search does not see it.
//
// Mutations: a byte written to the store unescaped or escaped twice; a parameter whose backslash the server reads as an escape.
func TestNamesWithEveryByteReachTheServerAndAreFoundAgain(t *testing.T) {
	lab := startCHLab(t)
	w := newWorldAt(t, time.Now().UTC(), func(c *Config) { c.Sink = lab.sink() })
	wire := func(labels ...[]byte) []byte {
		var out []byte
		for _, l := range labels {
			out = append(append(out, byte(len(l))), l...)
		}
		return append(out, 0)
	}
	text := func(b []byte) string {
		n, err := names.FromCanonicalWire(b)
		if err != nil {
			t.Fatal(err)
		}
		return n.String()
	}
	long := func(c byte) []byte {
		l := func(n int) []byte { return []byte(strings.Repeat(string([]byte{c}), n)) }
		return wire(l(63), l(63), l(63), l(61))
	}

	want := map[string]uint64{}
	var rows []*telemetryv1.LogRow
	add := func(ep uuid.UUID, qname []byte, targets ...[]byte) {
		rows = append(rows, w.nodeRow(ep, qname, targets...))
		if ep == epA {
			want[text(qname)]++
		}
	}
	for b := 0; b < 256; b++ {
		add(epA, wire([]byte{'a', byte(b), 'z'}, []byte("example")))
	}
	add(epA, long(0xff))
	add(epB, long(0xff))
	// A chain of the longest names that fits the bound of one row (wire.MaxLogChainBytes).
	chain := [][]byte{long(0x00), long('\\'), long('"'), long(' ')}
	add(epA, chain[0], chain[1:]...)
	if a := w.sendLogs(node1, w.logBatch(1, rows...)); !a.Durable || a.Refused != 0 {
		t.Fatalf("ack %+v", a)
	}
	w.step(streamLogs)

	s := labScope(t, lab, tenA)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	got := map[string]uint64{}
	chains := map[string][]string{}
	now := time.Now()
	if _, err := s.Export(ctx, analytics.LogQuery{From: now.Add(-time.Hour), To: now.Add(time.Minute)}, func(r analytics.LogRow) error {
		got[r.Qname]++
		chains[r.Qname] = r.CNAMEChain
		return nil
	}); err != nil {
		t.Fatalf("export: %v", err)
	}
	for name, n := range want {
		if got[name] != n {
			t.Errorf("%.60q: %d rows in the export, want %d", name, got[name], n)
		}
	}
	if len(got) != len(want) {
		t.Errorf("the export holds %d distinct names, %d were stored", len(got), len(want))
	}
	wantChain := []string{text(chain[0]), text(chain[1]), text(chain[2]), text(chain[3])}
	if !slices.Equal(chains[wantChain[0]], wantChain) {
		t.Errorf("the chain came back as %d names", len(chains[wantChain[0]]))
	}

	// Exact searches for the bytes a statement or a parameter could read as something else.
	exact := []string{text(long(0xff))}
	for _, b := range []byte{0, '\t', '\n', ' ', '"', '\'', '%', '.', '\\', 0x7f, 0xff} {
		exact = append(exact, text(wire([]byte{'a', b, 'z'}, []byte("example"))))
	}
	for _, name := range exact {
		page, err := firstPage(s, `"`+name+`"`)
		if err != nil || uint64(len(page.Rows)) != want[name] {
			t.Errorf("the exact search for %.60q: %d rows, %v; want %d", name, len(page.Rows), err, want[name])
			continue
		}
		for _, r := range page.Rows {
			if r.Qname != name {
				t.Errorf("the search for %.60q returned %.60q", name, r.Qname)
			}
		}
	}
	// A part of a name, with its backslash: the byte 92 is the four characters \092.
	if page, err := firstPage(s, `a\092z`); err != nil || len(page.Rows) != 1 {
		t.Errorf("the substring search for an escaped byte: %d rows, %v", len(page.Rows), err)
	}
}
