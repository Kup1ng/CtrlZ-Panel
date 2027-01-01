package hubingest

import (
	"context"
	"errors"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/spool"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

func ago(w *world, d time.Duration) time.Time { return w.clk.now().Add(-d) }

func TestALogBatchIsStoredRowByRowUnderItsOwnTenant(t *testing.T) {
	w := newWorld(t, nil)
	b := w.logBatch(1,
		w.row(epA, ago(w, time.Minute), nil),
		w.row(epB, ago(w, time.Minute), func(r *telemetryv1.LogRow) { r.Protocol = commonv1.Protocol_PROTOCOL_UDP }),
	)
	if a := w.sendLogs(node1, b); !a.Durable || a.Refused != 0 || a.BatchId != 1 {
		t.Fatalf("ack %+v", a)
	}
	w.step(streamLogs)
	rows := w.sink.raws()
	if len(rows) != 2 {
		t.Fatalf("%d rows stored", len(rows))
	}
	byTenant := map[uuid.UUID]rawRow{}
	for _, r := range rows {
		byTenant[r.tenant] = r
	}
	a, bb := byTenant[tenA], byTenant[tenB]
	if a.endpoint != epA || bb.endpoint != epB {
		t.Fatal("a row went to the wrong tenant: the tenant of a row is the Endpoint's own, never a node's word")
	}
	if a.ttlDays != 7 || a.ttlMonths != 12 || bb.ttlDays != 30 || bb.ttlMonths != 3 {
		t.Fatalf("the TTL columns come from the tenant: %d/%d and %d/%d", a.ttlDays, a.ttlMonths, bb.ttlDays, bb.ttlMonths)
	}
	if a.qname != "example.com" || a.sourceCountry != "DE" || a.refKind != 3 || a.decisionRef != "filter:7" || a.protocol != 3 || a.node != node1 {
		t.Fatalf("row %+v", a)
	}
	if ip := a.sourceIP; ip[10] != 0xff || ip[15] != 9 {
		t.Fatalf("an IPv4 source is stored v4-mapped: %x", a.sourceIP)
	}
	if a.rowID == bb.rowID || a.rowID>>17 != bb.rowID>>17 || a.rowID&(1<<17-1) == bb.rowID&(1<<17-1) {
		t.Fatalf("row ids %x and %x: the top bits come from the batch and the low bits are the row's index", a.rowID, bb.rowID)
	}
	if a.ingestSeq == 0 || bb.ingestSeq == 0 {
		t.Fatal("ingest_seq is the seq of the block")
	}
	// Two retention classes are two partitions, so two blocks, each of one table and one partition.
	if len(w.sink.blocks) != 2 {
		t.Fatalf("%d blocks", len(w.sink.blocks))
	}
}

func TestEveryRuleOfJudgingRefusesItsOwnRows(t *testing.T) {
	w := newWorld(t, nil)
	epOut, epGone, epDel, epC := id(0xc1), id(0xc2), id(0xc3), id(0xc4)
	tenD := id(0x0d)
	w.view.pair[epOut] = []uuid.UUID{node2} // another node's Endpoint: node 1 may not report for it
	w.view.pair[epGone] = []uuid.UUID{node1}
	w.view.pair[epDel] = []uuid.UUID{node1}
	w.view.pair[epC] = []uuid.UUID{node1}
	for _, e := range []uuid.UUID{epOut, epGone, epDel, epC} {
		w.view.level[e] = commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL
	}
	w.view.level[epC] = commonv1.AnalyticsLevel_ANALYTICS_LEVEL_SOME // Some keeps no query row
	w.maps.m = NewMaps(w.clk.now(),
		map[uuid.UUID]uuid.UUID{epA: tenA, epOut: tenA, epDel: tenD, epC: tenA},
		map[uuid.UUID]TenantInfo{tenA: {Status: "active", RawRetentionDay: 7, AggMonths: 12, LogRowsPerDay: testLogCeiling}, tenD: {Status: "deleting", RawRetentionDay: 7, AggMonths: 12, LogRowsPerDay: testLogCeiling}},
		map[uuid.UUID]string{node1: "active"},
		[]Floor{{Tenant: tenA, Endpoint: epA, Scope: "raw", ClearedAt: ago(w, 30*time.Minute)}})
	if err := w.in.cfg.Maps.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	rows := []*telemetryv1.LogRow{
		w.row(epA, ago(w, time.Minute), nil),    // 0: kept
		w.row(epOut, ago(w, time.Minute), nil),  // pair rule
		w.row(epGone, ago(w, time.Minute), nil), // an Endpoint with no tenant in the maps
		w.row(epDel, ago(w, time.Minute), nil),  // a tenant that is deleting
		w.row(epC, ago(w, time.Minute), nil),    // the level is Some, not Full
		w.row(epA, ago(w, 45*time.Minute), nil), // before the Endpoint's floor of scope raw
		w.row(epA, ago(w, time.Minute), func(r *telemetryv1.LogRow) { r.Ts = ago(w, time.Minute).Add(-48 * time.Hour).Unix() }), // another UTC day than the first row
		w.row(epA, ago(w, 2*time.Minute), nil), // kept
	}
	if a := w.sendLogs(node1, w.logBatch(5, rows...)); !a.Durable {
		t.Fatalf("ack %+v", a)
	}
	// A batch whose first row is older than raw_retention_days (a batch is of one UTC day, so it is a batch of its own).
	if a := w.sendLogs(node1, w.logBatch(6, w.row(epA, ago(w, 8*24*time.Hour), nil))); !a.Durable {
		t.Fatalf("ack %+v", a)
	}
	w.step(streamLogs)
	if got := w.sink.raws(); len(got) != 2 {
		t.Fatalf("%d rows kept, want 2", len(got))
	}
	st := w.in.Stats()
	for _, k := range []string{"refused_" + rPair, "refused_" + rNoTenant, "refused_" + rStatus, "refused_" + rLevel, "refused_" + rFloor, "refused_" + rExpired, "refused_" + rDay} {
		if st[k] != 1 {
			t.Errorf("%s = %d, want 1 (stats %v)", k, st[k], st)
		}
	}
}

func TestALevelLoweredBetweenTheQueryAndTheUploadActsOnWhatIsInTheSpool(t *testing.T) {
	w := newWorld(t, nil)
	w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil)))
	w.view.setLevel(epA, commonv1.AnalyticsLevel_ANALYTICS_LEVEL_NONE)
	w.step(streamLogs)
	if len(w.sink.raws()) != 0 {
		t.Fatal("a row that waited in the spool was stored after its Endpoint went to None")
	}
	// A client override above the Endpoint's level keeps the client's rows (the hub reads the client by its hash).
	client := id(0xcc)
	w.view.client[[2]uuid.UUID{epA, client}] = commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL
	w.sendLogs(node1, w.logBatch(2, w.row(epA, ago(w, time.Minute), func(r *telemetryv1.LogRow) { r.ClientId = client[:] })))
	w.step(streamLogs)
	if len(w.sink.raws()) != 1 {
		t.Fatal("the client at Full under an Endpoint at None must be kept")
	}
}

func TestAResentBatchIsAnsweredLikeTheFirstAndStoredOnce(t *testing.T) {
	w := newWorld(t, nil)
	b := w.logBatch(9, w.row(epA, ago(w, time.Minute), nil))
	first := w.sendLogs(node1, b)
	again := w.sendLogs(node1, b)
	if !first.Durable || !again.Durable || again.BatchId != 9 {
		t.Fatalf("acks %+v %+v", first, again)
	}
	ns := w.in.logs.get(node1)
	if n := ns.log.CountFrom(ns.pos); n != 1 {
		t.Fatalf("the WAL holds %d records of one batch", n)
	}
	w.step(streamLogs)
	if len(w.sink.raws()) != 1 {
		t.Fatal("the batch was stored twice")
	}
}

func TestTheRingSurvivesARestartWhetherOrNotThePieceWasStored(t *testing.T) {
	w := newWorld(t, nil)
	b := w.logBatch(3, w.row(epA, ago(w, time.Minute), nil))
	w.sendLogs(node1, b)
	// Restart before the writer has read the record: the ring is rebuilt from the WAL.
	w.in.Close()
	w.start(nil)
	if a := w.sendLogs(node1, b); !a.Durable {
		t.Fatalf("ack %+v", a)
	}
	ns := w.in.logs.get(node1)
	if n := ns.log.CountFrom(ns.pos); n != 1 {
		t.Fatalf("a resend after a restart was appended again: %d records", n)
	}
	w.step(streamLogs)
	// And after the piece is stored and the checkpoint written, the checkpoint carries the ring.
	w.in.Close()
	w.start(nil)
	if a := w.sendLogs(node1, b); !a.Durable {
		t.Fatalf("ack %+v", a)
	}
	w.step(streamLogs)
	if len(w.sink.raws()) != 1 {
		t.Fatalf("%d rows stored over two restarts", len(w.sink.raws()))
	}
}

func TestInvalidRateAndFullAreAnsweredWithTheirOwnRefusal(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.LogsQuota = 2000 })
	bad := w.logBatch(1, w.row(epA, ago(w, time.Minute), nil))
	bad.Nonce = []byte("x")
	if a := w.sendLogs(node1, bad); a.Durable || a.Refused != telemetryv1.AckRefusal_ACK_REFUSAL_INVALID {
		t.Fatalf("a batch with a nonce: %+v", a)
	}
	// The quota of the node's WAL: a batch that does not fit is FULL, the node keeps its file.
	big := w.logBatch(2, w.row(epA, ago(w, time.Minute), func(r *telemetryv1.LogRow) { r.CnameChain = [][]byte{wireName("a", "b")} }))
	var refused *telemetryv1.Ack
	for i := uint64(10); i < 40 && refused == nil; i++ {
		big.BatchId = i
		b2 := w.logBatch(i, w.row(epA, ago(w, time.Minute), nil))
		if a := w.sendLogs(node1, b2); a.Refused != 0 {
			refused = a
		}
	}
	if refused == nil || refused.Refused != telemetryv1.AckRefusal_ACK_REFUSAL_FULL || refused.Durable || !w.alerted(store.HubAlertWALFull) {
		t.Fatalf("a full WAL: %+v", refused)
	}
	// The other node has its own quota.
	if a := w.sendLogs(node2, w.logBatch(77, w.row(epA, ago(w, time.Minute), nil))); !a.Durable {
		t.Fatalf("another node: %+v", a)
	}
}

func TestTheRateLimitsRefuseWithRateAndWriteNothing(t *testing.T) {
	w := newWorld(t, nil)
	rate := 0
	for i := uint64(1); i < 200; i++ {
		a := w.sendLogs(node1, w.logBatch(i, w.row(epA, ago(w, time.Minute), nil)))
		if a != nil && a.Refused == telemetryv1.AckRefusal_ACK_REFUSAL_RATE {
			rate++
		}
	}
	if rate == 0 {
		t.Fatal("200 batches in one instant met no limit of 20 a second and a burst of 4 s")
	}
	ns := w.in.logs.get(node1)
	if n := ns.log.CountFrom(ns.pos); n > LogBatchesPerSec*limitBurstSecs+1 {
		t.Fatalf("the WAL holds %d records, over the burst", n)
	}
}

func TestADayBudgetOverTheNodesNumbersIsFULLAndAlerts(t *testing.T) {
	w := newWorld(t, nil)
	// 64 GiB of sealed bytes a day: charge the budget directly, then send one batch.
	if !w.in.caps.intakeBudget(node1, w.clk.now(), 1, NodeDayLogBytes-10, false) {
		t.Fatal("the first charge fits")
	}
	a := w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil)))
	if a.Durable || a.Refused != telemetryv1.AckRefusal_ACK_REFUSAL_FULL || !w.alerted(store.HubAlertNodeLogBudget) {
		t.Fatalf("ack %+v", a)
	}
	// Below 20 percent free the budget is half: not the whole (the second charge would fit) and not a tenth (the first would not).
	w2 := newWorld(t, nil)
	if !w2.in.caps.intakeBudget(node1, w2.clk.now(), 1, NodeDayLogBytes/2-1, true) || w2.in.caps.intakeBudget(node1, w2.clk.now(), 1, 100, true) {
		t.Fatal("half of the budget while the disk is low")
	}
	// The next UTC day starts from nothing.
	w2.clk.add(24 * time.Hour)
	if !w2.in.caps.intakeBudget(node1, w2.clk.now(), 1, 100, true) {
		t.Fatal("the budget did not restart with the day")
	}
}

// Mutation: the writer inserting on a ClickHouse that is one migration behind.
func TestAGateHoldsBatchesUntilTheMigrationsReachTheVersionNeeded(t *testing.T) {
	w := newWorld(t, nil)
	w.in.gate.Store(false)
	w.sink.version = SchemaVersionNeeded - 1
	w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil)))
	w.step(streamLogs)
	if len(w.sink.raws()) != 0 || w.in.Gate() {
		t.Fatal("rows were written before the views of the needed migration existed")
	}
	ns := w.in.logs.get(node1)
	if n := ns.log.CountFrom(ns.pos); n != 1 {
		t.Fatalf("the WAL lost the batch it holds for the gate: %d", n)
	}
	w.clk.add(10 * time.Second)
	w.sink.version = SchemaVersionNeeded
	w.step(streamLogs)
	if len(w.sink.raws()) != 1 || !w.in.Gate() {
		t.Fatalf("not stored once the migrations are there: %d rows", len(w.sink.raws()))
	}
}

func TestARevokedNodesWALIsDroppedUnreadAndAbsentAfterTwoReads(t *testing.T) {
	w := newWorld(t, nil)
	w.sendLogs(node2, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil)))
	w.view.pair[epA] = []uuid.UUID{node1, node2}
	w.maps.m = NewMaps(w.clk.now(), map[uuid.UUID]uuid.UUID{epA: tenA}, map[uuid.UUID]TenantInfo{tenA: {Status: "active", RawRetentionDay: 7, AggMonths: 12, LogRowsPerDay: testLogCeiling}},
		map[uuid.UUID]string{node1: "active", node2: "revoked"}, nil)
	if err := w.in.cfg.Maps.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	w.step(streamLogs)
	if len(w.sink.raws()) != 0 || !w.alerted(store.HubAlertIngestWALDropped) || w.in.Stats()["wal_dropped_records"] != 1 {
		t.Fatalf("a revoked node's records were read or the drop was not counted: %v", w.in.Stats())
	}
	if _, err := os.Stat(join(w.dir, "logs", node2.String())); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the directory of a revoked node is still there")
	}
	// A node the maps lack twice in a row is dropped too, after its drain; once is a read that missed a row.
	w.sendLogs(node1, w.logBatch(2, w.row(epA, ago(w, time.Minute), nil)))
	w.maps.m = NewMaps(w.clk.now(), w.maps.m.Endpoints, w.maps.m.Tenants, map[uuid.UUID]string{node2: "active"}, nil)
	if err := w.in.cfg.Maps.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := w.in.cfg.Maps.Gone([]uuid.UUID{node1}); len(got) != 0 {
		t.Fatal("one read without the node ended its WAL")
	}
	if err := w.in.cfg.Maps.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := w.in.cfg.Maps.Gone([]uuid.UUID{node1}); len(got) != 1 {
		t.Fatal("two reads without the node must end its WAL")
	}
}

func TestEachNodeWithABacklogGetsItsShareOfEveryPiece(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.PieceRows = 6 })
	w.view.pair[epA] = []uuid.UUID{node1, node2}
	for i := uint64(1); i <= 4; i++ {
		w.sendLogs(node1, w.logBatch(i, w.row(epA, ago(w, time.Minute), nil), w.row(epA, ago(w, time.Minute), nil), w.row(epA, ago(w, time.Minute), nil)))
	}
	w.sendLogs(node2, w.logBatch(100, w.row(epA, ago(w, time.Minute), nil)))
	wr := &streamWriter{in: w.in, s: streamLogs}
	if did, err := wr.step(context.Background()); !did || err != nil {
		t.Fatalf("step %v %v", did, err)
	}
	var fromTwo int
	for _, r := range w.sink.raws() {
		if r.node == node2 {
			fromTwo++
		}
	}
	if fromTwo != 1 {
		t.Fatalf("node 2's one row was not in the first piece of a backlog of node 1's 12 (the piece held %d rows)", len(w.sink.raws()))
	}
}

func counterRows(ep uuid.UUID) *telemetryv1.CounterRows {
	return &telemetryv1.CounterRows{
		Counters: []*telemetryv1.Counter{
			{EndpointId: ep[:], Protocol: commonv1.Protocol_PROTOCOL_DOH, Action: commonv1.Action_ACTION_BLOCK, Count: 5},
			{EndpointId: ep[:], Protocol: commonv1.Protocol_PROTOCOL_UDP, Refusal: telemetryv1.RefusalReason_REFUSAL_REASON_NOT_AUTHORIZED, Count: 2},
		},
		Categories: []*telemetryv1.CategoryCounter{{EndpointId: ep[:], Action: commonv1.Action_ACTION_BLOCK, TrafficCat: 5, Count: 3}},
	}
}

func TestSealedCountersBecomeCountRowsAndCategoriesWithTheTenantsRetention(t *testing.T) {
	w := newWorld(t, nil)
	start := (w.clk.now().Unix() - 900) / 300 * 300
	rows := counterRows(epA)
	rows.Categories = append(rows.Categories, &telemetryv1.CategoryCounter{EndpointId: epB[:], Action: commonv1.Action_ACTION_BYPASS, TrafficCat: 999, Count: 1})
	if a := w.sendCounters(node1, w.counterBatch(1, start, 300, rows)); !a.Durable {
		t.Fatalf("ack %+v", a)
	}
	w.step(streamCounters)
	counts, cats := w.sink.counts(), w.sink.cats()
	if len(counts) != 2 || len(cats) != 2 {
		t.Fatalf("%d counts and %d categories", len(counts), len(cats))
	}
	var sawRefusal bool
	for _, c := range counts {
		if c.tenant != tenA || c.ts != start || c.ttlMonths != 12 {
			t.Fatalf("count %+v", c)
		}
		if c.refusal == 2 && c.action == 0 && c.queries == 2 {
			sawRefusal = true
		}
	}
	if !sawRefusal {
		t.Fatal("the refusal counter is a row with action none")
	}
	for _, c := range cats {
		switch c.tenant {
		case tenA:
			if c.trafficCat != 5 || c.ttlMonths != 12 {
				t.Fatalf("category %+v", c)
			}
		case tenB:
			if c.trafficCat != 0 || c.ttlMonths != 3 {
				t.Fatalf("a category SC 9.5 does not define is written as 0, with the tenant's own retention: %+v", c)
			}
		default:
			t.Fatal("a category of an unknown tenant")
		}
	}
}

func TestACountersLevelIsTheClientsOrTheHighestOfTheEndpointAndItsClients(t *testing.T) {
	w := newWorld(t, nil)
	w.view.setLevel(epA, commonv1.AnalyticsLevel_ANALYTICS_LEVEL_NONE)
	client := id(0xcc)
	w.view.client[[2]uuid.UUID{epA, client}] = commonv1.AnalyticsLevel_ANALYTICS_LEVEL_SOME
	other := id(0xdd)
	start := (w.clk.now().Unix() - 900) / 300 * 300
	rows := &telemetryv1.CounterRows{
		Counters: []*telemetryv1.Counter{
			{EndpointId: epA[:], Protocol: commonv1.Protocol_PROTOCOL_DOH, Action: commonv1.Action_ACTION_BLOCK, Count: 5, ClientId: client[:]}, // the client is at Some: kept
			{EndpointId: epA[:], Protocol: commonv1.Protocol_PROTOCOL_DOT, Action: commonv1.Action_ACTION_BLOCK, Count: 4},                      // no client, top level Some: kept
			{EndpointId: epA[:], Protocol: commonv1.Protocol_PROTOCOL_DOH, Action: commonv1.Action_ACTION_BLOCK, Count: 3, ClientId: other[:]},  // another client: the Endpoint's None
		},
	}
	w.sendCounters(node1, w.counterBatch(1, start, 300, rows))
	w.step(streamCounters)
	if got := w.sink.counts(); len(got) != 2 {
		t.Fatalf("%d count rows kept, want 2", len(got))
	}
}

func TestALostWindowWritesAGapForEachFiveMinutesAndAnUnopenableBatchIsTheSame(t *testing.T) {
	w := newWorld(t, nil)
	start := (w.clk.now().Unix() - 7200) / 1800 * 1800
	lost := &telemetryv1.CountersBatch{BatchId: 1, BucketStart: start, Window: 1800, Lost: true}
	if a := w.sendCounters(node1, lost); !a.Durable {
		t.Fatalf("ack %+v", a)
	}
	// A batch sealed to a key the hub does not hold.
	other := &world{t: t, priv: newKey(t)}
	badKey, err := other.sealer().SealCounters(2, start+1800, 300, counterRows(epA))
	if err != nil {
		t.Fatal(err)
	}
	w.sendCounters(node1, badKey)
	w.step(streamCounters)
	if got := w.db.gapBuckets(); got != 6+1 {
		t.Fatalf("%d gap buckets, want 6 for the lost half hour and 1 for the batch that did not open", got)
	}
	if len(w.sink.counts()) != 0 || !w.alerted(store.HubAlertLogBatchRefused) {
		t.Fatal("rows from a batch that did not open")
	}
	// A node in no pair cannot make a gap.
	w.view.pairs[node2] = false
	w.sendCounters(node2, &telemetryv1.CountersBatch{BatchId: 3, BucketStart: start, Window: 300, Lost: true})
	before := w.db.gapBuckets()
	w.step(streamCounters)
	if w.db.gapBuckets() != before {
		t.Fatal("a node in no pair wrote a gap")
	}
}

func TestThePreviousKeyOpensWhatAnOlderKeySealed(t *testing.T) {
	old := newKey(t)
	w := newWorld(t, nil)
	w.prev = old
	w.in.Close()
	w.start(nil)
	other := &world{t: t, priv: old}
	b, err := other.sealer().SealLogs(1, []*telemetryv1.LogRow{w.row(epA, ago(w, time.Minute), nil)})
	if err != nil {
		t.Fatal(err)
	}
	w.sendLogs(node1, b)
	w.step(streamLogs)
	if len(w.sink.raws()) != 1 {
		t.Fatal("a batch sealed to spool_key_prev was not opened")
	}
}

func TestAnInsertThatFailsIsRetriedWithTheSameTokenAfterARestart(t *testing.T) {
	w := newWorld(t, nil)
	w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil)))
	w.sink.failN, w.sink.failErr = 1<<30, errServer
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	wr := &streamWriter{in: w.in, s: streamLogs}
	if _, err := wr.step(ctx); err == nil {
		t.Fatal("the insert cannot succeed, so the step must not")
	}
	var named string
	w.in.cp.read(func(d *cpFile) {
		if p := d.stream("logs").Piece; p != nil {
			named = pieceFile(streamLogs, p.FirstSeq)
		}
	})
	if named == "" {
		t.Fatal("the checkpoint does not name the piece in flight")
	}
	// The hub dies and starts again; the server is back, and has the block from a try whose answer was lost.
	w.in.Close()
	w.sink.failN = 0
	w.start(nil)
	w.step(streamLogs)
	if len(w.sink.raws()) != 1 || len(w.sink.tokens) != 1 {
		t.Fatalf("%d rows, %d tokens after the restart", len(w.sink.raws()), len(w.sink.tokens))
	}
	if _, err := os.Stat(join(w.dir, "pieces", named)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the piece file stays after its insert")
	}
	// And once inserted, the batch is not judged again.
	w.step(streamLogs)
	if len(w.sink.raws()) != 1 {
		t.Fatal("stored twice")
	}
}

func TestABlockWithBadDataIsDroppedAfterTheLimitAndItsCounterWindowsBecomeGaps(t *testing.T) {
	w := newWorld(t, nil)
	start := (w.clk.now().Unix() - 900) / 300 * 300
	w.sendCounters(node1, w.counterBatch(1, start, 300, counterRows(epA)))
	w.sink.failN, w.sink.failErr = 1<<30, errBadData
	w.step(streamCounters)
	if len(w.sink.counts()) != 0 || !w.alerted(store.HubAlertIngestBlockDropped) {
		t.Fatalf("the block was not dropped: %v", w.in.Stats())
	}
	if w.db.gapBuckets() == 0 {
		t.Fatal("a dropped counter block must write its windows to analytics_gaps")
	}
	// A server error never costs a row: it is retried for as long as it lasts, however many times.
	w2 := newWorld(t, nil)
	w2.sendLogs(node1, w2.logBatch(1, w2.row(epA, ago(w2, time.Minute), nil)))
	w2.sink.failN, w2.sink.failErr = 12, errServer
	w2.step(streamLogs)
	if len(w2.sink.raws()) != 1 || w2.sink.calls != 13 || !w2.alerted(store.HubAlertIngestStopped) {
		t.Fatalf("calls %d, rows %d, stopped alert %v", w2.sink.calls, len(w2.sink.raws()), w2.alerted(store.HubAlertIngestStopped))
	}
}

func TestALostCheckpointReadsEveryWALFromItsOldestSegmentAndAlerts(t *testing.T) {
	w := newWorld(t, nil)
	w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil)))
	w.step(streamLogs)
	w.in.Close()
	if err := os.Remove(join(w.dir, "checkpoint.json")); err != nil {
		t.Fatal(err)
	}
	w.start(nil)
	if !w.alerted(store.HubAlertIngestCheckpointLost) {
		t.Fatal("no alert for a lost checkpoint beside WALs that hold data")
	}
	w.step(streamLogs)
	// The WAL's segment was not deleted (the position was in it), so the record is read again: stored twice is chosen over lost.
	if len(w.sink.raws()) != 1 {
		// The fake server deduplicates by token and the new piece has a new seq, so a second copy is expected here.
		if len(w.sink.raws()) != 2 {
			t.Fatalf("%d rows", len(w.sink.raws()))
		}
	}
}

func TestAFirstStartWithNoWALAlertsNothing(t *testing.T) {
	w := newWorld(t, nil)
	if w.alerted(store.HubAlertIngestCheckpointLost) {
		t.Fatal("a first start is not a lost checkpoint")
	}
}

func TestAStreamOfABackedUpHubWritesTheStateRows(t *testing.T) {
	w := newWorld(t, nil)
	w.sendLogs(node1, w.logBatch(1, w.row(epA, ago(w, time.Minute), nil)))
	w.step(streamLogs)
	w.in.stateOnce(context.Background())
	st := w.db.states["logs"]
	if st.State != "ok" || st.DiskFreePct != 90 || st.NewestTS.IsZero() || st.LastInsertAt.IsZero() || st.JudgedFrom.IsZero() {
		t.Fatalf("state %+v", st)
	}
	// Under 12 percent free the log stream pauses and says stopped.
	w.sink.pct = 11
	w.in.stateOnce(context.Background())
	w.sendLogs(node1, w.logBatch(2, w.row(epA, ago(w, time.Minute), nil)))
	w.step(streamLogs)
	w.in.stateOnce(context.Background())
	if w.db.states["logs"].State != "stopped" || len(w.sink.raws()) != 1 || !w.alerted(store.HubAlertClickHouseDisk) {
		t.Fatalf("the paused stream: %+v rows %d", w.db.states["logs"], len(w.sink.raws()))
	}
}

// A7, the hub's half (p5-analytics 11, D55): what carries no identity is stored nowhere, whoever sends it. A Node writes no such row
// (its own A7 test), so these are the words of a broken or a taken-over one. An all-zero id is a well-formed id that no Endpoint has; an
// empty one is not an id at all.
//
// Mutations caught: the pair rule skipped for a row or a count with no identity (the reason of its refusal changes, and with an
// Endpoint lookup that answered for the zero id it would be stored); a refused row ending the judging of the batch, so that the rows of
// other accounts behind it are lost.
func TestARowOrACountWithNoIdentityIsStoredNowhereAndTheRestOfItsBatchIs(t *testing.T) {
	w := newWorld(t, nil)
	none, zero := []byte{}, make([]byte, 16)
	as := func(id []byte) func(*telemetryv1.LogRow) { return func(r *telemetryv1.LogRow) { r.EndpointId = id } }
	at := ago(w, time.Minute)
	// The rows with no identity stand between the two tenants' rows, so that a judge that stops at one loses tenant B's.
	if a := w.sendLogs(node1, w.logBatch(1, w.row(epA, at, nil), w.row(epA, at, as(none)), w.row(epA, at, as(zero)), w.row(epB, at, nil))); !a.Durable {
		t.Fatalf("ack %+v", a)
	}
	start := (w.clk.now().Unix() - 900) / 300 * 300
	counter := func(id []byte) *telemetryv1.Counter {
		return &telemetryv1.Counter{EndpointId: id, Protocol: commonv1.Protocol_PROTOCOL_UDP, Action: commonv1.Action_ACTION_BLOCK, Count: 1}
	}
	category := func(id []byte) *telemetryv1.CategoryCounter {
		return &telemetryv1.CategoryCounter{EndpointId: id, Action: commonv1.Action_ACTION_BLOCK, TrafficCat: 5, Count: 1}
	}
	rows := &telemetryv1.CounterRows{
		Counters:   []*telemetryv1.Counter{counter(epA[:]), counter(zero), counter(epB[:])},
		Categories: []*telemetryv1.CategoryCounter{category(epA[:]), category(zero), category(epB[:])},
	}
	if a := w.sendCounters(node1, w.counterBatch(1, start, 300, rows)); !a.Durable {
		t.Fatalf("ack %+v", a)
	}
	w.step(streamLogs)
	w.step(streamCounters)

	got := map[string][]uuid.UUID{}
	for _, r := range w.sink.raws() {
		got["log rows of "+r.tenant.String()] = append(got["log rows of "+r.tenant.String()], r.endpoint)
	}
	for _, c := range w.sink.counts() {
		got["counts of "+c.tenant.String()] = append(got["counts of "+c.tenant.String()], c.endpoint)
	}
	for _, c := range w.sink.cats() {
		got["categories of "+c.tenant.String()] = append(got["categories of "+c.tenant.String()], c.endpoint)
	}
	want := map[string][]uuid.UUID{}
	for _, what := range []string{"log rows of ", "counts of ", "categories of "} {
		want[what+tenA.String()] = []uuid.UUID{epA}
		want[what+tenB.String()] = []uuid.UUID{epB}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stored %v, want one of each for each of the two Endpoints and nothing else: %v", got, want)
	}
	st := w.in.Stats()
	// The empty id is refused by the row's own validator, the zero id by the pair rule: one log row, two counts.
	if st["refused_"+rInvalid] != 1 || st["refused_"+rPair] != 3 {
		t.Fatalf("stats %v", st)
	}
	if b := w.buckets(); len(b) != 0 {
		t.Fatalf("a window was marked as lost for a count that names nobody: %v", b)
	}
}

// An empty endpoint_id in a sealed counters batch is a different case from the ones above: the batch is judged whole before one of its
// items is used (p5-analytics 3.2 step 3), so the good counts beside it are not stored either, and the window is marked as lost. No
// honest Node can make such a file (the sealer refuses it), so it is forged here.
//
// Mutations caught: the hub storing the items of a batch that holds a count with no identity; the loss of such a batch left unmarked.
func TestAForgedCounterBatchWithAnEmptyIdentityIsRefusedWholeAndItsWindowIsAGap(t *testing.T) {
	good := &telemetryv1.Counter{EndpointId: epA[:], Protocol: commonv1.Protocol_PROTOCOL_UDP, Action: commonv1.Action_ACTION_BLOCK, Count: 1}
	for name, rows := range map[string]*telemetryv1.CounterRows{
		"counter":  {Counters: []*telemetryv1.Counter{good, {Protocol: commonv1.Protocol_PROTOCOL_UDP, Action: commonv1.Action_ACTION_BLOCK, Count: 1}}},
		"category": {Counters: []*telemetryv1.Counter{good}, Categories: []*telemetryv1.CategoryCounter{{Action: commonv1.Action_ACTION_BLOCK, TrafficCat: 5, Count: 1}}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, nil)
			start := (w.clk.now().Unix() - 900) / 300 * 300
			plain, err := proto.Marshal(rows)
			if err != nil {
				t.Fatal(err)
			}
			enc, sealed := forgeSeal(t, w.priv, spool.InfoCounters, counterAADOf(1, start, 300), zstdOf(t, plain))
			b := &telemetryv1.CountersBatch{BatchId: 1, BucketStart: start, Window: 300, EphemeralPub: enc, Sealed: sealed}
			if a := w.sendCounters(node1, b); !a.Durable {
				t.Fatalf("ack %+v", a)
			}
			w.step(streamCounters)
			if c, g := w.sink.counts(), w.sink.cats(); len(c) != 0 || len(g) != 0 {
				t.Fatalf("stored %v and %v of a batch that does not open", c, g)
			}
			if st := w.in.Stats(); st["refused_"+rNoOpen] != 1 {
				t.Fatalf("stats %v", st)
			}
			if got := w.buckets(); !slices.Equal(got, []int64{start}) {
				t.Fatalf("the lost window is marked as %v, want %d", got, start)
			}
		})
	}
}
