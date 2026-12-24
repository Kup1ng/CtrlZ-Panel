package hubingest

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The hub's writer against a real ClickHouse (P5 11.5 items 2 and 3). The fake sink of the other tests proves the writer's own logic;
// what only the server can prove is that a block resent under its token adds nothing to the table or to any rollup, that a server that is
// stopped or killed costs no block, and that the hub needs no hand when it is back. These tests run on GitHub only (D69).

// chTap forwards to the real sink and keeps what reached it. lostAnswers makes the next N inserts report an error after the server has
// stored the block, which is what a hub sees when the connection ends between the commit and the answer.
type chTap struct {
	Sink
	mu          sync.Mutex
	blocks      []*block
	tokens      []string
	lostAnswers int
}

func (s *chTap) Insert(ctx context.Context, b *block, token string) error {
	err := s.Sink.Insert(ctx, b, token)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blocks = append(s.blocks, b)
	s.tokens = append(s.tokens, token)
	if s.lostAnswers > 0 {
		s.lostAnswers--
		return errServer
	}
	return nil
}

func (s *chTap) sent() ([]*block, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*block(nil), s.blocks...), append([]string(nil), s.tokens...)
}

// sendMixed sends one batch of n rows of tenant A's Endpoint with a spread of names, countries, protocols and actions, so that every
// rollup has more than one key.
func (w *world) sendMixed(node uuid.UUID, batchID uint64, n int) {
	w.t.Helper()
	rows := make([]*telemetryv1.LogRow, n)
	for i := range rows {
		rows[i] = w.row(epA, ago(w, time.Minute), func(r *telemetryv1.LogRow) {
			r.QnameWire = wireName(fmt.Sprintf("h%d", i%11), "example")
			r.SourceCountry = [3]string{"de", "us", "ir"}[i%3]
			if i%4 == 0 {
				r.Action = commonv1.Action_ACTION_BYPASS
				r.Protocol = commonv1.Protocol_PROTOCOL_UDP
			}
		})
	}
	if a := w.sendLogs(node, w.logBatch(batchID, rows...)); !a.Durable {
		w.t.Fatalf("batch %d: %+v", batchID, a)
	}
}

// chTotals reads, as the reference reader, the rows of tenant A in dns_raw and the sum of every rollup that the views feed from it. The
// two raw-fed rollups that count every row (agg_reason, agg_domain) and the source side of agg_geo must each equal dns_raw.
func chTotals(l *chLab, conn clickhouse.Conn, tenant uuid.UUID) (raw, reason, domain, geoSrc uint64) {
	q := func(s string) uint64 { return l.count(conn, fmt.Sprintf(s, tenant)) }
	return q("SELECT count() FROM ctrlz.dns_raw WHERE tenant_id = '%s'"),
		q("SELECT sum(queries) FROM ctrlz.agg_reason WHERE tenant_id = '%s'"),
		q("SELECT sum(queries) FROM ctrlz.agg_domain WHERE tenant_id = '%s'"),
		q("SELECT sumIf(queries, dir = 'src') FROM ctrlz.agg_geo WHERE tenant_id = '%s'")
}

func wantTotals(t *testing.T, when string, l *chLab, conn clickhouse.Conn, want uint64) {
	t.Helper()
	raw, reason, domain, geo := chTotals(l, conn, tenA)
	if raw != want || reason != want || domain != want || geo != want {
		t.Errorf("%s: dns_raw %d, agg_reason %d, agg_domain %d, agg_geo(src) %d; each must be %d", when, raw, reason, domain, geo, want)
	}
}

// TestARealClickHouseStoresAResentBlockOnceInTheTableAndInEveryRollup: a block whose answer was lost is sent again under its token by the
// writer, and the whole piece again by a replay (a hub that lost its checkpoint reads the same records over). Neither adds a row to
// dns_raw or to any rollup, and after a mixed load the rollups equal the raw aggregation (11.4 Rollups, 11.5 item 2).
func TestARealClickHouseStoresAResentBlockOnceInTheTableAndInEveryRollup(t *testing.T) {
	lab := startCHLab(t)
	tap := &chTap{Sink: lab.sink(), lostAnswers: 2}
	w := newWorldAt(t, time.Now().UTC(), func(c *Config) { c.Sink = tap })
	conn := lab.reader()

	total := 0
	for i := uint64(1); i <= 3; i++ {
		w.sendMixed(node1, i, 50)
		total += 50
	}
	start := (w.clk.now().Unix() - 900) / 300 * 300
	if a := w.sendCounters(node1, w.counterBatch(1, start, 300, counterRows(epA))); !a.Durable {
		t.Fatalf("counters: %+v", a)
	}
	w.step(streamLogs)
	w.step(streamCounters)
	wantTotals(t, "after the writer retried the two blocks whose answers were lost", lab, conn, uint64(total))
	if n := lab.count(conn, fmt.Sprintf("SELECT sum(queries) FROM ctrlz.counts_5m WHERE tenant_id = '%s'", tenA)); n != 7 {
		t.Errorf("counts_5m holds %d, the file held 7", n)
	}
	if n := lab.count(conn, fmt.Sprintf("SELECT sum(queries) FROM ctrlz.agg_counts WHERE tenant_id = '%s'", tenA)); n != 7 {
		t.Errorf("agg_counts holds %d, counts_5m holds 7: the view did not feed it once", n)
	}

	// The replay: every block that reached the server, again, with the token it had.
	blocks, tokens := tap.sent()
	if len(blocks) < 3 {
		t.Fatalf("only %d blocks reached the server", len(blocks))
	}
	for i := range blocks {
		if err := tap.Sink.Insert(context.Background(), blocks[i], tokens[i]); err != nil {
			t.Fatalf("replay of block %d: %v", i, err)
		}
	}
	wantTotals(t, "after every block was sent again under its token", lab, conn, uint64(total))
	if n := lab.count(conn, fmt.Sprintf("SELECT sum(queries) FROM ctrlz.agg_counts WHERE tenant_id = '%s'", tenA)); n != 7 {
		t.Errorf("agg_counts holds %d after the replay, want 7", n)
	}
	// A different token is a different block: it is stored. This keeps the test from passing because the server stores nothing.
	if err := tap.Sink.Insert(context.Background(), blocks[0], tokens[0]+"-new"); err != nil {
		t.Fatal(err)
	}
	raw, _, _, _ := chTotals(lab, conn, tenA)
	if raw <= uint64(total) {
		t.Errorf("a block under a new token was not stored (%d rows)", raw)
	}
}

// runIngest runs the hub's loops of the world in the background, as the hub does, and stops them with the test.
func runIngest(t *testing.T, w *world) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.in.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		testwait.Receive(t, done, 2*time.Minute, "the ingest loops to stop")
	})
}

// TestClickHouseStoppedForAWhileLosesNoBlockAndTheHubRecoversByItself (11.5 item 3): the server is stopped, the nodes keep sending and
// are acknowledged, the writer fails and retries while the WAL grows, and when the server is back every block is in, once, in the table
// and in the rollups, with nobody doing anything. The day of the item is a minute here; what the length of the outage adds is the WAL
// bytes, which the quota and the free-space tests bound.
func TestClickHouseStoppedForAWhileLosesNoBlockAndTheHubRecoversByItself(t *testing.T) {
	lab := startCHLab(t)
	w := newWorldAt(t, time.Now().UTC(), func(c *Config) {
		c.Sink = lab.sink()
		c.PieceIdle = 100 * time.Millisecond
		c.RetryMin, c.RetryMax = 50*time.Millisecond, 500*time.Millisecond
		c.DropAfterTries = DropAfter
	})
	conn := lab.reader()
	runIngest(t, w)

	w.sendMixed(node1, 1, 50)
	testwait.UntilEvery(t, 2*time.Minute, 500*time.Millisecond, "the first batch in ClickHouse", func() bool {
		return lab.count(conn, fmt.Sprintf("SELECT count() FROM ctrlz.dns_raw WHERE tenant_id = '%s'", tenA)) == 50
	})

	lab.stop()
	for i := uint64(2); i <= 5; i++ {
		w.sendMixed(node1, i, 50) // acknowledged from the WAL, ClickHouse or not
	}
	// The writer does not return an error while the server is away: it retries the block until it can store it, and raises the alert of
	// an ingest that has stopped after ten failed tries (5.4). That alert is how the test sees that the writer has noticed; the counter
	// of errors that end a pass (writer_error_logs) never rises in an outage.
	testwait.UntilEvery(t, 2*time.Minute, 200*time.Millisecond, "the writer to raise the alert that ingest has stopped", func() bool {
		return w.alerted(store.HubAlertIngestStopped)
	})
	ns := w.in.logs.get(node1)
	if n := ns.log.CountFrom(ns.pos); n == 0 {
		t.Fatal("the WAL holds no record while the server is away: the acknowledged batches are nowhere")
	}

	lab.start()
	testwait.UntilEvery(t, 3*time.Minute, time.Second, "every batch in ClickHouse after the restart", func() bool {
		return lab.count(conn, fmt.Sprintf("SELECT count() FROM ctrlz.dns_raw WHERE tenant_id = '%s'", tenA)) >= 250
	})
	// Settled: nothing is stored twice and nothing is missing, in the table or in a rollup.
	testwait.UntilEvery(t, time.Minute, time.Second, "the WAL to be read to its end", func() bool { return ns.log.CountFrom(ns.pos) == 0 })
	wantTotals(t, "after the restart", lab, conn, 250)
	if got := w.in.Stats()["block_dropped"]; got != 0 {
		t.Errorf("%d blocks were dropped for an outage, which is not a data error", got)
	}
}

// TestAServerKilledInTheMiddleOfAnInsertHasEveryRowOnceAfterTheRetry (11.5 items 2 and 3): twelve blocks of a piece's size are inserted one
// after the other and the server gets a kill -9 while one of them is in progress. After the restart every block is sent again under its
// token, those the hub had an answer for as a replay and the rest as a retry. Whichever side of its commit the kill fell on, the table
// holds exactly the twelve blocks and each rollup exactly their counts: the claim of the token (5.4 step 3) on a server that really lost
// its process.
func TestAServerKilledInTheMiddleOfAnInsertHasEveryRowOnceAfterTheRetry(t *testing.T) {
	lab := startCHLab(t)
	sink := lab.sink()
	conn := lab.reader()
	// A piece is at most 100,000 rows, which the ingest profile's memory limit is sized for.
	const blocks, per = 12, 100_000
	ts := time.Now().UTC().Unix() - 60
	var all [blocks]*block
	var toks [blocks]string
	for i := range all {
		all[i] = bigRawBlock(tenA, epA, ts, per, uint64(i+1))
		toks[i] = token("logs", uint64(i+1), []byte(fmt.Sprintf("kill-test-%d", i)))
	}
	first := make(chan struct{})
	ended := make(chan struct{})
	var acked int
	var insertErr error
	var mu sync.Mutex
	go func() {
		defer close(ended)
		for i := range all {
			if err := sink.Insert(context.Background(), all[i], toks[i]); err != nil {
				mu.Lock()
				insertErr = err
				if i == 0 {
					close(first) // the first insert failed before any kill: the check below reports it
				}
				mu.Unlock()
				return
			}
			mu.Lock()
			acked++
			mu.Unlock()
			if i == 0 {
				close(first)
			}
		}
	}()
	// The kill is timed from the test's own loop, not from system.processes: ctrlz.xml closes that table to every user, the migrator
	// included, so a poll of it would never see an insert and the kill would come after the series. After the first answer the second
	// insert is starting and the others follow it back to back, so a kill that takes a moment to reach the server lands inside one.
	testwait.Receive(t, first, 2*time.Minute, "the first block to be answered")
	lab.kill()
	testwait.Receive(t, ended, 2*time.Minute, "the insert series to end")
	mu.Lock()
	answered, cut := acked, insertErr
	mu.Unlock()
	// A kill that fell after the last answer tests nothing: the replay below would only be the one of the resent-block test. Fail instead
	// of passing without the claim being tried.
	if answered < 1 || answered >= blocks || cut == nil {
		t.Fatalf("the kill did not interrupt the series: %d of %d blocks were answered and the series ended with %v", answered, blocks, cut)
	}
	t.Logf("the kill came after %d of %d blocks were answered; the insert in progress ended with: %v", answered, blocks, cut)
	lab.start()
	for i := range all {
		testwait.UntilEvery(t, 3*time.Minute, time.Second, fmt.Sprintf("block %d under its token", i), func() bool {
			return sink.Insert(context.Background(), all[i], toks[i]) == nil
		})
	}
	const rows = blocks * per
	got := lab.count(conn, fmt.Sprintf("SELECT count() FROM ctrlz.dns_raw WHERE tenant_id = '%s'", tenA))
	if got != rows {
		t.Fatalf("dns_raw holds %d rows for %d blocks of %d, after a kill and a retry under one token each", got, blocks, per)
	}
	for _, v := range []struct{ name, q string }{
		{"agg_reason", "SELECT sum(queries) FROM ctrlz.agg_reason WHERE tenant_id = '%s'"},
		{"agg_domain", "SELECT sum(queries) FROM ctrlz.agg_domain WHERE tenant_id = '%s'"},
		{"agg_geo(src)", "SELECT sumIf(queries, dir = 'src') FROM ctrlz.agg_geo WHERE tenant_id = '%s'"},
	} {
		if n := lab.count(conn, fmt.Sprintf(v.q, tenA)); n != rows {
			t.Errorf("%s holds %d, want %d: the views did not see each block once", v.name, n, rows)
		}
	}
}

// hookTap forwards to the real sink and runs a function on each side of an insert. after may turn a stored block into a failed insert,
// which is a hub that did not hear the answer.
type hookTap struct {
	Sink
	calls  int
	before func(call int)
	after  func(call int) error
}

func (s *hookTap) Insert(ctx context.Context, b *block, token string) error {
	s.calls++
	call := s.calls
	if s.before != nil {
		s.before(call)
	}
	if err := s.Sink.Insert(ctx, b, token); err != nil {
		return err
	}
	if s.after != nil {
		return s.after(call)
	}
	return nil
}

// drainWorld is a hub with a backlog of twelve batches of 500 rows in its WAL, every third one of tenant B: six pieces of two batches.
// want is the rows of tenant A and of tenant B.
func drainWorld(t *testing.T, tune func(*Config)) (w *world, want [2]uint64) {
	t.Helper()
	w = newWorldAt(t, time.Now().UTC(), tune)
	const batches, per = 12, 500
	for i := uint64(1); i <= batches; i++ {
		ep, n := epA, 0
		if i%3 == 0 {
			ep, n = epB, 1
		}
		rows := make([]*telemetryv1.LogRow, per)
		for j := range rows {
			rows[j] = w.row(ep, ago(w, time.Minute), func(r *telemetryv1.LogRow) { r.QnameWire = wireName(fmt.Sprintf("h%d", j%11), "example") })
		}
		if a := w.sendLogs(node1, w.logBatch(i, rows...)); !a.Durable {
			t.Fatalf("batch %d: %+v", i, a)
		}
		want[n] += per
	}
	return w, want
}

func wantBoth(t *testing.T, l *chLab, conn clickhouse.Conn, want [2]uint64) {
	t.Helper()
	for i, tenant := range []uuid.UUID{tenA, tenB} {
		raw, reason, domain, geo := chTotals(l, conn, tenant)
		if raw != want[i] || reason != want[i] || domain != want[i] || geo != want[i] {
			t.Errorf("tenant %d: dns_raw %d, agg_reason %d, agg_domain %d, agg_geo(src) %d; each must be %d", i, raw, reason, domain, geo, want[i])
		}
	}
}

// TestAHubStoppedInTheMiddleOfADrainStoresEveryRowOnce (11.5 item 12): a backlog drained with pieces made ahead, and the hub stopped
// after the server stored the last block of a piece and before the answer, with the next piece made. The new hub sends the named piece
// again from its file, under tokens that were made of the bytes in memory the first time, and judges the other piece's records again: the
// server holds every row once, in the table and in the rollups, for both tenants.
//
// Mutations: the tokens in memory differ from those of the file; the piece made ahead is stored under the first hub's positions, or its
// records are stepped over.
func TestAHubStoppedInTheMiddleOfADrainStoresEveryRowOnce(t *testing.T) {
	lab := startCHLab(t)
	sink := lab.sink()
	conn := lab.reader()
	tap := &hookTap{Sink: sink}
	tune := func(c *Config) { c.Sink, c.PieceRows = tap, 1000 }
	w, want := drainWorld(t, tune)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The first piece is one block and the second two, one for each tenant's retention: the third insert ends the second piece.
	tap.after = func(call int) error {
		if call != 3 {
			return nil
		}
		w.waitAhead()
		cancel()
		return errServer
	}
	wr := newWriter(w, streamLogs)
	for {
		did, err := wr.step(ctx)
		if err != nil {
			break
		}
		if !did {
			t.Fatalf("the drain ended after %d inserts, before the hub was stopped", tap.calls)
		}
	}
	w.in.Close()
	tap.after = nil
	w.start(tune)
	w.in.sweepPieces(streamLogs)
	w.step(streamLogs)
	wantBoth(t, lab, conn, want)
}

// TestAServerKilledInTheMiddleOfADrainStoresEveryRowOnce (11.5 item 12): the server stores a block of a piece and gets a kill -9 before
// the hub has its answer, with the next piece made, and is away for longer than that piece stays good. The writer retries the block it
// holds in memory, which the server that started again drops by its token, and judges the records of the other piece again.
//
// Mutations: a retry from memory under another token; a piece made ahead that is older than a refresh of the maps is stored as it is; the
// records of the dropped one are stepped over.
func TestAServerKilledInTheMiddleOfADrainStoresEveryRowOnce(t *testing.T) {
	lab := startCHLab(t)
	conn := lab.reader()
	tap := &hookTap{Sink: lab.sink()}
	w, want := drainWorld(t, func(c *Config) { c.Sink, c.PieceRows = tap, 1000 })
	// The third insert is the second block of the second piece: the server has stored it, and the hub does not hear so.
	tap.after = func(call int) error {
		if call != 3 {
			return nil
		}
		w.waitAhead()
		lab.kill()
		return errServer
	}
	tap.before = func(call int) {
		if call == 4 { // its retry, after the server is back
			lab.start()
			w.clk.add(MapsEvery + time.Second)
		}
	}
	w.step(streamLogs)
	if tap.calls < 4 || w.in.Stats()["piece_rejudged"] != 1 {
		t.Errorf("%d inserts and piece_rejudged %d: the outage did not fall in an insert with a piece made ahead", tap.calls, w.in.Stats()["piece_rejudged"])
	}
	wantBoth(t, lab, conn, want)
}

// bigRawBlock is a block of n raw rows of one tenant, all of one partition, with 5,000 distinct names.
func bigRawBlock(tenant, endpoint uuid.UUID, ts int64, n int, seq uint64) *block {
	b := &block{tbl: tableRaw, part: partitionOf(tableRaw, ts, 7), seq: seq, raw: make([]rawRow, n)}
	for i := range b.raw {
		b.raw[i] = rawRow{
			tenant: tenant, endpoint: endpoint, node: id(1), ts: ts, rowID: uint64(i + 1), ingestSeq: seq,
			qname: fmt.Sprintf("n%d.example.com", i%5000), qtype: 1, action: 1, stage: 4, refKind: 3, decisionRef: "filter:7",
			protocol: 3, sourceCountry: "DE", answerCountry: "US", asn: 13335, ttlDays: 7, ttlMonths: 12, inDomains: 1,
		}
	}
	return b
}
