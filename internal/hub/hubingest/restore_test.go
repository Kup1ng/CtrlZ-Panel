package hubingest

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// A hub that waits for the log of a restore holds no membership, so the pair rule would refuse every node while the Acks have
// already told the nodes to forget what they sent. Nothing is judged until the hub can judge: the batches stay in the WAL.
func TestNothingIsJudgedBeforeTheHubFollowsTheLog(t *testing.T) {
	ready := false
	w := newWorld(t, func(c *Config) { c.Ready = func() bool { return ready } })
	pair, nodes := w.view.pair, w.view.pairs
	w.view.pair, w.view.pairs = map[uuid.UUID][]uuid.UUID{}, map[uuid.UUID]bool{} // the view of an empty log
	at := w.clk.now().Add(-time.Hour)
	if a := w.sendLogs(node1, w.logBatch(1, w.row(epA, at, nil), w.row(epB, at, nil))); !a.Durable {
		t.Fatalf("ack %+v", a)
	}
	start := at.Unix() / 300 * 300
	w.sendCounters(node1, w.counterBatch(1, start, 300, countersOf(epA)))
	w.sendCounters(node1, &telemetryv1.CountersBatch{BatchId: 2, BucketStart: start, Window: 300, Lost: true})
	w.step(streamLogs)
	w.step(streamCounters)
	if len(w.sink.raws()) != 0 || len(w.sink.counts()) != 0 || w.db.gapBuckets() != 0 {
		t.Fatalf("judged by an empty view: %d rows, %d counts, %d gaps", len(w.sink.raws()), len(w.sink.counts()), w.db.gapBuckets())
	}

	ready = true
	w.view.pair, w.view.pairs = pair, nodes
	w.step(streamLogs)
	w.step(streamCounters)
	// Mutation: the writer does not ask Ready, so the positions moved past the batches and nothing is left to store.
	if len(w.sink.raws()) != 2 || len(w.sink.counts()) != 2 || w.db.gapBuckets() != 1 {
		t.Fatalf("after the hub follows the log: %d rows, %d counts, %d gaps", len(w.sink.raws()), len(w.sink.counts()), w.db.gapBuckets())
	}
}

func countersOf(ep uuid.UUID) *telemetryv1.CounterRows {
	return &telemetryv1.CounterRows{
		Counters: []*telemetryv1.Counter{
			{EndpointId: ep[:], Protocol: commonv1.Protocol_PROTOCOL_DOH, Action: commonv1.Action_ACTION_BLOCK, Count: 5},
			{EndpointId: ep[:], Protocol: commonv1.Protocol_PROTOCOL_DOT, Action: commonv1.Action_ACTION_BLOCK, Count: 2},
		},
	}
}

func (w *world) buckets() (out []int64) {
	w.db.mu.Lock()
	defer w.db.mu.Unlock()
	for _, g := range w.db.gaps {
		for _, b := range g.buckets {
			out = append(out, b.Unix())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// After a restore the membership of the backup may not be the one a node served under. What the pair rule refuses of the time
// before the log was written anew is shown to the tenants as lost and told to the admin; the rest of the pair rule marks nothing.
// Tenant A's Endpoint moved to node 2, tenant B's stayed on node 1.
func TestWhatARestoreMadeUnattributableIsShownAsLost(t *testing.T) {
	w := newWorld(t, nil)
	restart := w.clk.now().Add(-time.Hour) // 09:00
	w.view.restart = restart
	w.view.pair[epA] = []uuid.UUID{node2}

	before := restart.Add(-2 * time.Hour) // 07:00, the start of a bucket
	unknown := id(0xee)
	w.sendLogs(node1, w.logBatch(1,
		w.row(epA, before, nil), w.row(epA, before.Add(10*time.Second), nil), // one bucket
		w.row(epA, before.Add(7*time.Minute), nil),
		w.row(epB, before.Add(20*time.Minute), nil),     // still node 1's: stored
		w.row(unknown, before.Add(40*time.Minute), nil), // no Endpoint of the restored panel: no account misses it
		w.row(epA, restart.Add(10*time.Minute), nil),    // after the restart: refused as ever
	))
	w.step(streamLogs)
	want := []int64{before.Unix(), before.Add(5 * time.Minute).Unix()}
	if got := w.buckets(); !slices.Equal(got, want) {
		t.Fatalf("gaps of the log rows %v, want %v", got, want) // Mutations: no gap; a gap after the restart or for an unknown Endpoint.
	}
	if raws := w.sink.raws(); len(raws) != 1 || raws[0].tenant != tenB {
		t.Fatalf("stored rows %+v, want tenant B's one", raws)
	}
	for _, g := range w.db.gaps {
		if g.node != node1 {
			t.Fatalf("a gap of node %v", g.node)
		}
	}
	if !w.alerted(store.HubAlertIngestRefusedAfterRestore) {
		t.Fatal("no admin alert") // Mutation: the loss is marked and nobody is told.
	}

	// Counts of the same time: the whole window of the batch.
	w.db.gaps = nil
	start := before.Add(-time.Hour).Unix()
	w.sendCounters(node1, w.counterBatch(1, start, 1800, countersOf(epA)))
	w.sendCounters(node1, w.counterBatch(2, start+3600, 300, countersOf(epB)))
	w.step(streamCounters)
	if got := w.buckets(); len(got) != 6 || got[0] != start || got[5] != start+1500 {
		t.Fatalf("gaps of the counters %v", got) // Mutation: the counters are dropped in silence.
	}
	if c := w.sink.counts(); len(c) != 2 || c[0].tenant != tenB {
		t.Fatalf("stored counts %+v", c)
	}

	// A node that the restored membership has in no pair says it lost a window of before the restart.
	w.db.gaps = nil
	w.view.pairs[node2] = false
	w.sendCounters(node2, &telemetryv1.CountersBatch{BatchId: 3, BucketStart: start, Window: 300, Lost: true})
	w.step(streamCounters)
	if got := w.buckets(); len(got) != 1 || got[0] != start {
		t.Fatalf("gaps of the lost marker %v", got)
	}
}

func TestThePairRuleMarksNoGapWithoutARecentRestore(t *testing.T) {
	for name, age := range map[string]time.Duration{"no restore": 0, "a restore of two days ago": 48 * time.Hour} {
		w := newWorld(t, nil)
		if age != 0 {
			w.view.restart = w.clk.now().Add(-age)
		}
		w.view.pair[epA] = []uuid.UUID{node2}
		at := w.clk.now().Add(-72 * time.Hour)
		w.sendLogs(node1, w.logBatch(1, w.row(epA, at, nil)))
		w.sendCounters(node1, w.counterBatch(1, at.Unix()/300*300, 300, countersOf(epA)))
		w.step(streamLogs)
		w.step(streamCounters)
		// Mutation: the rule has no end, so a client that keeps the address of a former node marks periods as partial for ever.
		if len(w.sink.raws()) != 0 || w.db.gapBuckets() != 0 || w.alerted(store.HubAlertIngestRefusedAfterRestore) {
			t.Errorf("%s: %d rows, %d gap buckets", name, len(w.sink.raws()), w.db.gapBuckets())
		}
	}
}

// A counter window is stamped with its start, so the newest stored ts of a healthy stream is over 10 minutes old when the next file
// arrives. A look taken while that file is in the WAL says nothing; a WAL that has held data for 10 minutes does.
func TestOneLookAtABatchInHandIsNotADelay(t *testing.T) {
	w := newWorld(t, nil)
	ctx := context.Background()
	start := w.clk.now().Unix() / 300 * 300
	w.sendCounters(node1, w.counterBatch(1, start-900, 300, countersOf(epA)))
	w.step(streamCounters)
	w.sendCounters(node1, w.counterBatch(2, start-600, 300, countersOf(epA)))
	w.in.stateOnce(ctx)
	if st := w.db.states["counters"]; st.State != "ok" || st.BacklogBytes == 0 || w.alerted(store.HubAlertIngestDelayed) {
		// Mutation: the age of the newest ts alone says delayed.
		t.Fatalf("a batch in hand: %+v", st)
	}
	w.clk.add(10*time.Minute + time.Second)
	w.in.stateOnce(ctx)
	if st := w.db.states["counters"]; st.State != "delayed" || !w.alerted(store.HubAlertIngestDelayed) {
		t.Fatalf("a WAL that has held data for 10 minutes: %+v", st) // Mutation: the first look of a backlog is never kept.
	}
	// Stored, then another batch in hand: the count of ten minutes starts again.
	w.step(streamCounters)
	w.in.stateOnce(ctx)
	w.clk.add(time.Hour)
	w.sendCounters(node1, w.counterBatch(3, start-300, 300, countersOf(epA)))
	w.in.stateOnce(ctx)
	if st := w.db.states["counters"]; st.State != "ok" {
		t.Fatalf("a new backlog after an empty one: %+v", st) // Mutation: an empty WAL does not end the count.
	}
}
