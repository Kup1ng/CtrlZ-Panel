package hubingest

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// The counters of the generated stream (P5 11.6, The backlog run with counters; T-375). A real node counts every query it answers, by
// window, Endpoint, client, protocol and action for counts_5m and by window, Endpoint, action and traffic category for agg_category, and
// sends the counts sealed beside the log. The generator does the same over its own log rows, so counts_5m, agg_counts and agg_category
// are loaded with the shape of that traffic, and what each must hold is known to the row: the sum is the number of log rows, and the
// rows left after a merge are the distinct keys.

const (
	// loadWindowRows is the log rows of the run that one counter window stands for. About the rows of five seconds at the peak of 11.6,
	// far fewer than five minutes of it, so that a small run still has several windows.
	loadWindowRows = 100_000
	// loadMaxWindows keeps every window inside the three days counts_5m holds (500 windows of five minutes are under 42 hours).
	loadMaxWindows = 500
)

// windowRowsFor is the window of a run of rows: the asked one, or more where the run would need more than loadMaxWindows of them.
func windowRowsFor(rows, asked int) int { return max(asked, (rows+loadMaxWindows-1)/loadMaxWindows) }

type loadCountKey struct {
	ep, client uuid.UUID
	protocol   commonv1.Protocol
	action     commonv1.Action
}

type loadCatKey struct {
	ep     uuid.UUID
	action commonv1.Action
	cat    uint32
}

// loadNode is what one node has counted in the open window.
type loadNode struct {
	counts map[loadCountKey]uint64
	cats   map[loadCatKey]uint64
}

func newLoadNode() loadNode {
	return loadNode{counts: map[loadCountKey]uint64{}, cats: map[loadCatKey]uint64{}}
}

// loadTally counts the log rows of a run and hands out the counter batches of each window. The windows are numbered from the newest
// back, so that each has a bucket of its own and none lies in the future.
type loadTally struct {
	newest int64 // the bucket_start of the first window
	window int   // windows handed out
	open   []loadNode

	// What the three tables must hold at the end.
	perEndpoint                     map[uuid.UUID]uint64
	countKeys, catKeys, halfHourKey uint64
	// half and halfSeen are the keys of the 30-minute bucket of agg_counts that the newest window handed out lies in. The buckets only go
	// back, so a set is finished when the next window falls before it.
	half     int64
	halfSeen map[loadCountKey]struct{}
	items    uint64 // counter and category rows handed out, every node's
}

// newLoadTally starts a tally for nodes nodes, its newest window the last whole one before now.
func newLoadTally(nodes int, now time.Time) *loadTally {
	t := &loadTally{
		newest: now.Unix() - now.Unix()%wire.CounterWindowShort - wire.CounterWindowShort,
		open:   make([]loadNode, nodes), perEndpoint: map[uuid.UUID]uint64{}, halfSeen: map[loadCountKey]struct{}{},
	}
	for i := range t.open {
		t.open[i] = newLoadNode()
	}
	return t
}

// add counts the rows node number node answered.
func (t *loadTally) add(node int, rows []*telemetryv1.LogRow) {
	n := t.open[node]
	for _, r := range rows {
		ep := idOf(r.EndpointId)
		n.counts[loadCountKey{ep, idOf(r.ClientId), r.Protocol, r.Action}]++
		n.cats[loadCatKey{ep, r.Action, r.TrafficCat}]++
		t.perEndpoint[ep]++
	}
}

// flush ends the open window: its bucket and, for each node, the CounterRows of the node, split so that none holds more items than a
// batch may (wire.MaxCounterRowItems). A node that counted nothing has none. It returns a nil slice for a window with no rows.
func (t *loadTally) flush() (bucket int64, perNode [][]*telemetryv1.CounterRows) {
	bucket = t.newest - int64(t.window)*wire.CounterWindowShort
	counts, cats := map[loadCountKey]struct{}{}, map[loadCatKey]struct{}{}
	perNode = make([][]*telemetryv1.CounterRows, len(t.open))
	for i, n := range t.open {
		var cur *telemetryv1.CounterRows
		items := wire.MaxCounterRowItems
		next := func() *telemetryv1.CounterRows {
			if items == wire.MaxCounterRowItems {
				cur, items = &telemetryv1.CounterRows{}, 0
				perNode[i] = append(perNode[i], cur)
			}
			items++
			t.items++
			return cur
		}
		for k, c := range n.counts {
			counts[k] = struct{}{}
			into := next()
			into.Counters = append(into.Counters, &telemetryv1.Counter{
				EndpointId: bytes.Clone(k.ep[:]), ClientId: bytes.Clone(k.client[:]), Protocol: k.protocol, Action: k.action, Count: c,
			})
		}
		for k, c := range n.cats {
			cats[k] = struct{}{}
			into := next()
			into.Categories = append(into.Categories, &telemetryv1.CategoryCounter{
				EndpointId: bytes.Clone(k.ep[:]), Action: k.action, TrafficCat: k.cat, Count: c,
			})
		}
		t.open[i] = newLoadNode()
	}
	if len(counts) == 0 {
		return bucket, nil
	}
	t.countKeys += uint64(len(counts))
	t.catKeys += uint64(len(cats))
	if half := bucket - bucket%1800; half != t.half {
		t.halfHourKey += uint64(len(t.halfSeen))
		t.half, t.halfSeen = half, map[loadCountKey]struct{}{}
	}
	for k := range counts {
		t.halfSeen[k] = struct{}{}
	}
	t.window++
	return bucket, perNode
}

// halfHourKeys is the rows agg_counts must hold after a merge: the distinct keys of every 30-minute bucket.
func (t *loadTally) halfHourKeys() uint64 { return t.halfHourKey + uint64(len(t.halfSeen)) }

// loadTenant is the tenant of an Endpoint that loadEndpoints made.
func loadTenant(ep uuid.UUID) uuid.UUID {
	ep[0] = 0xa0
	return ep
}

// TestTheHubStoresTheGeneratorsCounterBatchesForEveryTenantToTheRow is container-free: the counter batches of the generator go through
// the real intake and the real judging into the fake sink, and what comes out is, for each Endpoint of each tenant, the log rows that
// were counted, in as many distinct keys as the tally says ClickHouse must keep. So a failure of the run against the real server is
// the server's or a view's, and not the generator's.
//
// Mutations: a node's window is not split at the item limit of a batch (the first flush cannot be sealed); two windows share a bucket
// (fewer keys stored than the tally counted); a count is charged to another Endpoint's tenant; a window is not reset after its flush
// (the sums double).
func TestTheHubStoresTheGeneratorsCounterBatchesForEveryTenantToTheRow(t *testing.T) {
	const rows, window, tenants = 120_000, 60_000, 500
	w := newWorld(t, nil)
	nodes := []uuid.UUID{id(0x40)}
	eps := loadEndpoints(w, tenants, nodes)
	gen := newLoadGen(5, 1000, eps, 50, 30)
	tally := newLoadTally(len(nodes), w.clk.now())
	batchID, split := uint64(0), false
	buckets := map[int64]bool{}
	for sent := 0; sent < rows; sent += window {
		tally.add(0, gen.rows(w.clk.now().Unix()-1, window))
		bucket, perNode := tally.flush()
		buckets[bucket] = true
		split = split || len(perNode[0]) > 1
		for _, cr := range perNode[0] {
			batchID++
			if a := w.sendCounters(nodes[0], w.counterBatch(batchID, bucket, wire.CounterWindowShort, cr)); !a.Durable {
				t.Fatalf("counter batch %d refused: %+v", batchID, a)
			}
		}
	}
	if !split || len(buckets) != rows/window {
		t.Fatalf("split=%v with %d buckets: the run does not reach the item limit or repeats a bucket", split, len(buckets))
	}
	w.step(streamCounters)

	type stored struct {
		ts int64
		k  loadCountKey
	}
	keys, half := map[stored]bool{}, map[stored]bool{}
	sums := map[uuid.UUID]uint64{}
	for _, r := range w.sink.counts() {
		if r.tenant != loadTenant(r.endpoint) {
			t.Fatalf("a count of Endpoint %v was stored under tenant %v", r.endpoint, r.tenant)
		}
		k := loadCountKey{r.endpoint, r.client, commonv1.Protocol(r.protocol), commonv1.Action(r.action)}
		keys[stored{r.ts, k}] = true
		half[stored{r.ts - r.ts%1800, k}] = true
		sums[r.endpoint] += r.queries
	}
	catSums := map[uuid.UUID]uint64{}
	type storedCat struct {
		ts int64
		k  loadCatKey
	}
	catKeys := map[storedCat]bool{}
	for _, r := range w.sink.cats() {
		if r.tenant != loadTenant(r.endpoint) {
			t.Fatalf("a category count of Endpoint %v was stored under tenant %v", r.endpoint, r.tenant)
		}
		catKeys[storedCat{r.bucket, loadCatKey{r.endpoint, commonv1.Action(r.action), uint32(r.trafficCat)}}] = true
		catSums[r.endpoint] += r.queries
	}
	for _, ep := range eps {
		if sums[ep] != tally.perEndpoint[ep] || catSums[ep] != tally.perEndpoint[ep] {
			t.Fatalf("Endpoint %v: %d counted and %d by category, the generator made %d rows", ep, sums[ep], catSums[ep], tally.perEndpoint[ep])
		}
	}
	if uint64(len(keys)) != tally.countKeys || uint64(len(catKeys)) != tally.catKeys || uint64(len(half)) != tally.halfHourKeys() {
		t.Errorf("stored %d, %d and %d distinct keys, the tally says %d, %d and %d", len(keys), len(catKeys), len(half), tally.countKeys, tally.catKeys, tally.halfHourKeys())
	}
	for k, v := range w.in.Stats() {
		if len(k) > 8 && k[:8] == "refused_" {
			t.Errorf("the hub refused something of the generator: %s = %d", k, v)
		}
	}
}

// TestTheCounterRowsOfTheServerRunAreAShareOfTheLog holds the figure 11.6 states for the shape of the server run (20 tenants, 50
// clients, 2 nodes, a window of 100,000 rows): the counter and category rows the nodes send for every 100 log rows. It also holds that
// a run of any size keeps its windows inside the life of counts_5m.
//
// Mutations: the window grows with nothing to bound it, or the generator stops spreading its clients or protocols.
func TestTheCounterRowsOfTheServerRunAreAShareOfTheLog(t *testing.T) {
	eps := make([]uuid.UUID, 20)
	for i := range eps {
		eps[i] = id(byte(i + 1))
	}
	gen := newLoadGen(42, 1000, eps, 50, 30)
	tally := newLoadTally(2, time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC))
	now := time.Date(2026, 12, 3, 9, 59, 59, 0, time.UTC).Unix()
	for batch := 0; batch < loadWindowRows/10_000; batch++ {
		tally.add(batch%2, gen.rows(now, 10_000))
	}
	tally.flush()
	share := float64(tally.items) * 100 / loadWindowRows
	t.Logf("%d counter and category rows for %d log rows (%.1f percent)", tally.items, loadWindowRows, share)
	if share < 12 || share > 17 {
		t.Errorf("%.1f counter rows for 100 log rows, 11.6 says about 15", share)
	}
	for _, rows := range []int{200_000, 5_000_000, 50_000_000, 1_000_000_000} {
		w := windowRowsFor(rows, loadWindowRows)
		if n := (rows + w - 1) / w; n > loadMaxWindows || w < loadWindowRows {
			t.Errorf("%d rows: %d windows of %d rows", rows, n, w)
		}
	}
}
