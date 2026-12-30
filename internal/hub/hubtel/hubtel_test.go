package hubtel

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubnet"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// clock is a settable time: nothing in these tests sleeps.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// fakeDir lets each Endpoint be reported by the nodes it lists.
type fakeDir struct {
	pair  map[uuid.UUID][]uuid.UUID
	cap   map[uuid.UUID]uint32
	nodes []uuid.UUID
}

func (d *fakeDir) Allowed(ep, node uuid.UUID, _ time.Time) bool {
	for _, n := range d.pair[ep] {
		if n == node {
			return true
		}
	}
	return false
}
func (d *fakeDir) AllowedNow(ep, node uuid.UUID) bool    { return d.Allowed(ep, node, time.Time{}) }
func (d *fakeDir) ClientCap(ep uuid.UUID) (uint32, bool) { c, ok := d.cap[ep]; return c, ok }
func (d *fakeDir) PairNodes() []uuid.UUID                { return d.nodes }

// fakeStore stands in for both pools and records what reached it.
type fakeStore struct {
	mu       sync.Mutex
	tenants  map[uuid.UUID]uuid.UUID
	beats    []store.HubBeat
	beatNode []uuid.UUID
	quar     map[string]map[uuid.UUID]bool
	alerts   []store.HubAlertKind
	writes   [][]store.HubActivityItem
	writeTn  []uuid.UUID
	writeErr []error
	learned  []store.HubLearn
	learnTn  []uuid.UUID
	free     map[uint64]bool
	freeN    int
	lossy    [][]uuid.UUID
	lossyTn  []uuid.UUID
	coverage int
	// The cut Endpoints (cut_test.go): what was reported and closed, and the rows and the error the sweep is answered with.
	cutReports []cutCall
	cutClosed  []cutCall
	cutRows    []store.HubCutRow
	cutSweeps  []int // the closes done at each call that ends alerts
	cutErr     error
}

func newFake() *fakeStore {
	return &fakeStore{tenants: map[uuid.UUID]uuid.UUID{}, quar: map[string]map[uuid.UUID]bool{}, free: map[uint64]bool{}}
}

func (f *fakeStore) HubAlert(_ context.Context, _ string, k store.HubAlertKind, _ map[string]string) error {
	f.mu.Lock()
	f.alerts = append(f.alerts, k)
	f.mu.Unlock()
	return nil
}
func (f *fakeStore) HubWriteBeat(_ context.Context, n uuid.UUID, in store.HubBeat) error {
	f.mu.Lock()
	f.beats, f.beatNode = append(f.beats, in), append(f.beatNode, n)
	f.mu.Unlock()
	return nil
}
func (f *fakeStore) HubQuarantineAdd(_ context.Context, n uuid.UUID, seq uint64, item, reason string) (bool, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := item + "/" + reason + string(rune(seq))
	if f.quar[k] == nil {
		f.quar[k] = map[uuid.UUID]bool{}
	}
	ins := !f.quar[k][n]
	f.quar[k][n] = true
	return ins, len(f.quar[k]), nil
}
func (f *fakeStore) HubEndpointTenants(_ context.Context, ids []uuid.UUID) (map[uuid.UUID]uuid.UUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[uuid.UUID]uuid.UUID{}
	for _, id := range ids {
		if t, ok := f.tenants[id]; ok {
			out[id] = t
		}
	}
	return out, nil
}
func (f *fakeStore) HubActivityWrite(_ context.Context, tn uuid.UUID, items []store.HubActivityItem) (store.HubActivityResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.writeErr) > 0 {
		e := f.writeErr[0]
		f.writeErr = f.writeErr[1:]
		if e != nil {
			return store.HubActivityResult{}, e
		}
	}
	f.writes, f.writeTn = append(f.writes, items), append(f.writeTn, tn)
	return store.HubActivityResult{}, nil
}
func (f *fakeStore) HubFreeCounters(_ context.Context, _ uuid.UUID, batch uint64, _ int64, _ []store.HubFreeItem) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.freeN++
	if f.free[batch] {
		return false, nil
	}
	f.free[batch] = true
	return true, nil
}
func (f *fakeStore) HubLearnIP(_ context.Context, tn uuid.UUID, in store.HubLearn) (store.HubLearnOutcome, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.learned, f.learnTn = append(f.learned, in), append(f.learnTn, tn)
	return store.LearnWritten, nil
}

type world struct {
	t   *testing.T
	clk *clock
	fs  *fakeStore
	dir *fakeDir
	tel *Telemetry
	tr  *hubctl.Trackers
}

func newWorld(t *testing.T) *world {
	t.Helper()
	clk := &clock{t: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)}
	fs := newFake()
	dir := &fakeDir{pair: map[uuid.UUID][]uuid.UUID{}, cap: map[uuid.UUID]uint32{}}
	tr := hubctl.NewTrackers(clk.now)
	tel := New(Config{Trackers: tr, Store: fs, Outside: fs, Directory: dir, Now: clk.now})
	return &world{t, clk, fs, dir, tel, tr}
}

func id(b byte) uuid.UUID { return uuid.UUID{b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b} }

func hb(w *world, mut func(*hubv1.Heartbeat)) *hubv1.Heartbeat {
	h := &hubv1.Heartbeat{NodeTime: w.clk.now().Unix(), AppliedSeq: 7, NodeVersion: "1.0"}
	if mut != nil {
		mut(h)
	}
	return h
}

func TestHeartbeatFieldsAreWrittenAtMostEvery30Seconds(t *testing.T) {
	w := newWorld(t)
	n := id(1)
	w.tr.Take(n, hb(w, func(h *hubv1.Heartbeat) {
		h.Qps = 12
		h.Upstreams = []*hubv1.UpstreamHealth{{Id: []byte{1, 2}, Healthy: true}}
	}))
	w.tel.BeatPass(context.Background())
	w.clk.add(10 * time.Second)
	w.tr.Take(n, hb(w, func(h *hubv1.Heartbeat) { h.AppliedSeq = 9 }))
	w.tel.BeatPass(context.Background())
	if len(w.fs.beats) != 1 || w.fs.beats[0].AppliedSeq != 7 {
		t.Fatalf("a second write inside 30 s: %d writes", len(w.fs.beats))
	}
	w.clk.add(25 * time.Second)
	w.tel.BeatPass(context.Background())
	if len(w.fs.beats) != 2 || w.fs.beats[1].AppliedSeq != 9 {
		t.Fatalf("the write after 30 s carries the latest Heartbeat: %d writes", len(w.fs.beats))
	}
	if string(w.fs.beats[0].VersionInfo) == "" || !strings.Contains(string(w.fs.beats[0].VersionInfo), `"qps":12`) || !strings.Contains(string(w.fs.beats[0].VersionInfo), `"id":"0102"`) {
		t.Fatalf("version_info: %s", w.fs.beats[0].VersionInfo)
	}
}

// H-r1-1: a node that stopped speaking keeps its tracker for ten minutes, and the passes in that time must write nothing, so
// last_heartbeat_at keeps saying when the node last spoke.
func TestSilentNodeIsNotWrittenAsAliveAndCarriesItsArrivalTime(t *testing.T) {
	w := newWorld(t)
	n := id(1)
	heard := w.clk.now()
	w.tr.Take(n, hb(w, nil))
	w.tel.BeatPass(context.Background())
	if len(w.fs.beats) != 1 || !w.fs.beats[0].At.Equal(heard) {
		t.Fatalf("the write carries the Heartbeat's arrival time: %+v", w.fs.beats)
	}
	for i := 0; i < 8; i++ {
		w.clk.add(time.Minute)
		w.tel.BeatPass(context.Background())
	}
	if len(w.fs.beats) != 1 {
		t.Fatalf("a silent node was written again: %d writes", len(w.fs.beats))
	}
	w.tr.Take(n, hb(w, func(h *hubv1.Heartbeat) { h.AppliedSeq = 11 }))
	w.tel.BeatPass(context.Background())
	if len(w.fs.beats) != 2 || w.fs.beats[1].AppliedSeq != 11 {
		t.Fatalf("a new Heartbeat after the silence is written: %d writes", len(w.fs.beats))
	}
}

func TestSilentNodeLeavesTheTrackers(t *testing.T) {
	w := newWorld(t)
	w.tr.Take(id(1), hb(w, nil))
	w.clk.add(11 * time.Minute)
	w.tel.BeatPass(context.Background())
	if _, _, ok := w.tr.Latest(id(1)); ok {
		t.Fatal("a node silent for ten minutes is still tracked")
	}
}

// skewHarness offers Heartbeats of one node with a given clock error and returns what the alert writer was asked.
type skewHarness struct {
	w *world
	n uuid.UUID
}

func (h skewHarness) offer(skew time.Duration) {
	h.w.tel.Offer(h.n, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: hb(h.w, func(b *hubv1.Heartbeat) { b.NodeTime = h.w.clk.now().Add(skew).Unix() })}})
}

// queued empties the writer's queue and returns what was asked of it, in order.
func (h skewHarness) queued() (raises, resolves []alertReq) {
	for {
		select {
		case a := <-h.w.tel.alerts:
			// The first Heartbeat of a node also ends each P4b kind once (p4b_test.go counts those), and the sixth calm Heartbeat asks for the
			// end of node_spool_dropping (spoolDropping); these tests are about the clock.
			if a.resolve && (store.HubAlertIsNodeKind(a.kind) || a.kind == store.HubAlertNodeSpoolDropping) {
				continue
			}
			if a.resolve {
				resolves = append(resolves, a)
			} else {
				raises = append(raises, a)
			}
		default:
			return
		}
	}
}

func TestSkewAlertFiresOnceAndEndsAfterAMinuteWithinTheLimit(t *testing.T) {
	w := newWorld(t)
	h := skewHarness{w, id(1)}
	h.offer(2 * time.Second) // exactly the limit: no alert
	if r, e := h.queued(); len(r) != 0 || len(e) != 0 {
		t.Fatalf("first look: raises %v, resolves %v", r, e)
	}
	h.offer(3 * time.Second)
	h.offer(4 * time.Second)
	h.offer(-5 * time.Second)
	r, e := h.queued()
	if len(r) != 1 || len(e) != 0 {
		t.Fatalf("one alert for one stretch of skew, got %d raises and %d resolves", len(r), len(e))
	}
	if r[0].kind != store.HubAlertNodeClockSkew || r[0].params["node_id"] != h.n.String() || r[0].params["key"] != h.n.String() {
		t.Fatalf("alert: %+v", r[0])
	}
	// HA-r1-2: a clock that jitters across the limit changes nothing: no resolution at the first good Heartbeat, no second raise.
	for i := 0; i < 20; i++ {
		w.clk.add(time.Second)
		h.offer(0)
		w.clk.add(time.Second)
		h.offer(3 * time.Second)
	}
	if r, e := h.queued(); len(r) != 0 || len(e) != 0 {
		t.Fatalf("a flapping clock: raises %d, resolves %d, want none", len(r), len(e))
	}
	// Within the limit for a minute: the alert ends, once.
	h.offer(0)
	w.clk.add(SkewClearAfter - time.Second)
	h.offer(0)
	if r, e := h.queued(); len(r) != 0 || len(e) != 0 {
		t.Fatalf("a second before the minute: raises %v, resolves %v", r, e)
	}
	w.clk.add(time.Second)
	h.offer(0)
	h.offer(0)
	if r, e := h.queued(); len(r) != 0 || len(e) != 1 || e[0].key != h.n.String() || e[0].kind != store.HubAlertNodeClockSkew {
		t.Fatalf("a minute within the limit: raises %v, resolves %v", r, e)
	}
	// A new stretch of skew right after is held back until SkewReraise after the last raise, then raised.
	h.offer(-3 * time.Second)
	if r, e := h.queued(); len(r) != 0 || len(e) != 0 {
		t.Fatalf("a raise inside SkewReraise: %d raises", len(r))
	}
	w.clk.add(SkewReraise)
	h.offer(-3 * time.Second)
	if r, e := h.queued(); len(r) != 1 || len(e) != 0 {
		t.Fatalf("the alert fires again after SkewReraise: %d raises, %d resolves", len(r), len(e))
	}
}

// HA-r1-3: a raise the full queue refused is asked again at the next Heartbeat, and is not remembered as raised.
func TestARefusedSkewRaiseIsAskedAgain(t *testing.T) {
	w := newWorld(t)
	h := skewHarness{w, id(1)}
	for i := 0; i < cap(w.tel.alerts); i++ {
		w.tel.alerts <- alertReq{severity: "info", kind: store.HubAlertQuarantineTwoNodes}
	}
	h.offer(5 * time.Second)
	if r, _ := h.queued(); len(r) != cap(w.tel.alerts) {
		t.Fatalf("the clock alert got into a full queue: %d queued", len(r))
	}
	h.offer(5 * time.Second)
	if r, e := h.queued(); len(r) != 1 || len(e) != 0 || r[0].kind != store.HubAlertNodeClockSkew {
		t.Fatalf("the next Heartbeat asks again: raises %v, resolves %v", r, e)
	}
	h.offer(5 * time.Second)
	if r, _ := h.queued(); len(r) != 0 {
		t.Fatal("raised again after the queue took it")
	}
}

// resolverStore is a store whose resolutions fail.
type resolverStore struct{ *fakeStore }

func (resolverStore) HubAlertResolve(context.Context, store.HubAlertKind, string) (int, error) {
	return 0, errors.New("database down")
}

// HA-r1-13: one try for a resolution, and the caller is told it failed so it asks again at its next look.
func TestAFailedResolutionIsOneTryAndTellsTheCaller(t *testing.T) {
	w := newWorld(t)
	w.tel.cfg.Store = resolverStore{w.fs}
	failed := 0
	started := time.Now()
	w.tel.write(context.Background(), alertReq{kind: store.HubAlertNodeClockSkew, key: "k", resolve: true, failed: func() { failed++ }})
	if failed != 1 {
		t.Fatalf("failed called %d times, want once", failed)
	}
	if time.Since(started) > time.Second {
		t.Fatalf("a failing resolution held the writer for %v", time.Since(started))
	}
}

// HA-r2-5: failed resolutions write one warning a minute, with the number left out, and the line holds no key or error text.
// Fails if: write logs every failed resolution, so a database that refuses connections fills the journal.
func TestFailedResolutionsWarnOncePerMinute(t *testing.T) {
	w := newWorld(t)
	w.tel.cfg.Store = resolverStore{w.fs}
	var buf strings.Builder
	w.tel.cfg.Log = slog.New(slog.NewTextHandler(&buf, nil))
	for i := 0; i < 50; i++ {
		w.tel.write(context.Background(), alertReq{kind: store.HubAlertNodeClockSkew, key: "secret-key-text", resolve: true})
	}
	if n := strings.Count(buf.String(), "hub alert not resolved"); n != 1 {
		t.Fatalf("%d lines for 50 failures inside a minute, want 1", n)
	}
	w.clk.add(time.Minute)
	w.tel.write(context.Background(), alertReq{kind: store.HubAlertNodeClockSkew, key: "secret-key-text", resolve: true})
	out := buf.String()
	if n := strings.Count(out, "hub alert not resolved"); n != 2 || !strings.Contains(out, "left_out=49") {
		t.Fatalf("after the minute: %q, want a second line saying 49 were left out", out)
	}
	if strings.Contains(out, "secret-key-text") || strings.Contains(out, "database down") {
		t.Fatalf("the line carries a key or an error text: %q", out)
	}
}

func quarantine(seq uint64, item byte) *hubv1.NodeMessage {
	return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_QuarantineReport{QuarantineReport: &hubv1.QuarantineReport{Seq: seq, Item: []byte{item}, Reason: "bad_section"}}}
}

func drainQuar(w *world) {
	for {
		select {
		case r := <-w.tel.quarQ:
			w.tel.quarantineWrite(context.Background(), r)
		default:
			return
		}
	}
}

func TestQuarantineRowsAreCappedPerNodeAnHourAndTwoNodesAlert(t *testing.T) {
	w := newWorld(t)
	a, b := id(1), id(2)
	for i := 0; i < QuarantinePerHour+5; i++ {
		w.tel.Offer(a, quarantine(uint64(i+1), byte(i)))
	}
	if got := w.tel.Stats()["drop_quarantine_cap"]; got != 5 {
		t.Fatalf("drops past the cap: %d", got)
	}
	// Another node is not held by A's count, and the same failure from it makes the alert; one node's report makes none.
	drainQuar(w)
	if len(w.tel.alerts) != 0 {
		t.Fatal("one node's report raised the two-node alert")
	}
	w.tel.Offer(b, quarantine(1, 0))
	drainQuar(w)
	if len(w.tel.alerts) != 1 || (<-w.tel.alerts).kind != store.HubAlertQuarantineTwoNodes {
		t.Fatal("the same failure from two nodes raised no alert")
	}
	w.clk.add(time.Hour)
	w.tel.Offer(a, quarantine(1000, 1))
	if w.tel.Stats()["drop_quarantine_cap"] != 5 {
		t.Fatal("the hour did not reset the count")
	}
}

func activityBatch(ep uuid.UUID, label string, last int64, mut func(*telemetryv1.ActivityEntry)) *telemetryv1.ActivityBatch {
	e := &telemetryv1.ActivityEntry{EndpointId: ep[:], ClientLabel: label, FirstSeenBucket: last, LastSeenBucket: last, Protocol: commonv1.Protocol_PROTOCOL_TCP}
	if mut != nil {
		mut(e)
	}
	return &telemetryv1.ActivityBatch{BatchId: 1, Entries: []*telemetryv1.ActivityEntry{e}}
}

func bucket(w *world, ago time.Duration) int64 { return (w.clk.now().Add(-ago).Unix() / 300) * 300 }

func TestActivityPairRuleDropsBeforeAnyWrite(t *testing.T) {
	w := newWorld(t)
	ep, tn := id(10), id(20)
	w.dir.pair[ep], w.dir.cap[ep] = []uuid.UUID{id(1), id(2)}, 5
	w.fs.tenants[ep] = tn
	outsider := id(3)
	w.tel.acceptActivity(outsider, activityBatch(ep, "default", bucket(w, time.Minute), nil))
	w.tel.act.Flush(context.Background())
	if len(w.fs.writes) != 0 || w.tel.Stats()["drop_pair"] != 1 || w.tel.act.Keys() != 0 {
		t.Fatalf("an entry from a node outside the pair was kept: writes %d stats %v", len(w.fs.writes), w.tel.Stats())
	}
	// A hub with no log view accepts nothing that needs a pair.
	w.tel.cfg.Directory = nil
	w.tel.acceptActivity(id(1), activityBatch(ep, "default", bucket(w, time.Minute), nil))
	if w.tel.act.Keys() != 0 {
		t.Fatal("a hub without a log view took a report")
	}
}

func TestActivityIsWrittenOnFirstSightingThenAtMostHourlyWithTheMaximumOverNodes(t *testing.T) {
	w := newWorld(t)
	ep, tn := id(10), id(20)
	w.dir.pair[ep], w.dir.cap[ep] = []uuid.UUID{id(1), id(2)}, 5
	w.fs.tenants[ep] = tn
	ctx := context.Background()
	b1 := bucket(w, 10*time.Minute)
	w.tel.acceptActivity(id(1), activityBatch(ep, "laptop", b1, nil))
	w.tel.acceptActivity(id(2), activityBatch(ep, "laptop", b1+300, nil)) // the later bucket of the other node wins
	w.tel.act.Flush(ctx)
	if len(w.fs.writes) != 1 || len(w.fs.writes[0]) != 1 {
		t.Fatalf("first sighting not written: %d", len(w.fs.writes))
	}
	it := w.fs.writes[0][0]
	if it.Last.Unix() != b1+300 || it.Node != id(2) || it.ClientCap != 5 || w.fs.writeTn[0] != tn {
		t.Fatalf("item: %+v tenant %v", it, w.fs.writeTn[0])
	}
	// A newer bucket 31 s later is held until an hour has passed.
	w.clk.add(31 * time.Second)
	w.tel.acceptActivity(id(1), activityBatch(ep, "laptop", b1+600, nil))
	w.tel.act.Flush(ctx)
	if len(w.fs.writes) != 1 {
		t.Fatal("a key was written twice inside an hour")
	}
	w.clk.add(time.Hour)
	w.tel.act.Flush(ctx)
	if len(w.fs.writes) != 2 || w.fs.writes[1][0].Last.Unix() != b1+600 {
		t.Fatalf("the hourly write is missing or stale: %d", len(w.fs.writes))
	}
	// Nothing new: nothing more to write.
	w.clk.add(2 * time.Hour)
	w.tel.act.Flush(ctx)
	if len(w.fs.writes) != 2 {
		t.Fatal("a key with no new bucket was written")
	}
}

func TestActivityBatchesComeAtMostEvery30Seconds(t *testing.T) {
	w := newWorld(t)
	ep := id(10)
	w.dir.pair[ep], w.dir.cap[ep] = []uuid.UUID{id(1)}, 5
	w.tel.acceptActivity(id(1), activityBatch(ep, "a", bucket(w, time.Minute), nil))
	w.clk.add(10 * time.Second)
	w.tel.acceptActivity(id(1), activityBatch(ep, "b", bucket(w, time.Minute), nil))
	if w.tel.act.Keys() != 1 || w.tel.Stats()["drop_batch_rate"] != 1 {
		t.Fatalf("a second batch inside 30 s was taken: %v", w.tel.Stats())
	}
	w.clk.add(21 * time.Second)
	w.tel.acceptActivity(id(1), activityBatch(ep, "b", bucket(w, time.Minute), nil))
	if w.tel.act.Keys() != 2 {
		t.Fatal("a batch after 30 s was refused")
	}
}

func TestActivityKeysAreBoundedPerNodeAndInTotal(t *testing.T) {
	w := newWorld(t)
	w.tel.cfg.KeysPerNode = 1000
	a := w.tel.act
	now := w.clk.now()
	per := w.tel.cfg.KeysPerNode
	for i := 0; i < per+3; i++ {
		var k akey
		k.ep = uuid.UUID{byte(i), byte(i >> 8), byte(i >> 16), 1}
		k.label = "x"
		a.take(id(1), k, 300, 300, now, w.tel)
	}
	if a.Keys() != per || w.tel.Stats()["drop_key_cap"] != 3 {
		t.Fatalf("keys %d, drops %v", a.Keys(), w.tel.Stats()["drop_key_cap"])
	}
	// Another node still has room: the bound is per node.
	a.take(id(2), akey{ep: id(9), label: "y"}, 300, 300, now, w.tel)
	if a.Keys() != per+1 {
		t.Fatal("one node's keys used up another's room")
	}
}

func TestActivityGoneEndpointAndRetryAndMissingRecord(t *testing.T) {
	w := newWorld(t)
	ep, gone, nored := id(10), id(11), id(12)
	w.dir.pair[ep], w.dir.cap[ep] = []uuid.UUID{id(1)}, 5
	w.dir.pair[gone], w.dir.cap[gone] = []uuid.UUID{id(1)}, 5
	w.dir.pair[nored] = []uuid.UUID{id(1)} // no record, so no client cap
	w.fs.tenants[ep], w.fs.tenants[nored] = id(20), id(20)
	w.fs.writeErr = []error{store.ErrRetry, nil} // a lost lock race is tried again
	for _, e := range []uuid.UUID{ep, gone, nored} {
		w.tel.act.take(id(1), akey{ep: e, label: "default"}, 300, 600, w.clk.now(), w.tel)
	}
	w.tel.act.Flush(context.Background())
	if len(w.fs.writes) != 1 || len(w.fs.writes[0]) != 1 || w.fs.writes[0][0].Endpoint != ep {
		t.Fatalf("writes: %v", w.fs.writes)
	}
	st := w.tel.Stats()
	if st["drop_no_tenant"] != 1 || st["drop_no_record"] != 1 {
		t.Fatalf("stats %v", st)
	}
	if w.tel.act.Keys() != 2 { // the gone Endpoint's key was let go; the one with no record waits for its record
		t.Fatalf("keys %d", w.tel.act.Keys())
	}
}

func TestActivityFailedWriteStaysDue(t *testing.T) {
	w := newWorld(t)
	ep := id(10)
	w.dir.pair[ep], w.dir.cap[ep] = []uuid.UUID{id(1)}, 5
	w.fs.tenants[ep] = id(20)
	w.clk.add(31 * time.Second) // the hub takes one ActivityBatch of a node every 30 s
	w.fs.writeErr = []error{errors.New("down")}
	w.tel.act.take(id(1), akey{ep: ep, label: "default"}, 300, 600, w.clk.now(), w.tel)
	w.tel.act.Flush(context.Background())
	w.tel.act.Flush(context.Background())
	if len(w.fs.writes) != 1 {
		t.Fatalf("a failed write was not tried again: %d", len(w.fs.writes))
	}
}

func learned(ep uuid.UUID, p commonv1.Protocol, last byte) *hubv1.NodeMessage {
	return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_LearnedIp{LearnedIp: &hubv1.LearnedIP{
		EndpointId: ep[:], SourceIp: []byte{203, 0, 113, last}, Protocol: p,
	}}}
}

func TestLearnedIPRules(t *testing.T) {
	w := newWorld(t)
	ep, tn := id(10), id(20)
	w.dir.pair[ep] = []uuid.UUID{id(1)}
	w.fs.tenants[ep] = tn
	ctx := context.Background()
	w.tel.Offer(id(1), learned(ep, commonv1.Protocol_PROTOCOL_DOT, 1)) // not a DoH address
	w.tel.Offer(id(3), learned(ep, commonv1.Protocol_PROTOCOL_DOH, 2)) // outside the pair
	w.tel.Offer(id(1), learned(ep, commonv1.Protocol_PROTOCOL_DOH, 3))
	w.tel.Offer(id(1), learned(ep, commonv1.Protocol_PROTOCOL_DOH3, 4))
	w.tel.Drain(ctx)
	if len(w.fs.learned) != 2 || w.fs.learnTn[0] != tn || w.fs.learned[0].Node != id(1) {
		t.Fatalf("learned: %+v", w.fs.learned)
	}
	st := w.tel.Stats()
	if st["drop_learn_proto"] != 1 || st["drop_pair"] != 1 {
		t.Fatalf("stats %v", st)
	}
	// 10 a minute for one Endpoint; two nodes of the pair share the Endpoint's bound.
	w.dir.pair[ep] = []uuid.UUID{id(1), id(2)}
	for i := 0; i < 12; i++ {
		w.tel.Offer(id(2), learned(ep, commonv1.Protocol_PROTOCOL_DOH, byte(10+i)))
		if i%5 == 4 {
			w.tel.Drain(ctx)
		}
	}
	w.tel.Drain(ctx)
	if got := len(w.fs.learned); got != 10 {
		t.Fatalf("rate per Endpoint: %d rows written, want 10 in the minute", got)
	}
	if w.tel.Stats()["drop_learn_rate"] != 4 {
		t.Fatalf("drops %v", w.tel.Stats())
	}
}

func TestOutsideMessagesAreBoundedPerNode(t *testing.T) {
	w := newWorld(t)
	ep := id(10)
	w.dir.pair[ep] = []uuid.UUID{id(1), id(2)}
	w.fs.tenants[ep] = id(20)
	for i := 0; i < OutsideRate+10; i++ { // 20 a second, then dropped before any queue
		w.tel.Offer(id(1), learned(ep, commonv1.Protocol_PROTOCOL_DOH, byte(i)))
	}
	if w.tel.Stats()["drop_outside_rate"] != 10 {
		t.Fatalf("rate drops: %v", w.tel.Stats())
	}
	// The queue holds 256 per node: fill it with a node whose rate is not the limit by moving the clock between sends.
	w2 := newWorld(t)
	for i := 0; i < OutsideQueue+4; i++ {
		w2.clk.add(time.Second)
		w2.tel.Offer(id(1), learned(ep, commonv1.Protocol_PROTOCOL_DOH, byte(i)))
	}
	if w2.tel.Stats()["drop_outside_full"] != 4 {
		t.Fatalf("queue drops: %v", w2.tel.Stats())
	}
	// A second node has its own queue.
	w2.tel.Offer(id(2), learned(ep, commonv1.Protocol_PROTOCOL_DOH, 1))
	if w2.tel.Stats()["drop_outside_full"] != 4 {
		t.Fatal("one node's backlog filled another's queue")
	}
}

// ---- upload streams --------------------------------------------------------------------------------------------------

type upStream[In, Out any] struct {
	grpc.ServerStream
	ctx    context.Context
	in     chan *In
	out    chan *Out
	cancel context.CancelFunc
}

func newUp[In, Out any](node uuid.UUID) *upStream[In, Out] {
	ctx, cancel := context.WithCancel(hubnet.WithIdentity(context.Background(), hubnet.Identity{Node: true, NodeID: node}))
	return &upStream[In, Out]{ctx: ctx, in: make(chan *In, 4), out: make(chan *Out, 4), cancel: cancel}
}
func (s *upStream[In, Out]) Context() context.Context { return s.ctx }
func (s *upStream[In, Out]) Recv() (*In, error) {
	select {
	case m := <-s.in:
		return m, nil
	case <-s.ctx.Done():
		return nil, io.EOF
	}
}
func (s *upStream[In, Out]) Send(m *Out) error {
	select {
	case s.out <- m:
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

func TestOneUploadStreamPerMethodPerNode(t *testing.T) {
	w := newWorld(t)
	a := newUp[telemetryv1.ActivityBatch, telemetryv1.Ack](id(1))
	done := make(chan error, 1)
	go func() { done <- w.tel.ReportActivity(a) }()
	testwait.Until(t, 5*time.Second, "the first stream holds its slot", func() bool { return w.tel.OpenUploads() == 1 })
	second := newUp[telemetryv1.ActivityBatch, telemetryv1.Ack](id(1))
	if err := w.tel.ReportActivity(second); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("a second activity stream of one node: %v", err)
	}
	// Another method of the same node, and the same method of another node, are free.
	c := newUp[telemetryv1.CountersBatch, telemetryv1.Ack](id(1))
	cdone := make(chan error, 1)
	go func() { cdone <- w.tel.UploadCounters(c) }()
	other := newUp[telemetryv1.ActivityBatch, telemetryv1.Ack](id(2))
	odone := make(chan error, 1)
	go func() { odone <- w.tel.ReportActivity(other) }()
	testwait.Until(t, 5*time.Second, "three streams open", func() bool { return w.tel.OpenUploads() == 3 })
	a.cancel()
	c.cancel()
	other.cancel()
	for _, ch := range []chan error{done, cdone, odone} {
		testwait.Receive(t, ch, 5*time.Second, "the stream ends")
	}
	testwait.Until(t, 5*time.Second, "slots are given back", func() bool { return w.tel.OpenUploads() == 0 })
	if err := w.tel.UploadLogs(nil); status.Code(err) != codes.Unimplemented {
		t.Fatalf("UploadLogs: %v", err)
	}
}

func TestReportActivityAcksEveryBatchAndKeepsTheStreamOnABadOne(t *testing.T) {
	w := newWorld(t)
	ep := id(10)
	w.dir.pair[ep], w.dir.cap[ep] = []uuid.UUID{id(1)}, 5
	s := newUp[telemetryv1.ActivityBatch, telemetryv1.Ack](id(1))
	done := make(chan error, 1)
	go func() { done <- w.tel.ReportActivity(s) }()
	bad := activityBatch(ep, "NOT A LABEL", bucket(w, time.Minute), nil)
	bad.BatchId = 5
	s.in <- bad
	a := testwait.Receive(t, s.out, 5*time.Second, "the ack of a bad batch")
	if a.BatchId != 5 || !a.Durable || w.tel.Stats()["drop_batch_invalid"] != 1 {
		t.Fatalf("ack %+v stats %v", a, w.tel.Stats())
	}
	good := activityBatch(ep, "laptop", bucket(w, time.Minute), nil)
	good.BatchId = 6
	s.in <- good
	if a := testwait.Receive(t, s.out, 5*time.Second, "the ack"); a.BatchId != 6 || !a.Durable {
		t.Fatalf("ack %+v", a)
	}
	if w.tel.act.Keys() != 1 {
		t.Fatal("the good batch was not taken")
	}
	s.cancel()
	testwait.Receive(t, done, 5*time.Second, "the stream ends")
}

func TestUploadCountersFreePartOnly(t *testing.T) {
	w := newWorld(t)
	s := newUp[telemetryv1.CountersBatch, telemetryv1.Ack](id(1))
	done := make(chan error, 1)
	go func() { done <- w.tel.UploadCounters(s) }()
	bk := (w.clk.now().Unix() / 300) * 300
	free := func(n uint64) []*telemetryv1.FreeCounter {
		return []*telemetryv1.FreeCounter{{Protocol: commonv1.Protocol_PROTOCOL_UDP, Outcome: telemetryv1.FreeOutcome_FREE_OUTCOME_ANSWERED, Count: n}}
	}
	send := func(b *telemetryv1.CountersBatch) *telemetryv1.Ack {
		w.clk.add(2 * time.Second) // the node waits 2 s between batches
		s.in <- b
		return testwait.Receive(t, s.out, 5*time.Second, "the ack")
	}
	if a := send(&telemetryv1.CountersBatch{BatchId: 1, BucketStart: bk, Free: free(3)}); a.BatchId != 1 || !a.Durable {
		t.Fatalf("ack %+v", a)
	}
	// The same batch again after a lost Ack: acknowledged, counted once.
	if a := send(&telemetryv1.CountersBatch{BatchId: 1, BucketStart: bk, Free: free(3)}); a.BatchId != 1 || !a.Durable {
		t.Fatalf("ack %+v", a)
	}
	if w.fs.freeN != 2 || len(w.fs.free) != 1 || w.tel.Stats()["wrote_free"] != 1 {
		t.Fatalf("free writes %d, batches %d", w.fs.freeN, len(w.fs.free))
	}
	// A bad free part is dropped and counted, and nothing of it is written.
	bad := &telemetryv1.CountersBatch{BatchId: 2, BucketStart: bk, Free: free(3)}
	bad.Free[0].Rcode = 99
	if a := send(bad); a.BatchId != 2 || !a.Durable {
		t.Fatalf("ack %+v", a)
	}
	st := w.tel.Stats()
	if st["drop_counters_part"] != 1 || st["drop_counters_items"] != 0 || w.fs.freeN != 2 {
		t.Fatalf("stats %v free %d", st, w.fs.freeN)
	}
	// A lost window is the one new kind a P5 node sends: it is counted and refused FULL, not
	// acked as durable, so the node keeps its marker until the P5 hub reads it.
	lost := &telemetryv1.CountersBatch{BatchId: 3, BucketStart: bk, Window: 300, Lost: true}
	if a := send(lost); a.BatchId != 3 || a.Durable || a.Refused != telemetryv1.AckRefusal_ACK_REFUSAL_FULL {
		t.Fatalf("ack %+v", a)
	}
	if a := send(&telemetryv1.CountersBatch{BatchId: 4, BucketStart: bk, Window: 300, Sealed: []byte{1}, EphemeralPub: make([]byte, 32)}); a.BatchId != 4 || a.Durable || a.Refused != telemetryv1.AckRefusal_ACK_REFUSAL_FULL {
		t.Fatalf("sealed ack %+v", a)
	}
	if st := w.tel.Stats(); st["drop_counters_items"] != 2 || w.fs.freeN != 2 {
		t.Fatalf("stats %v free %d", st, w.fs.freeN)
	}
	s.cancel()
	testwait.Receive(t, done, 5*time.Second, "the stream ends")
}

// alertFailStore is a store whose alert inserts fail.
type alertFailStore struct{ *fakeStore }

func (alertFailStore) HubAlert(context.Context, string, store.HubAlertKind, map[string]string) error {
	return errors.New("database down")
}

// HA-r1-2: a failed insert calls the note of the raise, once, and a raise with no note is as before.
func TestAFailedInsertTellsTheCaller(t *testing.T) {
	w := newWorld(t)
	w.tel.cfg.Store = alertFailStore{w.fs}
	failed := 0
	w.tel.write(context.Background(), alertReq{severity: "warning", kind: store.HubAlertNodeClockSkew, failed: func() { failed++ }})
	w.tel.write(context.Background(), alertReq{severity: "warning", kind: store.HubAlertNodeClockSkew})
	if failed != 1 {
		t.Fatalf("failed called %d times, want once", failed)
	}
}

// HA-r1-2: a clock alert whose insert failed is raised again, no sooner than SkewReraise after it.
// Fails if: the skew state keeps "alerted" after the writer's note, so the node's clock alert is never raised while the skew lasts.
func TestAClockAlertWhoseInsertFailedIsRaisedAgain(t *testing.T) {
	w := newWorld(t)
	h := skewHarness{w, id(1)}
	h.offer(5 * time.Second)
	r, _ := h.queued()
	if len(r) != 1 || r[0].failed == nil {
		t.Fatalf("raises %v, want one with a note for a failed insert", r)
	}
	r[0].failed() // the writer could not insert it
	h.offer(5 * time.Second)
	if r, _ := h.queued(); len(r) != 0 {
		t.Fatalf("raised again inside SkewReraise: %d", len(r))
	}
	w.clk.add(SkewReraise)
	h.offer(5 * time.Second)
	if r, _ := h.queued(); len(r) != 1 {
		t.Fatalf("after SkewReraise: %d raises, want the second try", len(r))
	}
}

// The version re-check of SC 5.2b: while free DNS is on, a Heartbeat below the first release that serves free DNS on its own address
// raises node_outdated_free once for the node; the first Heartbeat of a D82 version ends it; with the switch off nothing is raised.
func TestOutdatedNodeWhileFreeDNSIsOnRaisesOnceAndEndsAtTheNewVersion(t *testing.T) {
	w := newWorld(t)
	on := false
	w.tel.cfg.FreeOn = func() bool { return on }
	n := id(1)
	offer := func(version string) {
		w.tel.Offer(n, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: hb(w, func(b *hubv1.Heartbeat) { b.NodeVersion = version })}})
	}
	drain := func() (raises, resolves []alertReq) {
		for {
			select {
			case a := <-w.tel.alerts:
				// The first Heartbeat of a node also ends each P4b kind once (p4b_test.go counts those), and the sixth calm Heartbeat asks for
				// the end of node_spool_dropping (spoolDropping); this test is about the version.
				if a.resolve && (store.HubAlertIsNodeKind(a.kind) || a.kind == store.HubAlertNodeSpoolDropping) {
					continue
				}
				if a.resolve {
					resolves = append(resolves, a)
				} else {
					raises = append(raises, a)
				}
			default:
				return
			}
		}
	}
	offer("1.10.0")
	if r, e := drain(); len(r) != 0 || len(e) != 0 {
		t.Fatalf("switch off: raises %v resolves %v, want none", r, e)
	}
	on = true
	offer("1.10.0")
	offer("")
	offer("dev")
	r, e := drain()
	if len(r) != 1 || len(e) != 0 || r[0].kind != store.HubAlertNodeOutdatedFree || r[0].params["key"] != n.String() || r[0].params["node_id"] != n.String() {
		t.Fatalf("one alert for the node: raises %v resolves %v", r, e)
	}
	offer(wire.MinFreeIPNodeVersion)
	offer(wire.MinFreeIPNodeVersion)
	r, e = drain()
	if len(r) != 0 || len(e) != 1 || e[0].kind != store.HubAlertNodeOutdatedFree || e[0].key != n.String() {
		t.Fatalf("the D82 Heartbeat ends it once: raises %v resolves %v", r, e)
	}
}

func (f *fakeStore) HubActivityLossy(_ context.Context, tn uuid.UUID, eps []uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lossy, f.lossyTn = append(f.lossy, eps), append(f.lossyTn, tn)
	return nil
}
func (f *fakeStore) HubCoverageCheck(context.Context, time.Time) error {
	f.mu.Lock()
	f.coverage++
	f.mu.Unlock()
	return nil
}

// fakeIngest records what the uploads hand it and answers as a hub with room would.
type fakeIngest struct {
	mu       sync.Mutex
	logs     []*telemetryv1.LogBatch
	counters []*telemetryv1.CountersBatch
	nodes    []uuid.UUID
}

func (f *fakeIngest) Logs(_ context.Context, n uuid.UUID, b *telemetryv1.LogBatch) *telemetryv1.Ack {
	f.mu.Lock()
	f.logs, f.nodes = append(f.logs, b), append(f.nodes, n)
	f.mu.Unlock()
	return &telemetryv1.Ack{BatchId: b.BatchId, Durable: true}
}
func (f *fakeIngest) Counters(_ context.Context, n uuid.UUID, b *telemetryv1.CountersBatch) *telemetryv1.Ack {
	f.mu.Lock()
	f.counters, f.nodes = append(f.counters, b), append(f.nodes, n)
	f.mu.Unlock()
	return &telemetryv1.Ack{BatchId: b.BatchId, Durable: true}
}

func ingestWorld(t *testing.T) (*world, *fakeIngest) {
	t.Helper()
	w := newWorld(t)
	ing := &fakeIngest{}
	w.tel = New(Config{Trackers: w.tr, Store: w.fs, Outside: w.fs, Directory: w.dir, Ingest: ing, Now: w.clk.now})
	return w, ing
}

func TestUploadLogsHandsEveryBatchToTheIngestAndAnswersWhatItAnswers(t *testing.T) {
	w, ing := ingestWorld(t)
	s := newUp[telemetryv1.LogBatch, telemetryv1.Ack](id(1))
	done := make(chan error, 1)
	go func() { done <- w.tel.UploadLogs(s) }()
	s.in <- &telemetryv1.LogBatch{BatchId: 7, Count: 1}
	if a := testwait.Receive(t, s.out, 5*time.Second, "the ack"); a.BatchId != 7 || !a.Durable {
		t.Fatalf("ack %+v", a)
	}
	if len(ing.logs) != 1 || ing.nodes[0] != id(1) {
		t.Fatalf("the ingest saw %d batches from %v: the node is the certificate's, never a field", len(ing.logs), ing.nodes)
	}
	s.cancel()
	testwait.Receive(t, done, 5*time.Second, "the stream ends")
}

func TestSealedAndLostCountersGoToTheIngestAndTheFreePartStaysWhereP4PutIt(t *testing.T) {
	w, ing := ingestWorld(t)
	s := newUp[telemetryv1.CountersBatch, telemetryv1.Ack](id(1))
	done := make(chan error, 1)
	go func() { done <- w.tel.UploadCounters(s) }()
	bk := (w.clk.now().Unix() / 300) * 300
	send := func(b *telemetryv1.CountersBatch) *telemetryv1.Ack {
		w.clk.add(2 * time.Second)
		s.in <- b
		return testwait.Receive(t, s.out, 5*time.Second, "the ack")
	}
	if a := send(&telemetryv1.CountersBatch{BatchId: 1, BucketStart: bk, Window: 300, Lost: true}); !a.Durable || a.Refused != 0 {
		t.Fatalf("a lost window: %+v", a)
	}
	if a := send(&telemetryv1.CountersBatch{BatchId: 2, BucketStart: bk, Window: 300, Sealed: []byte{1}, EphemeralPub: make([]byte, 32)}); !a.Durable {
		t.Fatalf("a sealed window: %+v", a)
	}
	if len(ing.counters) != 2 || w.fs.freeN != 0 {
		t.Fatalf("%d batches to the ingest, %d free writes", len(ing.counters), w.fs.freeN)
	}
	free := []*telemetryv1.FreeCounter{{Protocol: commonv1.Protocol_PROTOCOL_UDP, Outcome: telemetryv1.FreeOutcome_FREE_OUTCOME_ANSWERED, Count: 3}}
	if a := send(&telemetryv1.CountersBatch{BatchId: 3, BucketStart: bk, Free: free}); !a.Durable || len(ing.counters) != 2 || w.fs.freeN != 1 {
		t.Fatalf("the free part must be written as P4 built it and never reach the ingest: %+v, %d, %d", a, len(ing.counters), w.fs.freeN)
	}
	// An invalid batch is cleared as today, whatever the state of the WAL.
	bad := &telemetryv1.CountersBatch{BatchId: 4, BucketStart: bk, Window: 300, Lost: true, Sealed: []byte{1}}
	if a := send(bad); !a.Durable || len(ing.counters) != 2 {
		t.Fatalf("an invalid batch: %+v", a)
	}
	s.cancel()
	testwait.Receive(t, done, 5*time.Second, "the stream ends")
}

func TestDroppedEndpointsOfABatchMarkOnlyEndpointsOfTheSendersPair(t *testing.T) {
	w := newWorld(t)
	mine, theirs := id(10), id(11)
	w.dir.pair[mine], w.dir.cap[mine] = []uuid.UUID{id(1)}, 5
	w.dir.pair[theirs], w.dir.cap[theirs] = []uuid.UUID{id(2)}, 5
	w.fs.tenants[mine], w.fs.tenants[theirs] = id(0xa), id(0xb)
	b := activityBatch(mine, "laptop", bucket(w, time.Minute), nil)
	b.DroppedEndpoints = [][]byte{mine[:], theirs[:], []byte("short")}
	w.tel.acceptActivity(id(1), b)
	w.tel.act.Flush(context.Background())
	if len(w.fs.lossy) != 1 || w.fs.lossyTn[0] != id(0xa) || len(w.fs.lossy[0]) != 1 || w.fs.lossy[0][0] != mine {
		t.Fatalf("marked %v for %v: only the sender's own Endpoint, in its own tenant", w.fs.lossy, w.fs.lossyTn)
	}
	// At most once an hour for each Endpoint.
	w.clk.add(31 * time.Second)
	b2 := activityBatch(mine, "laptop", bucket(w, time.Minute), nil)
	b2.DroppedEndpoints = [][]byte{mine[:]}
	w.tel.acceptActivity(id(1), b2)
	w.tel.act.Flush(context.Background())
	if len(w.fs.lossy) != 1 {
		t.Fatal("an Endpoint was marked twice inside an hour")
	}
	w.clk.add(time.Hour)
	b3 := activityBatch(mine, "laptop", bucket(w, time.Minute), nil)
	b3.BatchId, b3.DroppedEndpoints = 3, [][]byte{mine[:]}
	w.tel.acceptActivity(id(1), b3)
	w.tel.act.Flush(context.Background())
	if len(w.fs.lossy) != 2 {
		t.Fatalf("not marked again an hour on: %d", len(w.fs.lossy))
	}
}

func TestABatchTheHubDropsMarksItsEndpointsAndTheKeyCapMarksTheEndpointItDrops(t *testing.T) {
	w := newWorld(t)
	ep := id(10)
	w.dir.pair[ep], w.dir.cap[ep] = []uuid.UUID{id(1)}, 5
	w.fs.tenants[ep] = id(0xa)
	w.tel.acceptActivity(id(1), activityBatch(ep, "a", bucket(w, time.Minute), nil))
	// The second batch comes inside the 30 s the hub accepts one: dropped, and its Endpoints may be short of rows.
	w.tel.acceptActivity(id(1), activityBatch(ep, "b", bucket(w, time.Minute), nil))
	w.tel.act.Flush(context.Background())
	if len(w.fs.lossy) != 1 {
		t.Fatalf("a rate-dropped batch marked %d times", len(w.fs.lossy))
	}
	w2 := newWorld(t)
	w2.tel = New(Config{Trackers: w2.tr, Store: w2.fs, Outside: w2.fs, Directory: w2.dir, Now: w2.clk.now, KeysPerNode: 1})
	w2.dir.pair[ep], w2.dir.cap[ep] = []uuid.UUID{id(1)}, 5
	w2.fs.tenants[ep] = id(0xa)
	b := activityBatch(ep, "a", bucket(w2, time.Minute), nil)
	b.Entries = append(b.Entries, &telemetryv1.ActivityEntry{EndpointId: ep[:], ClientLabel: "b", LastSeenBucket: b.Entries[0].LastSeenBucket, FirstSeenBucket: b.Entries[0].FirstSeenBucket, Protocol: commonv1.Protocol_PROTOCOL_DOH})
	w2.tel.acceptActivity(id(1), b)
	w2.tel.act.Flush(context.Background())
	if len(w2.fs.lossy) != 1 {
		t.Fatalf("a key dropped at the per-node cap marked %d times", len(w2.fs.lossy))
	}
}

func TestACoverageCheckNeedsEveryPairNodeOpenAFlushDoneAndNoDroppedMore(t *testing.T) {
	w := newWorld(t)
	n1, n2 := id(1), id(2)
	w.dir.nodes = []uuid.UUID{n1, n2}
	pass := func() int { w.tel.CoveragePass(context.Background()); return w.fs.coverage }
	if pass() != 0 {
		t.Fatal("no activity stream is open, and an hour was counted")
	}
	a1 := newUp[telemetryv1.ActivityBatch, telemetryv1.Ack](n1)
	a2 := newUp[telemetryv1.ActivityBatch, telemetryv1.Ack](n2)
	d1, d2 := make(chan error, 1), make(chan error, 1)
	go func() { d1 <- w.tel.ReportActivity(a1) }()
	testwait.Until(t, 5*time.Second, "a stream is open", func() bool { return w.tel.OpenUploads() == 1 })
	if pass() != 0 {
		t.Fatal("one of two nodes had its stream open, and an hour was counted")
	}
	go func() { d2 <- w.tel.ReportActivity(a2) }()
	testwait.Until(t, 5*time.Second, "both streams are open", func() bool { return w.tel.OpenUploads() == 2 })
	if pass() != 1 {
		t.Fatal("every node present and a clean flush: the hour must count")
	}
	b := activityBatch(id(10), "x", bucket(w, time.Minute), nil)
	b.DroppedMore = true
	w.dir.pair[id(10)], w.dir.cap[id(10)] = []uuid.UUID{n1}, 5
	w.tel.acceptActivity(n1, b)
	if pass() != 1 {
		t.Fatal("a batch with dropped_more must keep the hour from counting")
	}
	if pass() != 2 {
		t.Fatal("dropped_more is the last check's: the next clean check counts again")
	}
	// A flush that failed is not clean. The hub takes one ActivityBatch of a node every 30 s.
	w.clk.add(31 * time.Second)
	w.fs.writeErr = []error{errors.New("down")}
	w.dir.pair[id(11)], w.dir.cap[id(11)] = []uuid.UUID{n1}, 5
	w.fs.tenants[id(11)] = id(0xb)
	w.tel.acceptActivity(n1, activityBatch(id(11), "y", bucket(w, time.Minute), nil))
	w.tel.act.Flush(context.Background())
	if pass() != 2 {
		t.Fatal("an hour counted after a flush that failed")
	}
	a1.cancel()
	a2.cancel()
	testwait.Receive(t, d1, 5*time.Second, "stream one ends")
	testwait.Receive(t, d2, 5*time.Second, "stream two ends")
}

// spoolRaises empties the writer's queue and counts the node_spool_dropping raises in it. The first Heartbeat of a node also queues one
// ending for each P4b kind (p4b_test.go counts those), so the length of the queue is not the count of spool alerts.
func spoolRaises(w *world) int {
	n := 0
	for {
		select {
		case a := <-w.tel.alerts:
			if !a.resolve && a.kind == store.HubAlertNodeSpoolDropping {
				n++
			}
		default:
			return n
		}
	}
}

func TestASpoolThatDropsRowsRaisesItsAlertOnEachRiseAndTheHeartbeatKeepsTheNumbers(t *testing.T) {
	w := newWorld(t)
	h := hb(w, func(h *hubv1.Heartbeat) { h.SpoolBytes, h.SpoolDroppedRows = 4096, 0 })
	w.tel.Offer(id(1), &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: h}})
	if spoolRaises(w) != 0 {
		t.Fatal("an alert for a spool that has dropped nothing")
	}
	h2 := hb(w, func(h *hubv1.Heartbeat) { h.SpoolBytes, h.SpoolDroppedRows = 8192, 50 })
	w.tel.Offer(id(1), &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: h2}})
	if n := spoolRaises(w); n != 1 {
		t.Fatalf("%d alerts queued for 50 dropped rows", n)
	}
	w.tel.Offer(id(1), &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: h2}})
	if spoolRaises(w) != 0 {
		t.Fatal("the same number twice raised twice")
	}
	in, err := beatOf(h2)
	if err != nil || !strings.Contains(string(in.VersionInfo), `"spool_bytes":8192`) || !strings.Contains(string(in.VersionInfo), `"spool_dropped_rows":50`) {
		t.Fatalf("version_info %s (%v)", in.VersionInfo, err)
	}
}

// A hub that starts knows nothing of a node's earlier drops: the first Heartbeat only sets the baseline, so a drop that ended long ago is
// not announced again at every hub deploy (B2-r1-8).
func TestTheFirstHeartbeatAfterAHubStartRaisesNoSpoolAlertForAnOldCount(t *testing.T) {
	w := newWorld(t)
	old := hb(w, func(h *hubv1.Heartbeat) { h.SpoolBytes, h.SpoolDroppedRows = 4096, 5000 })
	w.tel.Offer(id(1), &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: old}})
	if n := spoolRaises(w); n != 0 {
		t.Fatalf("%d alerts for a count the node had before this hub started", n)
	}
	more := hb(w, func(h *hubv1.Heartbeat) { h.SpoolBytes, h.SpoolDroppedRows = 4096, 5001 })
	w.tel.Offer(id(1), &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: more}})
	if n := spoolRaises(w); n != 1 {
		t.Fatalf("%d alerts for a rise after the baseline", n)
	}
}

// spoolResolves empties the writer's queue and counts the endings of node_spool_dropping for one key.
func spoolResolves(w *world, key string) int {
	n := 0
	for {
		select {
		case a := <-w.tel.alerts:
			if a.resolve && a.kind == store.HubAlertNodeSpoolDropping && a.key == key {
				n++
			}
		default:
			return n
		}
	}
}

// node_spool_dropping ends after SpoolCalmBeats Heartbeats in a row whose count did not rise: a rise in between starts the count over,
// and another node's calm Heartbeats end nothing of this node's.
func TestASpoolAlertEndsAfterSixCalmHeartbeatsAndARiseStartsTheCountOver(t *testing.T) {
	w := newWorld(t)
	offer := func(node uuid.UUID, rows uint64) {
		w.tel.Offer(node, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: hb(w, func(h *hubv1.Heartbeat) { h.SpoolDroppedRows = rows })}})
	}
	key := id(1).String()
	offer(id(1), 0)
	offer(id(1), 50) // a rise: the alert is raised
	if n := spoolRaises(w); n != 1 {
		t.Fatalf("%d raises for a rise", n)
	}
	for i := 0; i < SpoolCalmBeats-1; i++ {
		offer(id(1), 50)
	}
	if n := spoolResolves(w, key); n != 0 {
		t.Fatalf("the alert was ended after %d calm Heartbeats", SpoolCalmBeats-1)
	}
	offer(id(1), 60) // dropping again: the count starts over
	spoolRaises(w)
	for i := 0; i < SpoolCalmBeats-1; i++ {
		offer(id(1), 60)
	}
	if n := spoolResolves(w, key); n != 0 {
		t.Fatalf("the alert was ended %d times before SpoolCalmBeats calm Heartbeats since the last rise", n)
	}
	// Another node's calm Heartbeats are its own key.
	for i := 0; i < SpoolCalmBeats+2; i++ {
		offer(id(2), 7)
	}
	if n := spoolResolves(w, key); n != 0 {
		t.Fatalf("a calm node ended the alert of another: %d", n)
	}
	offer(id(1), 60)
	if n := spoolResolves(w, key); n != 1 {
		t.Fatalf("the alert was ended %d times after SpoolCalmBeats calm Heartbeats, want 1", n)
	}
	offer(id(1), 60)
	if n := spoolResolves(w, key); n != 0 {
		t.Fatalf("a calm Heartbeat after the end asked again: %d", n)
	}
	// A restart of the agent (a lower count) is calm, not a rise.
	offer(id(1), 3)
	if n := spoolRaises(w); n != 0 {
		t.Fatalf("a lower count raised %d alerts", n)
	}
}
