package hubingest

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/spool"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

func id(b byte) uuid.UUID { return uuid.UUID{b, b, b, b, b, b, b, b, b, b, b, b, b, b, b, b} }

// clock is a settable clock: judging reads it for ts rules, and the intake for the limiters.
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

// fakeView is the log view the judging reads: which node may report for which Endpoint, and the levels in force.
type fakeView struct {
	mu     sync.Mutex
	pair   map[uuid.UUID][]uuid.UUID // Endpoint to nodes
	level  map[uuid.UUID]commonv1.AnalyticsLevel
	client map[[2]uuid.UUID]commonv1.AnalyticsLevel // (Endpoint, client hash as an id) to override
	pairs  map[uuid.UUID]bool
	// restart is when the view's log was written anew after a restore; zero for never.
	restart time.Time
}

func (v *fakeView) Restarted(now time.Time) (time.Time, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.restart, !v.restart.IsZero() && now.Sub(v.restart) <= 24*time.Hour
}

func (v *fakeView) Allowed(ep, node uuid.UUID, _ time.Time) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, n := range v.pair[ep] {
		if n == node {
			return true
		}
	}
	return false
}
func (v *fakeView) NodeInPair(node uuid.UUID, _ time.Time) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.pairs[node]
}
func (v *fakeView) Level(ep uuid.UUID, hash []byte) (commonv1.AnalyticsLevel, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	l, ok := v.level[ep]
	if len(hash) == 16 {
		var h uuid.UUID
		copy(h[:], hash)
		if o, has := v.client[[2]uuid.UUID{ep, h}]; has {
			return o, true
		}
	}
	return l, ok
}
func (v *fakeView) TopLevel(ep uuid.UUID) (commonv1.AnalyticsLevel, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	l, ok := v.level[ep]
	for k, o := range v.client {
		if k[0] == ep {
			l = max(l, o)
		}
	}
	return l, ok
}
func (v *fakeView) setLevel(ep uuid.UUID, l commonv1.AnalyticsLevel) {
	v.mu.Lock()
	v.level[ep] = l
	v.mu.Unlock()
}

// fakeSink records every insert by token, and can be told to fail.
type fakeSink struct {
	mu      sync.Mutex
	version int64
	vErr    error
	dErr    error // what DiskFreePct fails with
	pct     int
	blocks  []*block
	tokens  []string
	// seen is a ClickHouse that deduplicates by token.
	seen    map[string]bool
	failN   int   // fail this many inserts, then work
	failErr error // what they fail with
	calls   int
	vCalls  int // asks of SchemaVersion
}

func newSink() *fakeSink {
	return &fakeSink{version: SchemaVersionNeeded, pct: 90, seen: map[string]bool{}}
}

var errServer = errors.New("server away")
var errBadData = errors.New("bad data")

func (s *fakeSink) Insert(_ context.Context, b *block, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.failN > 0 {
		s.failN--
		return s.failErr
	}
	if s.seen[token] {
		return nil // a retried insert whose block ClickHouse already has
	}
	s.seen[token] = true
	s.blocks = append(s.blocks, b)
	s.tokens = append(s.tokens, token)
	return nil
}
func (s *fakeSink) DiskFreePct(context.Context) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pct, s.dErr
}
func (s *fakeSink) SchemaVersion(context.Context) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vCalls++
	return s.version, s.vErr
}
func (s *fakeSink) IsDataError(err error) bool { return errors.Is(err, errBadData) }

func (s *fakeSink) raws() (out []rawRow) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.blocks {
		out = append(out, b.raw...)
	}
	return out
}
func (s *fakeSink) counts() (out []countRow) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.blocks {
		out = append(out, b.counts...)
	}
	return out
}
func (s *fakeSink) cats() (out []catRow) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.blocks {
		out = append(out, b.cats...)
	}
	return out
}

type gapCall struct {
	node    uuid.UUID
	buckets []time.Time
}

type fakeDB struct {
	mu     sync.Mutex
	gaps   []gapCall
	states map[string]store.HubIngestState
	fail   error
	// cuts is every mark written, in call order; sweeps is the limit of every sweep asked, and swept what each answers in turn.
	cuts   []store.HubLogCut
	sweeps []int
	swept  []int
}

func (d *fakeDB) HubLogCutsAdd(_ context.Context, cuts []store.HubLogCut) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fail != nil {
		return d.fail
	}
	d.cuts = append(d.cuts, cuts...)
	return nil
}

func (d *fakeDB) HubLogCutsSweep(_ context.Context, limit int) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fail != nil {
		return 0, d.fail
	}
	d.sweeps = append(d.sweeps, limit)
	if len(d.swept) == 0 {
		return 0, nil
	}
	n := d.swept[0]
	d.swept = d.swept[1:]
	return n, nil
}

func (d *fakeDB) HubIngestStateWrite(_ context.Context, stream string, s store.HubIngestState) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.states == nil {
		d.states = map[string]store.HubIngestState{}
	}
	d.states[stream] = s
	return d.fail
}
func (d *fakeDB) HubGapsAdd(_ context.Context, node uuid.UUID, b []time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fail != nil {
		return d.fail
	}
	d.gaps = append(d.gaps, gapCall{node, b})
	return nil
}
func (d *fakeDB) gapBuckets() (n int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, g := range d.gaps {
		n += len(g.buckets)
	}
	return n
}

type fixedMaps struct {
	mu sync.Mutex
	m  *Maps
}

func (f *fixedMaps) ReadMaps(context.Context) (*Maps, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.m, nil
}

// world is one hub: node 1 serves tenant A's Endpoint 0xa1 and tenant B's Endpoint 0xb1, node 2 is another node.
type world struct {
	t     *testing.T
	dir   string
	clk   *clock
	view  *fakeView
	sink  *fakeSink
	db    *fakeDB
	maps  *fixedMaps
	priv  []byte
	prev  []byte
	in    *Ingest
	alert []store.HubAlertKind
	res   []string // "kind/key" of each resolution the ingest asked for, in order
	amu   sync.Mutex
}

// testLogCeiling is the daily log ceiling the fixture's accounts have: the number of D31, which is small enough to reach in a test.
const testLogCeiling = 3_000_000

var (
	tenA, tenB   = id(0x0a), id(0x0b)
	epA, epB     = id(0xa1), id(0xb1)
	node1, node2 = id(0x01), id(0x02)
)

func newKey(t *testing.T) []byte {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.Bytes()
}

func newWorld(t *testing.T, tune func(*Config)) *world {
	t.Helper()
	return newWorldAt(t, time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC), tune)
}

// newWorldAt is newWorld with the clock at start. A test against a real ClickHouse starts at the real time: the server's TTLs run on its
// own clock, and a row dated by the fixed day above would be removed by a merge after the test had written it.
func newWorldAt(t *testing.T, start time.Time, tune func(*Config)) *world {
	t.Helper()
	w := &world{t: t, dir: t.TempDir(), clk: &clock{t: start}, sink: newSink(), db: &fakeDB{}, priv: newKey(t)}
	w.view = &fakeView{
		pair:  map[uuid.UUID][]uuid.UUID{epA: {node1}, epB: {node1}},
		level: map[uuid.UUID]commonv1.AnalyticsLevel{epA: commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL, epB: commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL},
		pairs: map[uuid.UUID]bool{node1: true, node2: true}, client: map[[2]uuid.UUID]commonv1.AnalyticsLevel{},
	}
	w.maps = &fixedMaps{m: NewMaps(w.clk.now(),
		map[uuid.UUID]uuid.UUID{epA: tenA, epB: tenB},
		map[uuid.UUID]TenantInfo{tenA: {Status: "active", RawRetentionDay: 7, AggMonths: 12, LogRowsPerDay: testLogCeiling}, tenB: {Status: "suspended", RawRetentionDay: 30, AggMonths: 3, LogRowsPerDay: testLogCeiling}},
		map[uuid.UUID]string{node1: "active", node2: "active"}, nil)}
	w.start(tune)
	return w
}

// start builds the Ingest on the world's directory, as a hub start does; a second call is a restart.
func (w *world) start(tune func(*Config)) {
	w.t.Helper()
	h := NewHolder(w.maps, w.clk.now)
	if err := h.Refresh(context.Background()); err != nil {
		w.t.Fatal(err)
	}
	cfg := Config{
		Dir: w.dir, SpoolKey: secret.NewBytes(w.priv), SpoolKeyPrev: secret.NewBytes(w.prev), Sink: w.sink, DB: w.db, Maps: h, View: w.view, Now: w.clk.now,
		Raise: func(_ string, k store.HubAlertKind, _ map[string]string) bool {
			w.amu.Lock()
			w.alert = append(w.alert, k)
			w.amu.Unlock()
			return true
		},
		Resolve: func(k store.HubAlertKind, key string, _ func()) bool {
			w.amu.Lock()
			w.res = append(w.res, string(k)+"/"+key)
			w.amu.Unlock()
			return true
		},
		PieceIdle: time.Millisecond, RetryMin: time.Millisecond, RetryMax: 2 * time.Millisecond, DropAfterTries: 3,
	}
	if tune != nil {
		tune(&cfg)
	}
	in, err := New(cfg)
	if err != nil {
		w.t.Fatal(err)
	}
	in.gate.Store(true)
	w.in = in
	w.t.Cleanup(w.in.Close)
}

func (w *world) alerted(k store.HubAlertKind) bool {
	w.amu.Lock()
	defer w.amu.Unlock()
	for _, a := range w.alert {
		if a == k {
			return true
		}
	}
	return false
}

// sync is the group fsync of the 20 ms tick, run by hand.
func (w *world) sync() {
	for _, s := range []*walSet{w.in.logs, w.in.counters} {
		for _, ns := range s.all() {
			_ = ns.log.Sync()
		}
	}
}

// send appends a log batch and returns its Ack, with the fsync done by a helper goroutine.
func (w *world) sendLogs(node uuid.UUID, b *telemetryv1.LogBatch) *telemetryv1.Ack {
	w.t.Helper()
	return w.race(func() *telemetryv1.Ack { return w.in.Logs(context.Background(), node, b) })
}

func (w *world) sendCounters(node uuid.UUID, b *telemetryv1.CountersBatch) *telemetryv1.Ack {
	w.t.Helper()
	return w.race(func() *telemetryv1.Ack { return w.in.Counters(context.Background(), node, b) })
}

func (w *world) race(f func() *telemetryv1.Ack) *telemetryv1.Ack {
	done := make(chan *telemetryv1.Ack, 1)
	go func() { done <- f() }()
	for {
		select {
		case a := <-done:
			return a
		default:
		}
		w.sync()
		time.Sleep(2 * time.Millisecond) // the pause between two looks of the loop that ends on the Ack
	}
}

// step runs the writer of a stream until it has nothing to do.
func (w *world) step(s streamKind) {
	w.t.Helper()
	wr := &streamWriter{in: w.in, s: s}
	w.in.cp.read(func(d *cpFile) { wr.seq = d.stream(s.name()).LastSeq })
	for i := 0; i < 50; i++ {
		did, err := wr.step(context.Background())
		if err != nil {
			w.t.Fatalf("step: %v", err)
		}
		if !did {
			return
		}
	}
	w.t.Fatal("the writer never ran dry")
}

// sealer makes batches sealed to the world's key.
func (w *world) sealer() *spool.Sealer {
	pub, err := spool.PublicKey(w.priv)
	if err != nil {
		w.t.Fatal(err)
	}
	s, err := spool.NewSealer(pub)
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

// wireName is the canonical wire form of a name of two labels.
func wireName(a, b string) []byte {
	out := []byte{byte(len(a))}
	out = append(out, a...)
	out = append(out, byte(len(b)))
	out = append(out, b...)
	return append(out, 0)
}

func (w *world) row(ep uuid.UUID, at time.Time, mut func(*telemetryv1.LogRow)) *telemetryv1.LogRow {
	r := &telemetryv1.LogRow{
		Ts: at.Unix(), EndpointId: ep[:], QnameWire: wireName("example", "com"), Qtype: 1,
		Action: commonv1.Action_ACTION_BLOCK, DecisionStage: commonv1.Stage_STAGE_FILTER, DecisionRef: []byte("filter:7"),
		Protocol: commonv1.Protocol_PROTOCOL_DOH, SourceIp: []byte{192, 0, 2, 9}, SourceCountry: "de", TrafficCat: 5,
	}
	if mut != nil {
		mut(r)
	}
	return r
}

func (w *world) logBatch(batchID uint64, rows ...*telemetryv1.LogRow) *telemetryv1.LogBatch {
	w.t.Helper()
	b, err := w.sealer().SealLogs(batchID, rows)
	if err != nil {
		w.t.Fatal(err)
	}
	return b
}

func (w *world) counterBatch(batchID uint64, start int64, window uint32, rows *telemetryv1.CounterRows) *telemetryv1.CountersBatch {
	w.t.Helper()
	b, err := w.sealer().SealCounters(batchID, start, window, rows)
	if err != nil {
		w.t.Fatal(err)
	}
	return b
}
