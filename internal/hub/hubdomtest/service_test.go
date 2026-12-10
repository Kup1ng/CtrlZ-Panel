package hubdomtest

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type fakeStore struct {
	mu      sync.Mutex
	queued  []store.HubDomainTest
	limits  []int
	sent    []sentCall
	moved   []movedCall
	noNode  []uuid.UUID
	results []resultCall
	taken   bool // HubDomainTestSent answers false
}

type sentCall struct{ tenant, id, node uuid.UUID }
type movedCall struct{ tenant, id, from, to uuid.UUID }
type resultCall struct {
	tenant, id, node uuid.UUID
	errCode          string
	js               []byte
}

func (f *fakeStore) HubDomainTestsQueued(_ context.Context, limit int) ([]store.HubDomainTest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.limits = append(f.limits, limit)
	out := f.queued
	f.queued = nil
	return out, nil
}
func (f *fakeStore) HubDomainTestSent(_ context.Context, tenant, id, node uuid.UUID) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, sentCall{tenant, id, node})
	return !f.taken, nil
}
func (f *fakeStore) HubDomainTestMoved(_ context.Context, tenant, id, from, to uuid.UUID) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.moved = append(f.moved, movedCall{tenant, id, from, to})
	return true, nil
}
func (f *fakeStore) HubDomainTestNoNode(_ context.Context, _, id uuid.UUID) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.noNode = append(f.noNode, id)
	return true, nil
}
func (f *fakeStore) HubDomainTestResult(_ context.Context, tenant, id, node uuid.UUID, errCode string, js []byte) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.results = append(f.results, resultCall{tenant, id, node, errCode, js})
	return true, nil
}

type fakeSender struct {
	mu   sync.Mutex
	up   map[uuid.UUID]bool // nodes that have a stream
	deaf map[uuid.UUID]bool // nodes whose stream ends before the hand-over: Has true, Send false
	got  map[uuid.UUID][]*hubv1.DomainTest
}

func (s *fakeSender) Has(n uuid.UUID) bool { s.mu.Lock(); defer s.mu.Unlock(); return s.up[n] }
func (s *fakeSender) Send(n uuid.UUID, m *hubv1.HubMessage) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.up[n] || s.deaf[n] {
		return false
	}
	if s.got == nil {
		s.got = map[uuid.UUID][]*hubv1.DomainTest{}
	}
	s.got[n] = append(s.got[n], m.GetDomainTest())
	return true
}

// held is a Lease that says what it was made with.
type held bool

func (h held) Held() bool { return bool(h) }

type fixedRoute []uuid.UUID

func (r fixedRoute) Route(uuid.UUID) []uuid.UUID { return r }

var (
	nodeA   = uuid.MustParse("00000000-0000-7000-8000-00000000000a")
	nodeB   = uuid.MustParse("00000000-0000-7000-8000-00000000000b")
	tenantX = uuid.MustParse("00000000-0000-7000-8000-0000000000a1")
	tenantY = uuid.MustParse("00000000-0000-7000-8000-0000000000b1")
)

func newSvc(st *fakeStore, sn *fakeSender, route ...uuid.UUID) *Service {
	s := New(Config{Store: st, Router: fixedRoute(route), Lease: held(true), Now: time.Now})
	s.SetSender(sn)
	return s
}

func row(tenant uuid.UUID) store.HubDomainTest {
	return store.HubDomainTest{Tenant: tenant, ID: uuid.New(), Endpoint: uuid.New(), Label: "phone", QName: "example.com", QType: 1, Source: netip.MustParseAddr("203.0.113.9")}
}

func result(test uuid.UUID) *hubv1.NodeMessage {
	return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_DomainTestResult{DomainTestResult: &hubv1.DomainTestResult{
		TestId: test[:], Rcode: 3, Rd: true, Action: commonv1.Action_ACTION_BLOCK, Stage: commonv1.Stage_STAGE_RULE, DecisionRef: "r1",
		Answers: []*hubv1.DomainTestAnswer{{Type: "A", Ttl: 60, Data: "192.0.2.1"}},
		Trace:   []*hubv1.DomainTestTrace{{Level: 1, Stage: commonv1.Stage_STAGE_RULE, Hit: true, Detail: "exact"}},
	}}}
}

// drain works the queues the way the writer does, without the goroutine.
func drain(s *Service) {
	for {
		it, ok := s.queues.next()
		if !ok {
			return
		}
		s.write(context.Background(), it)
	}
}

func TestSendsToTheFirstConnectedNodeOfTheRouteAndRegistersThePairFirst(t *testing.T) {
	st, sn := &fakeStore{}, &fakeSender{up: map[uuid.UUID]bool{nodeA: true, nodeB: true}}
	s := newSvc(st, sn, nodeA, nodeB)
	r := row(tenantX)
	s.dispatch(context.Background(), r)
	if len(st.sent) != 1 || st.sent[0] != (sentCall{tenantX, r.ID, nodeA}) {
		t.Fatalf("marked sent: %+v", st.sent)
	}
	m := sn.got[nodeA]
	if len(m) != 1 || len(sn.got[nodeB]) != 0 {
		t.Fatalf("sent to A %d, to B %d", len(m), len(sn.got[nodeB]))
	}
	if err := wire.ValidateDomainTest(m[0]); err != nil {
		t.Fatalf("the order does not validate: %v", err)
	}
	if string(m[0].SourceIp) != string(netip.MustParseAddr("203.0.113.9").AsSlice()) || m[0].ClientLabel != "phone" {
		t.Fatal("the order lost the source address or the label")
	}
	if s.Pending() != 1 {
		t.Fatalf("pending %d", s.Pending())
	}
}

func TestFallsToTheOtherNodeWhenTheFirstStreamEndsBeforeTheHandOver(t *testing.T) {
	st := &fakeStore{}
	sn := &fakeSender{up: map[uuid.UUID]bool{nodeA: true, nodeB: true}, deaf: map[uuid.UUID]bool{nodeA: true}}
	s := newSvc(st, sn, nodeA, nodeB)
	r := row(tenantX)
	s.dispatch(context.Background(), r)
	if len(st.moved) != 1 || st.moved[0] != (movedCall{tenantX, r.ID, nodeA, nodeB}) {
		t.Fatalf("moved: %+v", st.moved)
	}
	if len(sn.got[nodeB]) != 1 || len(st.noNode) != 0 {
		t.Fatal("the test did not reach B")
	}
	// The pair of A is gone, the pair of B is in: a result from A is a result nobody asked for.
	s.Offer(nodeA, result(r.ID))
	if s.Stats()["drop_unasked"] != 1 {
		t.Fatal("A's result was taken")
	}
	s.Offer(nodeB, result(r.ID))
	drain(s)
	if len(st.results) != 1 || st.results[0].node != nodeB {
		t.Fatalf("results %+v", st.results)
	}
}

func TestNoConnectedNodeEndsTheTestWithNoNode(t *testing.T) {
	st, sn := &fakeStore{}, &fakeSender{up: map[uuid.UUID]bool{}}
	s := newSvc(st, sn, nodeA, nodeB)
	r := row(tenantX)
	s.dispatch(context.Background(), r)
	if len(st.noNode) != 1 || len(st.sent) != 0 {
		t.Fatalf("noNode %v sent %v", st.noNode, st.sent)
	}
	// Both streams end between the choice and the hand-over.
	sn.up = map[uuid.UUID]bool{nodeA: true, nodeB: true}
	sn.deaf = map[uuid.UUID]bool{nodeA: true, nodeB: true}
	s.dispatch(context.Background(), row(tenantX))
	if len(st.noNode) != 2 || s.Pending() != 0 {
		t.Fatalf("noNode %d pending %d", len(st.noNode), s.Pending())
	}
}

func TestATestAnotherHubTookIsNotSent(t *testing.T) {
	st, sn := &fakeStore{taken: true}, &fakeSender{up: map[uuid.UUID]bool{nodeA: true}}
	s := newSvc(st, sn, nodeA)
	s.dispatch(context.Background(), row(tenantX))
	if len(sn.got[nodeA]) != 0 || s.Pending() != 0 {
		t.Fatal("a test the claim lost was sent")
	}
}

func TestAResultNobodyAskedForIsDroppedBeforeAnyQueueOrStatement(t *testing.T) {
	st, sn := &fakeStore{}, &fakeSender{up: map[uuid.UUID]bool{nodeA: true, nodeB: true}}
	s := newSvc(st, sn, nodeA)
	r := row(tenantX)
	s.dispatch(context.Background(), r)
	// Random ids at full rate, and the real id from the wrong node.
	for i := 0; i < 10_000; i++ {
		s.Offer(nodeA, result(uuid.New()))
	}
	s.Offer(nodeB, result(r.ID))
	if _, ok := s.queues.next(); ok {
		t.Fatal("an unasked result reached a queue")
	}
	if len(st.results) != 0 {
		t.Fatal("an unasked result reached the database")
	}
	if got := s.Stats()["drop_unasked"]; got != 10_001 {
		t.Fatalf("dropped %d", got)
	}
	// The asked result is still there, once.
	s.Offer(nodeA, result(r.ID))
	s.Offer(nodeA, result(r.ID))
	drain(s)
	if len(st.results) != 1 {
		t.Fatalf("results %d", len(st.results))
	}
}

func TestTheResultIsWrittenForTheTenantOfTheTestNotOfAnythingTheNodeSent(t *testing.T) {
	st, sn := &fakeStore{}, &fakeSender{up: map[uuid.UUID]bool{nodeA: true}}
	s := newSvc(st, sn, nodeA)
	rx, ry := row(tenantX), row(tenantY)
	s.dispatch(context.Background(), rx)
	s.dispatch(context.Background(), ry)
	s.Offer(nodeA, result(ry.ID))
	s.Offer(nodeA, result(rx.ID))
	drain(s)
	if len(st.results) != 2 {
		t.Fatalf("results %d", len(st.results))
	}
	for _, c := range st.results {
		want := tenantX
		if c.id == ry.ID {
			want = tenantY
		}
		if c.tenant != want || c.node != nodeA {
			t.Fatalf("a result of %v was written for tenant %v on node %v", c.id, c.tenant, c.node)
		}
		var res Result
		if err := json.Unmarshal(c.js, &res); err != nil || res.Action != "block" || res.Stage != "rule" || res.Rcode != 3 || len(res.Answers) != 1 {
			t.Fatalf("stored result %s: %v", c.js, err)
		}
	}
}

func TestANodeErrorIsStoredAsTheErrorAndNoJSON(t *testing.T) {
	st, sn := &fakeStore{}, &fakeSender{up: map[uuid.UUID]bool{nodeA: true}}
	s := newSvc(st, sn, nodeA)
	r := row(tenantX)
	s.dispatch(context.Background(), r)
	s.Offer(nodeA, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_DomainTestResult{DomainTestResult: &hubv1.DomainTestResult{TestId: r.ID[:], Error: "hard_disabled"}}})
	drain(s)
	if len(st.results) != 1 || st.results[0].errCode != "hard_disabled" || st.results[0].js != nil {
		t.Fatalf("%+v", st.results)
	}
}

func TestAFullNodeQueueDropsTheNewResultAndOtherNodesAreWorkedInTurn(t *testing.T) {
	st, sn := &fakeStore{}, &fakeSender{up: map[uuid.UUID]bool{nodeA: true, nodeB: true}}
	s := newSvc(st, sn, nodeA)
	var ids []uuid.UUID
	for i := 0; i < QueueLen+3; i++ {
		r := row(tenantX)
		ids = append(ids, r.ID)
		s.dispatch(context.Background(), r)
	}
	for _, id := range ids {
		s.Offer(nodeA, result(id))
	}
	if s.Stats()["drop_queue_full"] != 3 {
		t.Fatalf("dropped %d", s.Stats()["drop_queue_full"])
	}
	// A result of B joins behind A's 32: in turn, it is written second.
	rb := row(tenantY)
	s.cfg.Router = fixedRoute{nodeB}
	s.dispatch(context.Background(), rb)
	s.Offer(nodeB, result(rb.ID))
	first, _ := s.queues.next()
	second, _ := s.queues.next()
	if first.node != nodeA || second.node != nodeB {
		t.Fatalf("the turns were %v then %v", first.node, second.node)
	}
}

func TestAResultOlderThanTenSecondsIsNeitherTakenNorWritten(t *testing.T) {
	st, sn := &fakeStore{}, &fakeSender{up: map[uuid.UUID]bool{nodeA: true}}
	now := time.Now()
	var mu sync.Mutex
	s := New(Config{Store: st, Router: fixedRoute{nodeA}, Lease: held(true), Now: func() time.Time { mu.Lock(); defer mu.Unlock(); return now }})
	s.SetSender(sn)
	r := row(tenantX)
	s.dispatch(context.Background(), r)
	mu.Lock()
	now = now.Add(Lives + time.Second)
	mu.Unlock()
	s.Offer(nodeA, result(r.ID))
	drain(s)
	if len(st.results) != 0 || s.Stats()["drop_unasked"] != 1 {
		t.Fatalf("a late result was kept: %+v", st.results)
	}
	// One that waited in the queue past the limit is dropped by the writer.
	r2 := row(tenantX)
	s.dispatch(context.Background(), r2)
	s.Offer(nodeA, result(r2.ID))
	mu.Lock()
	now = now.Add(Lives + time.Second)
	mu.Unlock()
	drain(s)
	if len(st.results) != 0 || s.Stats()["drop_late"] != 1 {
		t.Fatalf("a queued late result was written: %+v", st.results)
	}
}

func TestThePollTakesNoMoreThanTheRoomOfTheTableAndTheTwentyOfAPoll(t *testing.T) {
	st, sn := &fakeStore{}, &fakeSender{up: map[uuid.UUID]bool{nodeA: true}}
	s := newSvc(st, sn, nodeA)
	s.pollOnce(context.Background())
	if st.limits[0] != PerPoll {
		t.Fatalf("limit %d", st.limits[0])
	}
	for i := 0; i < PendingBound-5; i++ {
		s.table.add(pair{node: nodeA, test: uuid.New()}, tenantX, time.Now())
	}
	s.pollOnce(context.Background())
	if st.limits[1] != 5 {
		t.Fatalf("limit %d with 5 places left", st.limits[1])
	}
	for i := 0; i < 5; i++ {
		s.table.add(pair{node: nodeA, test: uuid.New()}, tenantX, time.Now())
	}
	n := len(st.limits)
	s.pollOnce(context.Background())
	if len(st.limits) != n {
		t.Fatal("the poll asked the database with a full table")
	}
	if s.table.add(pair{node: nodeA, test: uuid.New()}, tenantX, time.Now()) {
		t.Fatalf("the table took a pair past %d", PendingBound)
	}
	if PendingBound != 800 {
		t.Fatalf("the bound is %d, the spec says 800", PendingBound)
	}
}

func TestTheLargestValidResultFitsTheColumn(t *testing.T) {
	q := strings.Repeat(`"`, wire.MaxDomainTestString)
	r := &hubv1.DomainTestResult{TestId: make([]byte, 16), DecisionRef: q}
	for i := 0; i < wire.MaxDomainTestFlags; i++ {
		r.Flags = append(r.Flags, strings.Repeat(`"`, 200)+string(rune('a'+i)))
	}
	for len(r.Answers) < wire.MaxDomainTestAnswers {
		r.Answers = append(r.Answers, &hubv1.DomainTestAnswer{Type: q, Data: q})
		if err := wire.ValidateDomainTestResult(r); err != nil {
			r.Answers = r.Answers[:len(r.Answers)-1]
			break
		}
	}
	for len(r.Trace) < wire.MaxDomainTestTrace {
		r.Trace = append(r.Trace, &hubv1.DomainTestTrace{Detail: q})
		if err := wire.ValidateDomainTestResult(r); err != nil {
			r.Trace = r.Trace[:len(r.Trace)-1]
			break
		}
	}
	if err := wire.ValidateDomainTestResult(r); err != nil {
		t.Fatal(err)
	}
	_, js, err := Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(js) >= 131072 {
		t.Fatalf("%d bytes of JSON, the column takes 131072", len(js))
	}
}

// stalledStore blocks the result write until release is closed, as a database that hangs would.
type stalledStore struct {
	*fakeStore
	release chan struct{}
	entered chan struct{}
	once    sync.Once
}

func (s *stalledStore) HubDomainTestResult(ctx context.Context, tenant, id, node uuid.UUID, errCode string, js []byte) (bool, error) {
	s.once.Do(func() { close(s.entered) })
	select {
	case <-s.release:
	case <-ctx.Done():
	}
	return s.fakeStore.HubDomainTestResult(ctx, tenant, id, node, errCode, js)
}

// TestTheReaderNeverWaitsOnAStalledDatabase is the rule of L10 for this intake: with the one write that is in flight hung, Offer still returns at once for
// a node that fills its queue and for a node that sends results nobody asked for, and the other node's asked result is queued behind
// at most the one write in flight.
func TestTheReaderNeverWaitsOnAStalledDatabase(t *testing.T) {
	st := &stalledStore{fakeStore: &fakeStore{}, release: make(chan struct{}), entered: make(chan struct{})}
	sn := &fakeSender{up: map[uuid.UUID]bool{nodeA: true, nodeB: true}}
	s := New(Config{Store: st, Router: fixedRoute{nodeA}, Lease: held(true), Now: time.Now})
	s.SetSender(sn)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.writeLoop(ctx) }()
	defer func() { stop(); close(st.release); <-done }()

	var ids []uuid.UUID
	for i := 0; i < QueueLen+8; i++ {
		r := row(tenantX)
		ids = append(ids, r.ID)
		s.dispatch(ctx, r)
	}
	start := time.Now()
	s.Offer(nodeA, result(ids[0]))
	select {
	case <-st.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the writer never took the first result")
	}
	for _, id := range ids[1:] {
		s.Offer(nodeA, result(id))
	}
	for i := 0; i < 50_000; i++ {
		s.Offer(nodeB, result(uuid.New()))
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("the reader waited %v on a stalled write", d)
	}
	if s.Stats()["drop_queue_full"] == 0 || s.Stats()["drop_unasked"] != 50_000 {
		t.Fatalf("stats %v", s.Stats())
	}
}

// C6-r1-3: only the hub that holds the decider lease polls. A second hub has no stream for most nodes, and what it found queued it would end
// with no_node while both nodes of the pair are connected to the first.
func TestAHubWithoutTheLeaseNeitherReadsNorEndsTests(t *testing.T) {
	st, sn := &fakeStore{queued: []store.HubDomainTest{row(tenantX)}}, &fakeSender{}
	for name, l := range map[string]Lease{"lease not held": held(false), "no lease": nil} {
		s := New(Config{Store: st, Router: fixedRoute{nodeA}, Lease: l, Now: time.Now})
		s.SetSender(sn)
		s.pollOnce(context.Background())
		if len(st.limits) != 0 || len(st.noNode) != 0 || len(st.sent) != 0 {
			t.Fatalf("%s: the poll read %d times, ended %d, sent %d", name, len(st.limits), len(st.noNode), len(st.sent))
		}
	}
	// The same rows, with the lease, are read and (no node having a stream here) ended: the gate is what held it back.
	s := New(Config{Store: st, Router: fixedRoute{nodeA}, Lease: held(true), Now: time.Now})
	s.SetSender(sn)
	s.pollOnce(context.Background())
	if len(st.noNode) != 1 {
		t.Fatalf("with the lease the test was not ended: %v", st.noNode)
	}
}

// C6-r1-2 and C6-r1-5: a counter above 2^53-1 would be stored and then make every read of the row fail (the schema bounds it there, and the
// generated type is an int64), so it is dropped like a lost answer and counted.
func TestAResultWithACounterBeyondTheSchemaIsNotStored(t *testing.T) {
	for name, set := range map[string]func(*hubv1.DomainTestResult){
		"config_seq":      func(r *hubv1.DomainTestResult) { r.ConfigSeq = 1 << 63 },
		"catalog_version": func(r *hubv1.DomainTestResult) { r.CatalogVersion = ^uint64(0) },
		"just over":       func(r *hubv1.DomainTestResult) { r.ConfigSeq = MaxSafeInteger + 1 },
	} {
		st, sn := &fakeStore{}, &fakeSender{up: map[uuid.UUID]bool{nodeA: true}}
		s := newSvc(st, sn, nodeA)
		r := row(tenantX)
		s.dispatch(context.Background(), r)
		m := result(r.ID)
		set(m.GetDomainTestResult())
		s.Offer(nodeA, m)
		drain(s)
		if len(st.results) != 0 || s.Stats()["drop_range"] != 1 {
			t.Fatalf("%s: stored %+v, drop_range %d", name, st.results, s.Stats()["drop_range"])
		}
	}
	// The largest the schema allows is kept.
	st, sn := &fakeStore{}, &fakeSender{up: map[uuid.UUID]bool{nodeA: true}}
	s := newSvc(st, sn, nodeA)
	r := row(tenantX)
	s.dispatch(context.Background(), r)
	m := result(r.ID)
	m.GetDomainTestResult().ConfigSeq, m.GetDomainTestResult().CatalogVersion = MaxSafeInteger, MaxSafeInteger
	s.Offer(nodeA, m)
	drain(s)
	if len(st.results) != 1 {
		t.Fatalf("a result at the bound was refused: %+v", st.results)
	}
}
