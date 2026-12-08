package hubacme

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/zone"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

const testZone = "dns.test.example"

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// fakeStore is the control pool: rows the worker wrote, and a log of what the hub wrote back.
type fakeStore struct {
	mu      sync.Mutex
	rows    []store.AcmeChallengeHub
	asked   [][]string
	readErr error
	acks    map[[2]uuid.UUID]bool // (challenge, node) -> seen
	ackedAt map[[2]uuid.UUID]time.Time
	// onNeeded runs inside HubAcmeNeeded with no lock held: a test's way to let a node's ack arrive between two writes of one pass.
	onNeeded func(challenge uuid.UUID)
	needed   map[uuid.UUID][]uuid.UUID
	ready    map[uuid.UUID]time.Time
	neededWr int
	// recordErr fails HubAcmeAckRecord while set; records counts every call.
	recordErr error
	records   int
	// leaky makes the fake return rows whatever their name, as a faulty statement would.
	leaky bool
}

func newFakeStore() *fakeStore {
	return &fakeStore{acks: map[[2]uuid.UUID]bool{}, ackedAt: map[[2]uuid.UUID]time.Time{}, needed: map[uuid.UUID][]uuid.UUID{}, ready: map[uuid.UUID]time.Time{}}
}

func (f *fakeStore) HubAcmeChallenges(_ context.Context, now time.Time, fqdns []string, limit int) ([]store.AcmeChallengeHub, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, slices.Clone(fqdns))
	if f.readErr != nil {
		return nil, f.readErr
	}
	var out []store.AcmeChallengeHub
	for _, r := range f.rows {
		if r.ExpiresAt.After(now) && (f.leaky || slices.Contains(fqdns, r.FQDN)) {
			out = append(out, r)
		}
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeStore) HubAcmeAckRecord(_ context.Context, c, n uuid.UUID, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records++
	if f.recordErr != nil {
		return f.recordErr
	}
	// The statement clears seen_at on a repeated ack, as the table's row does (store.qAcmeAckRecord).
	f.acks[[2]uuid.UUID{c, n}] = false
	f.ackedAt[[2]uuid.UUID{c, n}] = at
	return nil
}

func (f *fakeStore) HubAcmeAckSeen(_ context.Context, c, n uuid.UUID, _, ackedAt time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.acks[[2]uuid.UUID{c, n}]; !ok || !f.ackedAt[[2]uuid.UUID{c, n}].Equal(ackedAt) {
		return false, nil // as the statement: written over the ack row the probe followed, and no newer one
	}
	f.acks[[2]uuid.UUID{c, n}] = true
	return true, nil
}

func (f *fakeStore) HubAcmeNeeded(_ context.Context, c uuid.UUID, n []uuid.UUID) error {
	if f.onNeeded != nil {
		f.onNeeded(c)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.needed[c] = slices.Clone(n)
	f.neededWr++
	return nil
}

func (f *fakeStore) HubAcmeReady(_ context.Context, c uuid.UUID, at time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.ready[c]; ok {
		return false, nil
	}
	f.ready[c] = at
	return true, nil
}

type fakeSender struct {
	mu    sync.Mutex
	all   []*hubv1.AcmeChallenge
	byNod map[uuid.UUID][]*hubv1.AcmeChallenge
}

func (s *fakeSender) Broadcast(m *hubv1.HubMessage) {
	s.mu.Lock()
	s.all = append(s.all, m.GetAcmeChallenge())
	s.mu.Unlock()
}

func (s *fakeSender) Send(n uuid.UUID, m *hubv1.HubMessage) bool {
	s.mu.Lock()
	if s.byNod == nil {
		s.byNod = map[uuid.UUID][]*hubv1.AcmeChallenge{}
	}
	s.byNod[n] = append(s.byNod[n], m.GetAcmeChallenge())
	s.mu.Unlock()
	return true
}

// fakeProber answers a TXT question from what each node address is set to serve.
type fakeProber struct {
	mu     sync.Mutex
	serves map[netip.Addr][]string
	fail   map[netip.Addr]bool
	asked  []string
	// during runs inside TXT before the answer is given, with no lock held: the node's stream comes back while it is being asked.
	during func()
}

func (p *fakeProber) TXT(_ context.Context, a netip.Addr, zoneName, name string) ([]string, error) {
	if p.during != nil {
		p.during()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, zoneName+"|"+name)
	if p.fail[a] {
		return nil, errors.New("probe: down")
	}
	return p.serves[a], nil
}

type rig struct {
	r      *Relay
	st     *fakeStore
	snd    *fakeSender
	pr     *fakeProber
	now    time.Time
	nodes  []zone.Node
	zones  []string
	nodeIP map[uuid.UUID]netip.Addr
}

func newRig(t *testing.T, nodes int) *rig {
	t.Helper()
	g := &rig{st: newFakeStore(), snd: &fakeSender{}, pr: &fakeProber{serves: map[netip.Addr][]string{}, fail: map[netip.Addr]bool{}}, now: t0, zones: []string{testZone}, nodeIP: map[uuid.UUID]netip.Addr{}}
	for i := 0; i < nodes; i++ {
		id := uuid.New()
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + i)})
		g.nodes = append(g.nodes, zone.Node{ID: zone.NodeID(id), DNSIP: ip, Slot: uint8(i + 1)})
		g.nodeIP[id] = ip
	}
	g.r = New(Config{Store: g.st, Prober: g.pr, Zones: func() []string { return g.zones }, Table: g.table, Now: func() time.Time { return g.now }})
	g.r.SetSender(g.snd)
	return g
}

func (g *rig) table() *zone.Table {
	if g.nodes == nil {
		return nil
	}
	t := &zone.Table{Nodes: map[zone.NodeID]zone.Node{}}
	for _, n := range g.nodes {
		t.Nodes[n.ID] = n
	}
	return t
}

func (g *rig) addChallenge(fqdn, value string) uuid.UUID {
	id := uuid.New()
	g.st.rows = append(g.st.rows, store.AcmeChallengeHub{
		AcmeChallenge: store.AcmeChallenge{ID: id, OrderID: uuid.New(), FQDN: fqdn, ExpiresAt: g.now.Add(30 * time.Minute)},
		Value:         value,
	})
	return id
}

func (g *rig) ack(c, n uuid.UUID) {
	g.r.Offer(n, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_AcmeAck{AcmeAck: &hubv1.AcmeAck{TokenId: c[:]}}})
}

func (g *rig) node(i int) uuid.UUID { return uuid.UUID(g.nodes[i].ID) }

var ctx = context.Background()

// The statement is told the two exact names of each live zone and no pattern, so a row of any other name never reaches a node.
func TestTheReadNamesTheTwoNamesOfEachLiveZone(t *testing.T) {
	g := newRig(t, 1)
	g.zones = []string{"a.example", "b.example"}
	g.r.pass(ctx)
	want := []string{"_acme-challenge.a.example", "_acme-challenge.verify.a.example", "_acme-challenge.b.example", "_acme-challenge.verify.b.example"}
	if len(g.st.asked) != 1 || !slices.Equal(g.st.asked[0], want) {
		t.Fatalf("asked %v", g.st.asked)
	}
}

// With no live zone nothing is read and nothing is held.
func TestNoLiveZoneReadsNothing(t *testing.T) {
	g := newRig(t, 1)
	g.zones = nil
	g.r.pass(ctx)
	if len(g.st.asked) != 0 {
		t.Fatalf("a read with no zone: %v", g.st.asked)
	}
}

// A new challenge goes to every connected node once, with the id as the token and the expiry as unix seconds; a pass that sees it again sends nothing.
func TestANewChallengeIsBroadcastOnceWithItsToken(t *testing.T) {
	g := newRig(t, 1)
	id := g.addChallenge("_acme-challenge."+testZone, "VALUE")
	g.r.pass(ctx)
	g.r.pass(ctx)
	if len(g.snd.all) != 1 {
		t.Fatalf("broadcasts %d", len(g.snd.all))
	}
	m := g.snd.all[0]
	if got, _ := uuid.FromBytes(m.TokenId); got != id || m.Fqdn != "_acme-challenge."+testZone || m.Value != "VALUE" || m.ExpiresAt != g.now.Add(30*time.Minute).Unix() {
		t.Fatalf("message %+v", m)
	}
}

// A row of a name outside the live zones is dropped even if the store returned it, so the filter does not rest on the statement alone.
func TestARowOfAForeignNameIsNeverSent(t *testing.T) {
	g := newRig(t, 1)
	g.addChallenge("_acme-challenge.other.example", "X")
	g.st.leaky = true // a statement that ignored its name list
	g.r.pass(ctx)
	if len(g.snd.all) != 0 {
		t.Fatalf("sent %d", len(g.snd.all))
	}
}

// A node whose stream just opened is sent every open challenge, and one that expired is not.
func TestOpenedResendsTheOpenChallengesOnly(t *testing.T) {
	g := newRig(t, 2)
	keep := g.addChallenge("_acme-challenge."+testZone, "K")
	gone := g.addChallenge("_acme-challenge.verify."+testZone, "G")
	g.r.pass(ctx)
	g.now = g.now.Add(time.Minute)
	g.st.rows = g.st.rows[:1] // the second one expired
	g.r.pass(ctx)
	g.r.Opened(g.node(1))
	got := g.snd.byNod[g.node(1)]
	if len(got) != 1 {
		t.Fatalf("resent %d", len(got))
	}
	if id, _ := uuid.FromBytes(got[0].TokenId); id != keep || id == gone {
		t.Fatalf("resent the wrong one")
	}
}

// An ack for a token the hub never sent is dropped before any queue or write, and a token of the wrong length too.
func TestAnAckForAnUnknownTokenIsDropped(t *testing.T) {
	g := newRig(t, 1)
	g.ack(uuid.New(), g.node(0))
	g.r.Offer(g.node(0), &hubv1.NodeMessage{Body: &hubv1.NodeMessage_AcmeAck{AcmeAck: &hubv1.AcmeAck{TokenId: []byte{1, 2, 3}}}})
	g.r.pass(ctx)
	if g.r.Dropped() != 2 || len(g.st.acks) != 0 {
		t.Fatalf("dropped %d acks %d", g.r.Dropped(), len(g.st.acks))
	}
}

// O5-r1-4: a node that acks the same challenge again and again on one stream is counted once. The relay keeps no queue a flood could fill, so the
// other node's single ack still reaches its row, and the flood costs no more than one write.
func TestOneNodesFloodOfAcksTakesNothingFromTheOtherNode(t *testing.T) {
	g := newRig(t, 2)
	id := g.addChallenge("_acme-challenge."+testZone, "V")
	g.r.pass(ctx)
	done := make(chan struct{})
	go func() {
		for i := 0; i < 5000; i++ {
			g.ack(id, g.node(0))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Offer blocked")
	}
	g.ack(id, g.node(1))
	g.r.pass(ctx)
	if g.r.Dropped() != 4999 {
		t.Fatalf("dropped %d", g.r.Dropped())
	}
	if len(g.st.acks) != 2 || g.st.records != 2 {
		t.Fatalf("rows %d, writes %d; want 2 and 2", len(g.st.acks), g.st.records)
	}
	g.r.pass(ctx)
	if g.st.records != 2 {
		t.Fatalf("a settled ack was written again: %d writes", g.st.records)
	}
}

// O5-r1-4: a node that is not a name server of the latest table gets no row, and a node the table gains later is written without a new ack.
func TestANodeOutsideTheTableGetsNoRowUntilTheTableHasIt(t *testing.T) {
	g := newRig(t, 2)
	id := g.addChallenge("_acme-challenge."+testZone, "V")
	g.r.pass(ctx)
	out := uuid.New()
	g.ack(id, out)
	g.ack(id, g.node(0))
	g.r.pass(ctx)
	if _, ok := g.st.acks[[2]uuid.UUID{id, out}]; ok || g.st.records != 1 {
		t.Fatalf("a node outside the table was written: %d writes", g.st.records)
	}
	// The admin puts the node into the table: its mark was kept, so the row is written on the next pass.
	g.nodes = append(g.nodes, zone.Node{ID: zone.NodeID(out), DNSIP: netip.AddrFrom4([4]byte{192, 0, 2, 99}), Slot: 3})
	g.r.pass(ctx)
	if _, ok := g.st.acks[[2]uuid.UUID{id, out}]; !ok {
		t.Fatal("a node the table gained was never written")
	}
}

// O5-r1-1: an ack whose write fails is tried again on the next pass, and the node is not asked until the row is there, so a seen_at is never
// written for a row that does not exist and the ack of a healthy node is not lost to one bad second.
func TestAnAckWhoseWriteFailsIsWrittenAgainAndTheNodeCounts(t *testing.T) {
	g := newRig(t, 1)
	id := g.addChallenge("_acme-challenge."+testZone, "V")
	g.r.pass(ctx)
	g.pr.serves[g.nodeIP[g.node(0)]] = []string{"V"}
	g.st.recordErr = errors.New("database down")
	g.ack(id, g.node(0))
	g.r.pass(ctx)
	g.r.probeRound(ctx)
	if len(g.pr.asked) != 0 {
		t.Fatalf("a node whose row is not written was asked: %v", g.pr.asked)
	}
	g.st.recordErr = nil
	g.r.pass(ctx)
	g.now = g.now.Add(ProbeEvery)
	g.r.probeRound(ctx)
	g.r.pass(ctx)
	if _, ok := g.st.ready[id]; !ok || !g.st.acks[[2]uuid.UUID{id, g.node(0)}] {
		t.Fatalf("the node never counted: ready %v, rows %v", g.st.ready, g.st.acks)
	}
}

// The whole path for two name servers: ready_at is set only when both have shown the value, and not after one.
func TestReadyOnlyWhenEveryNeededNodeShowsTheValue(t *testing.T) {
	g := newRig(t, 2)
	id := g.addChallenge("_acme-challenge."+testZone, "VALUE")
	g.r.pass(ctx)
	// The first pass writes the needed set; ready needs seen marks first.
	if len(g.st.needed[id]) != 2 {
		t.Fatalf("needed %v", g.st.needed[id])
	}
	g.ack(id, g.node(0))
	g.ack(id, g.node(1))
	g.pr.serves[g.nodeIP[g.node(0)]] = []string{"VALUE"}
	g.pr.serves[g.nodeIP[g.node(1)]] = []string{"not-yet"}
	g.r.pass(ctx)
	g.r.probeRound(ctx)
	g.r.pass(ctx)
	if _, ok := g.st.ready[id]; ok {
		t.Fatal("ready with one node missing")
	}
	// The second node's dns process comes up; the next probe round is ProbeEvery later.
	g.pr.serves[g.nodeIP[g.node(1)]] = []string{"other", "VALUE"}
	g.now = g.now.Add(ProbeEvery)
	g.r.probeRound(ctx)
	g.r.pass(ctx)
	if at, ok := g.st.ready[id]; !ok || !at.Equal(g.now) {
		t.Fatalf("not ready: %v", g.st.ready)
	}
	for _, n := range []int{0, 1} {
		if !g.st.acks[[2]uuid.UUID{id, g.node(n)}] {
			t.Fatalf("seen_at of node %d was not written", n)
		}
	}
}

// The ack alone is not the answer: a node that acked but serves nothing is never counted, however often it is asked.
func TestAnAckWithoutTheValueNeverCounts(t *testing.T) {
	g := newRig(t, 1)
	id := g.addChallenge("_acme-challenge."+testZone, "VALUE")
	g.r.pass(ctx)
	g.ack(id, g.node(0))
	g.r.pass(ctx)
	for i := 0; i < 5; i++ {
		g.now = g.now.Add(ProbeEvery)
		g.r.probeRound(ctx)
		g.r.pass(ctx)
	}
	if _, ok := g.st.ready[id]; ok || g.st.acks[[2]uuid.UUID{id, g.node(0)}] {
		t.Fatal("an unanswered challenge counted")
	}
}

// A node that has not acked is not asked, and a probe error leaves it unseen.
func TestAnUnackedNodeIsNotAskedAndAProbeErrorIsNotSeen(t *testing.T) {
	g := newRig(t, 2)
	id := g.addChallenge("_acme-challenge."+testZone, "VALUE")
	g.r.pass(ctx)
	g.pr.serves[g.nodeIP[g.node(0)]] = []string{"VALUE"}
	g.pr.serves[g.nodeIP[g.node(1)]] = []string{"VALUE"}
	g.pr.fail[g.nodeIP[g.node(1)]] = true
	g.ack(id, g.node(1))
	g.r.pass(ctx)
	g.r.probeRound(ctx)
	if len(g.pr.asked) != 1 || g.st.acks[[2]uuid.UUID{id, g.node(1)}] {
		t.Fatalf("asked %v", g.pr.asked)
	}
}

// The value must be the exact one: a prefix, a suffix or another case is no answer.
func TestTheValueIsComparedExactly(t *testing.T) {
	g := newRig(t, 1)
	id := g.addChallenge("_acme-challenge."+testZone, "AbC")
	g.r.pass(ctx)
	g.ack(id, g.node(0))
	g.r.pass(ctx)
	for _, v := range []string{"abc", "AbCd", "xAbC", " AbC"} {
		g.pr.serves[g.nodeIP[g.node(0)]] = []string{v}
		g.now = g.now.Add(ProbeEvery)
		g.r.probeRound(ctx)
		if g.st.acks[[2]uuid.UUID{id, g.node(0)}] {
			t.Fatalf("%q counted", v)
		}
	}
}

// With no table the hub writes no needed and sets no ready: a validation must not start that no node can be shown to answer.
func TestNoTableMeansNeitherNeededNorReady(t *testing.T) {
	g := newRig(t, 0)
	id := g.addChallenge("_acme-challenge."+testZone, "V")
	g.r.pass(ctx)
	g.ack(id, uuid.New())
	g.r.pass(ctx)
	g.r.probeRound(ctx)
	if g.st.neededWr != 0 || len(g.st.ready) != 0 {
		t.Fatalf("wrote needed %d ready %v", g.st.neededWr, g.st.ready)
	}
}

// A revoked node is not a name server, so it is not in needed and its silence blocks nothing; when the set changes, needed is written again.
func TestNeededFollowsTheNameServersAndIsWrittenAgainOnAChange(t *testing.T) {
	g := newRig(t, 2)
	id := g.addChallenge("_acme-challenge."+testZone, "V")
	g.r.pass(ctx)
	g.r.pass(ctx)
	if g.st.neededWr != 1 || len(g.st.needed[id]) != 2 {
		t.Fatalf("first write: %d %v", g.st.neededWr, g.st.needed[id])
	}
	g.ack(id, g.node(0))
	g.r.pass(ctx)
	g.pr.serves[g.nodeIP[g.node(0)]] = []string{"V"}
	g.r.probeRound(ctx)
	g.r.pass(ctx)
	if _, ok := g.st.ready[id]; ok {
		t.Fatal("ready while the second name server was silent")
	}
	g.nodes[1].Revoked = true
	g.r.pass(ctx) // writes the smaller set
	g.r.pass(ctx) // ready follows the set the row holds
	if g.st.neededWr != 2 || !slices.Equal(g.st.needed[id], []uuid.UUID{g.node(0)}) {
		t.Fatalf("second write: %d %v", g.st.neededWr, g.st.needed[id])
	}
	if _, ok := g.st.ready[id]; !ok {
		t.Fatal("not ready once the silent node left the table")
	}
}

// A repeated ack (the stream came back) asks from nothing: the node's answer is checked again before it counts for a challenge not yet ready.
func TestARepeatedAckIsAskedAgain(t *testing.T) {
	g := newRig(t, 2)
	id := g.addChallenge("_acme-challenge."+testZone, "V")
	g.r.pass(ctx)
	g.pr.serves[g.nodeIP[g.node(0)]] = []string{"V"}
	g.ack(id, g.node(0))
	g.r.pass(ctx)
	g.r.probeRound(ctx)
	g.pr.mu.Lock()
	n := len(g.pr.asked)
	g.pr.mu.Unlock()
	// The same stream repeating itself is dropped; only a new stream's ack asks again.
	g.ack(id, g.node(0))
	g.r.Opened(g.node(0))
	g.ack(id, g.node(0))
	g.r.pass(ctx)
	if g.st.acks[[2]uuid.UUID{id, g.node(0)}] {
		t.Fatal("the row kept seen_at after a repeated ack")
	}
	g.r.probeRound(ctx)
	g.pr.mu.Lock()
	defer g.pr.mu.Unlock()
	if len(g.pr.asked) != n+1 {
		t.Fatalf("asked %d then %d", n, len(g.pr.asked))
	}
}

// The probe names the live zone the challenge belongs to, also for the `verify` name, because the DoT certificate is the zone's.
func TestTheProbeIsToldTheZoneOfTheChallenge(t *testing.T) {
	g := newRig(t, 1)
	id := g.addChallenge("_acme-challenge.verify."+testZone, "V")
	g.r.pass(ctx)
	g.ack(id, g.node(0))
	g.r.pass(ctx)
	g.r.probeRound(ctx)
	if len(g.pr.asked) != 1 || g.pr.asked[0] != testZone+"|_acme-challenge.verify."+testZone {
		t.Fatalf("asked %v", g.pr.asked)
	}
}

// A failed read keeps what is held: the challenge a node is answering is not forgotten for one slow second.
func TestAFailedReadKeepsTheOpenChallenges(t *testing.T) {
	g := newRig(t, 1)
	g.addChallenge("_acme-challenge."+testZone, "V")
	g.r.pass(ctx)
	g.st.readErr = errors.New("store: down")
	g.r.pass(ctx)
	g.r.Opened(g.node(0))
	if len(g.snd.byNod[g.node(0)]) != 1 {
		t.Fatal("the open challenge was forgotten")
	}
}

// Only a bounded number of nodes is asked in one round.
func TestARoundOpensAtMostTheBoundedNumberOfProbes(t *testing.T) {
	g := newRig(t, 12)
	id := g.addChallenge("_acme-challenge."+testZone, "V")
	g.r.pass(ctx)
	for i := range g.nodes {
		g.ack(id, g.node(i))
	}
	g.r.pass(ctx)
	g.r.probeRound(ctx)
	if len(g.pr.asked) != ProbesPerRound {
		t.Fatalf("asked %d", len(g.pr.asked))
	}
}

// O5-r1-1: a repeated ack that comes while a probe is out, and whose row the pass writes before the probe returns, leaves the node unseen: the
// answer predates the new stream. The clock is held still, so the row's time is the same and the hub's own generation is what refuses the answer.
func TestAnAnswerTakenBeforeARepeatedAckDoesNotCount(t *testing.T) {
	g := newRig(t, 1)
	id := g.addChallenge("_acme-challenge."+testZone, "V")
	g.r.pass(ctx)
	g.pr.serves[g.nodeIP[g.node(0)]] = []string{"V"}
	g.ack(id, g.node(0))
	g.r.pass(ctx)
	g.pr.during = func() {
		g.pr.during = nil
		g.r.Opened(g.node(0))
		g.ack(id, g.node(0))
		g.r.recordAcks(ctx, g.now)
	}
	g.r.probeRound(ctx)
	g.r.pass(ctx)
	if _, ok := g.st.ready[id]; ok {
		t.Fatal("ready on an answer taken before the repeated ack")
	}
	// The next round asks the new stream's node again and counts it.
	g.now = g.now.Add(ProbeEvery)
	g.r.probeRound(ctx)
	g.r.pass(ctx)
	if _, ok := g.st.ready[id]; !ok {
		t.Fatal("not ready after the answer that follows the repeated ack")
	}
}

// O5-r1-2: the same window in the row. The pass has written the repeated ack at a later time, so the probe's write over the old ack is refused and
// seen_at stays clear until the node is asked again.
func TestASightingTakenBeforeARepeatedAckDoesNotWriteSeenAt(t *testing.T) {
	g := newRig(t, 1)
	id := g.addChallenge("_acme-challenge."+testZone, "V")
	g.r.pass(ctx)
	g.pr.serves[g.nodeIP[g.node(0)]] = []string{"V"}
	g.ack(id, g.node(0))
	g.r.pass(ctx)
	g.pr.during = func() {
		g.pr.during = nil
		g.now = g.now.Add(time.Second)
		g.r.Opened(g.node(0))
		g.ack(id, g.node(0))
		g.r.recordAcks(ctx, g.now)
	}
	g.r.probeRound(ctx)
	if g.st.acks[[2]uuid.UUID{id, g.node(0)}] {
		t.Fatal("seen_at was written over a newer ack")
	}
}

// O5-r1-2: ready_at is not set on marks a repeated ack reset after the pass decided. B is ready by its marks; the write of A's needed set, which
// comes first, is the moment B's node reconnects.
func TestAReadyDecisionIsTakenAgainBeforeItIsWritten(t *testing.T) {
	g := newRig(t, 1)
	a, b := uuid.UUID{1}, uuid.UUID{2} // the pass works in id order
	g.st.rows = append(g.st.rows, store.AcmeChallengeHub{
		AcmeChallenge: store.AcmeChallenge{ID: b, OrderID: uuid.New(), FQDN: "_acme-challenge.verify." + testZone, ExpiresAt: g.now.Add(30 * time.Minute)},
		Value:         "B",
	})
	g.r.pass(ctx)
	g.pr.serves[g.nodeIP[g.node(0)]] = []string{"B"}
	g.ack(b, g.node(0))
	g.r.pass(ctx)
	g.r.probeRound(ctx)
	// A is new, so its needed set is written in the pass that would make B ready.
	g.st.rows = append(g.st.rows, store.AcmeChallengeHub{
		AcmeChallenge: store.AcmeChallenge{ID: a, OrderID: uuid.New(), FQDN: "_acme-challenge." + testZone, ExpiresAt: g.now.Add(30 * time.Minute)},
		Value:         "A",
	})
	g.st.onNeeded = func(c uuid.UUID) {
		if c != a {
			return
		}
		g.st.onNeeded = nil
		g.r.Opened(g.node(0))
		g.ack(b, g.node(0))
	}
	g.r.pass(ctx)
	if _, ok := g.st.ready[b]; ok {
		t.Fatal("ready_at was written on a mark the repeated ack had reset")
	}
	if g.st.onNeeded != nil {
		t.Fatal("the write of A's needed set never ran")
	}
}
