package hubtel

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// p4bStore is the fake store with the three P4b doors: the close of an alert, the writer of config states, and the block page ones.
type p4bStore struct {
	*fakeStore
	mu2     sync.Mutex
	closed  []string // kind/node of every close
	states  map[uuid.UUID][][]store.ConfigState
	unblock []store.HubUnblock
	unbTn   []uuid.UUID
	root    []byte
	rootSPK []byte
}

func newP4bStore() *p4bStore {
	return &p4bStore{fakeStore: newFake(), states: map[uuid.UUID][][]store.ConfigState{}}
}

func (s *p4bStore) HubAlertClose(_ context.Context, kind string, node uuid.UUID) (int, error) {
	s.mu2.Lock()
	s.closed = append(s.closed, kind+"/"+node.String())
	s.mu2.Unlock()
	return 1, nil
}

func (s *p4bStore) HubConfigStates(_ context.Context, node uuid.UUID, in []store.ConfigState) (int, error) {
	s.mu2.Lock()
	s.states[node] = append(s.states[node], in)
	s.mu2.Unlock()
	return len(in), nil
}

func (s *p4bStore) HubBlockRootCert(_ context.Context, _ uuid.UUID) ([]byte, []byte, bool, error) {
	return s.root, s.rootSPK, s.root != nil, nil
}

func (s *p4bStore) HubUnblockAdd(_ context.Context, tn uuid.UUID, in store.HubUnblock) (store.HubUnblockOutcome, error) {
	s.mu2.Lock()
	defer s.mu2.Unlock()
	s.unblock, s.unbTn = append(s.unblock, in), append(s.unbTn, tn)
	return store.UnblockAdded, nil
}

func (s *p4bStore) closes() []string {
	s.mu2.Lock()
	defer s.mu2.Unlock()
	return append([]string(nil), s.closed...)
}

func newP4bWorld(t *testing.T) (*world, *p4bStore) {
	t.Helper()
	w := newWorld(t)
	ps := newP4bStore()
	w.fs = ps.fakeStore
	w.tel = New(Config{Trackers: w.tr, Store: ps, Outside: ps, Directory: w.dir, Now: w.clk.now})
	return w, ps
}

// settle works the alert queue on this goroutine, as alertLoop would.
func settleAlerts(w *world) {
	for {
		select {
		case a := <-w.tel.alerts:
			w.tel.write(context.Background(), a)
		default:
			return
		}
	}
}

func beat(w *world, node uuid.UUID, mut func(*hubv1.Heartbeat)) {
	w.tel.Offer(node, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: hb(w, mut)}})
	settleAlerts(w)
}

func TestEachFaultRaisesOnceOverTenHeartbeatsAndClosesWhenItEnds(t *testing.T) {
	w, ps := newP4bWorld(t)
	n := id(1)
	faults := []hubv1.NodeFault{hubv1.NodeFault_NODE_FAULT_NFT_FAILED, hubv1.NodeFault_NODE_FAULT_XRAY_DOWN, hubv1.NodeFault_NODE_FAULT_BLOCK_KEY_MISSING,
		hubv1.NodeFault_NODE_FAULT_GRANTS_FULL, hubv1.NodeFault_NODE_FAULT_XRAY_STUCK}
	// The first Heartbeat after the hub's start, with no fault: each kind is closed once, whatever an earlier run left open.
	beat(w, n, nil)
	if got := len(ps.closes()); got != len(nodeKinds()) {
		t.Fatalf("the first look closed %d kinds, want %d", got, len(nodeKinds()))
	}
	before := len(ps.closes())
	beat(w, n, nil)
	if len(ps.closes()) != before {
		t.Fatal("a later Heartbeat with nothing wrong closed again")
	}
	for i := 0; i < 10; i++ {
		beat(w, n, func(h *hubv1.Heartbeat) { h.Faults = faults })
	}
	ps.mu.Lock()
	raised := map[store.HubAlertKind]int{}
	for _, k := range ps.alerts {
		raised[k]++
	}
	ps.mu.Unlock()
	for _, k := range []store.HubAlertKind{store.HubAlertNFTFailed, store.HubAlertXrayDown, store.HubAlertBlockKeyMissing, store.HubAlertGrantsFull, store.HubAlertXrayStuck} {
		if raised[k] != 1 {
			t.Fatalf("%s raised %d times over ten Heartbeats", k, raised[k])
		}
	}
	// One fault ends: that kind alone is closed, with the node's id as the key.
	beat(w, n, func(h *hubv1.Heartbeat) { h.Faults = faults[1:] })
	got := ps.closes()[before:]
	if len(got) != 1 || got[0] != "nft_failed/"+n.String() {
		t.Fatalf("closed %v", got)
	}
	// And it comes back, as a new alert, when the condition appears again (an acknowledged row was closed with the rest).
	beat(w, n, func(h *hubv1.Heartbeat) { h.Faults = faults })
	ps.mu.Lock()
	again := 0
	for _, k := range ps.alerts {
		if k == store.HubAlertNFTFailed {
			again++
		}
	}
	ps.mu.Unlock()
	if again != 2 {
		t.Fatalf("nft_failed raised %d times, want 2", again)
	}
}

func TestAnotherNodesFaultIsNotThisNodes(t *testing.T) {
	w, ps := newP4bWorld(t)
	a, b := id(1), id(2)
	beat(w, a, func(h *hubv1.Heartbeat) { h.Faults = []hubv1.NodeFault{hubv1.NodeFault_NODE_FAULT_XRAY_DOWN} })
	beat(w, b, nil)
	for _, c := range ps.closes() {
		if c == "xray_down/"+a.String() {
			t.Fatal("A's alert was closed by B's Heartbeat")
		}
	}
	ps.mu.Lock()
	n := 0
	for _, k := range ps.alerts {
		if k == store.HubAlertXrayDown {
			n++
		}
	}
	ps.mu.Unlock()
	if n != 1 {
		t.Fatalf("xray_down raised %d times", n)
	}
}

func TestLocationDownNeedsTenMinutesAndEndsWhenEveryLocationIsHealthy(t *testing.T) {
	w, ps := newP4bWorld(t)
	n := id(1)
	down := func(h *hubv1.Heartbeat) {
		h.Locations = []*hubv1.LocationHealth{{Location: 4, Healthy: false}, {Location: 7, Healthy: true}}
	}
	beat(w, n, down)
	w.clk.add(9 * time.Minute)
	beat(w, n, down)
	count := func() int {
		ps.mu.Lock()
		defer ps.mu.Unlock()
		c := 0
		for _, k := range ps.alerts {
			if k == store.HubAlertLocationDown {
				c++
			}
		}
		return c
	}
	if count() != 0 {
		t.Fatal("raised before 10 minutes")
	}
	w.clk.add(2 * time.Minute)
	beat(w, n, down)
	if count() != 1 {
		t.Fatalf("raised %d times after 11 minutes", count())
	}
	before := len(ps.closes())
	beat(w, n, func(h *hubv1.Heartbeat) {
		h.Locations = []*hubv1.LocationHealth{{Location: 4, Healthy: true}, {Location: 7, Healthy: true}}
	})
	if got := ps.closes()[before:]; len(got) != 1 || got[0] != "location_down/"+n.String() {
		t.Fatalf("closed %v", got)
	}
}

func TestUpgradeThatDidNotTakeIsTheBlockedAlert(t *testing.T) {
	w, ps := newP4bWorld(t)
	n := id(1)
	beat(w, n, func(h *hubv1.Heartbeat) {
		h.XrayUpgrade = &hubv1.XrayUpgradeState{Fetched: "v26.11.9", Version: "v26.11.9", Ok: false}
	})
	ps.mu.Lock()
	got := ps.alerts
	ps.mu.Unlock()
	if len(got) != 1 || got[0] != store.HubAlertXrayUpgradeBlocked {
		t.Fatalf("alerts %v", got)
	}
	// An upgrade that was fetched and not yet tried is not blocked.
	w2, ps2 := newP4bWorld(t)
	beat(w2, n, func(h *hubv1.Heartbeat) { h.XrayUpgrade = &hubv1.XrayUpgradeState{Fetched: "v26.11.9"} })
	ps2.mu.Lock()
	defer ps2.mu.Unlock()
	if len(ps2.alerts) != 0 {
		t.Fatalf("alerts %v for a bundle that waits", ps2.alerts)
	}
}

func state(idb byte, k hubv1.XrayConfigStateKind, healthy bool, lat uint32) *hubv1.XrayConfigState {
	u := id(idb)
	return &hubv1.XrayConfigState{Id: u[:], State: k, Healthy: healthy, LatencyMs: lat}
}

func TestConfigStatesAreWrittenEvery30SecondsOrAtOnceOnAChange(t *testing.T) {
	w, ps := newP4bWorld(t)
	n := id(1)
	rep := func(k hubv1.XrayConfigStateKind, lat uint32) {
		w.tel.Offer(n, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: hb(w, func(h *hubv1.Heartbeat) {
			h.XrayConfigs = []*hubv1.XrayConfigState{state(9, k, true, lat)}
		})}})
		w.tel.StatePass(context.Background())
	}
	rep(hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_APPLIED, 40)
	w.clk.add(5 * time.Second)
	rep(hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_APPLIED, 90) // the latency alone moves: no write inside 30 s
	if len(ps.states[n]) != 1 {
		t.Fatalf("%d writes after a latency change", len(ps.states[n]))
	}
	w.clk.add(5 * time.Second)
	rep(hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_REFUSED, 90) // a change of state is written at once
	if len(ps.states[n]) != 2 || ps.states[n][1][0].State != "refused" {
		t.Fatalf("%d writes after a state change", len(ps.states[n]))
	}
	w.clk.add(31 * time.Second)
	rep(hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_REFUSED, 120)
	if len(ps.states[n]) != 3 || *ps.states[n][2][0].LatencyMS != 120 {
		t.Fatalf("%d writes after 30 s", len(ps.states[n]))
	}
}

func TestVersionInfoCarriesTheNodeStateAndTheThreeFieldsAreWrittenAtOnce(t *testing.T) {
	w, ps := newP4bWorld(t)
	n := id(1)
	w.tr.Take(n, hb(w, func(h *hubv1.Heartbeat) {
		h.XrayVersion = "v26.11.9"
		h.Proxy = &hubv1.ProxyState{Listening: true, OpenConnections: 5}
	}))
	w.tel.BeatPass(context.Background())
	w.clk.add(time.Second)
	w.tr.Take(n, hb(w, func(h *hubv1.Heartbeat) {
		h.XrayVersion = "v26.11.9"
		h.Proxy = &hubv1.ProxyState{Listening: true, OpenConnections: 6}
	}))
	w.tel.BeatPass(context.Background())
	if len(ps.beats) != 1 {
		t.Fatalf("a count of connections was written inside 30 s: %d writes", len(ps.beats))
	}
	w.clk.add(time.Second)
	w.tr.Take(n, hb(w, func(h *hubv1.Heartbeat) {
		h.XrayVersion = "v26.11.9"
		h.BindError = hubv1.BindError_BIND_ERROR_DNS_FAILED
	}))
	w.tel.BeatPass(context.Background())
	if len(ps.beats) != 2 {
		t.Fatalf("a bind error waited for the 30 s: %d writes", len(ps.beats))
	}
	vi := string(ps.beats[1].VersionInfo)
	for _, want := range []string{`"bind_error":"dns_failed"`, `"xray_version":"v26.11.9"`} {
		if !contains(vi, want) {
			t.Fatalf("version_info %s lacks %s", vi, want)
		}
	}
	if !contains(string(ps.beats[0].VersionInfo), `"proxy":{"listening":true,"open_connections":5}`) {
		t.Fatalf("version_info %s", ps.beats[0].VersionInfo)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func qwire(t *testing.T, s string) []byte {
	t.Helper()
	n, err := names.FromString(s)
	if err != nil {
		t.Fatal(err)
	}
	return n.Wire()
}

func TestAnUnblockRequestIsFiledUnderTheEndpointsTenantAndPairRuleFirst(t *testing.T) {
	w, ps := newP4bWorld(t)
	node, other, ep, ta, tb := id(1), id(2), id(3), id(7), id(8)
	w.dir.pair[ep] = []uuid.UUID{node}
	ps.tenants[ep] = ta
	req := func(from uuid.UUID, profile uuid.UUID) {
		w.tel.Offer(from, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_BlockUnblockRequest{BlockUnblockRequest: &hubv1.BlockUnblockRequest{
			EndpointId: ep[:], ProfileId: profile[:], QnameWire: qwire(t, "Blocked.Example"), Message: "please", At: w.clk.now().Unix()}}})
		w.tel.Drain(context.Background())
	}
	req(other, id(5)) // a node outside the Endpoint's pair
	if len(ps.unblock) != 0 || w.tel.dropPair.n.Load() != 1 {
		t.Fatalf("a node outside the pair filed a request: %d", len(ps.unblock))
	}
	req(node, id(5))
	if len(ps.unblock) != 1 || ps.unbTn[0] != ta || ps.unblock[0].QName != "blocked.example" || ps.unblock[0].Message != "please" || ps.unblock[0].Endpoint != ep {
		t.Fatalf("filed %+v under %v", ps.unblock, ps.unbTn)
	}
	// A tenant B that is not the Endpoint's is never used: the tenant is the store's lookup, whatever the profile says.
	if ps.unbTn[0] == tb {
		t.Fatal("filed under another tenant")
	}
	profile5 := id(5)
	// The root name is not a name that can be blocked.
	w.tel.Offer(node, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_BlockUnblockRequest{BlockUnblockRequest: &hubv1.BlockUnblockRequest{
		EndpointId: ep[:], ProfileId: profile5[:], QnameWire: []byte{0}, At: w.clk.now().Unix()}}})
	w.tel.Drain(context.Background())
	if len(ps.unblock) != 1 {
		t.Fatal("the root was filed")
	}
	_ = commonv1.Protocol_PROTOCOL_UDP
}

type fakeKeys struct {
	present bool
	sent    []uuid.UUID
}

func (f *fakeKeys) Present(uuid.UUID, []byte) bool { return f.present }
func (f *fakeKeys) Send(_ context.Context, node, tenant uuid.UUID, _ []byte) error {
	f.sent = append(f.sent, tenant)
	return nil
}

func TestABlockKeyRequestIsAnsweredForTheEndpointsAccountOnlyToItsPair(t *testing.T) {
	w, ps := newP4bWorld(t)
	keys := &fakeKeys{present: true}
	w.tel = New(Config{Trackers: w.tr, Store: ps, Outside: ps, Directory: w.dir, Now: w.clk.now, BlockKeys: keys})
	node, other, ep, ta := id(1), id(2), id(3), id(7)
	w.dir.pair[ep] = []uuid.UUID{node}
	ps.tenants[ep] = ta
	ps.root, ps.rootSPK = []byte{1}, []byte{2}
	ask := func(from uuid.UUID) {
		w.tel.Offer(from, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_BlockKeyRequest{BlockKeyRequest: &hubv1.BlockKeyRequest{EndpointId: ep[:]}}})
		w.tel.Drain(context.Background())
	}
	ask(other)
	if len(keys.sent) != 0 {
		t.Fatal("a node outside the pair got a key")
	}
	ask(node)
	if len(keys.sent) != 1 || keys.sent[0] != ta {
		t.Fatalf("sent for %v", keys.sent)
	}
	// A root of another block_root_key is not signed under, and a row with no root yet gets nothing.
	keys.present = false
	w.clk.add(time.Minute)
	ask(node)
	ps.root = nil
	keys.present = true
	w.clk.add(time.Minute)
	ask(node)
	if len(keys.sent) != 1 {
		t.Fatalf("sent %d times, want once", len(keys.sent))
	}
}

// B7-r1-6: a raise the full alert queue refused must not be remembered as raised. The first Heartbeat after a start queues a resolve
// for each kind that does not hold, so a burst of nodes fills the queue; when the resolve that undoes the refused raise is refused
// too, the key used to be marked raised with no row behind it and the fault never alerted while it lasted.
func TestARaiseTheFullQueueRefusedIsAskedAgainWhileTheFaultLasts(t *testing.T) {
	w, ps := newP4bWorld(t)
	n := id(1)
	for i := 0; i < cap(w.tel.alerts); i++ {
		w.tel.alerts <- alertReq{severity: "info", kind: store.HubAlertQuarantineTwoNodes}
	}
	down := func(h *hubv1.Heartbeat) { h.Faults = []hubv1.NodeFault{hubv1.NodeFault_NODE_FAULT_XRAY_DOWN} }
	w.tel.Offer(n, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: hb(w, down)}})
	// The writer catches up: the queue is empty again, and the node's next Heartbeat still reports the fault.
	settleAlerts(w)
	beat(w, n, down)
	ps.mu.Lock()
	raised := 0
	for _, k := range ps.alerts {
		if k == store.HubAlertXrayDown {
			raised++
		}
	}
	ps.mu.Unlock()
	if raised != 1 {
		t.Fatalf("xray_down raised %d times after a refused raise and a later Heartbeat with the fault, want 1", raised)
	}
	beat(w, n, down)
	ps.mu.Lock()
	again := 0
	for _, k := range ps.alerts {
		if k == store.HubAlertXrayDown {
			again++
		}
	}
	ps.mu.Unlock()
	if again != 1 {
		t.Fatalf("xray_down raised %d times, want it once while the fault lasts", again)
	}
}
