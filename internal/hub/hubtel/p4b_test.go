package hubtel

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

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
	if len(ps.closes()) != before {
		t.Fatal("a fault that ended a moment ago was closed before NodeClearAfter")
	}
	w.clk.add(NodeClearAfter)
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
	w.clk.add(NodeClearAfter)
	beat(w, n, func(h *hubv1.Heartbeat) {
		h.Locations = []*hubv1.LocationHealth{{Location: 4, Healthy: true}, {Location: 7, Healthy: true}}
	})
	if got := ps.closes()[before:]; len(got) != 1 || got[0] != "location_down/"+n.String() {
		t.Fatalf("closed %v", got)
	}
}

func alertCount(ps *p4bStore, kind store.HubAlertKind) int {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	n := 0
	for _, k := range ps.alerts {
		if k == kind {
			n++
		}
	}
	return n
}

// G-PG1-19: a version with no success is the first minutes of an upgrade that goes well, as well as one that did not take. It is
// blocked when the node names the configs the new release refused, or when it has stayed so for UpgradeBlockedAfter.
func TestUpgradeThatDidNotTakeIsTheBlockedAlert(t *testing.T) {
	n := id(1)
	trying := func(h *hubv1.Heartbeat) {
		h.XrayUpgrade = &hubv1.XrayUpgradeState{Fetched: "v26.11.9", Version: "v26.11.9", Ok: false}
	}
	w, ps := newP4bWorld(t)
	beat(w, n, trying)
	w.clk.add(UpgradeBlockedAfter - time.Second)
	beat(w, n, trying)
	if c := alertCount(ps, store.HubAlertXrayUpgradeBlocked); c != 0 {
		t.Fatalf("an upgrade in progress was reported blocked (%d)", c)
	}
	w.clk.add(time.Second)
	beat(w, n, trying)
	if c := alertCount(ps, store.HubAlertXrayUpgradeBlocked); c != 1 {
		t.Fatalf("an upgrade with no success for %s raised %d alerts, want 1", UpgradeBlockedAfter, c)
	}
	// The same upgrade, ending well: no alert at all, however long the switch took before it.
	w3, ps3 := newP4bWorld(t)
	beat(w3, n, trying)
	w3.clk.add(UpgradeBlockedAfter - time.Minute)
	beat(w3, n, func(h *hubv1.Heartbeat) {
		h.XrayUpgrade = &hubv1.XrayUpgradeState{Version: "v26.11.9", Ok: true}
	})
	w3.clk.add(time.Hour)
	beat(w3, n, func(h *hubv1.Heartbeat) {
		h.XrayUpgrade = &hubv1.XrayUpgradeState{Version: "v26.11.9", Ok: true}
	})
	if c := alertCount(ps3, store.HubAlertXrayUpgradeBlocked); c != 0 {
		t.Fatalf("an upgrade that took raised %d alerts", c)
	}
	// Failed ids are the node's own word that the release was refused: no wait.
	w4, ps4 := newP4bWorld(t)
	beat(w4, n, func(h *hubv1.Heartbeat) {
		h.XrayUpgrade = &hubv1.XrayUpgradeState{Version: "v26.11.9", FailedIds: [][]byte{bytes16(9)}}
	})
	if c := alertCount(ps4, store.HubAlertXrayUpgradeBlocked); c != 1 {
		t.Fatalf("an upgrade with failed ids raised %d alerts, want 1", c)
	}
	// An upgrade that was fetched and not yet tried is not blocked.
	w2, ps2 := newP4bWorld(t)
	beat(w2, n, func(h *hubv1.Heartbeat) { h.XrayUpgrade = &hubv1.XrayUpgradeState{Fetched: "v26.11.9"} })
	w2.clk.add(time.Hour)
	beat(w2, n, func(h *hubv1.Heartbeat) { h.XrayUpgrade = &hubv1.XrayUpgradeState{Fetched: "v26.11.9"} })
	if c := alertCount(ps2, store.HubAlertXrayUpgradeBlocked); c != 0 {
		t.Fatalf("a bundle that waits raised %d alerts", c)
	}
}

// GP-r1-5: a blocked upgrade with no failed ids stays blocked across a silence long enough for the hub to forget the node. The wait
// of UpgradeBlockedAfter began again on the return and the alert was closed after NodeClearAfter, then raised as a new row.
func TestBlockedUpgradeSurvivesTheNodeBeingForgotten(t *testing.T) {
	n := id(1)
	trying := func(h *hubv1.Heartbeat) {
		h.XrayUpgrade = &hubv1.XrayUpgradeState{Fetched: "v26.11.9", Version: "v26.11.9", Ok: false}
	}
	w, ps := newP4bWorld(t)
	beat(w, n, trying)
	w.clk.add(UpgradeBlockedAfter)
	beat(w, n, trying)
	if c := alertCount(ps, store.HubAlertXrayUpgradeBlocked); c != 1 {
		t.Fatalf("blocked upgrade raised %d alerts, want 1", c)
	}
	w.tel.forgetP4b(n) // what ten minutes of silence does
	base := len(ps.closes())
	for i := 0; i < 8; i++ {
		w.clk.add(time.Minute)
		beat(w, n, trying)
	}
	if got := len(ps.closes()) - base; got != 0 {
		t.Fatalf("the alert of an upgrade that is still blocked was closed %d times after the node returned", got)
	}
	if c := alertCount(ps, store.HubAlertXrayUpgradeBlocked); c != 1 {
		t.Fatalf("a return raised the blocked upgrade again (%d rows)", c)
	}
}

// G-PG1-23: a fault that comes and goes costs one row while it comes back inside NodeClearAfter, not an insert and a close for each
// cycle; an end that lasts is closed, and a return after it is a new row.
func TestAFlappingFaultCostsOneRowNotOnePerCycle(t *testing.T) {
	w, ps := newP4bWorld(t)
	n := id(1)
	all := []hubv1.NodeFault{hubv1.NodeFault_NODE_FAULT_NFT_FAILED, hubv1.NodeFault_NODE_FAULT_XRAY_DOWN, hubv1.NodeFault_NODE_FAULT_BLOCK_KEY_MISSING,
		hubv1.NodeFault_NODE_FAULT_GRANTS_FULL, hubv1.NodeFault_NODE_FAULT_XRAY_STUCK}
	beat(w, n, nil) // the first look closes what an earlier run left
	base := len(ps.closes())
	for i := 0; i < 50; i++ {
		beat(w, n, func(h *hubv1.Heartbeat) { h.Faults = all })
		w.clk.add(time.Second)
		beat(w, n, nil)
		w.clk.add(time.Second)
	}
	for _, k := range []store.HubAlertKind{store.HubAlertNFTFailed, store.HubAlertXrayDown, store.HubAlertBlockKeyMissing, store.HubAlertGrantsFull, store.HubAlertXrayStuck} {
		if c := alertCount(ps, k); c != 1 {
			t.Fatalf("%s raised %d times over 50 cycles, want 1", k, c)
		}
	}
	if got := len(ps.closes()) - base; got != 0 {
		t.Fatalf("%d closes while the faults kept coming back", got)
	}
	// It ends for good: closed once, after the wait, and a later return is a new row.
	beat(w, n, nil)
	w.clk.add(NodeClearAfter)
	beat(w, n, nil)
	if got := len(ps.closes()) - base; got != 5 {
		t.Fatalf("%d closes after the faults ended, want 5", got)
	}
	beat(w, n, func(h *hubv1.Heartbeat) { h.Faults = all })
	if c := alertCount(ps, store.HubAlertXrayDown); c != 2 {
		t.Fatalf("xray_down raised %d times after it came back, want 2", c)
	}
}

// G-PG1-21: the hub reads at most as many locations as the wire allows a node to report (MaxHeartbeatLocations). The test feeds the hub a list the validator would refuse, to prove the hub holds its own bound too.
func TestAHeartbeatWithManyLocationsIsReadOnlyToTheBound(t *testing.T) {
	w, _ := newP4bWorld(t)
	n := id(1)
	beat(w, n, func(h *hubv1.Heartbeat) {
		for i := uint32(0); i < 5000; i++ {
			h.Locations = append(h.Locations, &hubv1.LocationHealth{Location: i + 1, Healthy: false})
		}
	})
	w.tel.mu.Lock()
	got := len(w.tel.p4b.down[n])
	w.tel.mu.Unlock()
	if got != maxLocationsJudged {
		t.Fatalf("the hub kept %d locations of the node, want %d", got, maxLocationsJudged)
	}
}

// G-PG1-24: a node that has left the membership raises nothing, and what this process raised for it before is ended.
func TestANodeThatLeftTheMembershipRaisesNothingAndItsAlertsEnd(t *testing.T) {
	w, ps := newP4bWorld(t)
	a, b := id(1), id(2)
	members := []uuid.UUID{a, b}
	known := true
	w.tel = New(Config{Trackers: w.tr, Store: ps, Outside: ps, Directory: w.dir, Now: w.clk.now,
		Live: func() ([]uuid.UUID, bool) { return members, known }})
	down := func(h *hubv1.Heartbeat) { h.Faults = []hubv1.NodeFault{hubv1.NodeFault_NODE_FAULT_XRAY_DOWN} }
	beat(w, a, down)
	beat(w, b, down)
	if c := alertCount(ps, store.HubAlertXrayDown); c != 2 {
		t.Fatalf("raised %d times for two live nodes", c)
	}
	// B is revoked: its next Heartbeat says every fault, and nothing is raised for it. A third node never was a member.
	members = []uuid.UUID{a}
	beat(w, id(3), down)
	if c := alertCount(ps, store.HubAlertXrayDown); c != 2 {
		t.Fatalf("a node that is not a member raised an alert (%d)", c)
	}
	// What was raised for B before it left is ended by the next pass, with no Heartbeat of B's.
	before := len(ps.closes())
	w.tel.BeatPass(context.Background())
	settleAlerts(w)
	got := ps.closes()[before:]
	if len(got) != 1 || got[0] != "xray_down/"+b.String() {
		t.Fatalf("closed %v, want only B's xray_down", got)
	}
	// A hub that has no membership yet knows nothing: it ends nothing.
	known = false
	w.tel.BeatPass(context.Background())
	settleAlerts(w)
	if len(ps.closes()) != before+1 {
		t.Fatal("an alert was ended with no membership loaded")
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
	// A's Endpoint with a profile of B: the tenant is still the Endpoint's, and the profile goes to the store as the node named it, so
	// the foreign key can refuse the pair (the store test proves that it does). The fake knows tb by that profile's id, so a hub that
	// took the tenant from the profile would file under tb. Mutation caught: a tenant looked up by anything but the Endpoint.
	foreignProfile := id(6)
	ps.tenants[foreignProfile] = tb
	req(node, foreignProfile)
	if len(ps.unblock) != 2 || ps.unbTn[1] != ta || ps.unblock[1].Profile != foreignProfile || ps.unblock[1].Endpoint != ep {
		t.Fatalf("filed %+v under %v, want the second under the Endpoint's tenant %v", ps.unblock, ps.unbTn, ta)
	}
	profile5 := id(5)
	// The root name is not a name that can be blocked.
	w.tel.Offer(node, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_BlockUnblockRequest{BlockUnblockRequest: &hubv1.BlockUnblockRequest{
		EndpointId: ep[:], ProfileId: profile5[:], QnameWire: []byte{0}, At: w.clk.now().Unix()}}})
	w.tel.Drain(context.Background())
	if len(ps.unblock) != 2 {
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

func bytes16(b byte) []byte { u := id(b); return u[:] }

// G-XG-32: a fault a newer shared defines is not an alert of any known kind, and it does not stop the rest of the Heartbeat from being
// judged. It is counted for every Heartbeat and written to the log once for a node and value.
func TestUnknownFaultIsKeptCountedAndLoggedOnce(t *testing.T) {
	var logs bytes.Buffer
	w, ps := newP4bWorld(t)
	w.tel = New(Config{Trackers: w.tr, Store: ps, Outside: ps, Directory: w.dir, Now: w.clk.now, Log: slog.New(slog.NewTextHandler(&logs, nil))})
	a, b := id(1), id(2)
	const unknown = hubv1.NodeFault(99)
	for i := 0; i < 5; i++ {
		beat(w, a, func(h *hubv1.Heartbeat) {
			h.Faults = []hubv1.NodeFault{unknown, hubv1.NodeFault_NODE_FAULT_XRAY_DOWN}
		})
	}
	beat(w, b, func(h *hubv1.Heartbeat) { h.Faults = []hubv1.NodeFault{unknown, 100} })
	if got := w.tel.Stats()["unknown_fault"]; got != 7 {
		t.Errorf("unknown_fault is %d, want 7", got)
	}
	// The known fault beside the unknown one was judged as usual: one xray_down alert, and nothing else was raised.
	if c := alertCount(ps, store.HubAlertXrayDown); c != 1 {
		t.Errorf("xray_down raised %d times, want 1", c)
	}
	ps.mu.Lock()
	total := len(ps.alerts)
	ps.mu.Unlock()
	if total != 1 {
		t.Errorf("%d alerts raised, want only xray_down", total)
	}
	// Once for node a and value 99, and once each for node b's two values.
	if n := strings.Count(logs.String(), "does not know"); n != 3 {
		t.Errorf("%d log lines, want 3:\n%s", n, logs.String())
	}
	if strings.Contains(logs.String(), "level=ERROR") {
		t.Errorf("an unknown fault was logged as an error")
	}
}

// A node that cycles through values is counted and not remembered past the cap, so its set cannot grow without bound.
func TestUnknownFaultMemoryIsBounded(t *testing.T) {
	w, _ := newP4bWorld(t)
	n := id(3)
	for i := 0; i < 5; i++ {
		beat(w, n, func(h *hubv1.Heartbeat) {
			h.Faults = nil
			for j := 0; j < wire.MaxHeartbeatFaults; j++ {
				h.Faults = append(h.Faults, hubv1.NodeFault(100+i*wire.MaxHeartbeatFaults+j))
			}
		})
	}
	w.tel.mu.Lock()
	got := len(w.tel.p4b.unknown[n])
	w.tel.mu.Unlock()
	if got != wire.MaxHeartbeatFaults {
		t.Errorf("%d values remembered, want %d", got, wire.MaxHeartbeatFaults)
	}
	if c := w.tel.Stats()["unknown_fault"]; c != 5*wire.MaxHeartbeatFaults {
		t.Errorf("unknown_fault is %d", c)
	}
}

// G-PG1-19: an upgrade the node reports as blocked is the alert at once, with no wait and no failed ids. A node that never sets the flag
// is still judged by the wait (TestUpgradeThatDidNotTakeIsTheBlockedAlert).
func TestBlockedUpgradeRaisesAtOnce(t *testing.T) {
	w, ps := newP4bWorld(t)
	n := id(1)
	beat(w, n, func(h *hubv1.Heartbeat) {
		h.XrayUpgrade = &hubv1.XrayUpgradeState{Fetched: "v26.11.9", Version: "v26.11.9", Blocked: true}
	})
	if c := alertCount(ps, store.HubAlertXrayUpgradeBlocked); c != 1 {
		t.Fatalf("a blocked upgrade raised %d alerts, want 1", c)
	}
	// It ends when the node reports success; the same node later under the wait rule stays quiet for a fresh try.
	beat(w, n, func(h *hubv1.Heartbeat) { h.XrayUpgrade = &hubv1.XrayUpgradeState{Version: "v26.11.9", Ok: true} })
	w.clk.add(NodeClearAfter)
	beat(w, n, func(h *hubv1.Heartbeat) { h.XrayUpgrade = &hubv1.XrayUpgradeState{Version: "v26.11.9", Ok: true} })
	found := false
	for _, c := range ps.closes() {
		if strings.HasPrefix(c, string(store.HubAlertXrayUpgradeBlocked)+"/") {
			found = true
		}
	}
	if !found {
		t.Error("the alert did not close when the upgrade took")
	}
}

// The Xray page reads a stopped core from version_info.xray_down, not from the alert row (P4bXS r2-1): an admin who acknowledges the alert
// closes the row while the node still reports the fault. Fails if beatOf stops writing the flag, if p4bKey leaves it out (the change would
// wait for the 30 s pace), or if it stays true after the fault ends.
func TestVersionInfoCarriesTheXrayDownFaultAndWritesItAtOnce(t *testing.T) {
	w, ps := newP4bWorld(t)
	n := id(1)
	send := func(faults ...hubv1.NodeFault) {
		t.Helper()
		w.clk.add(time.Second)
		w.tr.Take(n, hb(w, func(h *hubv1.Heartbeat) { h.XrayVersion = "v26.11.9"; h.Faults = faults }))
		w.tel.BeatPass(context.Background())
	}
	last := func(writes int) string {
		t.Helper()
		if len(ps.beats) != writes {
			t.Fatalf("%d beat writes, want %d (a change of the fault is written at once, not at the 30 s pace)", len(ps.beats), writes)
		}
		return string(ps.beats[writes-1].VersionInfo)
	}
	send()
	if vi := last(1); !contains(vi, `"xray_down":false`) {
		t.Fatalf("version_info %s", vi)
	}
	send(hubv1.NodeFault_NODE_FAULT_XRAY_DOWN)
	if vi := last(2); !contains(vi, `"xray_down":true`) {
		t.Fatalf("version_info %s lacks xray_down true", vi)
	}
	// Another fault beside it does not make it true by itself, and the same report again is no new write.
	send(hubv1.NodeFault_NODE_FAULT_XRAY_DOWN)
	last(2)
	send(hubv1.NodeFault_NODE_FAULT_NFT_FAILED)
	if vi := last(3); !contains(vi, `"xray_down":false`) {
		t.Fatalf("version_info %s: xray_down stayed true after the fault ended", vi)
	}
}

// The Xray page says why a core is stopped from version_info.nft_failed (P4bXS2): while the guard is off after a failed apply the agent keeps both
// slots stopped with no xray_down fault. Fails if beatOf stops writing the flag, if p4bKey leaves it out (the change would wait for the 30 s
// pace), if it is confused with xray_down, or if it stays true after the fault ends.
func TestVersionInfoCarriesTheNftFailedFaultAndWritesItAtOnce(t *testing.T) {
	w, ps := newP4bWorld(t)
	n := id(1)
	send := func(faults ...hubv1.NodeFault) {
		t.Helper()
		w.clk.add(time.Second)
		w.tr.Take(n, hb(w, func(h *hubv1.Heartbeat) { h.XrayVersion = "v26.11.9"; h.Faults = faults }))
		w.tel.BeatPass(context.Background())
	}
	last := func(writes int) string {
		t.Helper()
		if len(ps.beats) != writes {
			t.Fatalf("%d beat writes, want %d (a change of the fault is written at once, not at the 30 s pace)", len(ps.beats), writes)
		}
		return string(ps.beats[writes-1].VersionInfo)
	}
	send()
	if vi := last(1); !contains(vi, `"nft_failed":false`) {
		t.Fatalf("version_info %s", vi)
	}
	send(hubv1.NodeFault_NODE_FAULT_NFT_FAILED)
	if vi := last(2); !contains(vi, `"nft_failed":true`) || !contains(vi, `"xray_down":false`) {
		t.Fatalf("version_info %s: want nft_failed true and xray_down false", vi)
	}
	send(hubv1.NodeFault_NODE_FAULT_NFT_FAILED)
	last(2)
	send(hubv1.NodeFault_NODE_FAULT_XRAY_DOWN)
	if vi := last(3); !contains(vi, `"nft_failed":false`) || !contains(vi, `"xray_down":true`) {
		t.Fatalf("version_info %s: nft_failed stayed true after the fault ended, or xray_down was lost", vi)
	}
}
