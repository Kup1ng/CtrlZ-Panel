package hubrole

import (
	"context"
	"net/netip"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubprobe"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type fakeStore struct {
	mu    sync.Mutex
	nodes []store.HubRoleNode
	// moved makes HubRoleSet find the addresses changed since the read: it changes nothing, as the guarded UPDATE does.
	moved bool
	sets  int
}

func (f *fakeStore) HubRoleNodes(context.Context) ([]store.HubRoleNode, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]store.HubRoleNode(nil), f.nodes...), nil
}

func (f *fakeStore) HubRoleSet(_ context.Context, n store.HubRoleNode, held bool) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sets++
	if f.moved {
		return false, nil
	}
	for i := range f.nodes {
		if f.nodes[i].ID == n.ID && f.nodes[i].Held != held {
			f.nodes[i].Held = held
			return true, nil
		}
	}
	return false, nil
}

// fakeQuery answers by address and role, as the node would.
type fakeQuery struct {
	mu sync.Mutex
	by map[string]hubprobe.Verdict // "<role> <addr>"
	n  int
}

func (q *fakeQuery) Role(_ context.Context, addr netip.Addr, _ string, role string, _ netip.Addr) hubprobe.Verdict {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.n++
	return q.by[role+" "+addr.String()]
}

type told struct {
	node   uuid.UUID
	held   bool
	digest []byte
}

type rig struct {
	st     *fakeStore
	q      *fakeQuery
	chk    *Check
	told   []told
	raised []map[string]string
	closed []string
	zone   string
}

func newRig(t *testing.T, nodes ...store.HubRoleNode) *rig {
	t.Helper()
	r := &rig{st: &fakeStore{nodes: nodes}, q: &fakeQuery{by: map[string]hubprobe.Verdict{}}, zone: "dns.example.test"}
	r.chk = New(Config{
		Store: r.st, Probe: r.q, Zone: func() string { return r.zone },
		Notify: func(n uuid.UUID, held bool, d []byte) { r.told = append(r.told, told{n, held, d}) },
		Raise: func(sev string, kind store.HubAlertKind, p map[string]string, _ func()) bool {
			if sev != "critical" || kind != store.HubAlertNodeAddressRole {
				t.Errorf("an alert %s %s", sev, kind)
			}
			r.raised = append(r.raised, p)
			return true
		},
		Resolve: func(kind store.HubAlertKind, key string, _ func()) bool {
			if kind != store.HubAlertNodeAddressRole {
				t.Errorf("a resolution of %s", kind)
			}
			r.closed = append(r.closed, key)
			return true
		},
	})
	return r
}

func node(held, free bool) store.HubRoleNode {
	n := store.HubRoleNode{
		ID:      uuid.New(),
		DNSBind: netip.MustParseAddr("10.0.0.1"), DNSAdv: netip.MustParseAddr("203.0.113.1"), Held: held,
	}
	if free {
		n.FreeBind, n.FreeAdv = netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("203.0.113.2")
	}
	return n
}

func (r *rig) rounds(n int) {
	for i := 0; i < n; i++ {
		r.chk.Round(context.Background())
	}
}

func straight(r *rig, n store.HubRoleNode) {
	r.q.by["dns "+n.DNSAdv.String()] = hubprobe.Match
	if n.FreeAdv.IsValid() {
		r.q.by["free "+n.FreeAdv.String()] = hubprobe.Match
	}
}

// Two matching rounds free a node that starts held, and one is not enough; the clear carries the digest of the row's four addresses.
func TestTwoMatchingRoundsFreeAHeldNode(t *testing.T) {
	n := node(true, true)
	r := newRig(t, n)
	straight(r, n)
	r.rounds(1)
	if !r.st.nodes[0].Held || len(r.told) != 1 || !r.told[0].held {
		t.Fatalf("after one matching round: held %v, told %+v", r.st.nodes[0].Held, r.told)
	}
	r.rounds(1)
	if r.st.nodes[0].Held {
		t.Fatal("two matching rounds left the node held")
	}
	last := r.told[len(r.told)-1]
	want := wire.RoleAddrsDigestAddrs(n.DNSBind, n.DNSAdv, n.FreeBind, n.FreeAdv)
	if last.held || string(last.digest) != string(want) || len(last.digest) != 32 {
		t.Fatalf("the clear: %+v, want held=false with the digest of the four addresses", last)
	}
	if len(r.closed) == 0 {
		t.Error("the alert of the node was not ended")
	}
	r.rounds(3)
	if r.st.sets != 1 {
		t.Errorf("%d writes, want 1: a node that is free is not written again", r.st.sets)
	}
	if len(r.told) != 2 {
		t.Errorf("told %d times, want 2 (the first read, the clear): a repeat is not said again", len(r.told))
	}
}

// Two rounds with a mismatch hold a free node and raise one critical alert naming the node and its addresses; one does not.
func TestTwoMismatchingRoundsHoldAndRaiseOnce(t *testing.T) {
	n := node(false, true)
	r := newRig(t, n)
	r.q.by["dns "+n.DNSAdv.String()] = hubprobe.Mismatch
	r.q.by["free "+n.FreeAdv.String()] = hubprobe.Mismatch
	r.rounds(1)
	if r.st.nodes[0].Held || len(r.raised) != 0 {
		t.Fatal("one mismatching round held the node")
	}
	r.rounds(1)
	if !r.st.nodes[0].Held || len(r.raised) != 1 {
		t.Fatalf("two mismatching rounds: held %v, %d alerts", r.st.nodes[0].Held, len(r.raised))
	}
	if p := r.raised[0]; p["key"] != n.ID.String() || p["node_id"] != n.ID.String() || p["dns_advertised_ip"] != "203.0.113.1" || p["free_advertised_ip"] != "203.0.113.2" {
		t.Errorf("the alert names %v", p)
	}
	if last := r.told[len(r.told)-1]; !last.held || last.node != n.ID {
		t.Errorf("the hold was not told: %+v", last)
	}
	r.rounds(4)
	if len(r.raised) != 1 {
		t.Errorf("%d alerts after more mismatching rounds, want one", len(r.raised))
	}
}

// A mismatch on the free address alone holds the node, whatever the DNS address says.
func TestAMismatchOnTheFreeAddressAloneHolds(t *testing.T) {
	n := node(false, true)
	r := newRig(t, n)
	r.q.by["dns "+n.DNSAdv.String()] = hubprobe.Match
	r.q.by["free "+n.FreeAdv.String()] = hubprobe.Mismatch
	r.rounds(2)
	if !r.st.nodes[0].Held {
		t.Fatal("a crossed FREE_IP did not hold the node")
	}
}

// A round with no result is neither: it resets both runs, so a mismatch, a gap and a mismatch hold nothing, and a held node is freed only by
// two matches that follow each other.
func TestNoResultBreaksTheRuns(t *testing.T) {
	n := node(false, true)
	r := newRig(t, n)
	r.q.by["dns "+n.DNSAdv.String()] = hubprobe.Mismatch
	r.q.by["free "+n.FreeAdv.String()] = hubprobe.NoResult
	r.rounds(1)
	r.q.by["dns "+n.DNSAdv.String()] = hubprobe.NoResult
	r.rounds(1)
	r.q.by["dns "+n.DNSAdv.String()] = hubprobe.Mismatch
	r.rounds(1)
	if r.st.nodes[0].Held {
		t.Fatal("a gap between two mismatches still held the node")
	}
	// A held node whose probes keep giving no result stays held; one match, a gap and a match do not free it.
	h := node(true, true)
	r2 := newRig(t, h)
	r2.q.by["dns "+h.DNSAdv.String()] = hubprobe.Match
	r2.q.by["free "+h.FreeAdv.String()] = hubprobe.NoResult
	r2.rounds(5)
	if !r2.st.nodes[0].Held {
		t.Fatal("matching DNS_IP with a silent FREE_IP freed the node")
	}
	straight(r2, h)
	r2.rounds(1)
	r2.q.by["free "+h.FreeAdv.String()] = hubprobe.NoResult
	r2.rounds(1)
	straight(r2, h)
	r2.rounds(1)
	if !r2.st.nodes[0].Held {
		t.Fatal("a match, a gap and a match freed the node")
	}
	r2.rounds(1)
	if r2.st.nodes[0].Held {
		t.Fatal("two matches in a row did not free the node")
	}
}

// A node with no FREE_IP is probed on its DNS_IP only, and two matches free it: the hold defaults to true for every node, so a node with
// no third address needs the probe to be served at all.
func TestANodeWithoutAFreeAddressIsFreedByItsDNSAddress(t *testing.T) {
	n := node(true, false)
	r := newRig(t, n)
	straight(r, n)
	r.rounds(2)
	if r.st.nodes[0].Held {
		t.Fatal("a node with one address stayed held")
	}
	if r.q.n != 2 {
		t.Errorf("%d queries in two rounds, want 2: one address each", r.q.n)
	}
}

// A clear for addresses that moved since the read lifts nothing and says nothing (the guarded UPDATE finds no row).
func TestAClearForMovedAddressesIsNotTold(t *testing.T) {
	n := node(true, true)
	r := newRig(t, n)
	straight(r, n)
	r.st.moved = true
	r.rounds(3)
	if !r.st.nodes[0].Held {
		t.Fatal("a clear for moved addresses lifted the hold")
	}
	for _, x := range r.told {
		if !x.held {
			t.Fatalf("told a clear that changed nothing: %+v", x)
		}
	}
}

// With no live zone nothing is probed and nothing is decided.
func TestNoZoneNoProbe(t *testing.T) {
	n := node(true, true)
	r := newRig(t, n)
	straight(r, n)
	r.zone = ""
	r.rounds(3)
	if r.q.n != 0 || r.st.sets != 0 || len(r.told) != 0 {
		t.Fatalf("a round with no zone probed %d times, wrote %d and told %d", r.q.n, r.st.sets, len(r.told))
	}
}

// A stream that opens before any round has judged its node is told what the row says; one that opens after is told what was decided.
func TestRoleForANewStream(t *testing.T) {
	n := node(true, true)
	r := newRig(t, n)
	if held, d := r.chk.Role(context.Background(), n.ID); !held || string(d) != string(wire.RoleAddrsDigestAddrs(n.DNSBind, n.DNSAdv, n.FreeBind, n.FreeAdv)) {
		t.Fatalf("before any round: held %v digest %x", held, d)
	}
	straight(r, n)
	r.rounds(2)
	held, d := r.chk.Role(context.Background(), n.ID)
	if held || string(d) != string(wire.RoleAddrsDigestAddrs(n.DNSBind, n.DNSAdv, n.FreeBind, n.FreeAdv)) {
		t.Fatalf("after the clear: held %v digest %x", held, d)
	}
	if held, _ := r.chk.Role(context.Background(), uuid.New()); !held {
		t.Fatal("an unknown node is not told it is held")
	}
}

// A node that is gone from the active list forgets its runs: enrolled again it starts at zero.
func TestAGoneNodeForgetsItsRuns(t *testing.T) {
	n := node(false, true)
	r := newRig(t, n)
	r.q.by["dns "+n.DNSAdv.String()] = hubprobe.Mismatch
	r.rounds(1)
	r.st.nodes = nil
	r.rounds(1)
	r.st.nodes = []store.HubRoleNode{n}
	r.rounds(1)
	if r.st.nodes[0].Held {
		t.Fatal("a run survived the node's absence")
	}
}

func (f *fakeStore) HubRoleNodeByID(_ context.Context, id uuid.UUID) (store.HubRoleNode, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, n := range f.nodes {
		if n.ID == id {
			return n, true, nil
		}
	}
	return store.HubRoleNode{}, false, nil
}

// A-r3-1/6: a node that is held already (a new node, or one whose address was just edited) raises the alert after two mismatching rounds,
// once; it is the only thing that says why its Plain DNS is down.
func TestAHeldNodeWithCrossedRolesRaisesTheAlertOnce(t *testing.T) {
	n := node(true, true)
	r := newRig(t, n)
	r.q.by["dns "+n.DNSAdv.String()] = hubprobe.Mismatch
	r.q.by["free "+n.FreeAdv.String()] = hubprobe.Mismatch
	r.rounds(1)
	if len(r.raised) != 0 {
		t.Fatal("one mismatching round raised the alert")
	}
	r.rounds(1)
	if len(r.raised) != 1 || r.raised[0]["node_id"] != n.ID.String() {
		t.Fatalf("two mismatching rounds of a held node raised %v", r.raised)
	}
	if !r.st.nodes[0].Held {
		t.Fatal("the node was freed")
	}
	r.rounds(5)
	if len(r.raised) != 1 {
		t.Errorf("%d alerts, want one", len(r.raised))
	}
	// The provider is fixed: two matches free the node and end the alert.
	straight(r, n)
	r.rounds(2)
	if r.st.nodes[0].Held || len(r.closed) == 0 {
		t.Fatalf("held %v, closed %v", r.st.nodes[0].Held, r.closed)
	}
}

// A-r3-2: a freed node whose address is edited (the trigger sets the hold back) needs two matching rounds of the new addresses, not one.
func TestAnAddressEditStartsTheRunsAgain(t *testing.T) {
	n := node(true, true)
	r := newRig(t, n)
	straight(r, n)
	r.rounds(4)
	if r.st.nodes[0].Held {
		t.Fatal("setup: the node was not freed")
	}
	edited := r.st.nodes[0]
	edited.FreeAdv = netip.MustParseAddr("203.0.113.9")
	edited.Held = true
	r.st.nodes[0] = edited
	straight(r, edited)
	r.rounds(1)
	if !r.st.nodes[0].Held {
		t.Fatal("one matching round of new addresses freed the node")
	}
	r.rounds(1)
	if r.st.nodes[0].Held {
		t.Fatal("two matching rounds did not free the node")
	}
}

// A-r3-2: after a hold the mismatch run is spent; the same holds after a clear.
func TestARunIsSpentWhenItIsApplied(t *testing.T) {
	n := node(false, true)
	r := newRig(t, n)
	r.q.by["dns "+n.DNSAdv.String()] = hubprobe.Mismatch
	r.rounds(2)
	if !r.st.nodes[0].Held {
		t.Fatal("setup: not held")
	}
	// An edit sets the hold back after a free; here the row is freed by hand and one mismatch must not hold it again.
	r.st.nodes[0].Held = false
	r.rounds(1)
	if r.st.nodes[0].Held {
		t.Fatal("a spent run held the node again after one round")
	}
}

// A-r3-3: the alert of a node that is no longer active ends with it.
func TestAGoneNodeEndsItsAlert(t *testing.T) {
	n := node(false, true)
	r := newRig(t, n)
	r.q.by["dns "+n.DNSAdv.String()] = hubprobe.Mismatch
	r.rounds(2)
	if len(r.raised) != 1 {
		t.Fatal("setup: no alert")
	}
	r.closed = nil
	r.st.nodes = nil
	r.rounds(1)
	if len(r.closed) != 1 || r.closed[0] != n.ID.String() {
		t.Fatalf("the alert of the gone node was not ended: %v", r.closed)
	}
}

// A-r3-7: a stream that opens before this process judged the node is told what the row says, not held.
func TestARoleOfAnUnjudgedNodeComesFromItsRow(t *testing.T) {
	n := node(false, true)
	r := newRig(t, n)
	held, d := r.chk.Role(context.Background(), n.ID)
	want := wire.RoleAddrsDigestAddrs(n.DNSBind, n.DNSAdv, n.FreeBind, n.FreeAdv)
	if held || string(d) != string(want) {
		t.Fatalf("a free node's row: held %v digest %x", held, d)
	}
	h := node(true, true)
	r.st.nodes = append(r.st.nodes, h)
	if held, _ := r.chk.Role(context.Background(), h.ID); !held {
		t.Fatal("a held row was told free")
	}
}
