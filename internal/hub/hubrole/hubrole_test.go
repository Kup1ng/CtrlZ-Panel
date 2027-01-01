package hubrole

import (
	"context"
	"errors"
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
	// fail makes HubRoleSet return an error, as a saturated control pool does.
	fail bool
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
	if f.fail {
		return false, errors.New("control pool down")
	}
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
	// The node reports a version the hub sent for these addresses: only then is a clear said again (A-r2-2).
	r.sent(n, 3)
	r.chk.Heartbeat(n.ID, 3, true)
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
	// p4-nodes 7.9a: a clear is said again on every matching round, because the node may have thrown the first away; the node answers
	// "already clear". The first matching round after the clear is a run of one and says nothing.
	if len(r.told) != 4 {
		t.Errorf("told %d times, want 4 (the first read, the clear, and a repeat on each of the two matching rounds that follow two fresh ones)", len(r.told))
	}
	for _, x := range r.told[1:] {
		if x.held {
			t.Errorf("told a hold on a node that is free: %+v", x)
		}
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

// A-r1-3 (p4-nodes 7.9a): the node throws away a clear that reaches it before its new config runs, and tell() alone would never say it
// again. A new node_config_version, or the first Heartbeat of a stream, starts the runs afresh, and the clear is sent again after two
// fresh matching rounds even though role_held did not change.
func TestANewConfigVersionSaysTheClearAgain(t *testing.T) {
	n := node(false, true)
	r := newRig(t, n)
	straight(r, n)
	r.rounds(3)
	r.sent(n, 5)
	r.chk.Heartbeat(n.ID, 5, true)
	r.told = nil
	r.rounds(1)
	if len(r.told) != 0 {
		t.Fatalf("one round after the version moved said %+v, want nothing: the runs start afresh", r.told)
	}
	r.rounds(1)
	if len(r.told) != 1 || r.told[0].held || len(r.told[0].digest) != 32 {
		t.Fatalf("two fresh matching rounds said %+v, want one clear with its digest", r.told)
	}
	// The same version again changes nothing: only a change or a new stream starts the runs afresh.
	r.chk.Heartbeat(n.ID, 5, false)
	r.told = nil
	r.rounds(1)
	if len(r.told) != 1 {
		t.Fatalf("a Heartbeat with the same version reset the runs: %+v", r.told)
	}
	r.chk.Heartbeat(n.ID, 6, false)
	r.told = nil
	r.rounds(1)
	if len(r.told) != 0 {
		t.Fatalf("a new version said %+v at once", r.told)
	}
	if r.st.sets != 0 {
		t.Errorf("%d writes: saying the verdict again writes no row", r.st.sets)
	}
}

// A version change must not delay the hold of a crossed node by more than its two rounds, and a held row stays held until two fresh matches.
func TestAConfigVersionChangeDoesNotFreeAHeldNode(t *testing.T) {
	n := node(true, true)
	r := newRig(t, n)
	straight(r, n)
	r.rounds(1)
	r.chk.Heartbeat(n.ID, 9, false)
	r.rounds(1)
	if !r.st.nodes[0].Held {
		t.Fatal("a run counted before the version moved was kept")
	}
	r.rounds(1)
	if r.st.nodes[0].Held {
		t.Fatal("two fresh matching rounds did not free the node")
	}
}

// A-r1-5: a crossed node is told to hold even when the role_held write fails; the alert waits for the write; the hold stands until two
// matching rounds end it, whatever the row says.
func TestAHoldIsToldWhenTheWriteFails(t *testing.T) {
	n := node(false, true)
	r := newRig(t, n)
	r.q.by["dns "+n.DNSAdv.String()] = hubprobe.Mismatch
	r.q.by["free "+n.FreeAdv.String()] = hubprobe.Mismatch
	r.st.fail = true
	r.rounds(2)
	last := r.told[len(r.told)-1]
	if !last.held || last.node != n.ID {
		t.Fatalf("the hold was not told while the write failed: %+v", r.told)
	}
	if len(r.raised) != 0 {
		t.Error("an alert was raised before the hold was written")
	}
	if held, _ := r.chk.Role(context.Background(), n.ID); !held {
		t.Error("a new stream of a crossed node was told it is free")
	}
	// The roles straighten while the pool is still failing: one matching round must not turn the node free, and two do.
	straight(r, n)
	r.rounds(1)
	if last := r.told[len(r.told)-1]; !last.held {
		t.Fatalf("one matching round freed a node whose hold was never written: %+v", last)
	}
	r.rounds(1)
	if last := r.told[len(r.told)-1]; last.held {
		t.Fatalf("two matching rounds did not end a hold that was never written: %+v", last)
	}
	// With the pool back, a crossed node is written and the alert is raised.
	r.st.fail = false
	r.q.by["dns "+n.DNSAdv.String()] = hubprobe.Mismatch
	r.q.by["free "+n.FreeAdv.String()] = hubprobe.Mismatch
	r.rounds(2)
	if !r.st.nodes[0].Held || len(r.raised) != 1 {
		t.Fatalf("after the pool came back: held %v, %d alerts", r.st.nodes[0].Held, len(r.raised))
	}
}

// D83 choice (2), the four cases. The signal is the node's open free_bind_failed fault.
func TestAFreeBindFailureLetsDNSMatchEndTheHold(t *testing.T) {
	for _, c := range []struct {
		name       string
		dns, free  hubprobe.Verdict
		fault      bool
		wantFreed  bool
		wantHolded bool // a free node becomes held
	}{
		{"dns matches, free silent, fault open: freed", hubprobe.Match, hubprobe.NoResult, true, true, false},
		{"dns matches, free silent, no fault: stays held", hubprobe.Match, hubprobe.NoResult, false, false, false},
		{"dns silent, free silent, fault open: stays held", hubprobe.NoResult, hubprobe.NoResult, true, false, false},
		{"dns matches, free crossed, fault open: still a mismatch", hubprobe.Match, hubprobe.Mismatch, true, false, true},
		{"dns crossed, free silent, fault open: still a mismatch", hubprobe.Mismatch, hubprobe.NoResult, true, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			// A held node that may be freed.
			n := node(true, true)
			r := newRig(t, n)
			var asked []uuid.UUID
			r.sent(n, 1)
			r.chk.Heartbeat(n.ID, 1, true)
			r.chk.cfg.FreeBindFailed = func(id uuid.UUID) bool { asked = append(asked, id); return c.fault }
			r.q.by["dns "+n.DNSAdv.String()] = c.dns
			r.q.by["free "+n.FreeAdv.String()] = c.free
			r.rounds(1)
			if !r.st.nodes[0].Held {
				t.Fatal("one round decided a clear")
			}
			r.rounds(1)
			if freed := !r.st.nodes[0].Held; freed != c.wantFreed {
				t.Fatalf("freed %v, want %v", freed, c.wantFreed)
			}
			for _, id := range asked {
				if id != n.ID {
					t.Fatalf("the fault of another node was asked: %v", id)
				}
			}

			// A free node that may be held.
			m := node(false, true)
			r2 := newRig(t, m)
			r2.sent(m, 1)
			r2.chk.Heartbeat(m.ID, 1, true)
			r2.chk.cfg.FreeBindFailed = func(uuid.UUID) bool { return c.fault }
			r2.q.by["dns "+m.DNSAdv.String()] = c.dns
			r2.q.by["free "+m.FreeAdv.String()] = c.free
			r2.rounds(2)
			if got := r2.st.nodes[0].Held; got != c.wantHolded {
				t.Fatalf("a free node: held %v, want %v", got, c.wantHolded)
			}
		})
	}
}

// D3P-r1-2: a fault the node reports while it still runs the config from before an edit describes the old FREE_IP. The new FREE_IP is
// silent only because it is not applied yet, so the node stays held until a Heartbeat reports the version sent with the new addresses.
func TestAFaultAboutTheOldFreeAddressDoesNotFreeAnEditedNode(t *testing.T) {
	n := node(true, true)
	r := newRig(t, n)
	r.sent(n, 1)
	r.chk.Heartbeat(n.ID, 1, true)
	r.chk.cfg.FreeBindFailed = func(uuid.UUID) bool { return true }

	// The operator edits FREE_IP and the hub sends version 2; the node still reports version 1 with its fault open.
	r.st.nodes[0].FreeBind, r.st.nodes[0].FreeAdv = netip.MustParseAddr("10.0.0.7"), netip.MustParseAddr("203.0.113.7")
	edited := r.st.nodes[0]
	r.sent(edited, 2)
	r.q.by["dns "+edited.DNSAdv.String()] = hubprobe.Match
	r.q.by["free "+edited.FreeAdv.String()] = hubprobe.NoResult
	r.rounds(6)
	if !r.st.nodes[0].Held {
		t.Fatal("a fault about the old FREE_IP freed a node whose new FREE_IP was never verified")
	}
	// The node applies version 2 and its fault still stands for the new addresses: now it frees.
	r.chk.Heartbeat(n.ID, 2, false)
	r.rounds(2)
	if r.st.nodes[0].Held {
		t.Fatal("the fault of the config the node runs did not free it")
	}
}

// With no fault source at all (a hub that cannot read the fault) a silent FREE_IP keeps the node held: the safe side.
func TestNoFaultSourceKeepsASilentFreeAddressHeld(t *testing.T) {
	n := node(true, true)
	r := newRig(t, n)
	r.q.by["dns "+n.DNSAdv.String()] = hubprobe.Match
	r.q.by["free "+n.FreeAdv.String()] = hubprobe.NoResult
	r.rounds(4)
	if !r.st.nodes[0].Held {
		t.Fatal("a node with a silent FREE_IP was freed with no fault source")
	}
}

// sent tells the check that the hub sent the node's current row as config version ver, as hubctl does before it queues a NodeConfig.
func (r *rig) sent(n store.HubRoleNode, ver uint64) {
	r.chk.ConfigSent(n.ID, ver, wire.RoleAddrsDigestAddrs(n.DNSBind, n.DNSAdv, n.FreeBind, n.FreeAdv))
}

// gateQuery runs fn once, in the middle of the first probe, which is where a Heartbeat can land between a round's judge and its apply.
type gateQuery struct {
	fakeQuery
	once sync.Once
	fn   func()
}

func (q *gateQuery) Role(ctx context.Context, addr netip.Addr, zone, role string, want netip.Addr) hubprobe.Verdict {
	v := q.fakeQuery.Role(ctx, addr, zone, role, want)
	q.once.Do(q.fn)
	return v
}

// A-r2-1: a probe answered by the listeners a node has just left must not count as one of the two fresh rounds the Heartbeat asks for.
func TestAProbeFromBeforeTheRestartIsNotAFreshRound(t *testing.T) {
	n := node(false, true)
	r := newRig(t, n)
	g := &gateQuery{fakeQuery: fakeQuery{by: map[string]hubprobe.Verdict{}}}
	r.chk.cfg.Probe = g
	straight(&rig{q: &g.fakeQuery}, n)
	r.sent(n, 6)
	r.chk.Heartbeat(n.ID, 5, true)
	g.fn = func() {}
	r.rounds(1)
	// The Heartbeat of the restarted node lands after the probe of the next round answered and before that round applies it.

	g.once = sync.Once{}
	g.fn = func() { r.chk.Heartbeat(n.ID, 6, false) }
	r.told = nil
	r.rounds(1)
	r.rounds(1)
	if len(r.told) != 0 {
		t.Fatalf("one genuine round after the restart said %+v: the probe of the old listeners counted", r.told)
	}
	r.rounds(1)
	if len(r.told) != 1 || r.told[0].held {
		t.Fatalf("two genuine rounds said %+v, want one clear", r.told)
	}
}

// A-r2-2: the clear is repeated only while the version the node reports has the digest the verdict was decided for.
func TestTheClearIsNotRepeatedForAConfigTheNodeDoesNotRun(t *testing.T) {
	n := node(false, true)
	r := newRig(t, n)
	straight(r, n)
	r.rounds(3)
	r.told = nil
	// Version 7 was sent for other addresses (an edit the row has since moved past): its digest is not the verdict's.
	r.chk.ConfigSent(n.ID, 7, wire.RoleAddrsDigestAddrs(n.DNSBind, n.DNSAdv, n.FreeBind, netip.MustParseAddr("203.0.113.9")))
	r.chk.Heartbeat(n.ID, 7, true)
	r.rounds(4)
	if len(r.told) != 0 {
		t.Fatalf("a clear was repeated for a config with another digest: %+v", r.told)
	}
	// A version the hub never sent is no better.
	r.chk.Heartbeat(n.ID, 8, false)
	r.rounds(3)
	if len(r.told) != 0 {
		t.Fatalf("a clear was repeated for an unknown version: %+v", r.told)
	}
	r.sent(n, 9)
	r.chk.Heartbeat(n.ID, 9, false)
	r.rounds(3)
	if len(r.told) == 0 || r.told[len(r.told)-1].held {
		t.Fatalf("the clear was not said for the config that matches: %+v", r.told)
	}
}

// The sent digests of a node stay bounded.
func TestSentDigestsAreBounded(t *testing.T) {
	n := node(false, true)
	r := newRig(t, n)
	for v := uint64(1); v <= 40; v++ {
		r.sent(n, v)
	}
	if got := len(r.chk.nodes[n.ID].sent); got != sentKeep {
		t.Fatalf("%d digests kept, want %d", got, sentKeep)
	}
	if r.chk.nodes[n.ID].sent[40] == nil || r.chk.nodes[n.ID].sent[1] != nil {
		t.Fatal("the oldest versions were not the ones dropped")
	}
}

// D83 choice (2), two tenants' worth of nodes: the fault of one node frees only that node. Both are held, both have a silent FREE_IP and
// a matching DNS_IP, and only A reports the fault. B stays held, and keeps doing so after A is freed.
func TestOneNodesFreeBindFaultNeverFreesAnother(t *testing.T) {
	a, b := node(true, true), node(true, true)
	b.DNSBind, b.DNSAdv = netip.MustParseAddr("10.0.1.1"), netip.MustParseAddr("203.0.113.11")
	b.FreeBind, b.FreeAdv = netip.MustParseAddr("10.0.1.2"), netip.MustParseAddr("203.0.113.12")
	r := newRig(t, a, b)
	faulty := map[uuid.UUID]bool{a.ID: true}
	for _, n := range []store.HubRoleNode{a, b} {
		r.sent(n, 1)
		r.chk.Heartbeat(n.ID, 1, true)
	}
	r.chk.cfg.FreeBindFailed = func(id uuid.UUID) bool { return faulty[id] }
	for _, n := range []store.HubRoleNode{a, b} {
		r.q.by["dns "+n.DNSAdv.String()] = hubprobe.Match
		r.q.by["free "+n.FreeAdv.String()] = hubprobe.NoResult
	}
	r.rounds(4)
	held := map[uuid.UUID]bool{}
	for _, n := range r.st.nodes {
		held[n.ID] = n.Held
	}
	if held[a.ID] {
		t.Fatal("the node that reports the fault stayed held")
	}
	if !held[b.ID] {
		t.Fatal("the fault of another node freed a node that reports none")
	}
}

// A node whose fault is open and whose FREE_IP answers the wrong role is a crossed node: the fault never hides a mismatch, in a node
// that is clear (it becomes held) and in one that is held (it stays so), over many rounds.
func TestAnOpenFreeBindFaultNeverHidesACrossedFreeAddress(t *testing.T) {
	for _, held := range []bool{false, true} {
		n := node(held, true)
		r := newRig(t, n)
		r.chk.cfg.FreeBindFailed = func(uuid.UUID) bool { return true }
		r.q.by["dns "+n.DNSAdv.String()] = hubprobe.Match
		r.q.by["free "+n.FreeAdv.String()] = hubprobe.Mismatch
		r.rounds(6)
		if !r.st.nodes[0].Held {
			t.Fatalf("held=%v at the start: a crossed FREE_IP with the fault open ended up free", held)
		}
	}
}
