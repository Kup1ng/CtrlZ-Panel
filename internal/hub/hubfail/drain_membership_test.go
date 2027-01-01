package hubfail_test

import (
	"testing"
	"time"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubfail"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// A switch of the global pair to a pair that exists changes no node's peer: no F0 runs and no event is signed (vector mem-019).
// The node drains all the same, from the log entry, and the node page has to say so.

const (
	nodeC byte = 3
	nodeD byte = 4
)

type pairSpec struct{ id, primary, fallback byte }

// zoneOf is a membership of the nodes of the pairs and the extra ones, with the global pair id global.
func zoneOf(global byte, pairs []pairSpec, extra ...byte) *policyv1.PairTable {
	pt := &policyv1.PairTable{GlobalPairId: id16(global)}
	seen := map[byte]bool{}
	add := func(n byte) {
		if !seen[n] {
			seen[n] = true
			pt.Nodes = append(pt.Nodes, node(n))
		}
	}
	for _, p := range pairs {
		add(p.primary)
		add(p.fallback)
		pt.Pairs = append(pt.Pairs, &policyv1.Pair{PairId: id16(p.id), Primary: id16(p.primary), Fallback: id16(p.fallback)})
	}
	for _, n := range extra {
		add(n)
	}
	return pt
}

// entry puts the membership into the log view as entry seq.
func (w *world) entry(seq uint64, pt *policyv1.PairTable) {
	if err := wire.ValidatePairTable(pt); err != nil {
		w.t.Fatalf("setup: the membership does not validate: %v", err)
	}
	w.view.Apply(&policyv1.ConfigEntry{Seq: seq, Class: commonv1.EntryClass_ENTRY_CLASS_POLICY, CreatedAt: w.clk.Now().Unix(), PairTable: pt})
}

// running is a zone that has run for a while on entry 2: nothing withdrawn, last_table the membership, so the start event is the
// refresh and no F0 is due.
func running(t *testing.T, pt *policyv1.PairTable) *world {
	w := newWorld(t)
	w.entry(2, pt)
	w.start(pt)
	return w
}

// start gives the database last_table pt, opens every node's stream and runs the start event.
func (w *world) start(pt *policyv1.PairTable) {
	t := w.t
	t.Helper()
	last := proto.Clone(pt).(*policyv1.PairTable)
	last.Version = 5
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(last)
	if err != nil {
		t.Fatal(err)
	}
	w.db.version, w.db.last = 5, b
	for _, n := range pt.Nodes {
		w.str.open[uid(n.NodeId[0])] = true
	}
	w.tick()
}

// beat is one round of a healthy zone: each node passes the hub's probe, says it applied the latest event and log entry applied,
// and votes its peer up.
func (w *world) beat(applied uint64, peers map[byte]byte) {
	for n, p := range peers {
		var votes []byte
		if p != 0 {
			votes = []byte{p}
		}
		w.round(n, true)
		w.heartbeat(n, w.pvAt(w.loop.Version(), votes...), func(hb *hubv1.Heartbeat) { hb.AppliedSeq = applied })
	}
}

func (w *world) steady(applied uint64, peers map[byte]byte) func(int) {
	return func(i int) {
		if i%5 == 0 {
			w.beat(applied, peers)
		}
	}
}

// Fails if: feedDrains is fed the table of the latest event instead of the membership the node applied (the drain stays none until
// the next refresh, up to 10 minutes later), if the membership is taken before the node applied its entry (A drains at step 1), if
// the drain starts anywhere but the Heartbeat that reported the entry, or if a node the switch does not touch is marked.
func TestASwitchOfTheGlobalPairDrainsTheOldNodeWithNoEvent(t *testing.T) {
	pairs := []pairSpec{{1, nodeA, nodeB}, {2, nodeC, nodeD}}
	peers := map[byte]byte{nodeA: nodeB, nodeB: nodeA, nodeC: nodeD, nodeD: nodeC}
	w := running(t, zoneOf(1, pairs))
	w.run(20*time.Second, w.steady(2, peers))
	if got := w.db.state(nodeA).Drain; got != hubfail.DrainNone {
		t.Fatalf("a serving primary drains: %q", got)
	}
	commits := w.db.commits

	w.entry(3, zoneOf(2, pairs))
	// The hub has the entry and the nodes have not applied it: nothing drains yet.
	w.run(10*time.Second, w.steady(2, peers))
	if got := w.db.state(nodeA).Drain; got != hubfail.DrainNone {
		t.Fatalf("a drain before the node applied the entry: %q", got)
	}

	reportedAt := w.clk.Now()
	w.beat(3, peers)
	w.run(time.Second, nil)
	a := w.db.state(nodeA)
	if a.Drain != hubfail.DrainDraining || !a.DrainSince.Equal(reportedAt) {
		t.Fatalf("after the report of the entry: %v (reported at %v)", a, reportedAt)
	}

	w.run(358*time.Second, w.steady(3, peers))
	if got := w.db.state(nodeA); got.Drain != hubfail.DrainDraining || !got.DrainSince.Equal(reportedAt) {
		t.Fatalf("359 s after the report: %v", got)
	}
	w.run(time.Second, w.steady(3, peers))
	if got := w.db.state(nodeA).Drain; got != hubfail.DrainDone {
		t.Fatalf("360 s after the report: %q", got)
	}
	for _, n := range []byte{nodeB, nodeC, nodeD} {
		if got := w.db.state(n); got.Drain != hubfail.DrainNone || !got.DrainSince.IsZero() {
			t.Errorf("node %d drains: %v", n, got)
		}
	}
	// The view signed nothing to do this.
	if w.db.commits != commits {
		t.Fatalf("%d events were signed for a switch of the global pair", w.db.commits-commits)
	}
}

// Switching back while the old node drains ends its drain and starts the other one. A node in neither pair has nothing to say and
// its stored drain is not written over.
//
// Fails if: a change of the membership does not feed a node that was already fed for this event (A keeps draining after the switch
// back, B never starts), or if a node that was never advertised gets a drain or a claim to know it.
func TestASwitchBackWhileTheOldNodeDrainsMovesTheDrain(t *testing.T) {
	pairs := []pairSpec{{1, nodeA, nodeB}, {2, nodeB, nodeA}}
	peers := map[byte]byte{nodeA: nodeB, nodeB: nodeA, nodeC: 0}
	w := running(t, zoneOf(1, pairs, nodeC))
	w.run(20*time.Second, w.steady(2, peers))
	commits := w.db.commits
	outside := func(at string) {
		t.Helper()
		if got := w.db.state(nodeC); got.Drain != hubfail.DrainNone || got.DrainKnown || !got.DrainSince.IsZero() {
			t.Fatalf("%s: the node outside both pairs: %v", at, got)
		}
	}
	outside("before")

	w.entry(3, zoneOf(2, pairs, nodeC))
	w.run(time.Second, nil)
	w.beat(3, peers)
	w.run(time.Second, nil)
	if a, b := w.db.state(nodeA), w.db.state(nodeB); a.Drain != hubfail.DrainDraining || b.Drain != hubfail.DrainNone {
		t.Fatalf("after the switch: A %v, B %v", a, b)
	}
	outside("after the switch")
	w.run(60*time.Second, w.steady(3, peers))

	w.entry(4, zoneOf(1, pairs, nodeC))
	w.run(time.Second, nil)
	back := w.clk.Now()
	w.beat(4, peers)
	w.run(time.Second, nil)
	if a := w.db.state(nodeA); a.Drain != hubfail.DrainNone || !a.DrainSince.IsZero() {
		t.Fatalf("A is advertised again and keeps its drain: %v", a)
	}
	if b := w.db.state(nodeB); b.Drain != hubfail.DrainDraining || !b.DrainSince.Equal(back) {
		t.Fatalf("B after the switch back: %v (reported at %v)", b, back)
	}
	outside("after the switch back")
	if w.db.commits != commits {
		t.Fatalf("%d events were signed", w.db.commits-commits)
	}
}

// An event signed after the switch, here the 10 minute refresh, does not make a node whose log is still behind hold the new global
// pair: a push brings flags only.
//
// Fails if: the drain is fed the event's table to a node whose applied_seq is below the entry (A drains before it applied the
// switch and "done" shows early).
func TestARefreshAfterTheSwitchDoesNotDrainANodeThatHasNotAppliedIt(t *testing.T) {
	pairs := []pairSpec{{1, nodeA, nodeB}, {2, nodeB, nodeA}}
	peers := map[byte]byte{nodeA: nodeB, nodeB: nodeA}
	w := running(t, zoneOf(1, pairs))
	w.run(20*time.Second, w.steady(2, peers))
	version := w.loop.Version()
	w.entry(3, zoneOf(2, pairs))
	w.run(11*time.Minute, w.steady(2, peers))
	if w.loop.Version() == version {
		t.Fatal("setup: no refresh was signed")
	}
	if got := w.db.state(nodeA).Drain; got != hubfail.DrainNone {
		t.Fatalf("A drains though it has not applied the switch: %q", got)
	}
	w.beat(3, peers)
	w.run(time.Second, nil)
	if got := w.db.state(nodeA).Drain; got != hubfail.DrainDraining {
		t.Fatalf("A after the report of the entry: %q", got)
	}
}

// The flags of the latest event are part of the table a node holds, whatever its log says.
//
// Fails if: heldTable takes the membership's flags (the log carries none withdrawn) instead of the event's (a held primary that
// reports its log position never drains).
func TestAHeldPrimaryThatReportsItsLogPositionDrains(t *testing.T) {
	peers := map[byte]byte{nodeA: nodeB, nodeB: nodeA}
	w := running(t, zoneOf(1, []pairSpec{{1, nodeA, nodeB}}))
	w.run(40*time.Second, w.steady(2, peers))
	w.holdA()
	w.run(2*time.Second, nil)
	w.beat(2, peers)
	w.run(time.Second, nil)
	if got := w.db.state(nodeA).Drain; got != hubfail.DrainDraining {
		t.Fatalf("a held primary: %q", got)
	}
}

// A node whose log is behind the oldest table the view keeps is not known: it has not applied the membership of any table the
// hub has. Its drain is shown only from the Heartbeat that brings it to a table the view holds.
//
// Fails if: feedDrains is fed the event's table or the latest membership when MembershipAt finds none (the refresh after the
// switch starts a drain for A, which never applied it, and the page says "done" 360 s later).
func TestANodeBelowTheOldestTableKeptIsNeverShownDraining(t *testing.T) {
	pairs := []pairSpec{{1, nodeA, nodeB}, {2, nodeC, nodeD}}
	others := map[byte]byte{nodeB: nodeA, nodeC: nodeD, nodeD: nodeC}
	first := zoneOf(1, pairs)
	w := newWorldFrom(t, 10, first)
	w.start(first)
	// A is stuck one entry below the oldest the view holds; it keeps its stream and takes every push.
	stuck := func(rest uint64) func(int) {
		return func(i int) {
			if i%5 == 0 {
				w.beat(rest, others)
				w.round(nodeA, true)
				w.heartbeat(nodeA, w.pvAt(w.loop.Version(), nodeB), func(hb *hubv1.Heartbeat) { hb.AppliedSeq = 9 })
			}
		}
	}
	w.run(20*time.Second, stuck(10))
	version := w.loop.Version()
	w.entry(11, zoneOf(2, pairs))
	w.run(18*time.Minute, stuck(11))
	if w.loop.Version() == version {
		t.Fatal("setup: no refresh was signed")
	}
	if a := w.db.state(nodeA); a.Drain != hubfail.DrainNone || a.DrainKnown || !a.DrainSince.IsZero() {
		t.Fatalf("a node the hub cannot place is shown: %v", a)
	}

	// It reaches the entry the view holds, and the one after: now the hub sees it advertised and then drain.
	peers := map[byte]byte{nodeA: nodeB, nodeB: nodeA, nodeC: nodeD, nodeD: nodeC}
	w.beat(10, peers)
	w.run(time.Second, nil)
	w.beat(11, peers)
	w.run(time.Second, nil)
	if got := w.db.state(nodeA).Drain; got != hubfail.DrainDraining {
		t.Fatalf("A after it applied the switch: %q", got)
	}
}

// A node that no event names keeps the flag it had, in the hub's picture as on the node (SC 8a.4 Node apply, step 3): a
// fallback that lags behind the removal of its withdrawn primary still answers itself and drains nothing, and it drains when it
// applies the removal, whether its push with that flag reached the hub before the removal or after it.
//
// Fails if: rememberTable replaces the flags with the event's (A reads as unknown or as not withdrawn: B's page says "done"
// while it serves, or no drain when it does leave).
func TestARemovedPrimaryStaysWithdrawnForALaggingFallback(t *testing.T) {
	for name, early := range map[string]bool{"the push reported before the removal": true, "the push reported after it": false} {
		t.Run(name, func(t *testing.T) {
			pairs := []pairSpec{{1, nodeA, nodeB}, {2, nodeC, nodeD}}
			w := running(t, zoneOf(1, pairs))
			peers := map[byte]byte{nodeA: nodeB, nodeB: nodeA, nodeC: nodeD, nodeD: nodeC}
			w.run(20*time.Second, w.steady(2, peers))
			before := w.loop.Version()
			// B stays on entry 2 to the end; pv is the push version its Heartbeat reports.
			lagging := func(applied uint64, pv func() uint64) func(int) {
				return func(i int) {
					if i%5 == 0 {
						w.beat(applied, map[byte]byte{nodeC: nodeD, nodeD: nodeC})
						w.round(nodeB, true)
						w.heartbeat(nodeB, w.pvAt(pv(), nodeA), func(hb *hubv1.Heartbeat) { hb.AppliedSeq = 2 })
					}
				}
			}
			old := func() uint64 { return before }
			latest := func() uint64 { return w.loop.Version() }
			reports := old
			if early {
				reports = latest
			}
			w.db.mu.Lock()
			w.db.reqs = append(w.db.reqs, store.HubFailRequest{ID: uid(90), Node: uid(nodeA), Kind: "hold", RequestedAt: w.clk.Now()})
			w.db.mu.Unlock()
			w.run(20*time.Second, lagging(2, reports))
			if !w.db.node(nodeA).Withdrawn {
				t.Fatal("setup: the hold was not carried out")
			}

			w.entry(3, zoneOf(2, pairs[1:], nodeB))
			w.run(11*time.Minute, lagging(3, reports))
			for _, n := range w.verifyPush().Nodes {
				if n.NodeId[0] == nodeA {
					t.Fatal("setup: the latest push still names the removed node")
				}
			}
			w.run(7*time.Minute, lagging(3, latest))
			if b := w.db.state(nodeB); b.Drain != hubfail.DrainNone || !b.DrainKnown {
				t.Fatalf("B serves on the old entry: %v", b)
			}

			w.beat(3, map[byte]byte{nodeB: 0, nodeC: nodeD, nodeD: nodeC})
			w.run(time.Second, nil)
			if got := w.db.state(nodeB).Drain; got != hubfail.DrainDraining {
				t.Fatalf("B after it applied the removal: %q", got)
			}
		})
	}
}

// A hub that has restarted never signed a flag for a node removed before it: it cannot say what a node behind that removal
// holds, and it ends no stored drain on a guess.
//
// Fails if: heldTable reads a node with no flag as not withdrawn (B is fed a table that does not advertise it, and its stored
// drain is turned to "done" while it serves).
func TestARestartedHubDoesNotGuessTheFlagOfARemovedNode(t *testing.T) {
	pairs := []pairSpec{{1, nodeA, nodeB}, {2, nodeC, nodeD}}
	w := running(t, zoneOf(1, pairs))
	peers := map[byte]byte{nodeA: nodeB, nodeB: nodeA, nodeC: nodeD, nodeD: nodeC}
	w.run(20*time.Second, w.steady(2, peers))
	w.entry(3, zoneOf(2, pairs[1:], nodeB))
	step := func(i int) {
		if i%5 == 0 {
			w.beat(3, map[byte]byte{nodeC: nodeD, nodeD: nodeC})
			w.round(nodeB, true)
			w.heartbeat(nodeB, w.pvAt(w.loop.Version()), func(hb *hubv1.Heartbeat) { hb.AppliedSeq = 2 })
		}
	}
	w.run(11*time.Minute, step)

	old := w.clk.Now().Add(-10 * time.Minute)
	w.lease.held = false
	w.run(2*time.Second, nil)
	w.db.mu.Lock()
	w.db.states[uid(nodeB)] = store.HubNodeState{Node: uid(nodeB), Drain: hubfail.DrainDraining, DrainSince: old, DrainKnown: true}
	w.db.mu.Unlock()
	w.lease.held = true
	w.run(time.Minute, step)
	if w.db.writes() == 0 {
		t.Fatal("setup: the restarted hub wrote nothing")
	}
	if b := w.db.state(nodeB); b.Drain != hubfail.DrainDraining || !b.DrainSince.Equal(old) {
		t.Fatalf("the restarted hub judged B by a flag it never signed: %v", b)
	}
}

// A pair may have no fallback (shared/zone BuildPair). The empty id is no node, so it must not read as a node whose flag the hub
// never signed, which would leave every node unfed and the old primary's page at "none".
//
// Fails if: heldTable looks up the flag of an empty fallback id (A never shows draining).
func TestASwitchToAPairWithNoFallbackDrainsTheOldPrimary(t *testing.T) {
	withSolo := func(global byte) *policyv1.PairTable {
		pt := zoneOf(global, []pairSpec{{1, nodeA, nodeB}}, nodeC)
		pt.Pairs = append(pt.Pairs, &policyv1.Pair{PairId: id16(2), Primary: id16(nodeC)})
		return pt
	}
	peers := map[byte]byte{nodeA: nodeB, nodeB: nodeA, nodeC: 0}
	w := running(t, withSolo(1))
	w.run(20*time.Second, w.steady(2, peers))
	commits := w.db.commits
	w.entry(3, withSolo(2))
	w.run(time.Second, nil)
	w.beat(3, peers)
	w.run(time.Second, nil)
	if got := w.db.state(nodeA).Drain; got != hubfail.DrainDraining {
		t.Fatalf("A after the switch to a pair with no fallback: %q", got)
	}
	if w.db.commits != commits {
		t.Fatalf("%d events were signed", w.db.commits-commits)
	}
}
