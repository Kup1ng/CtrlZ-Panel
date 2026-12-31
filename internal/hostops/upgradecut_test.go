package hostops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// cutFleet is a simFleet whose listing a test rewrites at every read, as a function of the time the fleet's clock has run.
type cutFleet struct {
	*simFleet
	start time.Time
	edit  func(at time.Duration, ns []NodeInfo)
}

func newCutFleet(f *simFleet, edit func(time.Duration, []NodeInfo)) cutFleet {
	return cutFleet{simFleet: f, start: f.now, edit: edit}
}

func (c cutFleet) Nodes(ctx context.Context) ([]NodeInfo, error) {
	ns, err := c.simFleet.Nodes(ctx)
	if c.edit != nil {
		c.edit(c.now.Sub(c.start), ns)
	}
	return ns, err
}

// isolate marks the named nodes of a listing isolated, and every node when none is named.
func isolate(ns []NodeInfo, ids ...string) {
	for i := range ns {
		if len(ids) == 0 {
			ns[i].Isolated = true
		}
		for _, id := range ids {
			if ns[i].ID == id {
				ns[i].Isolated = true
			}
		}
	}
}

// heard keeps the lines a run says.
type heard struct{ lines []string }

func (h *heard) say(format string, a ...any) { h.lines = append(h.lines, fmt.Sprintf(format, a...)) }

func (h *heard) count(part string) int { return strings.Count(strings.Join(h.lines, "\n"), part) }

func fleetOf(n int) *simFleet {
	f := newFleet()
	for slot := 1; slot <= n; slot++ {
		f.add(slot, "", 7)
	}
	return f
}

func stopOf(t *testing.T, err error, node, word string) *NodeStop {
	t.Helper()
	var stop *NodeStop
	if !errors.As(err, &stop) || stop.Node != node || stop.Word != word {
		t.Fatalf("got %v, want a stop at %s with %s", err, node, word)
	}
	return stop
}

// noPath and onePath set what `ctrlz-admin nodes` prints of a node's resolve paths; the fleet prints nothing, as an earlier release did.
func noPath(n *NodeInfo)  { no := false; n.Resolves = &no }
func onePath(n *NodeInfo) { yes := true; n.Resolves = &yes }

// The preflight of 10.12.1: isolation counts against a node only while another node resolves.
// Mutations: refusing every isolated node (the old judgement); letting every isolated node through; looking for the node that resolves
// among the nodes the run takes alone, or among nodes of any status, or without asking that it spoke lately; deciding at the first read;
// taking a node that is not isolated and reports no resolve path for a witness; a named node standing for the outside all the same.
func TestCutPreflight(t *testing.T) {
	const notice, alone = "which is what a cut of the international internet looks like", "Only one node speaks"
	old := int64(900)
	for _, c := range []struct {
		name  string
		nodes int
		set   func(f *simFleet)
		edit  func(time.Duration, []NodeInfo)
		skip  string
		not   []string // --no-witness
		node  string   // the node of the refusal, none when the preflight passes
		why   []string // the lines of the refusal
		reads int
		said  [2]int // the notice, and its longer form
	}{
		{name: "every node is isolated", nodes: 2, edit: func(_ time.Duration, ns []NodeInfo) { isolate(ns) }, reads: 1, said: [2]int{1, 0}},
		{name: "no node is isolated", nodes: 2, reads: 1},
		{name: "one of two is isolated", nodes: 2, edit: func(_ time.Duration, ns []NodeInfo) { isolate(ns, "node-b") }, node: "node-b",
			why: []string{"  node node-b (node-b): isolated while node node-a resolves"}, reads: preflightReads},
		{name: "a skipped node that resolves shows the outside is there", nodes: 2, skip: "node-b",
			edit: func(_ time.Duration, ns []NodeInfo) { isolate(ns, "node-a") }, node: "node-a",
			why: []string{"  node node-a (node-a): isolated while node node-b resolves"}, reads: preflightReads},
		{name: "a revoked node shows nothing", nodes: 2, set: func(f *simFleet) { f.nodes[1].Status = "revoked" },
			edit: func(_ time.Duration, ns []NodeInfo) { isolate(ns, "node-a") }, reads: 1, said: [2]int{1, 1}},
		{name: "a silent node shows nothing and is not ready", nodes: 2, set: func(f *simFleet) { f.nodes[0].HeartbeatAgeS = &old },
			edit: func(_ time.Duration, ns []NodeInfo) { isolate(ns, "node-b") }, node: "node-a",
			why: []string{"  node node-a (node-a): no fresh heartbeat: the last one is 900 s old"}, reads: preflightReads},
		{name: "one node alone", nodes: 1, edit: func(_ time.Duration, ns []NodeInfo) { isolate(ns) }, reads: 1, said: [2]int{1, 1}},
		{name: "a node that says nothing of its paths is no witness", nodes: 2, edit: func(_ time.Duration, ns []NodeInfo) {
			isolate(ns, "node-b")
			noPath(&ns[0])
		}, reads: 1, said: [2]int{1, 0}},
		{name: "a node with a resolve path is one", nodes: 2, edit: func(_ time.Duration, ns []NodeInfo) {
			isolate(ns, "node-b")
			onePath(&ns[0])
		}, node: "node-b", why: []string{"  node node-b (node-b): isolated while node node-a resolves"}, reads: preflightReads},
		{name: "no path and nothing isolated is no cut", nodes: 2, edit: func(_ time.Duration, ns []NodeInfo) { noPath(&ns[0]); noPath(&ns[1]) }, reads: 1},
		{name: "a node named with --no-witness shows nothing", nodes: 2, not: []string{"node-a"},
			edit: func(_ time.Duration, ns []NodeInfo) { isolate(ns, "node-b") }, reads: 1, said: [2]int{1, 0}},
		{name: "a cut that reaches the second node later", nodes: 2, edit: func(at time.Duration, ns []NodeInfo) {
			isolate(ns, "node-a")
			if at >= 15*time.Second {
				isolate(ns, "node-b")
			}
		}, reads: 4, said: [2]int{1, 0}},
	} {
		f := fleetOf(c.nodes)
		if c.set != nil {
			c.set(f)
		}
		skip := map[string]bool{}
		if c.skip != "" {
			skip[c.skip] = true
		}
		var h heard
		err := NodePreflight(context.Background(), distrusting(newCutFleet(f, c.edit), c.not), skip, f.clock(), h.say)
		if c.node == "" {
			if err != nil {
				t.Errorf("%s: refused: %v", c.name, err)
			}
		} else {
			var stop *NodeStop
			if !errors.As(err, &stop) || stop.Node != c.node || stop.Word != "node_not_ready" || !reflect.DeepEqual(stop.Why, c.why) {
				t.Errorf("%s: got %v %+v, want node_not_ready at %s with %q", c.name, err, stop, c.node, c.why)
			}
		}
		if f.reads != c.reads {
			t.Errorf("%s: %d reads, want %d", c.name, f.reads, c.reads)
		}
		if h.count(notice) != c.said[0] || h.count(alone) != c.said[1] {
			t.Errorf("%s: said %q", c.name, h.lines)
		}
	}
}

// The refusal names the reason of each node, with the numbers that show it.
// Mutation: one reason for every node, the two sides of the log swapped, or a node with two faults told one of them.
func TestCutPreflightNamesEachReason(t *testing.T) {
	stale := int64(HeartbeatFresh)
	for _, c := range []struct {
		name string
		set  func(f *simFleet)
		want []string
	}{
		{"never spoke", func(f *simFleet) { f.nodes[0].HeartbeatAgeS = nil },
			[]string{"  node node-a (node-a): no fresh heartbeat: it never spoke"}},
		{"a heartbeat at the limit", func(f *simFleet) { f.nodes[0].HeartbeatAgeS = &stale },
			[]string{"  node node-a (node-a): no fresh heartbeat: the last one is 60 s old"}},
		{"behind the log", func(f *simFleet) { f.headPerRead = func(int) (int64, int64) { return 7, 10 } },
			[]string{"  node node-a (node-a): behind the configuration log (applied_seq 7, head 10)",
				"  node node-b (node-b): behind the configuration log (applied_seq 7, head 10)"}},
		{"ahead of the log", func(f *simFleet) { f.headPerRead = func(int) (int64, int64) { return 15, 10 } },
			[]string{"  node node-a (node-a): ahead of the configuration log (applied_seq 15, head 10)",
				"  node node-b (node-b): ahead of the configuration log (applied_seq 15, head 10)"}},
		{"isolated and behind", func(f *simFleet) {
			f.nodes[1].Isolated = true
			f.headPerRead = func(int) (int64, int64) { return 7, 10 }
		}, []string{"  node node-a (node-a): behind the configuration log (applied_seq 7, head 10)",
			"  node node-b (node-b): isolated while node node-a resolves; behind the configuration log (applied_seq 7, head 10)"}},
	} {
		f := fleetOf(2)
		c.set(f)
		err := NodePreflight(context.Background(), f, nil, f.clock(), say)
		var stop *NodeStop
		if !errors.As(err, &stop) || !reflect.DeepEqual(stop.Why, c.want) {
			t.Errorf("%s: got %v %+v, want %q", c.name, err, stop, c.want)
		}
	}
}

// Under a cut, a node that could not resolve before its raise ends its step, and the run says once for each node that it let that pass.
// Mutation: judging a step with `speaking`, which is never true under a cut, ends the first node in node_timeout.
func TestCutStepEndsForANodeThatCouldNotResolveBefore(t *testing.T) {
	for _, nodes := range []int{1, 3} {
		f := fleetOf(nodes)
		var h heard
		if err := NodePhase(context.Background(), newCutFleet(f, func(_ time.Duration, ns []NodeInfo) { isolate(ns) }), 8, nil, f.clock(), h.say); err != nil {
			t.Fatalf("%d nodes: %v", nodes, err)
		}
		if len(f.raises) != nodes || h.count("that is not counted") != nodes {
			t.Errorf("%d nodes: raised %v, said %q", nodes, f.raises, h.lines)
		}
	}
}

// A node that resolved before its raise is judged as before, whatever the others show: a cut that begins in a step ends it, and so would a
// bundle that breaks resolving on the only node. The command typed again finds the node at the version and goes on.
// Mutation: letting isolation through whenever no node resolves passes the node.
func TestCutThatBeginsInAStepEndsIt(t *testing.T) {
	for _, nodes := range []int{1, 2} {
		f := fleetOf(nodes)
		sim := newCutFleet(f, func(at time.Duration, ns []NodeInfo) {
			if at >= 10*time.Second {
				isolate(ns)
			}
		})
		err := NodePhase(context.Background(), sim, 8, nil, f.clock(), say)
		stop := stopOf(t, err, "node-a", "node_timeout")
		if len(stop.Why) != 1 || !strings.Contains(stop.Why[0], "it resolved before its raise") {
			t.Errorf("%d nodes: the reason is %q", nodes, stop.Why)
		}
		if len(f.raises) != 1 {
			t.Errorf("%d nodes: raised %v", nodes, f.raises)
		}
		if err := NodePhase(context.Background(), sim, 8, nil, f.clock(), say); err != nil || len(f.raises) != nodes {
			t.Errorf("%d nodes, typed again: %v, raises %v", nodes, err, f.raises)
		}
	}
}

// The outside comes back while the run goes on and the node that was raised still cannot resolve: the run stops at it, during its step or
// before the next raise, and the next node is never asked. This is why nothing is remembered from the preflight.
// Mutations: judging a step by what was read before the raise alone passes node-a in the first row; asking the next node without looking
// for one isolated alone raises node-b in the second.
func TestCutEndsAndTheRaisedNodeStaysIsolated(t *testing.T) {
	for _, c := range []struct {
		name  string
		back  time.Duration // node-b resolves from here on
		ended int           // how often the step of node-a is told as ended well
	}{
		{"during its step", time.Minute, 0},
		// The step ends at about 155 s, and the second raise is too_soon until 180 s.
		{"before the next raise", 160 * time.Second, 1},
	} {
		f := fleetOf(2)
		sim := newCutFleet(f, func(at time.Duration, ns []NodeInfo) {
			isolate(ns, "node-a")
			if at < c.back {
				isolate(ns, "node-b")
			}
		})
		var h heard
		err := NodePhase(context.Background(), sim, 8, nil, f.clock(), h.say)
		stop := stopOf(t, err, "node-a", "node_timeout")
		if len(stop.Why) != 1 || !strings.Contains(stop.Why[0], "isolated while node node-b resolves") {
			t.Errorf("%s: the reason is %q", c.name, stop.Why)
		}
		if !reflect.DeepEqual(f.raises, []string{"node-a"}) || h.count("node node-a: runs 8") != c.ended {
			t.Errorf("%s: raised %v, said %q", c.name, f.raises, h.lines)
		}
	}
}

// No node is raised while a node of the run is isolated alone: the run waits for the rows to agree, and stops at that node when they do not.
// Mutations: no wait before a raise raises node-a in both rows; stopping at the first such read ends the second row.
func TestCutNoRaiseWhileANodeIsIsolatedAlone(t *testing.T) {
	f := fleetOf(2)
	start := f.now
	var h heard
	err := NodePhase(context.Background(), newCutFleet(f, func(_ time.Duration, ns []NodeInfo) { isolate(ns, "node-b") }), 8, nil, f.clock(), h.say)
	stop := stopOf(t, err, "node-b", "node_timeout")
	if want := []string{"  node node-b (node-b): isolated while node node-a resolves"}; !reflect.DeepEqual(stop.Why, want) {
		t.Errorf("the reason is %q", stop.Why)
	}
	if len(f.raises) != 0 || f.now.Sub(start) != nodeStepMax || h.count("waiting up to 10 minutes") != 1 {
		t.Errorf("raised %v after %v, said %q", f.raises, f.now.Sub(start), h.lines)
	}
	// A cut that is just beginning, or a row that is old: the node agrees with the others after a while and the run goes on.
	f2 := fleetOf(2)
	err = NodePhase(context.Background(), newCutFleet(f2, func(at time.Duration, ns []NodeInfo) {
		if at < 40*time.Second {
			isolate(ns, "node-b")
		}
	}), 8, nil, f2.clock(), say)
	if err != nil || len(f2.raises) != 2 {
		t.Errorf("a node that comes to resolve: %v, raises %v", err, f2.raises)
	}
}

// The last look, after the last node and before the panel moves: it finds the node a kill cut in its step, which a later try does not raise.
// Mutation: dropping it ends the phase well.
func TestCutLooksOnceMoreAfterTheLastNode(t *testing.T) {
	f := newFleet()
	f.add(1, "", 8)
	f.add(2, "", 8)
	err := NodePhase(context.Background(), newCutFleet(f, func(_ time.Duration, ns []NodeInfo) { isolate(ns, "node-b") }), 8, nil, f.clock(), say)
	stopOf(t, err, "node-b", "node_timeout")
	if len(f.raises) != 0 {
		t.Errorf("raised %v", f.raises)
	}
}

// What the step is judged against is read just before the ask that is answered ok: a cut or a quarantine that came while the run waited out
// too_soon is not the new bundle's doing.
// Mutation: keeping the row of the first ask ends this node in node_timeout.
func TestCutBaseIsReadBeforeTheAcceptedRaise(t *testing.T) {
	f := fleetOf(1)
	f.lastRaise = f.now // too_soon for three minutes
	err := NodePhase(context.Background(), newCutFleet(f, func(at time.Duration, ns []NodeInfo) {
		if at >= time.Minute {
			isolate(ns)
			ns[0].OpenQuarantine = 1
		}
	}), 8, nil, f.clock(), say)
	if err != nil {
		t.Fatal(err)
	}
}

// A step takes a withdrawn node in two cases alone: a hold, and a node that was withdrawn before its raise and cannot resolve while no
// node does (10.12.2).
// Mutations: refusing every withdrawn node ends "before the run, under a cut" and "a hold"; excusing every withdrawal from before the raise
// passes "before the run, not isolated" and "the outside back"; keeping the excuse after a read showed the node back passes "cleared and
// came back"; never looking passes "during the step".
func TestCutWithdrawal(t *testing.T) {
	const since = "withdrawn from DNS since its raise"
	const still = "still withdrawn from DNS, as before its raise (only a node that cannot resolve during a cut is excused)"
	during := func(from, to time.Duration, at time.Duration) bool { return at >= from && at < to }
	for _, c := range []struct {
		name string
		edit func(at time.Duration, ns []NodeInfo)
		why  string // the reason of the stop, none when the step ends well
	}{
		{"before the run, under a cut", func(_ time.Duration, ns []NodeInfo) {
			isolate(ns)
			ns[0].DNSWithdrawn = true
		}, ""},
		{"before the run, not isolated", func(_ time.Duration, ns []NodeInfo) { ns[0].DNSWithdrawn = true }, still},
		{"before the run, and it comes back", func(at time.Duration, ns []NodeInfo) { ns[0].DNSWithdrawn = during(0, 5*time.Minute, at) }, ""},
		{"before the run, under a cut, the outside back during the step", func(at time.Duration, ns []NodeInfo) {
			ns[0].DNSWithdrawn = true
			if at < time.Minute {
				isolate(ns)
			}
		}, still},
		{"during the step", func(at time.Duration, ns []NodeInfo) { ns[0].DNSWithdrawn = during(time.Minute, time.Hour, at) }, since},
		{"a hold set during the step", func(at time.Duration, ns []NodeInfo) {
			ns[0].DNSWithdrawn = during(time.Minute, time.Hour, at)
			ns[0].DNSHold = ns[0].DNSWithdrawn
		}, ""},
		{"under a cut, cleared and came back", func(at time.Duration, ns []NodeInfo) {
			isolate(ns)
			ns[0].DNSWithdrawn = during(0, 40*time.Second, at) || during(80*time.Second, time.Hour, at)
		}, since},
	} {
		f := fleetOf(1)
		err := NodePhase(context.Background(), newCutFleet(f, c.edit), 8, nil, f.clock(), say)
		if c.why == "" {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		var stop *NodeStop
		if !errors.As(err, &stop) || stop.Word != "node_timeout" || !reflect.DeepEqual(stop.Why, []string{"  node node-a (node-a): " + c.why}) {
			t.Errorf("%s: got %v %+v", c.name, err, stop)
		}
	}
}

// The half of the pair that answers nothing is raised first and has to be back before the only one that serves is touched; under a cut it
// cannot come back, and the run says before the other raise that nothing else answers then (10.12.2).
// Mutations: the fallback first all the same raises the serving half while the other cannot take the names; no warning.
func TestCutWithdrawnHalfOfThePair(t *testing.T) {
	pair := func() *simFleet {
		f := newFleet()
		f.add(1, "primary", 7)
		f.add(2, "fallback", 7)
		return f
	}
	f := pair()
	err := NodePhase(context.Background(), newCutFleet(f, func(_ time.Duration, ns []NodeInfo) { ns[0].DNSWithdrawn = true }), 8, nil, f.clock(), say)
	stopOf(t, err, "node-a", "node_timeout")
	if !reflect.DeepEqual(f.raises, []string{"node-a"}) {
		t.Errorf("raised %v, want the withdrawn primary alone", f.raises)
	}
	for _, role := range []int{0, 1} {
		f := pair()
		var h heard
		err := NodePhase(context.Background(), newCutFleet(f, func(_ time.Duration, ns []NodeInfo) {
			isolate(ns)
			ns[role].DNSWithdrawn = true
		}), 8, nil, f.clock(), h.say)
		want := []string{"node-b", "node-a"}
		if role == 0 {
			want = []string{"node-a", "node-b"}
		}
		if err != nil || !reflect.DeepEqual(f.raises, want) || h.count("warning: node "+f.nodes[role].ID) != 1 {
			t.Errorf("node %d withdrawn under a cut: %v, raised %v, said %q", role, err, f.raises, h.lines)
		}
	}
}

// A node whose dns spoke before its raise, resolving or isolated, has to leave it speaking: a bundle whose dns does not start says nothing
// of any path and does not call the node isolated. Under a cut that is the row "isolated, then silent", since every node is isolated
// before its raise then. One that reported no path and was not isolated before is not asked for one.
// Mutations: judging isolation alone passes the first row; excusing every node that could not resolve passes the second; asking every node
// for a path ends the third and the fourth.
func TestCutStepAsksForThePathItHadBefore(t *testing.T) {
	for _, c := range []struct {
		name  string
		edit  func(n *NodeInfo, raised bool)
		stops bool
	}{
		{"the new bundle reports none", func(n *NodeInfo, raised bool) {
			if raised {
				noPath(n)
			}
		}, true},
		{"isolated before, no path after, under a cut", func(n *NodeInfo, raised bool) {
			noPath(n)
			n.Isolated = !raised
		}, true},
		{"none before and after", func(n *NodeInfo, _ bool) { noPath(n) }, false},
		{"none before, isolated after under a cut", func(n *NodeInfo, raised bool) {
			noPath(n)
			n.Isolated = raised
		}, false},
	} {
		f := fleetOf(1)
		err := NodePhase(context.Background(), newCutFleet(f, func(_ time.Duration, ns []NodeInfo) { c.edit(&ns[0], *ns[0].RunningVersion == 8) }), 8, nil, f.clock(), say)
		if !c.stops {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		stop := stopOf(t, err, "node-a", "node_timeout")
		if len(stop.Why) != 1 || !strings.Contains(stop.Why[0], "its dns reports nothing, and it did before") {
			t.Errorf("%s: the reason is %q", c.name, stop.Why)
		}
	}
}

// brokenByBundle is a listing whose nodes are isolated from the moment they run the new bundle, unless mended.
type brokenByBundle struct {
	NodeAdmin
	mended *bool
}

func (b brokenByBundle) Nodes(ctx context.Context) ([]NodeInfo, error) {
	ns, err := b.NodeAdmin.Nodes(ctx)
	for i := range ns {
		if !*b.mended && ns[i].RunningVersion != nil && *ns[i].RunningVersion == 7 {
			ns[i].Isolated = true
		}
	}
	return ns, err
}

// oneNodeKit is a kit whose panel has one node, so nothing can tell a fault of it from a cut.
func oneNodeKit(t *testing.T) *upKit {
	t.Helper()
	k := newUpKit(t)
	k.fleet.nodes = k.fleet.nodes[:1]
	return k
}

// With one node, the command typed again finds the node at the version and no step judges it. The run that stopped at it left what it was
// like before, and the next one asks (10.12.1, One node).
// Mutations: no checkLastStep, or no mark, moves the panel without a question; asking although the node is fine again.
func TestUpgradeCutNetAsksBeforeGoingPastTheStoppedNode(t *testing.T) {
	broken := func(t *testing.T) (*upKit, *bool) {
		k := oneNodeKit(t)
		mended := false
		k.env.Admin = brokenByBundle{NodeAdmin: k.fleet, mended: &mended}
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeStoppedAtNode {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
		if m := k.state0().InStep; m == nil || m.Node != "node-a" || !m.Resolved || m.Version != 7 {
			t.Fatalf("the mark is %+v", m)
		}
		if !strings.Contains(k.out.String(), "ctrlz-node rollback") {
			t.Errorf("the stop does not say how to take the node back\n%s", k.out)
		}
		k.out.Reset()
		return k, &mended
	}
	t.Run("declined", func(t *testing.T) {
		k, _ := broken(t)
		asked := 0
		k.env.Confirm = func(string) (bool, error) { asked++; return false, nil }
		for range 2 { // a refusal leaves the mark, so the next command asks again
			if code := k.upgrade(UpgradeConfig{}); code != UpgradeRefused || !strings.Contains(k.out.String(), "refused (node_unproven)") {
				t.Fatalf("exit %d\n%s", code, k.out)
			}
		}
		if asked != 2 || k.link() != "26.11.0" || len(k.fleet.raises) != 1 {
			t.Errorf("asked %d times, link %s, raises %v", asked, k.link(), k.fleet.raises)
		}
	})
	t.Run("no way to ask", func(t *testing.T) {
		k, _ := broken(t)
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeRefused || !strings.Contains(k.out.String(), "refused (node_unproven)") {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
	})
	t.Run("accepted", func(t *testing.T) {
		k, _ := broken(t)
		if code := k.upgrade(UpgradeConfig{Yes: true}); code != UpgradeOK || k.link() != "26.12.0" || k.state0().InStep != nil {
			t.Fatalf("exit %d, link %s\n%s", code, k.link(), k.out)
		}
	})
	t.Run("the node is fine again", func(t *testing.T) {
		k, mended := broken(t)
		*mended = true
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK || strings.Contains(k.out.String(), "did not end") {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
	})
	// A node that is still on the old version has no new bundle to roll back, and a run that goes on raises it again: the words say so.
	// Mutation: one text for both sends the operator to `ctrlz-node rollback` on a node that never took the bundle.
	t.Run("still on the old version", func(t *testing.T) {
		k, _ := broken(t)
		six := uint64(6)
		n := k.fleet.nodes[0]
		n.RunningVersion, n.raisedFor, n.Isolated = &six, 0, true
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeRefused {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
		out := k.out.String()
		for _, want := range []string{"was asked to run version 7", "it reports version 6", "asks that node again", "node-target node-a --clear"} {
			if !strings.Contains(out, want) {
				t.Errorf("%q is not in\n%s", want, out)
			}
		}
		if strings.Contains(out, "was raised to version") || strings.Contains(out, takeBack("node-a")) {
			t.Errorf("the text of a node that took the bundle\n%s", out)
		}
	})
	// The step refuses a new quarantine, so typing the command again must not go past it either. The node here reports no resolve path
	// before and after, which is no new thing to ask about.
	// Mutations: checkLastStep not looking at quarantines moves the panel; a mark that does not keep that the node was silent about its
	// paths asks about its dns too.
	t.Run("a new quarantine", func(t *testing.T) {
		k := oneNodeKit(t)
		no := false
		k.fleet.nodes[0].Resolves = &no
		k.fleet.nodes[0].quarantine = func(time.Time) int { return 1 }
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeStoppedAtNode {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
		k.out.Reset()
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeRefused || !strings.Contains(k.out.String(), "refused (node_unproven)") {
			t.Fatalf("typed again: exit %d\n%s", code, k.out)
		}
		if !strings.Contains(k.out.String(), "it has 1 open quarantines, 0 before that raise") || strings.Contains(k.out.String(), "its dns reports nothing") {
			t.Errorf("the reason\n%s", k.out)
		}
		if k.link() != "26.11.0" || len(k.fleet.raises) != 1 {
			t.Errorf("link %s, raises %v", k.link(), k.fleet.raises)
		}
	})
	// Under a cut the node was isolated before its raise and its new dns says nothing: the step stops, and so does the question.
	// Mutation: asking only about a node that resolved before moves the panel on a dns that does not start.
	t.Run("its dns says nothing after a cut", func(t *testing.T) {
		k := oneNodeKit(t)
		k.env.Admin = silencedByBundle{NodeAdmin: k.fleet}
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeStoppedAtNode {
			t.Fatalf("exit %d\n%s", code, k.out)
		}
		if m := k.state0().InStep; m == nil || m.Resolved || m.Mute {
			t.Fatalf("the mark is %+v", m)
		}
		k.out.Reset()
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeRefused || !strings.Contains(k.out.String(), "its dns reports nothing, and it did before") {
			t.Fatalf("typed again: exit %d\n%s", code, k.out)
		}
	})
}

// silencedByBundle is a listing under a cut, whose nodes report no path and are not called isolated once they run the new bundle.
type silencedByBundle struct{ NodeAdmin }

func (s silencedByBundle) Nodes(ctx context.Context) ([]NodeInfo, error) {
	ns, err := s.NodeAdmin.Nodes(ctx)
	for i := range ns {
		noPath(&ns[i])
		ns[i].Isolated = ns[i].RunningVersion != nil && *ns[i].RunningVersion < 7
	}
	return ns, err
}

// outsideAdmin is a listing whose nodes are isolated while cut is set, and always from the moment they run the new bundle.
type outsideAdmin struct {
	NodeAdmin
	cut *bool
}

func (o outsideAdmin) Nodes(ctx context.Context) ([]NodeInfo, error) {
	ns, err := o.NodeAdmin.Nodes(ctx)
	for i := range ns {
		ns[i].Isolated = *o.cut || ns[i].RunningVersion != nil && *ns[i].RunningVersion == 7
	}
	return ns, err
}

// A run cut at its raise under a cut, taken up when the outside is back: the node, still on the old bundle, resolves, so the new one has to
// let it, whatever upgrade.json said of it hours ago.
// Mutation: judging with the kept row alone excuses the node, ends the step well and moves the panel.
func TestUpgradeCutNetRetakenRaiseAsksForWhatTheNodeDoesNow(t *testing.T) {
	k := oneNodeKit(t)
	cut := true
	k.env.Admin = outsideAdmin{NodeAdmin: k.fleet, cut: &cut}
	k.killIf = func(w string) bool { return strings.HasPrefix(w, "raise ") }
	func() {
		defer func() {
			if r := recover(); r != errKilled {
				t.Fatalf("the run was not cut: %v\n%s", r, k.out)
			}
		}()
		k.upgrade(UpgradeConfig{})
	}()
	if m := k.state0().InStep; m == nil || m.Resolved {
		t.Fatalf("the mark of the cut run is %+v", m)
	}
	k.killIf, cut = nil, false
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeStoppedAtNode || k.link() != "26.11.0" {
		t.Fatalf("exit %d, link %s\n%s", code, k.link(), k.out)
	}
	if m := k.state0().InStep; m == nil || !m.Resolved {
		t.Errorf("the mark was not stored again: %+v", m)
	}
}

// A node asked again after a kill keeps the row of its first ask, moved by the read before this ask towards the stricter reading alone.
// Mutations: the kept row alone, or the new row alone; tightening by a silent row, or by a row of the new bundle.
func TestCutBaseTightened(t *testing.T) {
	age, old, seven, eight := int64(3), int64(70), uint64(7), uint64(8)
	well := NodeInfo{RunningVersion: &seven, HeartbeatAgeS: &age, OpenQuarantine: 1}
	lax := raiseBase{version: 8, quarantine: 3, couldNot: true, mute: true, withdrawn: true}
	strict := raiseBase{version: 8, quarantine: 1}
	worse := func(n *NodeInfo) { n.Isolated, n.DNSWithdrawn, n.OpenQuarantine = true, true, 5 }
	for _, c := range []struct {
		name string
		kept raiseBase
		edit func(n *NodeInfo)
		want raiseBase
	}{
		{"it is well", lax, func(*NodeInfo) {}, strict},
		{"isolated, so its dns speaks", lax, worse, raiseBase{version: 8, quarantine: 3, couldNot: true, withdrawn: true}},
		{"still silent about its paths", lax, func(n *NodeInfo) { noPath(n); n.DNSWithdrawn = true }, raiseBase{version: 8, quarantine: 1, couldNot: true, mute: true, withdrawn: true}},
		{"a silent node", lax, func(n *NodeInfo) { n.HeartbeatAgeS = &old }, raiseBase{version: 8, quarantine: 1, couldNot: true, mute: true}},
		{"a row of the new bundle", lax, func(n *NodeInfo) { n.RunningVersion = &eight }, lax},
		{"no version", lax, func(n *NodeInfo) { n.RunningVersion = nil }, lax},
		{"nothing makes it laxer", strict, worse, strict},
	} {
		cur := well
		c.edit(&cur)
		if got := c.kept.tightened(cur); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

// A run killed in the step of a node that is at the version already when it is taken up: the step is judged against the row of its raise,
// which upgrade.json kept, and not left out.
// Mutations: no mark, or atVersion not judging it, moves the panel on top of the node that no longer resolves.
func TestUpgradeCutNetKilledStepIsJudgedWhenTakenUp(t *testing.T) {
	k := oneNodeKit(t)
	k.fleet.nodes[0].delay = 0
	killed, mended := false, false
	k.env.Admin = brokenByBundle{NodeAdmin: killInStep{upFleet: k.fleet, killed: &killed}, mended: &mended}
	j := withUnitKit(k)
	j.handOver(UpgradeConfig{})
	j.playSystemd()
	st := j.state0()
	if !killed || st.State != "failed" || st.Error != "node_timeout" || st.StoppedNode != "node-a" || j.link() != "26.11.0" {
		t.Fatalf("killed %v, state %+v, link %s\n%s", killed, st, j.link(), j.out)
	}
	if !strings.Contains(j.out.String(), "it is judged now") {
		t.Errorf("the step was not judged as one cut short\n%s", j.out)
	}
}

// A step that ends well leaves no mark, and neither does an ask that was refused: nothing was asked of that node, so the next run has no
// step of it to ask about.
// Mutations: a mark that outlives its step, or a refused ask, makes a later run ask about a node that was never left unproven.
func TestUpgradeCutNetNoMarkWithoutAnUnendedStep(t *testing.T) {
	k := newUpKit(t)
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if m := k.state0().InStep; m != nil {
		t.Errorf("a mark is left after a good run: %+v", m)
	}
	k = newUpKit(t)
	k.env.Admin = refusingAdmin{NodeAdmin: k.fleet, word: "not_active"}
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeStoppedAtNode {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if m := k.state0().InStep; m != nil {
		t.Errorf("a mark is left after a refused ask: %+v", m)
	}
}

// --no-witness is the operator's way past a node that stands for the outside and should not: it resolves by a path the others have not, or
// says it does and does not (10.12.1). The refusal names the flag, the flag is asked about, and it is part of what the run is.
// Mutations: the flag not reaching the preflight or the steps; no question; an id of no node taken; a resumed run without it going on.
func TestUpgradeCutNetNoWitness(t *testing.T) {
	cut := func(t *testing.T) *upKit {
		k := newUpKit(t)
		k.fleet.nodes[1].Isolated = true
		return k
	}
	k := cut(t)
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeRefused || !strings.Contains(k.out.String(), "run the command again with --no-witness node-a") {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	both := []string{"node-a", "node-c"}
	k = cut(t)
	if code := k.upgrade(UpgradeConfig{NoWitness: both}); code != UpgradeRefused || !strings.Contains(k.out.String(), "refused (no_witness_not_confirmed)") {
		t.Fatalf("with no way to ask: exit %d\n%s", code, k.out)
	}
	k = cut(t)
	if code := k.upgrade(UpgradeConfig{NoWitness: []string{"node-z"}, Yes: true}); code != UpgradeRefused || !strings.Contains(k.out.String(), "refused (unknown_node)") {
		t.Fatalf("an id of no node: exit %d\n%s", code, k.out)
	}
	k = cut(t)
	asked := 0
	k.env.Confirm = func(string) (bool, error) { asked++; return true, nil }
	if code := k.upgrade(UpgradeConfig{NoWitness: both}); code != UpgradeOK || asked != 1 || len(k.fleet.raises) != 3 {
		t.Fatalf("exit %d, asked %d, raises %v\n%s", code, asked, k.fleet.raises, k.out)
	}

	// A run cut at its first raise goes on with the same flags and no others.
	k = cut(t)
	k.killIf = func(w string) bool { return strings.HasPrefix(w, "raise ") }
	func() {
		defer func() {
			if r := recover(); r != errKilled {
				t.Fatalf("the run was not cut: %v\n%s", r, k.out)
			}
		}()
		k.upgrade(UpgradeConfig{NoWitness: both, Yes: true})
	}()
	k.killIf = nil
	if code := k.upgrade(UpgradeConfig{Yes: true}); code != UpgradeRefused || !strings.Contains(k.out.String(), "refused (flags_differ)") {
		t.Fatalf("without the flag: exit %d\n%s", code, k.out)
	}
	if code := k.upgrade(UpgradeConfig{NoWitness: both, Yes: true}); code != UpgradeOK {
		t.Fatalf("with the flag: exit %d\n%s", code, k.out)
	}
}

// Each thing that makes a read of a step bad says so in its own words.
// Mutation: dropping any one of the tests of troubles leaves its row with no reason.
func TestCutStepReasons(t *testing.T) {
	age, old, seven, eight := int64(3), int64(70), uint64(7), uint64(8)
	good := NodeInfo{ID: "a", Name: "a", Status: "active", RunningVersion: &eight, HeartbeatAgeS: &age, AppliedSeq: 10, Head: 10}
	other := NodeInfo{ID: "b", Name: "b", Status: "active", HeartbeatAgeS: &age}
	for _, c := range []struct {
		name string
		edit func(n *NodeInfo)
		want []string
	}{
		{"good", func(*NodeInfo) {}, nil},
		{"no version", func(n *NodeInfo) { n.RunningVersion = nil }, []string{"reports no version"}},
		{"another version", func(n *NodeInfo) { n.RunningVersion = &seven }, []string{"runs version 7, not 8"}},
		{"silent", func(n *NodeInfo) { n.HeartbeatAgeS = &old }, []string{"no fresh heartbeat: the last one is 70 s old"}},
		{"isolated alone", func(n *NodeInfo) { n.Isolated = true }, []string{"isolated while node b resolves"}},
		{"behind", func(n *NodeInfo) { n.AppliedSeq = 8 }, []string{"behind the configuration log (applied_seq 8, head 10)"}},
		{"quarantine", func(n *NodeInfo) { n.OpenQuarantine = 2 }, []string{"a new open quarantine (2 open, 1 at the raise)"}},
		{"withdrawn", func(n *NodeInfo) { n.DNSWithdrawn = true }, []string{"withdrawn from DNS since its raise"}},
		{"held", func(n *NodeInfo) { n.DNSWithdrawn, n.DNSHold = true, true }, nil},
		{"no resolve path", noPath, []string{"its dns reports nothing, and it did before (look at its dns service; to leave the new bundle, take its target back with `ctrlz-admin node-target a --clear`, then run `ctrlz-node rollback` on it)"}},
	} {
		cur := good
		c.edit(&cur)
		base := raiseBase{version: 8, quarantine: 1}
		bad, passed := base.troubles(cur, []NodeInfo{cur, other}, 9)
		if passed || !reflect.DeepEqual(bad, c.want) {
			t.Errorf("%s: %q, passed %v, want %q", c.name, bad, passed, c.want)
		}
	}
	// The one row with no reason although the node is out of DNS: it was withdrawn before its raise, it is isolated as it was then, and no
	// node resolves.
	cur, cutOff := good, other
	cur.Isolated, cur.DNSWithdrawn, cutOff.Isolated = true, true, true
	base := raiseBase{version: 8, quarantine: 1, couldNot: true, withdrawn: true}
	if bad, passed := base.troubles(cur, []NodeInfo{cur, cutOff}, 9); !passed || bad != nil {
		t.Errorf("withdrawn before its raise, under a cut: %q, passed %v", bad, passed)
	}
}

// The whole command under a cut: nothing is refused, the panel moves, and the run says once what it left out.
// Mutation: a preflight or a step that refuses isolation as before ends it with exit 9 or 6.
func TestUpgradeWhileTheOutsideIsCut(t *testing.T) {
	k := newUpKit(t)
	for _, n := range k.fleet.nodes {
		n.Isolated = true
	}
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if k.link() != "26.12.0" || len(k.fleet.raises) != 3 {
		t.Errorf("link %s, raises %v", k.link(), k.fleet.raises)
	}
	if n := strings.Count(k.out.String(), "every node that speaks is isolated"); n != 1 {
		t.Errorf("the notice was printed %d times\n%s", n, k.out)
	}
}

// A run of the nodes alone ends before step 6, and one node under a cut has nothing to be compared with: its last line still says that
// resolving was not checked.
// Mutation: saying it in step 6 alone ends a --nodes-only run with exit 0 and no word of it.
func TestUpgradeCutNetNodesOnlySaysWhatWasNotChecked(t *testing.T) {
	const unchecked = "nothing has checked resolving on the new bundle of node(s) node-a (node-a):"
	k := oneNodeKit(t)
	k.fleet.nodes[0].Isolated = true
	if code := k.upgrade(UpgradeConfig{NodesOnly: true}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if n := strings.Count(k.out.String(), unchecked); n != 1 {
		t.Errorf("the line was printed %d times\n%s", n, k.out)
	}
	k = oneNodeKit(t)
	if code := k.upgrade(UpgradeConfig{NodesOnly: true}); code != UpgradeOK || strings.Contains(k.out.String(), "nothing has checked") {
		t.Fatalf("with the outside there: exit %d\n%s", code, k.out)
	}
}

// The operator reads why each node holds the run back; the record keeps its closed word and gets nothing more.
// Mutation: dropping sayWhy at the refusal or at the stop leaves the word and the node alone on the terminal.
func TestUpgradePrintsTheReasonsAndRecordsTheWord(t *testing.T) {
	k := newUpKit(t)
	old := int64(900)
	k.fleet.nodes[1].Isolated = true
	k.fleet.nodes[2].HeartbeatAgeS = &old
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeRefused {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	for _, want := range []string{
		"upgrade: refused (node_not_ready): node node-b\n",
		"  node node-b (node-b): isolated while node node-a resolves\n",
		"  node node-c (node-c): no fresh heartbeat: the last one is 900 s old\n",
	} {
		if !strings.Contains(k.out.String(), want) {
			t.Errorf("%q is not in\n%s", want, k.out)
		}
	}
	if len(k.rec.runs) != 0 || len(k.fleet.raises) != 0 {
		t.Errorf("a refused run recorded %d rows and raised %v", len(k.rec.runs), k.fleet.raises)
	}

	s := newUpKit(t)
	s.fleet.nodes[1].quarantine = func(time.Time) int { return 1 }
	if code := s.upgrade(UpgradeConfig{}); code != UpgradeStoppedAtNode {
		t.Fatalf("exit %d\n%s", code, s.out)
	}
	if want := "  node node-b (node-b): a new open quarantine (1 open, 0 at the raise)\n"; !strings.Contains(s.out.String(), want) {
		t.Errorf("%q is not in\n%s", want, s.out)
	}
	r := s.lastRun()
	if r.Detail["error"] != "node_timeout" || r.Detail["stopped_node"] != "node-b" || strings.Contains(fmt.Sprint(r.Detail), "quarantine") {
		t.Errorf("the record is %+v", r.Detail)
	}
}

// killInStep dies, once, at the first read of the listing after the first raise, which is inside that node's step.
type killInStep struct {
	*upFleet
	killed *bool
}

func (k killInStep) Nodes(ctx context.Context) ([]NodeInfo, error) {
	if len(k.raises) == 1 && !*k.killed {
		*k.killed = true
		panic(errKilled)
	}
	return k.upFleet.Nodes(ctx)
}

// A run killed in a node step under a cut ends well in the unit. It has nothing to carry over: upgrade.json says nothing about the cut,
// and the next try reads the listing like the first.
// Mutation: a try after a kill that refuses isolation, having no memory of the preflight, ends the run at a node.
func TestCutRunKilledInANodeStepEndsInTheUnit(t *testing.T) {
	k := newUpKit(t)
	for _, n := range k.fleet.nodes {
		n.Isolated = true
	}
	killed := false
	k.env.Admin = killInStep{upFleet: k.fleet, killed: &killed}
	j := withUnitKit(k)
	j.handOver(UpgradeConfig{})
	if n := j.playSystemd(); n != 2 || !killed {
		t.Fatalf("%d tries, killed %v\n%s", n, killed, j.out)
	}
	if st := j.state0(); st.State != "ok" || j.link() != "26.12.0" {
		t.Errorf("state %+v, link %s\n%s", st, j.link(), j.out)
	}
	b, err := os.ReadFile(filepath.Join(k.state, "upgrade.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{"isolat", "outside", "\"cut"} {
		if strings.Contains(string(b), word) {
			t.Errorf("upgrade.json holds %q: %s", word, b)
		}
	}
}

// A run taken up goes to the node of its mark first, wherever the order of now puts it: another node's raise would write over the mark,
// and the marked node would be taken for done at its version.
// Mutation: the order alone raises node-a, drops the mark with it and moves on past a node-b whose dns says nothing.
func TestUpgradeCutNetKeptNodeGoesFirst(t *testing.T) {
	f := fleetOf(2)
	eight := uint64(8)
	f.nodes[0].RunningVersion = new(uint64)
	f.nodes[1].RunningVersion = &eight
	noPath(&f.nodes[1].NodeInfo)
	st := &UpgradeState{InStep: &StepMark{Node: "node-b", Version: 8, Resolved: true}}
	admin := &markingAdmin{NodeAdmin: f, trustDir: t.TempDir(), st: st, version: 8, save: func() error { return nil }}
	stopOf(t, NodePhase(context.Background(), admin, 8, nil, f.clock(), say), "node-b", "node_timeout")
	if len(f.raises) != 0 || st.InStep == nil || st.InStep.Node != "node-b" {
		t.Errorf("raised %v, mark %+v", f.raises, st.InStep)
	}
}

// A node whose dns was silent before its raise is excused until the new version shows it speaking. One that speaks and then dies within
// the hold ends the step, and the mark keeps what was seen for the command that looks at the node next.
// Mutations: the excuse kept through the step passes a new bundle whose dns dies; not kept, the next command goes past it unasked.
func TestUpgradeCutNetADNSThatSpokeAndDied(t *testing.T) {
	f := fleetOf(1)
	spoke := false
	fleet := newCutFleet(f, func(_ time.Duration, ns []NodeInfo) {
		if *ns[0].RunningVersion == 8 && !spoke {
			spoke = true
			onePath(&ns[0])
			return
		}
		noPath(&ns[0])
	})
	st := &UpgradeState{}
	admin := &markingAdmin{NodeAdmin: fleet, trustDir: t.TempDir(), st: st, version: 8, save: func() error { return nil }}
	stop := stopOf(t, NodePhase(context.Background(), admin, 8, nil, f.clock(), say), "node-a", "node_timeout")
	if len(stop.Why) != 1 || !strings.Contains(stop.Why[0], "its dns reports nothing, and it did before") {
		t.Errorf("why %q", stop.Why)
	}
	if st.InStep == nil || st.InStep.Mute {
		t.Errorf("mark %+v", st.InStep)
	}
}

// A run that raised no node put no new bundle anywhere: under a cut its last line names no node to look at or to roll back.
// Mutation: saying it whenever no node resolves sends the operator to take back a bundle this run did not ship.
func TestUpgradeCutNetNoClosingLineWithoutARaise(t *testing.T) {
	for _, cfg := range []UpgradeConfig{{}, {NodesOnly: true}} {
		k := newUpKit(t)
		for _, n := range k.fleet.nodes {
			seven := uint64(7)
			n.Isolated, n.RunningVersion = true, &seven
		}
		if code := k.upgrade(cfg); code != UpgradeOK || len(k.fleet.raises) != 0 || strings.Contains(k.out.String(), "nothing has checked") {
			t.Errorf("nodes only %v: exit %d, raises %v\n%s", cfg.NodesOnly, code, k.fleet.raises, k.out)
		}
	}
}

// What the release before this one writes. Its listing says nothing of resolve paths, which is not the same as saying there is none: a
// node that is not isolated resolves and none is silent, as that release judged it. Its upgrade.json names no node in its step and no
// --no-witness, so nothing is asked and the run is taken up with the flags it was started with.
// Mutations: an absent `resolves` read as false leaves no witness and calls every dns silent; a mark kept from the old listing asks about
// a healthy node once the new panel lists it.
func TestUpgradeCutNetReadsTheEarlierRelease(t *testing.T) {
	var rows []NodeInfo
	listing := `[{"id":"old","status":"active","heartbeat_age_s":3},{"id":"new","status":"active","heartbeat_age_s":3,"resolves":false}]`
	if err := json.Unmarshal([]byte(listing), &rows); err != nil {
		t.Fatal(err)
	}
	if rows[0].Resolves != nil || !resolves(rows[0]) || mute(rows[0]) || resolves(rows[1]) || !mute(rows[1]) {
		t.Errorf("an absent and a false `resolves` read the same: %+v", rows)
	}

	var h heard
	r := &upgradeRun{env: UpgradeEnv{Out: &bytes.Buffer{}}}
	var prev UpgradeState
	if err := json.Unmarshal([]byte(`{"run":"r","kind":"upgrade","node_asked":true}`), &prev); err != nil {
		t.Fatal(err)
	}
	if prev.InStep != nil || !sameIDs(prev.NoWitness, nil) {
		t.Errorf("an older file reads as %+v", prev)
	}
	f := fleetOf(1)
	if err := r.checkLastStep(context.Background(), f, &prev); err != nil {
		t.Errorf("an older file: %v", err)
	}
	// The mark of a step judged against the old listing, read against the new one of a healthy node, and the other way round.
	old, now := f.nodes[0].NodeInfo, f.nodes[0].NodeInfo
	onePath(&now)
	for _, c := range []struct{ raised, listed NodeInfo }{{old, now}, {now, old}} {
		b := raiseBaseOf(c.raised, 7)
		f.nodes[0].NodeInfo = c.listed
		prev.InStep = &StepMark{Node: "node-a", Version: 7, Resolved: !b.couldNot, Mute: b.mute}
		if err := r.checkLastStep(context.Background(), f, &prev); err != nil {
			t.Errorf("a healthy node is asked about: %v %q", err, h.lines)
		}
	}
}

// A run that stopped at a node has put it on the new bundle. The next one finds it at the version and asks nothing of it, and under a cut
// nothing has looked at it since: the closing line is still said, by the run of the nodes alone and by the step 6 of a full one.
// Mutations: either gate reading node_asked alone, or the new run not taking the mark over, ends with exit 0 and no word of the node.
func TestUpgradeCutNetClosingLineAfterAFailedRun(t *testing.T) {
	const unchecked = "nothing has checked resolving on the new bundle of node(s) node-a (node-a):"
	for name, cfg := range map[string]UpgradeConfig{"nodes only": {NodesOnly: true}, "full": {}} {
		t.Run(name, func(t *testing.T) {
			k := oneNodeKit(t)
			k.fleet.nodes[0].Isolated = true
			open := 1
			k.fleet.nodes[0].quarantine = func(time.Time) int { return open }
			if code := k.upgrade(UpgradeConfig{}); code != UpgradeStoppedAtNode || !k.state0().NodeAsked {
				t.Fatalf("the first run: exit %d\n%s", code, k.out)
			}
			open = 0
			k.out.Reset()
			if code := k.upgrade(cfg); code != UpgradeOK || len(k.fleet.raises) != 1 {
				t.Fatalf("the second run: exit %d, raises %v\n%s", code, k.fleet.raises, k.out)
			}
			if n := strings.Count(k.out.String(), unchecked); n != 1 {
				t.Errorf("the line was printed %d times\n%s", n, k.out)
			}
			if st := k.state0(); st.NodeAsked || !st.RaisedBefore {
				t.Errorf("the state is %+v", st)
			}
		})
	}
}

// The mark passes from one failed run to the next and stops at a run that ended ok, which has said the line itself.
// Mutations: taken from node_asked alone, a third run loses it; taken from any ended run, every later upgrade names nodes.
func TestUpgradeCutNetRaisedBeforeIsTakenOver(t *testing.T) {
	var none *UpgradeState
	for name, c := range map[string]struct {
		prev *UpgradeState
		want bool
	}{
		"no run":                     {none, false},
		"failed after a raise":       {&UpgradeState{Ended: true, State: "failed", NodeAsked: true}, true},
		"failed after one that was":  {&UpgradeState{Ended: true, State: "failed", RaisedBefore: true}, true},
		"failed with no node raised": {&UpgradeState{Ended: true, State: "failed"}, false},
		"ended ok":                   {&UpgradeState{Ended: true, State: "ok", NodeAsked: true, RaisedBefore: true}, false},
	} {
		if got := c.prev.leftRaised(); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A run taken up with its mark on the half of the global pair that serves, the other half withdrawn: the withdrawn one is raised first and
// has to be back before the marked one restarts. A marked node that holds the request already restarts anyway and stays first.
// Mutations: the marked node moved to the front all the same stops the run beside a withdrawn partner and never raises that one; not moved
// although it holds the request, the other raise is refused as other_node_pending.
func TestUpgradeCutNetKeptNodeBesideAWithdrawnHalf(t *testing.T) {
	for name, c := range map[string]struct {
		asked, mute bool
		order       string
	}{
		"not asked yet":               {order: "node-b node-a"},
		"holds the request":           {asked: true, order: "node-a node-b"},
		"the other half says nothing": {mute: true, order: "node-b node-a"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFleet()
			a, b := f.add(1, "fallback", 7), f.add(2, "primary", 7)
			b.DNSWithdrawn = !c.mute
			if c.asked {
				eight := int64(8)
				a.TargetVersion = &eight
			}
			// The half that answers nothing is well again once it runs the new bundle.
			fleet := newCutFleet(f, func(_ time.Duration, ns []NodeInfo) {
				switch {
				case *ns[1].RunningVersion == 8:
					ns[1].DNSWithdrawn = false
				case c.mute:
					noPath(&ns[1])
				}
			})
			st := &UpgradeState{InStep: &StepMark{Node: "node-a", Version: 8, Resolved: true}}
			admin := &markingAdmin{NodeAdmin: fleet, trustDir: t.TempDir(), st: st, version: 8, save: func() error { return nil }, resumed: true}
			if err := NodePhase(context.Background(), admin, 8, nil, f.clock(), say); err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(f.raises, " "); got != c.order {
				t.Errorf("raised %q, want %q", got, c.order)
			}
		})
	}
}
