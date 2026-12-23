package hostops

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

// simFleet is a few nodes that behave as the hub and the database do: a raise within 180 s of the last one is too_soon, a raised node runs
// the new version after its delay, and every wait moves the clock.
type simNode struct {
	NodeInfo
	delay         time.Duration
	doneAt        time.Time
	neverRuns     bool
	failsAfter    time.Duration // the node reports failed this long after the raise (0: never)
	failAt        time.Time
	raisedFor     uint64
	quarantine    func(since time.Time) int // open_quarantine as a function of the time since the raise; nil keeps the baseline
	raisedAt      time.Time
	latched       bool // the node reported a failure and keeps reporting it until it has seen the target cleared
	latchedTarget uint64
	clearedAt     time.Time
	clearDelay    time.Duration // how long the node takes to report idle after the clear; zero is 10 s
}

func (n *simNode) clearAfter() time.Duration {
	if n.clearDelay > 0 {
		return n.clearDelay
	}
	return 10 * time.Second
}

type simFleet struct {
	now         time.Time
	nodes       []*simNode
	raises      []string
	clears      []string
	lastRaise   time.Time
	lastClear   time.Time
	reads       int
	headPerRead func(read int) (applied, head int64) // for the preflight tests
}

func newFleet() *simFleet { return &simFleet{now: time.Unix(10000, 0)} }

func (f *simFleet) add(slot int, role string, running uint64) *simNode {
	n := &simNode{delay: 30 * time.Second}
	n.ID = "node-" + string(rune('a'+slot-1))
	n.Name = n.ID
	n.Slot, n.Status = slot, "active"
	age := int64(3)
	n.HeartbeatAgeS = &age
	r := running
	n.RunningVersion = &r
	if role != "" {
		n.GlobalRole = &role
	}
	f.nodes = append(f.nodes, n)
	return n
}

func (f *simFleet) clock() NodeClock {
	return NodeClock{Now: func() time.Time { return f.now }, Sleep: func(d time.Duration) { f.now = f.now.Add(d) }}
}

func (f *simFleet) Nodes(context.Context) ([]NodeInfo, error) {
	f.reads++
	var out []NodeInfo
	for _, n := range f.nodes {
		c := n.NodeInfo
		// A failed attempt is the node's last word until it has seen the target cleared (the agent reports idle then): it stays in the report
		// of every later read, as the node's nodeupgrade.Part keeps it, so that a command run again meets the report of the run before.
		if n.raisedFor != 0 && n.failsAfter > 0 && !n.latched && !f.now.Before(n.failAt) {
			n.latched, n.latchedTarget = true, n.raisedFor
		}
		if n.latched && !n.clearedAt.IsZero() && !f.now.Before(n.clearedAt.Add(n.clearAfter())) {
			n.latched, n.clearedAt, n.raisedFor = false, time.Time{}, 0
		}
		if n.raisedFor != 0 {
			if !n.neverRuns && !n.latched && !f.now.Before(n.doneAt) {
				v := n.raisedFor
				c.RunningVersion = &v
			}
			if n.quarantine != nil {
				c.OpenQuarantine = n.quarantine(n.raisedAt)
			}
		}
		if n.latched {
			c.NodeUpgrade = &struct {
				Target uint64 `json:"target"`
				State  string `json:"state"`
				Error  string `json:"error"`
			}{Target: n.latchedTarget, State: "rolled_back", Error: "dns_down"}
		}
		if f.headPerRead != nil {
			c.AppliedSeq, c.Head = f.headPerRead(f.reads)
		}
		out = append(out, c)
	}
	return out, nil
}

func (f *simFleet) byID(id string) *simNode {
	for _, n := range f.nodes {
		if n.ID == id {
			return n
		}
	}
	return nil
}

// installed is the node bundle version a node runs at the fleet's clock, as the hub would have it from the node's last report.
func (f *simFleet) installed(n *simNode) uint64 {
	var v uint64
	if n.RunningVersion != nil {
		v = *n.RunningVersion
	}
	if n.raisedFor != 0 && !n.neverRuns && !n.latched && !f.now.Before(n.doneAt) {
		v = n.raisedFor
	}
	return v
}

// SetTarget answers as ctrlz_fn.admin_set_node_target does (migration 0140): another active node with a target it has not reached is
// other_node_pending; a raise within 180 s of the last raise, or within 10 minutes of the last clear of a target, is too_soon.
func (f *simFleet) SetTarget(_ context.Context, id string, v uint64) (string, error) {
	n := f.byID(id)
	if n == nil {
		return "not_found", nil
	}
	for _, o := range f.nodes {
		if o != n && o.Status == "active" && o.TargetVersion != nil && f.installed(o) < uint64(*o.TargetVersion) {
			return "other_node_pending", nil
		}
	}
	if (!f.lastRaise.IsZero() && f.now.Sub(f.lastRaise) < 180*time.Second) || (!f.lastClear.IsZero() && f.now.Sub(f.lastClear) < 10*time.Minute) {
		return "too_soon", nil
	}
	f.lastRaise = f.now
	f.raises = append(f.raises, id)
	t := int64(v)
	n.TargetVersion = &t
	if n.latched && n.clearedAt.IsZero() {
		// The agent answered this target badly and has not seen it cleared: it does not look again.
		return "ok", nil
	}
	n.raisedFor, n.raisedAt, n.doneAt = v, f.now, f.now.Add(n.delay)
	n.failAt = f.now.Add(n.failsAfter)
	return "ok", nil
}

func (f *simFleet) ClearTarget(_ context.Context, id string) error {
	f.clears = append(f.clears, id)
	if n := f.byID(id); n != nil {
		if n.TargetVersion != nil {
			// Only the clear of a target counts: the database leaves a NULL target alone (and its time with it).
			f.lastClear = f.now
		}
		n.TargetVersion = nil
		if n.latched && n.clearedAt.IsZero() {
			n.clearedAt = f.now
		}
	}
	return nil
}

func say(string, ...any) {}

// The order of the rolling upgrade (10.9 item 4): the fallback of the global pair, the other nodes by slot, the primary last. The fleet
// refuses a raise within 180 s of the last, as the database function does, so the run must wait and ask again.
// Mutation: ordering by slot alone puts node-d (the fallback) in the middle; dropping the too_soon retry ends the run at the second node.
func TestNodePhaseOrderAndTooSoon(t *testing.T) {
	f := newFleet()
	f.add(1, "primary", 7)
	f.add(2, "", 7)
	f.add(3, "", 7)
	f.add(4, "fallback", 7)
	if err := NodePhase(context.Background(), f, 8, nil, f.clock(), say); err != nil {
		t.Fatal(err)
	}
	want := []string{"node-d", "node-b", "node-c", "node-a"}
	if !reflect.DeepEqual(f.raises, want) {
		t.Errorf("raised %v, want %v", f.raises, want)
	}
	for _, n := range f.nodes {
		if n.RunningVersion == nil {
			t.Fatal("a node lost its version")
		}
	}
}

func TestNodePhaseStopsAtAFailingNode(t *testing.T) {
	f := newFleet()
	f.add(1, "", 7)
	bad := f.add(2, "", 7)
	bad.failsAfter, bad.neverRuns = 20*time.Second, true
	f.add(3, "", 7)
	err := NodePhase(context.Background(), f, 8, nil, f.clock(), say)
	var stop *NodeStop
	if !errors.As(err, &stop) || stop.Node != "node-b" || stop.Word != "node_failed" {
		t.Fatalf("got %v, want a stop at node-b with node_failed", err)
	}
	// Mutation: going on past a reported failure raises node-c as well.
	if !reflect.DeepEqual(f.raises, []string{"node-a", "node-b"}) {
		t.Errorf("raised %v", f.raises)
	}
}

func TestNodePhaseTimesOutAfterTenMinutes(t *testing.T) {
	f := newFleet()
	n := f.add(1, "", 7)
	n.neverRuns = true
	start := f.now
	err := NodePhase(context.Background(), f, 8, nil, f.clock(), say)
	var stop *NodeStop
	if !errors.As(err, &stop) || stop.Word != "node_timeout" {
		t.Fatalf("got %v", err)
	}
	if d := f.now.Sub(start); d < 10*time.Minute || d > 10*time.Minute+10*time.Second {
		t.Errorf("gave up after %v, want 10 minutes", d)
	}
}

// The window: the new version must hold for 120 s of reads, and open_quarantine above its count at the raise, or a withdrawn DNS, is a read
// that is not good. A node that is quarantined for good never ends its step.
func TestNodePhaseNeedsAFullWindowOfGoodReads(t *testing.T) {
	f := newFleet()
	n := f.add(1, "", 7)
	start := f.now
	if err := NodePhase(context.Background(), f, 8, nil, f.clock(), say); err != nil {
		t.Fatal(err)
	}
	// 30 s to run the version, then 120 s of good reads.
	if d := f.now.Sub(start); d < 150*time.Second {
		t.Errorf("the step ended after %v, before the window of 120 s", d)
	}
	f2 := newFleet()
	n2 := f2.add(1, "", 7)
	n2.quarantine = func(time.Time) int { return 1 }
	err := NodePhase(context.Background(), f2, 8, nil, f2.clock(), say)
	var stop *NodeStop
	if !errors.As(err, &stop) || stop.Word != "node_timeout" {
		t.Errorf("a node with a new quarantine row: %v", err)
	}
	// A bad read in the middle restarts the window: the node is withdrawn for a while.
	f3 := newFleet()
	n3 := f3.add(1, "", 7)
	n3.delay = 0
	var calls int
	start3 := f3.now
	sim := &withdrawOnce{simFleet: f3, at: start3.Add(60 * time.Second), until: start3.Add(100 * time.Second)}
	if err := NodePhase(context.Background(), sim, 8, nil, f3.clock(), say); err != nil {
		t.Fatal(err)
	}
	_ = calls
	if d := f3.now.Sub(start3); d < 100*time.Second+120*time.Second {
		t.Errorf("the window was not restarted by the withdrawal: ended after %v", d)
	}
	_ = n
}

type withdrawOnce struct {
	*simFleet
	at, until time.Time
}

func (w *withdrawOnce) Nodes(ctx context.Context) ([]NodeInfo, error) {
	ns, err := w.simFleet.Nodes(ctx)
	for i := range ns {
		if !w.now.Before(w.at) && w.now.Before(w.until) {
			ns[i].DNSWithdrawn = true
		}
	}
	return ns, err
}

func TestNodePhaseSkipsAndClears(t *testing.T) {
	f := newFleet()
	f.add(1, "", 7)
	s := f.add(2, "", 7)
	tgt := int64(8)
	s.TargetVersion = &tgt
	done := f.add(3, "", 8) // runs the version already: no raise
	_ = done
	if err := NodePhase(context.Background(), f, 8, map[string]bool{s.ID: true}, f.clock(), say); err != nil {
		t.Fatal(err)
	}
	// Mutation: raising a skipped node, or leaving its target, or raising one that runs the version.
	if !reflect.DeepEqual(f.raises, []string{"node-a"}) {
		t.Errorf("raised %v", f.raises)
	}
	if !reflect.DeepEqual(f.clears, []string{"node-b"}) {
		t.Errorf("cleared %v", f.clears)
	}
}

func TestNodePreflightReadsTwelveTimesFiveSecondsApart(t *testing.T) {
	f := newFleet()
	f.add(1, "", 7)
	f.add(2, "", 7)
	// Caught up on the fourth read: ready, after three waits of 5 s.
	f.headPerRead = func(read int) (int64, int64) {
		if read >= 4 {
			return 10, 10
		}
		return 7, 10
	}
	start := f.now
	if err := NodePreflight(context.Background(), f, nil, f.clock()); err != nil {
		t.Fatal(err)
	}
	if d := f.now.Sub(start); d != 15*time.Second {
		t.Errorf("waited %v", d)
	}
	// Never caught up: refused after the twelve reads, naming the node.
	f2 := newFleet()
	f2.add(1, "", 7)
	f2.headPerRead = func(int) (int64, int64) { return 7, 10 }
	start2 := f2.now
	err := NodePreflight(context.Background(), f2, nil, f2.clock())
	var stop *NodeStop
	if !errors.As(err, &stop) || stop.Word != "node_not_ready" || stop.Node != "node-a" {
		t.Fatalf("got %v", err)
	}
	if f2.reads != 12 || f2.now.Sub(start2) != 55*time.Second {
		t.Errorf("%d reads over %v, want 12 over 55 s", f2.reads, f2.now.Sub(start2))
	}
	// A node that does not speak, or is isolated, is not ready; a skipped one is not asked.
	f3 := newFleet()
	n := f3.add(1, "", 7)
	age := int64(HeartbeatFresh)
	n.HeartbeatAgeS = &age
	if err := NodePreflight(context.Background(), f3, nil, f3.clock()); !errors.As(err, &stop) {
		t.Errorf("a stale heartbeat: %v", err)
	}
	if err := NodePreflight(context.Background(), f3, map[string]bool{n.ID: true}, f3.clock()); err != nil {
		t.Errorf("a skipped node: %v", err)
	}
	n.HeartbeatAgeS = nil
	if err := NodePreflight(context.Background(), f3, nil, f3.clock()); !errors.As(err, &stop) {
		t.Errorf("a node that never spoke: %v", err)
	}
	n.Isolated = true
	age2 := int64(1)
	n.HeartbeatAgeS = &age2
	if err := NodePreflight(context.Background(), f3, nil, f3.clock()); !errors.As(err, &stop) {
		t.Errorf("an isolated node: %v", err)
	}
}

// The ten minutes of a node count from the raise (spec 10.9 item 4, C3-R3-4): a node that took almost the whole clear wait to report idle
// still gets its full time to restart and hold. Mutation: starting the clock before the clear wait ends this node in node_timeout.
func TestNodePhaseTenMinutesStartAtTheRaise(t *testing.T) {
	f := newFleet()
	n := f.add(1, "", 7)
	n.latched, n.latchedTarget, n.raisedFor = true, 8, 8
	n.clearDelay = 170 * time.Second
	n.delay = 7*time.Minute + 30*time.Second
	if err := NodePhase(context.Background(), f, 8, nil, f.clock(), say); err != nil {
		t.Fatalf("a slow clear then a slow node ended the phase: %v", err)
	}
	if len(f.clears) != 1 || len(f.raises) != 1 {
		t.Errorf("clears %v raises %v, want one each", f.clears, f.raises)
	}
}

// A raise within 10 minutes of the clear of a target answers too_soon (migration 0140), so the run that cleared a skipped node's target
// waits the ten minutes out before its first raise and goes on; one that cleared nothing waits for nothing (13.4 item 5, 10.4 step 3).
// Mutation: dropping the clear from the model of the database makes both runs look alike; shortening the retry bound or the 10 s step ends
// the first one in too_soon or after more than 610 s.
func TestNodePhaseWaitsOutTenMinutesAfterAClearAndOnlyThen(t *testing.T) {
	run := func(withTarget bool) (waited time.Duration, f *simFleet) {
		f = newFleet()
		b := f.add(2, "", 7)
		s := f.add(1, "", 7)
		if withTarget {
			tgt := int64(8)
			s.TargetVersion = &tgt
		}
		start := f.now
		if err := NodePhase(context.Background(), f, 8, map[string]bool{s.ID: true}, f.clock(), say); err != nil {
			t.Fatalf("with a target %v: %v", withTarget, err)
		}
		if len(f.raises) != 1 || f.raises[0] != b.ID {
			t.Fatalf("raised %v", f.raises)
		}
		return b.raisedAt.Sub(start), f
	}
	if d, f := run(true); d < 10*time.Minute || d > 10*time.Minute+10*time.Second || len(f.clears) != 1 {
		t.Errorf("a skipped node with a target: the raise came after %v with clears %v, want 600 to 610 s and one clear", d, f.clears)
	}
	if d, f := run(false); d != 0 || len(f.clears) != 0 {
		t.Errorf("a skipped node with no target: the raise came after %v with clears %v, want none", d, f.clears)
	}
}

// Another node that holds a target it has not reached is other_node_pending, and any word but too_soon ends the run at the node asked
// (10.4 step 3). The target of the node left behind stays.
func TestNodePhaseOtherNodePendingStopsTheRun(t *testing.T) {
	f := newFleet()
	f.add(1, "", 7)
	b := f.add(2, "", 7)
	tgt := int64(8)
	b.TargetVersion = &tgt // an operator's own raise, not reached yet
	err := NodePhase(context.Background(), f, 8, nil, f.clock(), say)
	var stop *NodeStop
	if !errors.As(err, &stop) || stop.Node != "node-a" || stop.Word != "node_failed" {
		t.Fatalf("got %v, want a stop at node-a with node_failed", err)
	}
	if len(f.raises) != 0 || len(f.clears) != 0 {
		t.Errorf("raises %v clears %v", f.raises, f.clears)
	}
}

// A too_soon that does not end is given up after ten minutes from the first ask, with its own word.
func TestNodePhaseGivesUpOnTooSoonAfterTenMinutes(t *testing.T) {
	f := newFleet()
	f.add(1, "", 7)
	f.lastClear = f.now.Add(2 * time.Hour) // a clear stamped in the future: the node's clock is not ours, the wait never ends
	start := f.now
	err := NodePhase(context.Background(), f, 8, nil, f.clock(), say)
	var stop *NodeStop
	if !errors.As(err, &stop) || stop.Word != "too_soon" {
		t.Fatalf("got %v", err)
	}
	if d := f.now.Sub(start); d < 10*time.Minute || d > 10*time.Minute+10*time.Second {
		t.Errorf("gave up after %v, want 10 minutes", d)
	}
}

// 10.9 item 4 step 3: "A node already running node_version with no failure reported is done." A node that runs the version and whose last
// report of it is a failure (the unit's FAILED soa or FAILED agent keeps the new build) is not done: the run stops at it, raises nothing
// after it, and the target is left as it is. With the report cleared (idle or ok) the same node is done with no raise.
// Mutation: returning at the version check before looking at node_upgrade lets the panel move ahead of a node whose serving check failed.
func TestNodePhaseNodeRunningTheVersionWithAFailureIsNotDone(t *testing.T) {
	// Only "failed" (the serving check after the build was in place) keeps the new build and reports a failure. "rolled_back" and "refused"
	// at a version the node runs are an old attempt that another route made good, and a rerun is not stopped for them (C3-W22R3-6).
	for _, c := range []struct {
		state string
		stops bool
	}{{"failed", true}, {"rolled_back", false}, {"refused", false}} {
		state := c.state
		f := newFleet()
		bad := f.add(1, "", 8)
		bad.NodeUpgrade = &struct {
			Target uint64 `json:"target"`
			State  string `json:"state"`
			Error  string `json:"error"`
		}{Target: 8, State: state, Error: "soa"}
		f.add(2, "", 7)
		err := NodePhase(context.Background(), f, 8, nil, f.clock(), say)
		var stop *NodeStop
		if c.stops && (!errors.As(err, &stop) || stop.Node != "node-a" || stop.Word != "node_failed") {
			t.Errorf("%s: got %v, want a stop at node-a with node_failed", state, err)
		}
		if !c.stops && err != nil {
			t.Errorf("%s: a node that runs the version was stopped for an old report: %v", state, err)
		}
		// A stop raises nothing; otherwise only the node still below the version (node-b) is raised, and never node-a.
		for _, id := range f.raises {
			if c.stops || id == "node-a" {
				t.Errorf("%s: raises %v", state, f.raises)
			}
		}
		if len(f.clears) != 0 {
			t.Errorf("%s: clears %v", state, f.clears)
		}
	}
	// A report that is ok, or a failure at another target, is no failure of this one.
	f := newFleet()
	good := f.add(1, "", 8)
	good.NodeUpgrade = &struct {
		Target uint64 `json:"target"`
		State  string `json:"state"`
		Error  string `json:"error"`
	}{Target: 8, State: "ok"}
	old := f.add(2, "", 8)
	old.NodeUpgrade = &struct {
		Target uint64 `json:"target"`
		State  string `json:"state"`
		Error  string `json:"error"`
	}{Target: 7, State: "failed"}
	if err := NodePhase(context.Background(), f, 8, nil, f.clock(), say); err != nil || len(f.raises) != 0 {
		t.Errorf("nodes that run the version with no failure of it: %v, raises %v", err, f.raises)
	}
}
