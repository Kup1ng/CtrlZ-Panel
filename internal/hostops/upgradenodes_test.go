package hostops

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler/rollout"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtel"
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
	// With a movingLog only: the node applies nothing written after stuckAt, or nothing after it restarted on the new build; a silent
	// node stores no Heartbeat, so its row stays as the test set it.
	stuckAt          time.Time
	frozenOnNewBuild bool
	silent           bool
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
	headPerRead func(read int) (applied, head int64) // for a listing whose two numbers a test writes by hand
	log         *movingLog                           // for a listing whose two numbers move with the clock
}

// movingLog is a config log that keeps growing while the fleet is judged, with the delays a real node has: an entry is applied `apply` after
// it was written (the rollout's stagger and the fetch), and the hub stores a node's applied_seq only every `write`, and at once when the
// version it reports changes (internal/hub/hubtel beat.go). The listing's head, applied_seq and heartbeat age then come from the clock.
type movingLog struct {
	epoch               time.Time
	every, apply, write time.Duration
}

// head is the newest entry at t; 100 is the log as it was at the epoch.
func (l *movingLog) head(t time.Time) int64 {
	if t.Before(l.epoch) {
		return 100
	}
	return 100 + int64(t.Sub(l.epoch)/l.every)
}

// stored is what the node's row holds at now: the applied_seq of its last stored Heartbeat and the age of that write.
func (l *movingLog) stored(n *simNode, now time.Time) (applied, age int64) {
	at := l.epoch.Add(now.Sub(l.epoch).Truncate(l.write))
	restarted := n.raisedFor != 0 && !n.neverRuns && !n.latched && !now.Before(n.doneAt)
	if restarted && n.doneAt.After(at) {
		at = n.doneAt // the new version is written at once
	}
	seen := at.Add(-l.apply)
	if !n.stuckAt.IsZero() && seen.After(n.stuckAt) {
		seen = n.stuckAt
	}
	if restarted && n.frozenOnNewBuild && seen.After(n.doneAt) {
		seen = n.doneAt
	}
	return l.head(seen), int64(now.Sub(at) / time.Second)
}

// newLiveFleet is a fleet on a panel with users: an entry every `every`, applied 8 s after it, stored every 35 s (BeatEvery and the
// hub's tick). The first read falls 30 s after a write, so a healthy node's stored applied_seq is behind the head from the start.
func newLiveFleet(every time.Duration) *simFleet {
	f := newFleet()
	f.log = &movingLog{epoch: f.now.Add(-time.Hour), every: every, apply: 8 * time.Second, write: 35 * time.Second}
	return f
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
		if f.log != nil {
			c.Head = f.log.head(f.now)
			if !n.silent {
				applied, age := f.log.stored(n, f.now)
				c.AppliedSeq, c.HeartbeatAgeS = applied, &age
			}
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

func TestNodePreflightReadsSpanTheLag(t *testing.T) {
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
	if err := NodePreflight(context.Background(), f, nil, f.clock(), say); err != nil {
		t.Fatal(err)
	}
	if d := f.now.Sub(start); d != 15*time.Second {
		t.Errorf("waited %v", d)
	}
	// Never caught up: refused after the reads of the whole watch (40, five seconds apart: the hold of the rollout and the lag), naming the node.
	f2 := newFleet()
	f2.add(1, "", 7)
	f2.headPerRead = func(int) (int64, int64) { return 7, 10 }
	start2 := f2.now
	err := NodePreflight(context.Background(), f2, nil, f2.clock(), say)
	var stop *NodeStop
	if !errors.As(err, &stop) || stop.Word != "node_not_ready" || stop.Node != "node-a" {
		t.Fatalf("got %v", err)
	}
	if f2.reads != 40 || f2.now.Sub(start2) != 195*time.Second {
		t.Errorf("%d reads over %v, want 40 over 195 s", f2.reads, f2.now.Sub(start2))
	}
	// A node that does not speak, or is isolated, is not ready; a skipped one is not asked.
	f3 := newFleet()
	n := f3.add(1, "", 7)
	age := int64(HeartbeatFresh)
	n.HeartbeatAgeS = &age
	if err := NodePreflight(context.Background(), f3, nil, f3.clock(), say); !errors.As(err, &stop) {
		t.Errorf("a stale heartbeat: %v", err)
	}
	if err := NodePreflight(context.Background(), f3, map[string]bool{n.ID: true}, f3.clock(), say); err != nil {
		t.Errorf("a skipped node: %v", err)
	}
	n.HeartbeatAgeS = nil
	if err := NodePreflight(context.Background(), f3, nil, f3.clock(), say); !errors.As(err, &stop) {
		t.Errorf("a node that never spoke: %v", err)
	}
	// An isolated node is refused while another one resolves; with none that does, it is a cut (upgradecut_test.go).
	n.Isolated = true
	age2 := int64(1)
	n.HeartbeatAgeS = &age2
	f3.add(2, "", 7)
	if err := NodePreflight(context.Background(), f3, nil, f3.clock(), say); !errors.As(err, &stop) {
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

// Another node that holds a target it has not reached is other_node_pending, and any word but too_soon ends the run (10.4 step 3). The
// word is printed. The node asked is well, so the stop is at the one that holds the target, with the command that takes it back; that
// target stays. A node that reached its target, or that is revoked, holds nothing back and is not named.
// Mutations: the stop at the node asked sends the operator to a healthy node; naming every node with a target names node-c or node-d.
func TestNodePhaseOtherNodePendingStopsTheRun(t *testing.T) {
	f := newFleet()
	f.add(1, "", 7)
	b := f.add(2, "", 7)
	c := f.add(3, "", 8)
	d := f.add(4, "", 7)
	tgt := int64(8)
	b.TargetVersion = &tgt // an operator's own raise, not reached yet
	c.TargetVersion, d.TargetVersion = &tgt, &tgt
	d.Status = "revoked"
	err := NodePhase(context.Background(), f, 8, nil, f.clock(), say)
	var stop *NodeStop
	if !errors.As(err, &stop) || stop.Node != "node-b" || stop.Word != "node_failed" {
		t.Fatalf("got %v, want a stop at node-b with node_failed", err)
	}
	if len(f.raises) != 0 || len(f.clears) != 0 {
		t.Errorf("raises %v clears %v", f.raises, f.clears)
	}
	if len(stop.Why) != 3 || stop.Why[0] != "  node node-a (node-a): the panel refused to raise it (other_node_pending)" ||
		!strings.HasPrefix(stop.Why[1], "  node node-b (node-b): it holds a target it has not reached (version 8; it reports version 7)") ||
		!strings.Contains(stop.Why[2], "`ctrlz-admin node-target node-b --clear`") {
		t.Errorf("why %q", stop.Why)
	}
}

// Any other refusal is named by its word, at the node asked, and a word that is none is not put on the terminal.
// Mutations: the word left out of the reasons; an answer printed as it came.
func TestNodePhaseRefusalPrintsItsWord(t *testing.T) {
	for word, want := range map[string]string{"not_active": "not_active", "\x1b[2J gone": "?"} {
		f := newFleet()
		f.add(1, "", 7)
		err := NodePhase(context.Background(), refusingAdmin{NodeAdmin: f, word: word}, 8, nil, f.clock(), say)
		stop := stopOf(t, err, "node-a", "node_failed")
		if len(stop.Why) != 1 || stop.Why[0] != "  node node-a (node-a): the panel refused to raise it ("+want+")" {
			t.Errorf("%q: why %q", word, stop.Why)
		}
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

// T-354: on a live panel the log changes all the time and applied_seq is stored only every half minute, so a healthy node's row is behind the
// head on nearly every read. The preflight and every node's step still end well, whether changes come every few seconds or twice a minute.
// Mutation: requiring applied_seq == head, in the preflight or in the step, refuses the run or ends the first node in node_timeout.
func TestNodeHealthWhileTheConfigKeepsChanging(t *testing.T) {
	for _, every := range []time.Duration{3 * time.Second, 30 * time.Second} {
		f := newLiveFleet(every)
		f.add(1, "primary", 7)
		f.add(2, "", 7)
		f.add(3, "", 7)
		f.add(4, "fallback", 7)
		first, err := f.Nodes(context.Background())
		if err != nil || first[0].AppliedSeq >= first[0].Head {
			t.Fatalf("every %v: the model shows a node at the head (%d of %d, %v), so it proves nothing", every, first[0].AppliedSeq, first[0].Head, err)
		}
		if err := NodePreflight(context.Background(), f, nil, f.clock(), say); err != nil {
			t.Fatalf("every %v: the preflight refused healthy nodes: %v", every, err)
		}
		if err := NodePhase(context.Background(), f, 8, nil, f.clock(), say); err != nil {
			t.Fatalf("every %v: healthy nodes ended the phase: %v", every, err)
		}
		if len(f.raises) != 4 {
			t.Errorf("every %v: raised %v", every, f.raises)
		}
	}
}

// A node that applies nothing once it runs the new build is not healthy, although it had passed the head the wait began with.
// Mutation: judging against the head of the wait's first read alone, with no bound on the lag, or not judging applied_seq at all, lets
// node-b pass and raises node-c.
func TestNodeStuckOnTheNewBuildFailsWhileTheConfigChanges(t *testing.T) {
	for _, every := range []time.Duration{3 * time.Second, 30 * time.Second} {
		f := newLiveFleet(every)
		f.add(1, "", 7)
		bad := f.add(2, "", 7)
		bad.frozenOnNewBuild = true
		f.add(3, "", 7)
		err := NodePhase(context.Background(), f, 8, nil, f.clock(), say)
		var stop *NodeStop
		if !errors.As(err, &stop) || stop.Node != "node-b" || stop.Word != "node_timeout" {
			t.Fatalf("every %v: got %v, want a stop at node-b with node_timeout", every, err)
		}
		if !reflect.DeepEqual(f.raises, []string{"node-a", "node-b"}) {
			t.Errorf("every %v: raised %v", every, f.raises)
		}
	}
}

// The bound covers the worst lag a healthy node has: a row 40 s old (the write pace, the hub's tick and the Heartbeat) of a node that is
// 20 s behind the log (the stagger of four nodes and the fetch). A node that is always 100 s behind is past it.
// Mutation: a bound of 45 s or 30 s restarts the window of the healthy node on every write; no bound at all passes the slow one.
func TestNodeLagBound(t *testing.T) {
	for _, c := range []struct {
		apply time.Duration
		ok    bool
	}{{20 * time.Second, true}, {100 * time.Second, false}} {
		f := newLiveFleet(2 * time.Second)
		f.log.apply, f.log.write = c.apply, 40*time.Second
		f.add(1, "", 7)
		err := NodePhase(context.Background(), f, 8, nil, f.clock(), say)
		var stop *NodeStop
		if c.ok && err != nil {
			t.Errorf("a node %v behind in a row 40 s old: %v", c.apply, err)
		}
		if !c.ok && (!errors.As(err, &stop) || stop.Word != "node_timeout") {
			t.Errorf("a node %v behind: got %v, want node_timeout", c.apply, err)
		}
	}
}

// The head a node is judged against is the newest one at least nodeLag old, and the wait's first until one is that old.
// Mutation: returning the newest head, or keeping the first one for ever, changes the values.
func TestHeadTrailDue(t *testing.T) {
	var trail headTrail
	start := time.Unix(10000, 0)
	for read := 0; read <= 30; read++ {
		got := trail.due(start.Add(time.Duration(read)*nodeReadEvery), int64(1000+read))
		if want := int64(1000 + max(0, read-15)); got != want {
			t.Errorf("read %d: due %d, want %d", read, got, want)
		}
	}
	if len(trail) > 16 {
		t.Errorf("the trail keeps %d heads, more than the lag spans", len(trail))
	}
}

// nodeLag has to clear the pace at which the column it judges is written, with room for the tick, the Heartbeat and the stagger, and stay
// under the window, or an entry that exists as a window begins is never required by its end.
// Mutation: raising hubtel.BeatEvery, or a nodeLag of nodeHold or more, fails here.
func TestNodeLagClearsTheWritePaceAndStaysInTheWindow(t *testing.T) {
	if least := hubtel.BeatEvery + 30*time.Second; nodeLag < least {
		t.Errorf("nodeLag is %v, under %v: a healthy node would be judged behind", nodeLag, least)
	}
	if nodeLag >= nodeHold {
		t.Errorf("nodeLag %v is not under the window %v", nodeLag, nodeHold)
	}
}

// A node that stopped applying before the upgrade is refused by the preflight on a moving log too.
// Mutation: a preflight that no longer looks at applied_seq accepts it.
func TestNodePreflightRefusesAStuckNodeWhileTheConfigChanges(t *testing.T) {
	f := newLiveFleet(3 * time.Second)
	f.add(1, "", 7)
	bad := f.add(2, "", 7)
	bad.stuckAt = f.now.Add(-10 * time.Minute)
	err := NodePreflight(context.Background(), f, nil, f.clock(), say)
	var stop *NodeStop
	if !errors.As(err, &stop) || stop.Node != "node-b" || stop.Word != "node_not_ready" {
		t.Fatalf("got %v, want node-b not ready", err)
	}
}

// --skip-node on a live panel: a healthy node whose row trails the log is still one the panel must not move ahead of. A node that stopped
// applying may be left out after it was watched, and one that does not speak at once.
// Mutation: judging the first read alone, or applied_seq == head, lets the healthy node be skipped; watching a silent node waits for nothing.
func TestCheckSkipsWhileTheConfigChanges(t *testing.T) {
	check := func(f *simFleet, ids ...string) error {
		_, err := CheckSkips(context.Background(), f, ids, 8, f.clock())
		return err
	}
	refused := func(err error, word string) bool {
		var r *refusal
		return errors.As(err, &r) && r.word == word
	}
	f := newLiveFleet(3 * time.Second)
	n := f.add(1, "", 7)
	if err := check(f, n.ID); !refused(err, "skip_healthy") {
		t.Errorf("a healthy node behind its write pace: %v", err)
	}
	f = newLiveFleet(3 * time.Second)
	stuck := f.add(1, "", 7)
	stuck.stuckAt = f.now.Add(-10 * time.Minute)
	if err := check(f, stuck.ID); err != nil || f.reads != preflightReads {
		t.Errorf("a node that stopped applying: %v after %d reads, want it left out after %d", err, f.reads, preflightReads)
	}
	f = newLiveFleet(3 * time.Second)
	gone := f.add(1, "", 7)
	age := int64(900)
	gone.silent, gone.HeartbeatAgeS = true, &age
	start := f.now
	if err := check(f, gone.ID); err != nil || f.reads != 1 || !f.now.Equal(start) {
		t.Errorf("a silent node: %v after %d reads and %v", err, f.reads, f.now.Sub(start))
	}
	// One healthy node among those named refuses the run.
	healthy := f.add(2, "", 7)
	if err := check(f, gone.ID, healthy.ID); !refused(err, "skip_healthy") {
		t.Errorf("a silent and a healthy node: %v", err)
	}
	if err := check(f, "node-zz"); !refused(err, "unknown_node") {
		t.Errorf("an id that is no node: %v", err)
	}
}

// A node above the head of the log reports a state the log cannot give (p7-admin-ops 9.8): the preflight refuses it and --skip-node may
// leave it out.
// Mutation: `applied_seq >= goal` with no upper bound accepts it and refuses the skip.
func TestNodeAheadOfTheLogIsNotCaughtUp(t *testing.T) {
	f := newFleet()
	n := f.add(1, "", 7)
	f.headPerRead = func(int) (int64, int64) { return 15, 10 }
	err := NodePreflight(context.Background(), f, nil, f.clock(), say)
	var stop *NodeStop
	if !errors.As(err, &stop) || stop.Word != "node_not_ready" {
		t.Errorf("a node ahead of the log: %v", err)
	}
	if found, err := CheckSkips(context.Background(), f, []string{n.ID}, 8, f.clock()); err != nil || len(found) != 1 {
		t.Errorf("leaving a node ahead of the log out: %v, %v", found, err)
	}
}

// A catalog entry written just before the command holds every node but its canary for up to the rollout's cap, and a released node's row
// shows it up to a lag later. A healthy node in that state passes the preflight and is not one --skip-node may leave out.
// Mutation: a watch of nodeLag alone, or of the hold alone, refuses the preflight and accepts the skip.
func TestNodeHeldByACatalogEntryIsStillHealthy(t *testing.T) {
	// The head of the first read is 101, the held entry. The node's row stays at 100 until the cap has passed and a write has carried it.
	held := func() (*simFleet, *simNode) {
		f := newFleet()
		n := f.add(1, "", 7)
		written := f.now
		f.headPerRead = func(int) (int64, int64) {
			if f.now.Sub(written) >= rollout.DefaultCap+40*time.Second {
				return 101, 101
			}
			return 100, 101
		}
		return f, n
	}
	f, _ := held()
	if err := NodePreflight(context.Background(), f, nil, f.clock(), say); err != nil {
		t.Errorf("the preflight refused a node the rollout held: %v", err)
	}
	f, n := held()
	_, err := CheckSkips(context.Background(), f, []string{n.ID}, 8, f.clock())
	var r *refusal
	if !errors.As(err, &r) || r.word != "skip_healthy" {
		t.Errorf("--skip-node on a node the rollout held: %v, want skip_healthy", err)
	}
	if catalogHold != rollout.DefaultCap {
		t.Errorf("catalogHold is %v and the rollout holds an entry for up to %v", catalogHold, rollout.DefaultCap)
	}
}
