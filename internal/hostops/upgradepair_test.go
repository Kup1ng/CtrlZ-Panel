package hostops

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// halves is the global pair with the fallback raised already: the next raise is the primary's, which then stands or falls with what the
// fallback shows.
func halves() (f *simFleet, primary, fallback *simNode) {
	f = newFleet()
	return f, f.add(1, "primary", 7), f.add(2, "fallback", 8)
}

// The primary is not raised while the fallback does not speak and serve, and the stop says why and what to do. A node that is heard again
// within the wait is not a stop. A primary whose own dns reports nothing is held back all the same: it is still in DNS, and may be all
// that answers. A hold is not advised where the panel would refuse it.
// Mutations: no pairCheck raises node-a in every row; judging the first read alone refuses the node that comes back; passing any mute
// node restarts the primary in the rows where its own dns reports nothing; one advice for every case sends the operator to a hold that
// the panel refuses.
func TestPairNoRaiseWhileTheOtherHalfDoesNotServe(t *testing.T) {
	long := int64(900)
	silent := func(ns []NodeInfo) { ns[1].HeartbeatAgeS = &long }
	for _, c := range []struct {
		name string
		edit func(at time.Duration, ns []NodeInfo)
		why  string // the reason of the stop, none when the run goes on
		way  string
		says string
	}{
		{"its own dns says nothing beside a silent half", func(_ time.Duration, ns []NodeInfo) {
			noPath(&ns[0])
			silent(ns)
		}, "no fresh heartbeat: the last one is 900 s old", "--skip-node node-b", ""},
		{"its own dns says nothing beside a withdrawn half", func(_ time.Duration, ns []NodeInfo) {
			noPath(&ns[0])
			ns[1].DNSWithdrawn = true
		}, "withdrawn from DNS", "put a hold on it", ""},
		// The one read a restart of the agent leaves behind, in the middle of the wait.
		{"its own dns says nothing in one read of the wait", func(at time.Duration, ns []NodeInfo) {
			silent(ns)
			if at == 3*time.Minute {
				noPath(&ns[0])
			}
		}, "no fresh heartbeat: the last one is 900 s old", "--skip-node node-b", ""},
		{"isolated under a cut, the other half says nothing", func(_ time.Duration, ns []NodeInfo) {
			isolate(ns, "node-a")
			noPath(&ns[1])
		}, "its dns reports nothing", "The panel refuses a hold on node node-b while node node-a cannot resolve abroad: wait until that is over", ""},
		{"silent itself, the other half says nothing", func(_ time.Duration, ns []NodeInfo) {
			ns[0].HeartbeatAgeS = &long
			noPath(&ns[1])
		}, "its dns reports nothing", "The panel refuses a hold on node node-b while node node-a does not report in", ""},
		{"silent", func(_ time.Duration, ns []NodeInfo) { silent(ns) }, "no fresh heartbeat: the last one is 900 s old", "--skip-node node-b", ""},
		{"withdrawn with the outside there", func(_ time.Duration, ns []NodeInfo) { ns[1].DNSWithdrawn = true }, "withdrawn from DNS",
			"back in DNS (a failback takes some minutes), run the same command again. When node node-b cannot be repaired now, put a hold on it", ""},
		{"its dns says nothing", func(_ time.Duration, ns []NodeInfo) { noPath(&ns[1]) }, "its dns reports nothing",
			"look at the dns service of node node-b; once it reports on its resolve paths again, run the same command again. When node node-b cannot be repaired now, put a hold on it on its page in the admin app, or revoke it", ""},
		{"heard again after three minutes", func(at time.Duration, ns []NodeInfo) {
			if at < 3*time.Minute {
				silent(ns)
			}
		}, "", "", "waiting up to 10 minutes before going on: node node-b (node-b)"},
		{"held, in a run that was typed now", func(_ time.Duration, ns []NodeInfo) { ns[1].DNSWithdrawn, ns[1].DNSHold = true, true }, "", "",
			"warning: node node-b, the other half of the global pair, is withdrawn"},
	} {
		f, _, _ := halves()
		var h heard
		start := f.now
		err := NodePhase(context.Background(), newCutFleet(f, c.edit), 8, nil, f.clock(), h.say)
		if c.why == "" {
			if err != nil || len(f.raises) != 1 || !strings.Contains(strings.Join(h.lines, "\n"), c.says) {
				t.Errorf("%s: %v, raised %v, said %q", c.name, err, f.raises, h.lines)
			}
			continue
		}
		var stop *NodeStop
		if !errors.As(err, &stop) || stop.Node != "node-b" || stop.Word != "node_not_ready" || len(f.raises) != 0 {
			t.Errorf("%s: %v %+v, raised %v", c.name, err, stop, f.raises)
			continue
		}
		if d := f.now.Sub(start); d < 10*time.Minute {
			t.Errorf("%s: gave up after %v", c.name, d)
		}
		if len(stop.Why) != 3 || stop.Why[0] != "  node node-b (node-b): "+c.why ||
			!strings.Contains(stop.Why[1], "node node-a is not raised") || !strings.Contains(stop.Why[2], c.way) {
			t.Errorf("%s: why %q", c.name, stop.Why)
			continue
		}
		if strings.Contains(c.way, "refuses a hold") && strings.Contains(stop.Why[2], "put a hold") {
			t.Errorf("%s: a hold the panel refuses is advised: %q", c.name, stop.Why[2])
		}
	}
}

// A primary whose dns reports nothing and that is still in DNS is raised before the serving fallback, so that the release that repairs it
// can reach it; held back last it would block its own repair for ever. One that stays mute after its raise holds the fallback back.
// Mutations: ordering by the withdrawal alone stops the first run at node-a with no node raised; passing the pair check because the mute
// step was let through restarts the fallback in the second.
func TestPairAMutePrimaryIsRaisedFirst(t *testing.T) {
	for _, c := range []struct {
		name     string
		repaired bool
		raises   string
	}{{"the new version repairs it", true, "node-a node-b"}, {"it stays mute", false, "node-a"}} {
		f := newFleet()
		f.add(1, "primary", 7)
		f.add(2, "fallback", 7)
		var h heard
		err := NodePhase(context.Background(), newCutFleet(f, func(_ time.Duration, ns []NodeInfo) {
			if !c.repaired || *ns[0].RunningVersion == 7 {
				noPath(&ns[0])
			}
		}), 8, nil, f.clock(), h.say)
		if got := strings.Join(f.raises, " "); got != c.raises {
			t.Errorf("%s: raised %q, want %q (%v)", c.name, got, c.raises, err)
		}
		var stop *NodeStop
		switch {
		case c.repaired && err != nil:
			t.Errorf("%s: %v %q", c.name, err, h.lines)
		case !c.repaired && (!errors.As(err, &stop) || stop.Node != "node-a" || stop.Word != "node_not_ready" || len(stop.Why) != 3 || !strings.Contains(stop.Why[2], "put a hold on it")):
			t.Errorf("%s: %v %+v", c.name, err, stop)
		}
	}
}

// Which half of the pair goes first. The primary does only when it answers nothing and the fallback does.
// Mutations: swapping for any mute primary puts it first beside a fallback that is silent, withdrawn or mute too; asking the withdrawal
// alone leaves a mute primary last.
func TestNodeOrderOfAPairWithAHalfThatAnswersNothing(t *testing.T) {
	long := int64(900)
	out := func(n *NodeInfo) { n.DNSWithdrawn = true }
	silent := func(n *NodeInfo) { n.HeartbeatAgeS = &long }
	for _, c := range []struct {
		name              string
		primary, fallback func(*NodeInfo)
		first             string
	}{
		{"both serve", nil, nil, "node-b"},
		{"mute primary", noPath, nil, "node-a"},
		{"mute fallback", nil, noPath, "node-b"},
		{"both mute", noPath, noPath, "node-b"},
		{"mute primary, silent fallback", noPath, silent, "node-b"},
		{"mute primary, withdrawn fallback", noPath, out, "node-b"},
		{"withdrawn primary", out, nil, "node-a"},
		{"withdrawn primary, mute fallback", out, noPath, "node-a"},
		{"both withdrawn", out, out, "node-b"},
	} {
		f := newFleet()
		a, b := f.add(1, "primary", 7), f.add(2, "fallback", 7)
		if c.primary != nil {
			c.primary(&a.NodeInfo)
		}
		if c.fallback != nil {
			c.fallback(&b.NodeInfo)
		}
		if got := NodeOrder([]NodeInfo{a.NodeInfo, b.NodeInfo}); got[0].ID != c.first {
			t.Errorf("%s: %s goes first, want %s", c.name, got[0].ID, c.first)
		}
	}
}

// Three raises that are not held back: a node out of DNS is not what answers, two halves whose dns reports nothing could else never be
// repaired, and a node that holds the request already restarts whatever the run does.
// Mutations: judging the other half alone stops all three, and the first two are the order in which a broken node gets its repair.
func TestPairRaisesThatAreNotHeldBack(t *testing.T) {
	long, eight := int64(900), int64(8)
	for _, c := range []struct {
		name string
		set  func(primary *simNode)
		edit func(ns []NodeInfo)
		says string
	}{
		{"the node is out of DNS itself", nil, func(ns []NodeInfo) {
			ns[1].HeartbeatAgeS = &long
			ns[0].DNSWithdrawn = *ns[0].RunningVersion == 7
		}, ""},
		{"neither dns reports anything", nil, func(ns []NodeInfo) {
			noPath(&ns[0])
			noPath(&ns[1])
		}, ""},
		{"it holds the request already", func(p *simNode) { p.TargetVersion = &eight }, func(ns []NodeInfo) { ns[1].HeartbeatAgeS = &long },
			"it was asked to run 8 already"},
	} {
		f, primary, _ := halves()
		if c.set != nil {
			c.set(primary)
		}
		var h heard
		err := NodePhase(context.Background(), newCutFleet(f, func(_ time.Duration, ns []NodeInfo) { c.edit(ns) }), 8, nil, f.clock(), h.say)
		if err != nil || len(f.raises) != 1 || h.count(c.says) == 0 {
			t.Errorf("%s: %v, raised %v, said %q", c.name, err, f.raises, h.lines)
		}
	}
}

// Where there is no other node to keep serving, the run goes on and says so once: one node alone, a pair whose other half is revoked, and
// a silent half that the operator left out.
// Mutations: holding a single node back leaves it without the release for ever; counting a revoked or a skipped half as one that has to
// answer stops the run.
func TestPairWithNothingBesideItGoesOnWithANotice(t *testing.T) {
	long := int64(900)
	for _, c := range []struct {
		name string
		set  func(f *simFleet)
		skip map[string]bool
		says string
	}{
		{"one node", func(f *simFleet) { f.nodes = f.nodes[:1] }, nil, "no other node runs beside it"},
		{"the other half is revoked", func(f *simFleet) { f.nodes[1].Status = "revoked"; f.add(3, "", 8) }, nil, "no other half in service"},
		{"the other half is left out", func(f *simFleet) { f.nodes[1].HeartbeatAgeS = &long }, map[string]bool{"node-b": true},
			"node node-b, the other half of the global pair, is left out of this run and does not answer"},
	} {
		f, _, _ := halves()
		c.set(f)
		var h heard
		err := NodePhase(context.Background(), f, 8, c.skip, f.clock(), h.say)
		if err != nil || len(f.raises) != 1 || f.raises[0] != "node-a" || h.count(c.says) != 1 {
			t.Errorf("%s: %v, raised %v, said %q", c.name, err, f.raises, h.lines)
		}
	}
}

// fallbackFalls is the kit's fleet whose fallback stops speaking once two nodes were raised: after the preflight and after its own step.
type fallbackFalls struct{ *upFleet }

func (f fallbackFalls) Nodes(ctx context.Context) ([]NodeInfo, error) {
	ns, err := f.upFleet.Nodes(ctx)
	if len(f.raises) == 2 {
		long := int64(900)
		ns[2].HeartbeatAgeS = &long
	}
	return ns, err
}

// The preflight is minutes old by the time the primary is raised, so a run that was never cut looks again too.
// Mutation: asking about the other half only in a run that is taken up raises node-a here.
func TestUpgradePairTheFallbackFallsSilentAfterThePreflight(t *testing.T) {
	k := newUpKit(t)
	k.env.Admin = fallbackFalls{k.fleet}
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeStoppedAtNode {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	st := k.state0()
	if st.Error != "node_not_ready" || st.StoppedNode != "node-c" || len(k.fleet.raises) != 2 || k.link() != "26.11.0" {
		t.Errorf("state %+v, raised %v, link %s\n%s", st, k.fleet.raises, k.link(), k.out)
	}
}

// killedAtThePrimary is a run that was cut as it asked for the primary: the fallback and the third node run the new bundle.
func killedAtThePrimary(t *testing.T) *upKit {
	t.Helper()
	k := newUpKit(t)
	k.killIf = func(w string) bool { return w == "raise node-a" }
	func() {
		defer func() {
			if r := recover(); r != errKilled {
				t.Fatalf("the run was not cut: %v\n%s", r, k.out)
			}
		}()
		k.upgrade(UpgradeConfig{})
	}()
	k.killIf = nil
	k.out.Reset()
	return k
}

// A run that is taken up has no preflight. It does not restart the primary while the fallback is silent, or while it is out of DNS, a hold
// of the admin included; the command typed after that stop is a new run, which under a hold warns and goes on.
// Mutations: no pairCheck moves the panel on a restarted only node; a resumed run treated as one typed now passes the hold at once.
func TestUpgradePairResumedRunStopsBeforeThePrimary(t *testing.T) {
	long := int64(900)
	for _, c := range []struct {
		name string
		set  func(fallback *simNode)
		says []string
	}{
		{"silent", func(n *simNode) { n.HeartbeatAgeS = &long }, []string{"node node-a is not raised", "--skip-node node-c"}},
		{"held", func(n *simNode) { n.DNSWithdrawn, n.DNSHold = true, true },
			[]string{"node node-c (node-c): held out of DNS by the admin", "release the hold of node node-c", "it warns and goes on"}},
	} {
		k := killedAtThePrimary(t)
		c.set(k.fleet.nodes[2])
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeStoppedAtNode {
			t.Fatalf("%s: exit %d\n%s", c.name, code, k.out)
		}
		st := k.state0()
		if st.Error != "node_not_ready" || st.StoppedNode != "node-c" || len(k.fleet.raises) != 2 || k.link() != "26.11.0" {
			t.Errorf("%s: state %+v, raised %v, link %s", c.name, st, k.fleet.raises, k.link())
		}
		for _, want := range c.says {
			if !strings.Contains(k.out.String(), want) {
				t.Errorf("%s: %q is not in\n%s", c.name, want, k.out)
			}
		}
		if c.name != "held" {
			continue
		}
		k.out.Reset()
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK || !strings.Contains(k.out.String(), "warning: node node-c, the other half") {
			t.Errorf("typed again under the hold: exit %d\n%s", code, k.out)
		}
	}
}

// A run cut before it came to the nodes is taken up too: it has no preflight either.
// Mutation: telling a taken-up run by the word of the node step alone passes the hold here.
func TestUpgradePairCutBeforeTheNodesIsTakenUpToo(t *testing.T) {
	k := newUpKit(t)
	k.killIf = func(w string) bool { return strings.HasPrefix(w, "backup") }
	func() {
		defer func() {
			if r := recover(); r != errKilled {
				t.Fatalf("the run was not cut: %v\n%s", r, k.out)
			}
		}()
		k.upgrade(UpgradeConfig{})
	}()
	k.killIf = nil
	k.out.Reset()
	// The held fallback is out of DNS itself and is raised all the same, so the run meets the hold at the primary.
	k.fleet.nodes[2].DNSWithdrawn, k.fleet.nodes[2].DNSHold = true, true
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeStoppedAtNode {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if st := k.state0(); st.Error != "node_not_ready" || st.StoppedNode != "node-c" || k.link() != "26.11.0" {
		t.Errorf("state %+v, raised %v, link %s\n%s", st, k.fleet.raises, k.link(), k.out)
	}
}

// In the unit, which is how a real host runs, the command typed again for a run cut before the nodes is taken up too: it hands the run
// over with the tries at one and the boot of now, and no preflight runs.
// Mutation: no word on the node step before the hand-over restarts the primary, the only half that serves, behind a warning.
func TestUpgradePairUnitRunCutBeforeTheNodesAndTypedAgain(t *testing.T) {
	k := newUpKit(t)
	j := withUnitKit(k)
	j.handOver(UpgradeConfig{})
	j.killIf = func(w string) bool { return strings.HasPrefix(w, "backup") }
	if code := j.job(); code != killedTry {
		t.Fatalf("exit %d\n%s", code, j.out)
	}
	j.killIf = nil
	k.fleet.nodes[2].DNSWithdrawn, k.fleet.nodes[2].DNSHold = true, true
	j.handOver(UpgradeConfig{})
	j.playSystemd()
	st := j.state0()
	if !st.Ended || st.Error != "node_not_ready" || st.StoppedNode != "node-c" || slices.Contains(k.fleet.raises, "node-a") || j.link() != "26.11.0" {
		t.Errorf("state %+v, raised %v, link %s\n%s", st, k.fleet.raises, j.link(), j.out)
	}
}

// The unit's next try waits for the nodes and drops what that watch says, so the raise is where a silent fallback is found.
// Mutation: relying on waitForNodes restarts the primary.
func TestUpgradePairUnitTryStopsBeforeThePrimary(t *testing.T) {
	long := int64(900)
	k := newUpKit(t)
	j := withUnitKit(k)
	j.handOver(UpgradeConfig{})
	j.killIf = func(w string) bool { return w == "raise node-a" }
	if code := j.job(); code != killedTry {
		t.Fatalf("exit %d\n%s", code, j.out)
	}
	j.killIf = nil
	k.fleet.nodes[2].HeartbeatAgeS = &long
	j.playSystemd()
	st := j.state0()
	if !st.Ended || st.Error != "node_not_ready" || st.StoppedNode != "node-c" || len(k.fleet.raises) != 2 || j.link() != "26.11.0" {
		t.Errorf("state %+v, raised %v, link %s\n%s", st, k.fleet.raises, j.link(), j.out)
	}
}

// adminAway does not answer the listing for a number of reads, as the admin container after a boot.
type adminAway struct {
	NodeAdmin
	reads *int
}

func (a adminAway) Nodes(ctx context.Context) ([]NodeInfo, error) {
	if *a.reads > 0 {
		*a.reads--
		return nil, errors.New("down")
	}
	return a.NodeAdmin.Nodes(ctx)
}

// A run taken up past its node step reads the nodes once before the panel moves and says what it found. It goes on either way; a run that
// did the node step itself does not read again.
// Mutations: no lookAtNodes leaves the second part silent; saying it in every run prints it in the first; giving up at the first read in
// the unit says that the nodes could not be read.
func TestUpgradeTakenUpPastTheNodesSaysWhatItFinds(t *testing.T) {
	const again = "the nodes were read again before the panel moves"
	cut := func(t *testing.T) *upKit {
		t.Helper()
		k := newUpKit(t)
		k.killIf = func(w string) bool { return strings.HasPrefix(w, "applyhost") }
		func() {
			defer func() {
				if r := recover(); r != errKilled {
					t.Fatalf("the run was not cut: %v\n%s", r, k.out)
				}
			}()
			k.upgrade(UpgradeConfig{})
		}()
		k.killIf = nil
		if strings.Contains(k.out.String(), again) {
			t.Fatalf("a run that raised the nodes itself read them again\n%s", k.out)
		}
		k.out.Reset()
		return k
	}
	k := cut(t)
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK || !strings.Contains(k.out.String(), again+": 3 taken by the run, and nothing is wrong") {
		t.Fatalf("well nodes: exit %d\n%s", code, k.out)
	}
	k = cut(t)
	long, six := int64(900), uint64(6)
	k.fleet.nodes[1].HeartbeatAgeS = &long
	// The fleet shows the version a node was raised to, so the one rolled back by hand is made of a node that forgot its raise.
	k.fleet.nodes[2].RunningVersion, k.fleet.nodes[2].raisedFor = &six, 0
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK || k.link() != "26.12.0" {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	out := k.out.String()
	for _, want := range []string{
		again + ": node node-b (node-b): no fresh heartbeat: the last one is 900 s old.",
		again + ": node node-c (node-c): runs version 6, below 7.",
	} {
		if i := strings.Index(out, want); i < 0 || i > strings.Index(out, "step host") {
			t.Errorf("%q is not before step host\n%s", want, out)
		}
	}

	k = newUpKit(t)
	j := withUnitKit(k)
	j.handOver(UpgradeConfig{})
	j.killIf = func(w string) bool { return strings.HasPrefix(w, "applyhost") }
	if code := j.job(); code != killedTry {
		t.Fatalf("exit %d\n%s", code, j.out)
	}
	j.killIf = nil
	reads := 3
	j.env.Admin = adminAway{NodeAdmin: k.fleet, reads: &reads}
	j.out.Reset()
	j.playSystemd()
	if !strings.Contains(j.out.String(), again+": 3 taken by the run") {
		t.Errorf("the admin container came back late\n%s", j.out)
	}
	if strings.Count(j.out.String(), "waiting for the panel to answer before the nodes are read") != 1 {
		t.Errorf("the wait was not said once\n%s", j.out)
	}
}
