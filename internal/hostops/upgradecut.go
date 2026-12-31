package hostops

import (
	"context"
	"fmt"
	"strings"
)

// `ctrlz upgrade` while the international internet is cut (p7-admin-ops 10.12, T-354). A node calls itself isolated when none of its resolve
// paths answers for a name under com, net or org, so a cut of the outside makes every node isolated at once. Isolation therefore counts
// against a node only while another node shows that the outside is there. That is read from each listing as it comes and is never remembered:
// a run that decided once, at its preflight, would keep to it after the outside came back and pass a node bundle that breaks resolving, on
// the first node and then on the next. What upgrade.json does keep is the row of the one node in its step (StepMark): what that node was
// like before the raise, and nothing about the outside.

// fresh says the node spoke recently enough for what its row says to be believed.
func fresh(n NodeInfo) bool {
	return n.HeartbeatAgeS != nil && *n.HeartbeatAgeS < HeartbeatFresh
}

// resolves says the row is positive evidence that the node resolves names outside. `isolated` false alone is not: the node's agent sends it
// with no resolve path at all while its dns says nothing (it is down, hung, or what it said was refused), so a node that serves nothing would
// otherwise stand for the outside and hold back the one fix a cut allows. An admin container of an earlier release prints no `resolves`,
// and its rows are read as they were before.
func resolves(n NodeInfo) bool {
	return !n.Isolated && (n.Resolves == nil || *n.Resolves)
}

// mute says a node that speaks tells nothing of resolving: it is not isolated and shows no working path, which is what its agent sends
// while its dns says nothing. It is neither a node that resolves nor one that is cut off, and the two are never merged: during a cut every
// node is isolated, so a dns that dies under a new bundle turns a row that says "cannot resolve" into a row that says nothing.
func mute(n NodeInfo) bool { return fresh(n) && !n.Isolated && !resolves(n) }

// witness is a node whose row shows that the outside is there: active, speaking, resolving and not named with --no-witness. A node left
// out with --skip-node counts too, and a silent node says nothing either way.
func witness(all []NodeInfo) (NodeInfo, bool) {
	for _, n := range all {
		if n.Status == "active" && fresh(n) && resolves(n) && !n.distrusted {
			return n, true
		}
	}
	return NodeInfo{}, false
}

// distrustingAdmin marks the rows of the nodes named with --no-witness. A node may resolve by a path the others have not (an upstream of
// its own that still answers during a cut), or say that it does when it does not; only the operator can know either.
type distrustingAdmin struct {
	NodeAdmin
	ids map[string]bool
}

func distrusting(admin NodeAdmin, ids []string) NodeAdmin {
	if len(ids) == 0 {
		return admin
	}
	return distrustingAdmin{NodeAdmin: admin, ids: skipSet(ids)}
}

// Nodes reads the listing and marks it.
func (d distrustingAdmin) Nodes(ctx context.Context) ([]NodeInfo, error) {
	all, err := d.NodeAdmin.Nodes(ctx)
	for i := range all {
		all[i].distrusted = d.ids[all[i].ID]
	}
	return all, err
}

// isolatedAlone says n cannot resolve while another node can, which is a fault of n and no cut, and names one that can.
func isolatedAlone(n NodeInfo, all []NodeInfo) (NodeInfo, bool) {
	if !fresh(n) || !n.Isolated {
		return NodeInfo{}, false
	}
	return witness(all)
}

// restsOn notes on the stop the node whose resolving a reason about n rests on, when one does.
func (s *NodeStop) restsOn(n NodeInfo, all []NodeInfo) {
	if other, alone := isolatedAlone(n, all); alone {
		s.witness = &other
	}
}

// The reasons a node holds a run back. Only ids, names, versions, ages and counts of the listing are printed.

func silentWhy(n NodeInfo) string {
	if n.HeartbeatAgeS == nil {
		return "no fresh heartbeat: it never spoke"
	}
	return fmt.Sprintf("no fresh heartbeat: the last one is %d s old", *n.HeartbeatAgeS)
}

func aloneWhy(other NodeInfo) string { return "isolated while node " + other.Name + " resolves" }

// takeBack is how an operator takes the new bundle off a node: the target first, or the node would be asked to take it again.
func takeBack(id string) string {
	return "take its target back with `ctrlz-admin node-target " + id + " --clear`, then run `ctrlz-node rollback` on it"
}

func logWhy(n NodeInfo) string {
	side := "behind"
	if n.AppliedSeq > n.Head {
		side = "ahead of"
	}
	return fmt.Sprintf("%s the configuration log (applied_seq %d, head %d)", side, n.AppliedSeq, n.Head)
}

func whyLine(n NodeInfo, reasons []string) string {
	return "  node " + n.Name + " (" + n.ID + "): " + strings.Join(reasons, "; ")
}

// preflightTroubles is why the preflight does not take n yet, nothing when it does. caught says a read of the watch saw it reach the log's
// head of its first read. A node that reports no resolve path and is not isolated is taken: the fix for a dns that is down may be what
// the run ships.
func preflightTroubles(n NodeInfo, all []NodeInfo, caught bool) []string {
	var bad []string
	if !fresh(n) {
		bad = append(bad, silentWhy(n))
	} else if other, alone := isolatedAlone(n, all); alone {
		bad = append(bad, aloneWhy(other))
	}
	if !caught {
		bad = append(bad, logWhy(n))
	}
	return bad
}

// sayNoPath names each node the run takes that speaks, is not isolated and shows no resolve path: it stands for nothing, and its step
// cannot ask it for what it did not do before.
func sayNoPath(all []NodeInfo, skip map[string]bool, say func(string, ...any)) {
	for _, n := range activeNodes(all, skip) {
		if mute(n) {
			say("upgrade: node %s (%s) reports no working resolve path (its dns may be down): it does not show that the outside is reachable, and its step does not ask it to resolve", n.Name, n.ID)
		}
	}
}

// sayCut prints the one notice of a run whose preflight passed while nodes are isolated and none shows that it resolves.
func sayCut(all []NodeInfo, skip map[string]bool, say func(string, ...any)) {
	if _, there := witness(all); there || len(activeNodes(all, skip)) == 0 {
		return
	}
	speak, isolated := 0, 0
	for _, n := range all {
		if n.Status == "active" && fresh(n) {
			speak++
			if n.Isolated {
				isolated++
			}
		}
	}
	if isolated == 0 {
		return
	}
	what := "every node that speaks is isolated, so none resolves names outside"
	if isolated < speak {
		what = "no node that may stand for the outside shows that it resolves names there"
	}
	more := ""
	if speak == 1 {
		more = " Only one node speaks, so a fault of that node alone cannot be told from a cut. If its bundle was changed just before, that change may be the reason, and `ctrlz-node rollback` on it takes it back."
	}
	say("upgrade: %s, which is what a cut of the international internet looks like. The check `a node resolves` is left out of this run while that lasts; a node that resolves again is judged as always.%s", what, more)
}

// loneStop is the stop for the nodes the run takes that are isolated while another node resolves, nil when there is none.
func loneStop(all []NodeInfo, skip map[string]bool) *NodeStop {
	var stop *NodeStop
	for _, n := range activeNodes(all, skip) {
		other, alone := isolatedAlone(n, all)
		if !alone {
			continue
		}
		if stop == nil {
			stop = &NodeStop{Node: n.ID, Word: "node_timeout", witness: &other}
		}
		stop.Why = append(stop.Why, whyLine(n, []string{aloneWhy(other)}))
	}
	return stop
}

// sayUnchecked is the last word of a run that ends while no node shows that the outside is there: it names the nodes of taken that do not
// resolve, since nothing has checked that the new bundle lets them. With one node, or with the whole fleet cut off, no other line would.
func sayUnchecked(taken, all []NodeInfo, say func(string, ...any)) {
	if _, there := witness(all); there {
		return
	}
	var names []string
	for _, n := range taken {
		if fresh(n) && !resolves(n) {
			names = append(names, n.Name+" ("+n.ID+")")
		}
	}
	if len(names) == 0 {
		return
	}
	say("upgrade: no node shows that the outside is reachable, so nothing has checked resolving on the new bundle of node(s) %s: look at them when the international internet is back. To go back from it on one of them, %s", strings.Join(names, ", "), takeBack("ID"))
}

// awaitNoLoneIsolation reads the listing until no node the run takes is isolated alone, and returns it. It runs before each raise and once
// after the last node, before the panel moves: that is what finds a bundle that broke resolving under a cut once the outside is back. The
// wait is long enough for a cut that is beginning, or ending, to reach every node's row. A fleet that is well, or cut off as a whole,
// waits for nothing.
func awaitNoLoneIsolation(ctx context.Context, admin NodeAdmin, skip map[string]bool, clk NodeClock, say func(string, ...any)) ([]NodeInfo, error) {
	return awaitListing(ctx, admin, clk, say, func(all []NodeInfo) *NodeStop { return loneStop(all, skip) })
}

// awaitListing reads the listing until holds finds nothing in it that keeps the run back, and returns that listing. The stop of the last
// read ends the run after nodeStepMax: a node that is restarting, or a failback that is under way, is waited for.
func awaitListing(ctx context.Context, admin NodeAdmin, clk NodeClock, say func(string, ...any), holds func([]NodeInfo) *NodeStop) ([]NodeInfo, error) {
	deadline := clk.Now().Add(nodeStepMax)
	for told := false; ; told = true {
		all, err := admin.Nodes(ctx)
		if err != nil {
			return nil, err
		}
		stop := holds(all)
		if stop == nil {
			return all, nil
		}
		if !clk.Now().Before(deadline) {
			return nil, stop
		}
		if !told {
			say("  waiting up to 10 minutes before going on: %s", strings.TrimSpace(stop.Why[0]))
		}
		clk.Sleep(nodeReadEvery)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
}

// withdrawnPartner is the other half of the global pair when it is withdrawn from DNS and n is the one half.
func withdrawnPartner(n NodeInfo, all []NodeInfo) (NodeInfo, bool) {
	if n.GlobalRole == nil {
		return NodeInfo{}, false
	}
	for _, o := range all {
		if o.ID != n.ID && o.Status == "active" && o.GlobalRole != nil && o.DNSWithdrawn {
			return o, true
		}
	}
	return NodeInfo{}, false
}

// raiseBase is what a node's row said in the listing read just before its raise, which its step is judged against.
type raiseBase struct {
	version    uint64
	quarantine int
	// couldNot says it did not resolve before the raise, so not resolving afterwards is not the raise's doing. A node that did not speak
	// then is taken to have resolved, which is the stricter reading.
	couldNot bool
	// mute says its dns was telling nothing before the raise already. Only such a node may tell nothing after it: a node that was isolated
	// then had a dns that spoke, and the new bundle has to leave it speaking. False, also for a silent node, is the stricter reading.
	mute bool
	// withdrawn says it was withdrawn from DNS before the raise and no read of the step has shown it back.
	withdrawn bool
}

func raiseBaseOf(n NodeInfo, version uint64) raiseBase {
	return raiseBase{version: version, quarantine: n.OpenQuarantine, couldNot: fresh(n) && !resolves(n), mute: mute(n), withdrawn: n.DNSWithdrawn}
}

// tightened is b, kept by an earlier try of the run, moved by the row read now towards the stricter reading alone. A node asked again after
// a kill keeps what was read before its first ask, since it may be restarting by now; that is a reason to keep a stricter value and none to
// keep a laxer one. A node that was still below the version and resolved in the read before this ask can be asked for that afterwards,
// whatever it could not do hours ago. A row that does not speak moves neither of the two about resolving.
func (b raiseBase) tightened(cur NodeInfo) raiseBase {
	if cur.RunningVersion == nil || *cur.RunningVersion >= b.version {
		return b // the row is of the new bundle, or of no one knows which: it is not a row from before the raise
	}
	if fresh(cur) {
		now := raiseBaseOf(cur, b.version)
		b.couldNot = b.couldNot && now.couldNot
		b.mute = b.mute && now.mute
	}
	// These two are the panel's own rows and need no heartbeat.
	b.withdrawn = b.withdrawn && cur.DNSWithdrawn
	b.quarantine = min(b.quarantine, cur.OpenQuarantine)
	return b
}

// troubles is why one read of a step is not good, nothing when it is. want is the applied_seq the node has to be at. passed says the node is
// isolated and that is let through: it did not resolve before its raise and no node resolves.
//
// A withdrawal counts unless it is a hold, which is the admin's own act, or the node was withdrawn before its raise and is let through as
// isolated in this very read: an isolated node cannot fail back (SC 8a.6 F3 asks for fit). Any other withdrawn node has to come back in
// its step, because the withdrawal is the one thing in the listing that says its DNS cannot be reached, and the next raise relies on it.
func (b *raiseBase) troubles(cur NodeInfo, all []NodeInfo, want int64) (bad []string, passed bool) {
	// A dns that was silent before the raise is excused only until the new version shows it speaking: one that speaks and then dies within
	// the hold is the new bundle's doing.
	if cur.RunningVersion != nil && *cur.RunningVersion == b.version && fresh(cur) && !mute(cur) {
		b.mute = false
	}
	switch {
	case cur.RunningVersion == nil:
		bad = append(bad, "reports no version")
	case *cur.RunningVersion != b.version:
		bad = append(bad, fmt.Sprintf("runs version %d, not %d", *cur.RunningVersion, b.version))
	}
	switch {
	case !fresh(cur):
		bad = append(bad, silentWhy(cur))
	case cur.Isolated:
		if other, alone := isolatedAlone(cur, all); alone {
			bad = append(bad, aloneWhy(other))
		} else if !b.couldNot {
			bad = append(bad, "isolated, and it resolved before its raise (when the international internet has just been cut, run the same command again; when it has not, the new bundle broke it: "+takeBack(cur.ID)+")")
		} else {
			passed = true
		}
	case !resolves(cur) && !b.mute:
		bad = append(bad, "its dns reports nothing, and it did before (look at its dns service; to leave the new bundle, "+takeBack(cur.ID)+")")
	}
	if !reached(cur, want) {
		bad = append(bad, logWhy(cur))
	}
	if cur.OpenQuarantine > b.quarantine {
		bad = append(bad, fmt.Sprintf("a new open quarantine (%d open, %d at the raise)", cur.OpenQuarantine, b.quarantine))
	}
	switch {
	case !cur.DNSWithdrawn:
		b.withdrawn = false
	case cur.DNSHold:
	case !b.withdrawn:
		bad = append(bad, "withdrawn from DNS since its raise")
	case !passed:
		bad = append(bad, "still withdrawn from DNS, as before its raise (only a node that cannot resolve during a cut is excused)")
	}
	return bad, passed
}
