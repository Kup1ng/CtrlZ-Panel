package hostops

import "fmt"

// The global pair at a raise (p7-admin-ops 10.12.9). The preflight looks at every node once, before the backups. A run that is taken up
// again has no preflight at all, and a node at the version is never looked at. So the other half of the global pair may have stopped
// speaking or left DNS by the time the run restarts this one, which is then the only node that answers. The raise therefore asks the
// listing it is judged from, every time.

// otherHalf is the other node of the global pair, whatever its status.
func otherHalf(n NodeInfo, all []NodeInfo) (NodeInfo, bool) {
	if n.GlobalRole == nil {
		return NodeInfo{}, false
	}
	for _, o := range all {
		if o.ID != n.ID && o.GlobalRole != nil {
			return o, true
		}
	}
	return NodeInfo{}, false
}

// goesFirst says n is the half of the global pair to restart before other, whatever their roles: n answers nothing and other does. A
// withdrawn half is certainly not what answers. One whose dns reports nothing gives no sign that it does; it goes first only beside a half
// that is heard, is in DNS and reports, since a silent half says nothing about who serves. Raised last it could never be repaired: pairCheck
// holds its healthy partner back for as long as it is mute, and the release that would mend it is the one this run ships.
func goesFirst(n, other NodeInfo) bool {
	if n.DNSWithdrawn {
		return !other.DNSWithdrawn
	}
	return mute(n) && fresh(other) && !other.DNSWithdrawn && !mute(other)
}

// pairCheck judges the raise of n to version, as the listing shows both halves now. It returns the line the run says when nothing else
// answers and it goes on all the same, and the stop when it must not. takenUp says the run was cut and taken up again: what its
// preflight saw of the pair may be hours old.
func pairCheck(n NodeInfo, all []NodeInfo, skip map[string]bool, version uint64, takenUp bool) (string, *NodeStop) {
	other, paired := otherHalf(n, all)
	paired = paired && other.Status == "active"
	// One node alone: there is nothing to keep serving, and holding it back would leave it without the release for ever.
	if len(activeNodes(all, nil)) == 1 {
		return "  node " + n.Name + ": no other node runs beside it, so DNS is not answered while it restarts; the run goes on", nil
	}
	if n.GlobalRole != nil && !paired {
		return "  node " + n.Name + ": the global pair has no other half in service, so nothing else answers the global names while it restarts; the run goes on", nil
	}
	// A node that is out of DNS is not what answers: its restart takes nothing away, and it may be the repair. A dns that reports nothing
	// is no such proof. It is only an empty path list in the last stored Heartbeat, which a serving node sends too (just after its agent
	// restarted, or when its stats are old or refused), and the hub keeps that node in the answer. So a mute node is raised only beside a
	// half that is heard and in DNS, which may be what answers; that half may be mute too, or two mute halves could never be repaired.
	if !paired || n.DNSWithdrawn || mute(n) && fresh(other) && !other.DNSWithdrawn {
		return "", nil
	}
	_, there := witness(all)
	// The way on when the other half will not come back: --skip-node is refused for a node that speaks and follows the log.
	lastResort := ". When node " + other.Name + " cannot be repaired now, put a hold on it on its page in the admin app, or revoke it there when it is " +
		"compromised or gone for good, and run the same command again: node " + n.Name + " is then restarted while nothing else answers the global names. " +
		"The panel refuses the hold when node " + n.Name + " does not pass its checks either"
	// The hub takes a hold only while the other node of the pair could take the names (row F4): never while that node is isolated, as every
	// node is during a cut, or silent. Advising the hold then would send the operator to a button that is refused.
	if !speaking(n) {
		blocked := "cannot resolve abroad"
		if !fresh(n) {
			blocked = "does not report in"
		}
		lastResort = ". The panel refuses a hold on node " + other.Name + " while node " + n.Name + " " + blocked + ": wait until that is over, or, only " +
			"when node " + other.Name + " is compromised or gone for good, revoke it on its page in the admin app; then run the same command again"
	}
	var why, way string
	switch {
	case !fresh(other):
		why = silentWhy(other)
		way = "bring node " + other.Name + " back to the panel and run the same command again. When it cannot come back now, run the command with --skip-node " +
			other.ID + ", which asks before it leaves that node out"
	case other.DNSWithdrawn:
		// A hold and a cut of the outside are the two withdrawals a run warns about and goes past (10.12.2): a hold is the admin's own
		// act, and a node that cannot resolve cannot fail back while the cut lasts. A run that is taken up does not: the unit's next try
		// has nobody at the terminal to read that warning, and no preflight ran.
		excused := other.DNSHold || other.Isolated && !there
		if excused && !takenUp {
			return "", nil
		}
		why = "withdrawn from DNS"
		way = "once node " + other.Name + " is back in DNS (a failback takes some minutes), run the same command again"
		if other.DNSHold {
			why = "held out of DNS by the admin"
			way = "release the hold of node " + other.Name + " on the nodes page of the admin app and run the same command again"
		}
		if excused {
			way += ". A command typed again after this stop is a new run: it warns and goes on, when you want node " + n.Name + " restarted while node " +
				other.Name + " stays out"
		} else {
			way += lastResort
		}
	case mute(other):
		why = "its dns reports nothing"
		way = "look at the dns service of node " + other.Name + "; once it reports on its resolve paths again, run the same command again" + lastResort
	default:
		return "", nil
	}
	if skip[other.ID] {
		return "  node " + n.Name + ": node " + other.Name + ", the other half of the global pair, is left out of this run and does not answer (" + why +
			"), so nothing else answers the global names while this node restarts", nil
	}
	// A node that holds the request already restarts whatever this run does, so a stop here would protect nothing and only leave its
	// step unjudged.
	if n.TargetVersion != nil && *n.TargetVersion == int64(version) {
		return fmt.Sprintf("  node %s: it was asked to run %d already, so a stop would not keep it from restarting; node %s, the other half of the global pair: %s",
			n.Name, version, other.Name, why), nil
	}
	return "", &NodeStop{Node: other.ID, Word: "node_not_ready", Why: []string{
		whyLine(other, []string{why}),
		"  node " + n.Name + " is not raised: the two are the global pair, and it is restarted only while node " + other.Name + " answers",
		"  " + way,
	}}
}
