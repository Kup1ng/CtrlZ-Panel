package hubfail

import (
	"bytes"
	"context"
	"sort"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/wire"
	"github.com/Kup1ng/CtrlZ-Shared/zone"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The state the admin page reads (T-542, p4-nodes 5.6, SC 8a.4 Admin and 8a.6 drain). The hub keeps the F3 conditions that
// are unmet and the drain of each node in memory, because they come from trackers no other process has. This file turns them
// into rows of node_dns_state when they change. The hub never reads the rows back: they are a view, and the loop that decides
// does so from its memory.
//
// The names of unmet F3 conditions are the ones the node page renders (packages/ui admin nodes nodeParts F3_CONDITIONS), and the
// migration's CHECK holds the same closed list.
const (
	CondHeld         = "held"
	CondHubFit       = "hub_fit"
	CondPeerView     = "peer_view"
	CondStablePeriod = "stable_period"
	CondFlapping     = "flapping"

	DrainNone     = "none"
	DrainDraining = "draining"
	DrainDone     = "done"
)

// stateRefresh is how often every row is written again though nothing changed. The write is not fenced by the lease, so a hub that
// lost it mid-write can leave a stale row; the leader's own view does not change, and without this it would never replace it.
const stateRefresh = 5 * time.Minute

// settleRewrite is how long after its first settled write a node's row is written once more. The store ends a stored drain at the
// write only when drain_since is 360 s old (store drainDoneAfter, SC 8a.6); a drain that was younger then has no change to trigger
// another write, and waiting for stateRefresh would show it draining up to 5 minutes past its end. drain_since is not later than that
// first write, so 360 s after it the drain is over, and the margin covers the store reading its clock a moment after the hub.
const settleRewrite = 360*time.Second + 5*time.Second

// settleWrite is the settled-row write of one node: when the first one went through, and whether the rewrite has been made.
type settleWrite struct {
	at     time.Time
	rewrit bool
}

// drainKey names what a node's drain was last fed with: the flags of one signing event over the membership of one log entry. A
// change of either is another table for the node (SC 8a.7), so either one feeds it again.
type drainKey struct{ flags, member uint64 }

func (l *Loop) resetState() {
	l.tblVer, l.tblFlags = 0, nil
	l.drains = map[uuid.UUID]*zone.Drain{}
	l.drainSince = map[uuid.UUID]time.Time{}
	l.drainFed = map[uuid.UUID]drainKey{}
	l.drainSeen = map[uuid.UUID]bool{}
	// A hub that takes the lease again writes every row once more, whatever another hub wrote meanwhile. It writes the drain of a
	// node only for a drain it has seen (drainSeen): the drain lives in memory, so a restart cannot tell a withdrawn node that was
	// draining from one that never drained, and must not overwrite the stored answer with a quiet "none" (GP-r1-1).
	l.written = map[uuid.UUID]store.HubNodeState{}
	l.settled = map[uuid.UUID]settleWrite{}
	l.fullAt = stamp{}
}

// rememberTable keeps the withdrawal flags a node holds once it has applied the table an event just signed. A node keeps one
// flag for each node id: one the push names takes the push's flag, and one it does not name keeps the flag it had while the
// node's own membership holds it (SC 8a.4 Node apply, step 3). So a node behind a rollout keeps a removed node withdrawn, and
// the hub keeps that flag too while the membership some target has applied holds the node. A node that no event of this process
// named has no entry, which is "unknown" and not "not withdrawn" (heldTable).
func (l *Loop) rememberTable(pt *policyv1.PairTable, version uint64) {
	flags := make(map[string]bool, len(pt.GetNodes()))
	for _, n := range pt.GetNodes() {
		flags[string(n.GetNodeId())] = n.GetDnsWithdrawn()
	}
	for _, t := range l.Targets() {
		held, _, found := l.cfg.View.MembershipAt(l.applied[t.ID])
		if !found {
			continue
		}
		for _, n := range held.GetNodes() {
			id := string(n.GetNodeId())
			if _, named := flags[id]; named {
				continue
			}
			if was, known := l.tblFlags[id]; known {
				flags[id] = was
			}
		}
	}
	l.tblVer, l.tblFlags = version, flags
}

// heldTable is the table of a node that applied the membership pt and the latest push: a push brings flags only, so the
// membership, the pairs and the global pair are the node's own, from its log (SC 8a.4 Node apply, 8a.7). nil when the hub
// cannot say what that node holds: the table does not build, or a node of its global pair (the one pair that decides who is
// advertised, D30) has a flag this process never signed, as after a restart of the hub for a node removed before it.
func (l *Loop) heldTable(pt *policyv1.PairTable) *zone.Table {
	for _, p := range pt.GetPairs() {
		if !bytes.Equal(p.GetPairId(), pt.GetGlobalPairId()) {
			continue
		}
		for _, id := range [][]byte{p.GetPrimary(), p.GetFallback()} {
			// A pair may have no fallback (zone.Build allows it), and an empty id is no node whose flag could be unknown.
			if len(id) == 0 {
				continue
			}
			if _, known := l.tblFlags[string(id)]; !known {
				return nil
			}
		}
	}
	in := wire.ZoneInput(pt)
	for i := range in.Nodes {
		in.Nodes[i].Withdrawn = l.tblFlags[string(in.Nodes[i].ID)]
	}
	t, err := zone.Build(in)
	if err != nil {
		return nil
	}
	return t
}

// feedDrains gives each node's Drain the table the node holds, as far as the hub knows it: the membership of the log entry the
// node says it applied, with the flags of the latest event once the node says it applied that version. The membership comes from
// the log and not from the event, because a switch of the global pair to an existing pair changes no node's peer, signs nothing,
// and drains a node all the same. The hub cannot see the node's own clock, so the drain starts at the Heartbeat that first
// carried the two numbers: later than the real apply by at most a Heartbeat interval, so "done" is never shown early. A node
// the hub cannot say this of is not fed and keeps what it had: one whose Heartbeats do not reach the hub, one whose log is
// behind the oldest table the view keeps (a hub that started from a later snapshot), one whose flags are unknown (heldTable).
// Any other table would carry a membership or a flag the node may not hold.
func (l *Loop) feedDrains() {
	if l.tblFlags == nil {
		return
	}
	for _, t := range l.Targets() {
		id := t.ID
		if l.pvVer[id] < l.tblVer {
			continue
		}
		pt, seq, found := l.cfg.View.MembershipAt(l.applied[id])
		if !found {
			continue
		}
		key := drainKey{flags: l.tblVer, member: seq}
		if prev, ok := l.drainFed[id]; ok && prev == key {
			continue
		}
		held := l.heldTable(pt)
		if held == nil {
			continue
		}
		l.drainFed[id] = key
		d := l.drains[id]
		if d == nil {
			d = &zone.Drain{}
			l.drains[id] = d
		}
		was := d.Draining()
		at := l.fed[id].t
		d.Applied(at, held, nil, zone.NodeID(id)) // v1 has the global pair only (D30)
		switch {
		case d.Draining() && !was:
			l.drainSince[id] = at
		case !d.Draining():
			delete(l.drainSince, id)
		}
		// Advertised in a table this process fed, or draining: from here the hub knows what the drain of the node is, none included.
		if d.Draining() || zone.Advertised(held, nil, zone.NodeID(id)) {
			l.drainSeen[id] = true
		}
	}
}

// nodeState is the row of one node now.
func (l *Loop) nodeState(now time.Time, id uuid.UUID) store.HubNodeState {
	nid := zone.NodeID(id)
	// Fed a table and not seen advertised or draining in it: any drain still stored began before this process, and the store ends
	// it once its time has passed (GW2-r2-1). The page cannot, since a node not withdrawn may as well be advertised again.
	_, fed := l.drainFed[id]
	st := store.HubNodeState{Node: id, Drain: DrainNone, DrainKnown: l.drainSeen[id], DrainSettled: fed && !l.drainSeen[id]}
	if names, ok := l.f3Unmet(now, nid); ok {
		st.F3Unmet = names
		if len(names) > 0 && onlyTiming(names) {
			if due, running := l.ev.TimerDue(now, zone.F3, nid); running {
				st.F3DueAt = due
			}
		}
	}
	if d := l.drains[id]; d != nil && d.Draining() {
		st.Drain, st.DrainSince = DrainDraining, l.drainSince[id]
		if d.Done(now) {
			st.Drain = DrainDone
		}
	}
	return st
}

// f3Unmet names what keeps a node out of F3's return, in the order of the row. It says nothing (false) for a node F3 does not
// apply to: in no pair, or not withdrawn. For a withdrawn node it lists the stable period while the node has not been returned,
// because F3 acts the moment the period has passed with every other condition holding.
func (l *Loop) f3Unmet(now time.Time, nid zone.NodeID) ([]string, bool) {
	var names []string
	for _, c := range l.ev.Unmet(now, zone.F3, nid) {
		switch c.Pred {
		case zone.PredHasPeer, zone.PredWithdrawn:
			return nil, false
		case zone.PredHeld:
			names = append(names, CondHeld)
		case zone.PredFit:
			names = append(names, CondHubFit)
		case zone.PredViewUp:
			names = append(names, CondPeerView)
		}
	}
	if now.Before(l.ev.Columns(nid).FlapUntil) {
		names = append(names, CondFlapping)
	}
	return append(names, CondStablePeriod), true
}

// onlyTiming says the unmet list holds nothing but the waiting itself: every input holds and the count is running.
func onlyTiming(names []string) bool {
	for _, n := range names {
		if n != CondStablePeriod && n != CondFlapping {
			return false
		}
	}
	return true
}

func sameState(a, b store.HubNodeState) bool {
	if a.Node != b.Node || a.Drain != b.Drain || a.DrainKnown != b.DrainKnown || a.DrainSettled != b.DrainSettled || !a.F3DueAt.Equal(b.F3DueAt) || !a.DrainSince.Equal(b.DrainSince) || len(a.F3Unmet) != len(b.F3Unmet) {
		return false
	}
	for i := range a.F3Unmet {
		if a.F3Unmet[i] != b.F3Unmet[i] {
			return false
		}
	}
	return true
}

// publishState writes the rows that changed since the last write, in one transaction. A failed write is tried again on the next
// tick; it never ends the tick and never stops the hub (the page is a view), and its warning is rate-limited.
func (l *Loop) publishState(ctx context.Context, now time.Time) {
	// The tick checked the lease at its start, and a slow tick can outlast it: a hub that no longer decides writes nothing (the
	// write itself carries no fence, so the periodic full write below is what repairs a row a stale writer got in, GP-r1-10).
	if l.cfg.Lease == nil || !l.cfg.Lease.Held() {
		return
	}
	full := now.Sub(l.fullAt.t) >= stateRefresh
	var batch []store.HubNodeState
	for _, t := range l.Targets() {
		st := l.nodeState(now, t.ID)
		if prev, ok := l.written[t.ID]; ok && !full && sameState(prev, st) && !l.settleDue(now, st) {
			continue
		}
		batch = append(batch, st)
	}
	if len(batch) == 0 {
		return
	}
	sort.Slice(batch, func(i, j int) bool { return string(batch[i].Node[:]) < string(batch[j].Node[:]) })
	if err := l.cfg.Store.HubNodeStateWrite(ctx, batch); err != nil {
		if l.cfg.Log != nil && now.Sub(l.stateFail.t) >= notCommittedEvery {
			l.stateFail = stamp{now}
			l.cfg.Log.Warn("node dns state was not written")
		}
		return
	}
	for _, st := range batch {
		l.written[st.Node] = st
		if !st.DrainSettled {
			delete(l.settled, st.Node)
			continue
		}
		if w, ok := l.settled[st.Node]; !ok {
			l.settled[st.Node] = settleWrite{at: now}
		} else if !w.rewrit && now.Sub(w.at) >= settleRewrite {
			l.settled[st.Node] = settleWrite{at: w.at, rewrit: true}
		}
	}
	if full {
		l.fullAt = stamp{now}
	}
}

// settleDue says a settled row has to be written again now (see settleRewrite): its first settled write is old enough and no rewrite
// followed it.
func (l *Loop) settleDue(now time.Time, st store.HubNodeState) bool {
	w, ok := l.settled[st.Node]
	return st.DrainSettled && ok && !w.rewrit && now.Sub(w.at) >= settleRewrite
}
