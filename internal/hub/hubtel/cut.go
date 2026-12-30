package hubtel

// Cut Endpoints (p4-nodes 7.6a "On the panel"; Plan.md D167 item 2): an admin is told of each Endpoint whose DNS a node has cut, one by one
// up to store.CutAlertsPerNode for a node and by one more alert beyond that.
//
// A node reports a cut and never its end, and a Heartbeat says nothing of one (quarantined counts refused blobs, and there is no fault for
// a cut). So the end is judged by age: a node tells each Endpoint that is still cut again every hour, and a cut the node has stopped
// telling, while it was there to tell it, is over. A cut also ends at once when the Endpoint is deleted, when the node is revoked, or when
// the Endpoint leaves the node's pair.
//
// Everything here runs on the one goroutine of quarLoop, so a report and a sweep never meet.

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The node's numbers (the Node repository, internal/agent/cut.go) and what the panel allows on top of them.
const (
	// CutRepeat and CutsPerRepeat are how a node says that cuts still stand: each again an hour after it last did, at most 20 in an hour
	// and the longest unreported first. So each of n cuts is told at least every ceil(n/20) hours.
	CutRepeat     = time.Hour
	CutsPerRepeat = 20
	// CutQuietSlack is how much longer than that a cut must be quiet before it is over: one report may be lost on the way (a stream
	// that broke, a write that failed), and the next is a repeat later.
	CutQuietSlack = 90 * time.Minute
	// CutHeardMargin and cutHeardGap: silence says nothing of a node that was not there. A cut is closed for its age only when the hub
	// has heard the node without a gap for one whole round of repeats and this margin, so neither a node that lost the hub nor a hub
	// that has just started closes anything.
	CutHeardMargin = 10 * time.Minute
	cutHeardGap    = time.Minute
	// CutEvery is how often the open cuts are looked at.
	CutEvery = 30 * time.Second
)

// cutRounds is how many repeats a node with n open cuts needs to tell each of them once.
func cutRounds(n int) time.Duration {
	return time.Duration(max(1, (n+CutsPerRepeat-1)/CutsPerRepeat)) * CutRepeat
}

// viewReady says Directory holds a membership to judge by. Without one it calls every Endpoint foreign to every node, or moved.
func (t *Telemetry) viewReady() bool { return t.cfg.Ready == nil || t.cfg.Ready() }

// cutWrite takes one report of a cut Endpoint. A report that comes before the view can judge it is held: a node that reconnects while a
// hub is still loading the view (after a restore, P7 9.8) would otherwise lose it, and say it again only an hour later, with the Endpoint
// cut and no alert open meanwhile.
func (t *Telemetry) cutWrite(ctx context.Context, r quarReq) {
	if t.cfg.Directory != nil && !t.viewReady() {
		t.holdCut(r)
		return
	}
	t.cutJudge(ctx, r)
}

// holdCut keeps a report for the first pass with a view. A repeat takes the place of the one before it, and a node has no more places than
// the reports it may send in an hour, so a view that stays away cannot make the list grow.
func (t *Telemetry) holdCut(r quarReq) {
	of := t.held[r.node]
	if of == nil {
		of = map[uuid.UUID]quarReq{}
		t.held[r.node] = of
	}
	if _, was := of[r.endpoint]; !was && len(of) >= QuarantinePerHour {
		t.dropCutHeldFull.add()
		return
	}
	of[r.endpoint] = r
}

// judgeHeld judges what was held, each once, as a report that has just come.
func (t *Telemetry) judgeHeld(ctx context.Context) {
	for _, of := range t.held {
		for _, r := range of {
			t.cutJudge(ctx, r)
		}
	}
	clear(t.held)
}

// cutJudge writes one report, under the pair rule. A node may speak only of an Endpoint that its pair serves, so a node that was taken over
// can neither raise alerts about other Endpoints nor learn whether an id exists: nothing answers it either way. One report of one node is
// enough, unlike the other quarantine rows: the Endpoint's clients of that node get no answer whatever its partner says.
func (t *Telemetry) cutJudge(ctx context.Context, r quarReq) {
	if t.cfg.Directory == nil || !t.cfg.Directory.AllowedNow(r.endpoint, r.node) {
		t.dropCutForeign.add()
		return
	}
	wctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	out, err := t.cfg.Store.HubCutReport(wctx, r.node, r.endpoint, r.seq, r.reason)
	switch {
	case err != nil:
		// The node says it again in an hour.
		t.dropCutWrite.add()
	case out == store.HubCutUnknown:
		t.dropCutForeign.add()
	case out == store.HubCutOpened:
		t.wroteCuts.add()
	}
}

// hearNodes keeps, for each node, since when its Heartbeats have come without a gap.
func (t *Telemetry) hearNodes(now time.Time) {
	seen := make(map[uuid.UUID]stamp, len(t.heard))
	for _, node := range t.cfg.Trackers.Nodes() {
		_, at, ok := t.cfg.Trackers.Latest(node)
		if !ok || now.Sub(at) > cutHeardGap {
			continue
		}
		s, was := t.heard[node]
		if !was {
			s = stamp{t: now}
		}
		seen[node] = s
	}
	t.heard = seen
}

// CutPass ends the cuts that are over, then the alerts that no open cut bears out. Exported so a test can drive it with its own clock; quarLoop runs it every CutEvery.
func (t *Telemetry) CutPass(ctx context.Context) {
	now := t.cfg.Now()
	// Before the read, and also when nothing is open: the time a node has been heard must be there when its first cut needs it.
	t.hearNodes(now)
	// Asked once, so that the held reports and the pairs below are judged by the same answer. The held ones go first and outside the
	// deadline of this pass, which each write has for itself.
	ready := t.viewReady()
	if ready {
		t.judgeHeld(ctx)
	}
	wctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	rows, err := t.cfg.Store.HubCutRows(wctx)
	if err != nil {
		return // the next pass asks again
	}
	open := map[uuid.UUID]int{}
	for _, r := range rows {
		if !r.Gone {
			open[r.Node]++
		}
	}
	pairs := t.cfg.Directory != nil && ready
	for _, r := range rows {
		over := r.Gone || pairs && !t.cfg.Directory.AllowedNow(r.Endpoint, r.Node)
		if !over {
			rounds := cutRounds(open[r.Node])
			since, heard := t.heard[r.Node]
			over = heard && now.Sub(since.t) >= rounds+CutHeardMargin && r.Quiet > rounds+CutQuietSlack
		}
		if !over {
			continue
		}
		if err := t.cfg.Store.HubCutClose(wctx, r.Node, r.Endpoint); err != nil {
			t.dropCutWrite.add()
			return
		}
		t.closedCuts.add()
	}
	// Also with no open cut: the alerts of rows that a restore deleted are still to be ended.
	if _, err := t.cfg.Store.HubCutAlertsClose(wctx); err != nil {
		t.dropCutWrite.add()
	}
}
