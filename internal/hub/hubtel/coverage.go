package hubtel

import (
	"context"
	"sort"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Coverage and loss of activity (p5-analytics 5.5). A quiet node and a dead pipeline look alike, because a node sends no ActivityBatch when
// it has nothing pending and drops activity as the normal answer to junk labels. Two things make the difference readable for the cleanup of
// 7.5: an hour in which every node was present and nothing was dropped (activity_coverage), and, for an Endpoint, the time its activity may
// be short of rows (endpoints.activity_lossy_at).
const (
	// CoverageEvery is how often the check runs; each clean check adds 1 to the hour it is in.
	CoverageEvery = 5 * time.Minute
	// LossyEvery is the least time between two marks of one Endpoint.
	LossyEvery = time.Hour
	// maxLossy bounds the Endpoints waiting to be marked.
	maxLossy = 200_000
)

// lossyMarks are the Endpoints to mark at the next flush, and when each was last marked.
type lossyMarks struct {
	pending map[uuid.UUID]struct{}
	done    map[uuid.UUID]time.Time
}

// markLossy notes that an Endpoint's activity may be short of rows. It never waits: the write happens in the flush.
func (t *Telemetry) markLossy(ep uuid.UUID) {
	t.lossyMu.Lock()
	defer t.lossyMu.Unlock()
	if t.lossy.pending == nil {
		t.lossy.pending, t.lossy.done = map[uuid.UUID]struct{}{}, map[uuid.UUID]time.Time{}
	}
	if len(t.lossy.pending) >= maxLossy {
		return
	}
	t.lossy.pending[ep] = struct{}{}
}

// acceptLoss reads what an ActivityBatch says was dropped: the Endpoints the agent lists (in the sender's pair only, the rule of every
// report), and dropped_more, which makes the hour not clean. entriesToo marks the Endpoints of the batch's own entries as well, for a batch
// the hub itself drops (its rate or its size): the entries it never took are as lost as the agent's.
func (t *Telemetry) acceptLoss(node uuid.UUID, b *telemetryv1.ActivityBatch, entriesToo bool, now time.Time) {
	if b.DroppedMore {
		t.droppedMore.Store(true)
	}
	mark := func(raw []byte) {
		ep, err := uuid.FromBytes(raw)
		if err != nil {
			return
		}
		if t.cfg.Directory != nil && t.cfg.Directory.Allowed(ep, node, now) {
			t.markLossy(ep)
		}
	}
	for _, d := range b.DroppedEndpoints {
		mark(d)
	}
	if entriesToo {
		for _, e := range b.Entries {
			mark(e.EndpointId)
		}
	}
}

// flushLossy writes the marks, one tenant's transaction at a time, at most once an hour for each Endpoint (the statement says so too). A
// mark that could not be written stays for the next flush.
func (t *Telemetry) flushLossy(ctx context.Context) {
	now := t.cfg.Now()
	t.lossyMu.Lock()
	var eps []uuid.UUID
	for ep := range t.lossy.pending {
		if at, ok := t.lossy.done[ep]; ok && now.Sub(at) < LossyEvery {
			delete(t.lossy.pending, ep)
			continue
		}
		eps = append(eps, ep)
	}
	for ep, at := range t.lossy.done {
		if now.Sub(at) >= LossyEvery {
			delete(t.lossy.done, ep)
		}
	}
	t.lossyMu.Unlock()
	if len(eps) == 0 {
		return
	}
	sort.Slice(eps, func(i, j int) bool { return string(eps[i][:]) < string(eps[j][:]) })
	lctx, cancel := context.WithTimeout(ctx, writeTimeout)
	tenants, err := t.cfg.Store.HubEndpointTenants(lctx, eps)
	cancel()
	if err != nil {
		return
	}
	byTenant := map[uuid.UUID][]uuid.UUID{}
	for _, ep := range eps {
		if tn, ok := tenants[ep]; ok {
			byTenant[tn] = append(byTenant[tn], ep)
		} else {
			t.forgetLossy(ep) // the Endpoint is gone
		}
	}
	tns := make([]uuid.UUID, 0, len(byTenant))
	for tn := range byTenant {
		tns = append(tns, tn)
	}
	sort.Slice(tns, func(i, j int) bool { return string(tns[i][:]) < string(tns[j][:]) })
	for _, tn := range tns {
		for list := byTenant[tn]; len(list) > 0; {
			n := min(len(list), flushChunk)
			wctx, cancel := context.WithTimeout(ctx, writeTimeout)
			err := t.cfg.Store.HubActivityLossy(wctx, tn, list[:n])
			cancel()
			if err == nil {
				t.lossyMu.Lock()
				for _, ep := range list[:n] {
					delete(t.lossy.pending, ep)
					t.lossy.done[ep] = now
				}
				t.lossyMu.Unlock()
			}
			list = list[n:]
		}
	}
}

func (t *Telemetry) forgetLossy(ep uuid.UUID) {
	t.lossyMu.Lock()
	delete(t.lossy.pending, ep)
	t.lossyMu.Unlock()
}

func (t *Telemetry) coverageLoop(ctx context.Context) {
	tk := time.NewTicker(t.cfg.CoverageTick)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			t.CoveragePass(ctx)
		}
	}
}

// CoveragePass is one check of the hour (5.5): when every node that is in a pair and not revoked has its ReportActivity stream open, the
// last activity flush was committed, and no batch since the last check had dropped_more, the hub adds 1 to the checks of the hour. Any
// other state adds nothing, and the cleanup of 7.5 does not count the hour.
func (t *Telemetry) CoveragePass(ctx context.Context) {
	defer func() { t.droppedMore.Store(false) }()
	if t.cfg.Directory == nil {
		return
	}
	nodes := t.cfg.Directory.PairNodes()
	if len(nodes) == 0 {
		return
	}
	for _, n := range nodes {
		if !t.uploads.isOpen(n, "activity") {
			return
		}
	}
	if !t.act.flushedClean() || t.droppedMore.Load() {
		return
	}
	wctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	_ = t.cfg.Store.HubCoverageCheck(wctx, t.cfg.Now())
}

// SpoolCalmBeats is how many Heartbeats in a row must show no new dropped rows before node_spool_dropping is ended. A spool that is over its
// cap drops in bursts between Heartbeats, so one quiet beat does not mean the loss has stopped.
const SpoolCalmBeats = 6

// spoolDropping raises node_spool_dropping when a Heartbeat says the agent has deleted more log rows over its spool cap than the last one did
// (5.5): the node is losing rows because the hub is away or slow. The count is since the agent started, so a lower number is a restart and
// only moves the baseline. SpoolCalmBeats Heartbeats in a row that did not rise end the alert (hub_alert_close, migration 0120).
func (t *Telemetry) spoolDropping(node uuid.UUID, h *hubv1.Heartbeat) {
	t.mu.Lock()
	prev, seen := t.spoolRows[node]
	t.spoolRows[node] = h.SpoolDroppedRows
	rose := seen && h.SpoolDroppedRows > prev
	calm := 0
	if !rose {
		calm = min(t.spoolCalm[node]+1, SpoolCalmBeats)
	}
	t.spoolCalm[node] = calm
	t.mu.Unlock()
	key := node.String()
	switch {
	case rose:
		// The first Heartbeat from a node since this hub started only sets the baseline: the count is since the agent started, so a drop
		// that ended long ago would otherwise raise the alert again at every hub restart.
		notRaised := t.spoolOpen.Raising(key)
		if !t.raise("warning", store.HubAlertNodeSpoolDropping, map[string]string{"key": key}, notRaised) {
			notRaised()
		}
	case calm >= SpoolCalmBeats:
		// Asked at every calm beat from here on: Good costs a lookup unless a resolution is owed, and one that was refused or failed is
		// then asked again.
		t.spoolOpen.Good(key)
	}
}
