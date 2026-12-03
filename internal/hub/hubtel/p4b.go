package hubtel

import (
	"context"
	"encoding/hex"
	"strings"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubalert"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// What the hub does with the Heartbeat fields of P4b (p4b-proxy 11): the alerts of the node's faults, the state of each Xray config,
// and the keys of version_info (beat.go). Everything here runs on the telemetry pool and the reader of the Control stream only
// compares and queues (L10).

const (
	// LocationDownAfter is how long a location must have had no healthy config before the alert (6.4).
	LocationDownAfter = 10 * time.Minute
	// ConfigStateEvery is the least time between two writes of one node's config states unless a state changed (11).
	ConfigStateEvery = 30 * time.Second
)

// nodeKind is one kind the Heartbeat decides and the severity it is raised at.
type nodeKind struct {
	kind store.HubAlertKind
	sev  string
}

// nodeKinds are the kinds the Heartbeat decides, with the severity each is raised at. proxy_unreachable is not here: the prober
// decides it (9.2), from the hub's own view and the nodes' PeerProbes together. A function and not a variable: the list is
// fixed, and a package-level slice could be changed by anyone.
func nodeKinds() []nodeKind {
	return []nodeKind{
		{store.HubAlertNFTFailed, "critical"}, {store.HubAlertXrayDown, "critical"}, {store.HubAlertBlockKeyMissing, "warning"},
		{store.HubAlertGrantsFull, "warning"}, {store.HubAlertXrayStuck, "warning"}, {store.HubAlertLocationDown, "warning"},
		{store.HubAlertXrayUpgradeBlocked, "warning"},
	}
}

// faultKind is the alert kind of a Heartbeat fault: its name.
func faultKind(f hubv1.NodeFault) store.HubAlertKind {
	switch f {
	case hubv1.NodeFault_NODE_FAULT_NFT_FAILED:
		return store.HubAlertNFTFailed
	case hubv1.NodeFault_NODE_FAULT_XRAY_DOWN:
		return store.HubAlertXrayDown
	case hubv1.NodeFault_NODE_FAULT_BLOCK_KEY_MISSING:
		return store.HubAlertBlockKeyMissing
	case hubv1.NodeFault_NODE_FAULT_GRANTS_FULL:
		return store.HubAlertGrantsFull
	case hubv1.NodeFault_NODE_FAULT_XRAY_STUCK:
		return store.HubAlertXrayStuck
	}
	return ""
}

// pendingStates is the latest Heartbeat.xray_configs of a node that has not been written yet.
type pendingStates struct {
	states []store.ConfigState
	sig    string
}

type stateWritten struct {
	sig string
	at  time.Time
}

type p4bState struct {
	open map[store.HubAlertKind]*hubalert.Open
	// Guarded by Telemetry.mu.
	down    map[uuid.UUID]map[uint32]time.Time // when each location of a node was first seen with no healthy config, in this run
	pending map[uuid.UUID]*pendingStates
	written map[uuid.UUID]stateWritten
}

func newP4bState(t *Telemetry) *p4bState {
	s := &p4bState{open: map[store.HubAlertKind]*hubalert.Open{}, down: map[uuid.UUID]map[uint32]time.Time{},
		pending: map[uuid.UUID]*pendingStates{}, written: map[uuid.UUID]stateWritten{}}
	for _, k := range nodeKinds() {
		s.open[k.kind] = hubalert.NewOpen(k.kind, t.Resolve, t.cfg.Now)
	}
	return s
}

// forgetP4b drops what is kept for a node that has gone quiet. The alerts stay as they are: a node that is back says again.
func (t *Telemetry) forgetP4b(node uuid.UUID) {
	t.mu.Lock()
	delete(t.p4b.down, node)
	delete(t.p4b.pending, node)
	delete(t.p4b.written, node)
	t.mu.Unlock()
}

// p4bBeat judges one Heartbeat: it raises the alert of each condition that holds, ends the ones that do not (the first look at a
// key after the hub's own start ends once whatever an earlier run left open), and queues the states of the node's configs. The
// alert of a condition is one row while it is open, keyed by the node, and an acknowledged one comes back when the condition ends
// and appears again, because the end closes the row whatever its acknowledgement.
func (t *Telemetry) p4bBeat(node uuid.UUID, h *hubv1.Heartbeat) {
	now := t.cfg.Now()
	holds := map[store.HubAlertKind]bool{}
	for _, f := range h.Faults {
		if k := faultKind(f); k != "" {
			holds[k] = true
		}
	}
	// A blocked upgrade is the last one tried with a version and no success (7.7): the node keeps its request and says so.
	if u := h.XrayUpgrade; u != nil && u.Version != "" && !u.Ok {
		holds[store.HubAlertXrayUpgradeBlocked] = true
	}
	t.mu.Lock()
	down := t.p4b.down[node]
	if down == nil {
		down = map[uint32]time.Time{}
		t.p4b.down[node] = down
	}
	seen := map[uint32]bool{}
	for _, l := range h.Locations {
		seen[l.Location] = true
		if l.Healthy {
			delete(down, l.Location)
		} else if _, ok := down[l.Location]; !ok {
			down[l.Location] = now
		}
	}
	for id := range down {
		if !seen[id] {
			delete(down, id) // a location the node no longer reports has no config left: nothing is down
		}
	}
	for _, since := range down {
		if now.Sub(since) >= LocationDownAfter {
			holds[store.HubAlertLocationDown] = true
		}
	}
	t.mu.Unlock()
	for _, k := range nodeKinds() {
		t.nodeCond(node, k.kind, k.sev, holds[k.kind])
	}
	t.queueStates(node, h)
}

// nodeCond is one condition of one node: raise when it appears, end when it is gone. Bad comes before the raise, as skew does: the
// writer may fail the insert before this goroutine runs again, and its note must find the state to clear. A raise that did not
// happen is undone with the func Raising returned and not with Good: Good would ask for a resolution, and when that is refused too it marks the alert raised
// with no row behind it, which silences the fault for as long as it lasts.
func (t *Telemetry) nodeCond(node uuid.UUID, kind store.HubAlertKind, sev string, holds bool) {
	o := t.p4b.open[kind]
	key := node.String()
	if !holds {
		o.Good(key)
		return
	}
	if o.Raised(key) {
		return
	}
	notRaised := o.Raising(key)
	if !t.raise(sev, kind, map[string]string{"key": key, "node_id": key}, notRaised) {
		notRaised()
	}
}

func stateText(k hubv1.XrayConfigStateKind) string {
	switch k {
	case hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_APPLIED:
		return "applied"
	case hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_REFUSED:
		return "refused"
	case hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_LAST_GOOD:
		return "last_good"
	}
	return "pending"
}

// queueStates keeps the latest xray_configs of a node for the writer. A report with none says nothing to write.
func (t *Telemetry) queueStates(node uuid.UUID, h *hubv1.Heartbeat) {
	if len(h.XrayConfigs) == 0 {
		return
	}
	in := make([]store.ConfigState, 0, len(h.XrayConfigs))
	var sig strings.Builder
	for _, c := range h.XrayConfigs {
		id, err := uuid.FromBytes(c.Id)
		if err != nil {
			continue
		}
		healthy, lat := c.Healthy, int32(c.LatencyMs)
		in = append(in, store.ConfigState{ConfigID: id, FragmentSHA256: c.FragmentSha256, State: stateText(c.State), Error: c.Error, Healthy: &healthy, LatencyMS: &lat})
		// The latency is not part of what changes the state: it moves on every probe, and the writer's 30 s is enough for it.
		sig.WriteString(hex.EncodeToString(c.Id) + "|" + stateText(c.State) + "|" + hex.EncodeToString(c.FragmentSha256) + "|" + c.Error + "|")
		if healthy {
			sig.WriteByte('h')
		}
		sig.WriteByte(';')
	}
	t.mu.Lock()
	t.p4b.pending[node] = &pendingStates{states: in, sig: sig.String()}
	t.mu.Unlock()
}

// stateLoop writes the config states: each node's latest report at most every ConfigStateEvery, or at once when a state, an error, a
// hash or the health of a config changed. A report for a config of another node, or one that is gone, writes nothing (the statement
// joins the node's own configs).
func (t *Telemetry) stateLoop(ctx context.Context) {
	tk := time.NewTicker(time.Second)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			t.StatePass(ctx)
		}
	}
}

// StatePass is one pass of that loop; tests call it directly.
func (t *Telemetry) StatePass(ctx context.Context) {
	w, ok := t.cfg.Store.(store.HubConfigStateWriter)
	if !ok {
		return
	}
	now := t.cfg.Now()
	type job struct {
		node uuid.UUID
		p    *pendingStates
	}
	var jobs []job
	t.mu.Lock()
	for node, p := range t.p4b.pending {
		last := t.p4b.written[node]
		if last.sig == p.sig && now.Sub(last.at) < ConfigStateEvery {
			continue
		}
		jobs = append(jobs, job{node, p})
		delete(t.p4b.pending, node)
	}
	t.mu.Unlock()
	for _, j := range jobs {
		wctx, cancel := context.WithTimeout(ctx, writeTimeout)
		_, err := w.HubConfigStates(wctx, j.node, j.p.states)
		cancel()
		if err != nil {
			continue // the node's next Heartbeat queues the state again
		}
		t.mu.Lock()
		t.p4b.written[j.node] = stateWritten{sig: j.p.sig, at: now}
		t.mu.Unlock()
	}
}
