package hubtel

import (
	"context"
	"encoding/hex"
	"strings"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubalert"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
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
	// NodeClearAfter is how long a node's condition must stay gone before its alert is closed. A node sends a Heartbeat as often as
	// its stream lets it, so a fault that comes and goes (a crash loop, a flapping guard, or a stolen key that alternates) would
	// otherwise cost one insert and one close for every cycle of every kind, all through the one alert queue that the failover
	// events share. The skew alert damps the same way (SkewClearAfter): a condition that returns inside the wait finds its row
	// still open and costs nothing.
	NodeClearAfter = time.Minute
	// UpgradeBlockedAfter is how long an upgrade that has a version and no success may stay so before it counts as blocked when no
	// config is named as failed. The node sets the version when it adopts the request and the result only at the switch, and the
	// wire does not say whether it has given up, so the first minutes of an upgrade that goes well look like a blocked one. The 60 s
	// check of 7.7 step 5 and the rebuild's own tries fit in this time. An alert this process already raised holds without this wait
	// while the node still reports the version with no success (GP-r1-5), so a restarted wait never closes and re-raises it.
	UpgradeBlockedAfter = 5 * time.Minute
	// CatalogLagAfter is how long a node's catalogue version may differ from the released one before catalog_node_lag (p6-catalog 11.2). A release
	// reaches the nodes after the canary's hold (at most 120 s) and a fetch of about 400 MB at 8 MiB/s, so half an hour is far past an honest rollout.
	CatalogLagAfter = 30 * time.Minute
	// maxLocationsJudged bounds the Heartbeat.locations the hub walks: the same number the wire validator allows
	// (MaxHeartbeatLocations, the locations of the configs a node runs and of those it is told to run), so a location the node
	// reports down while it reconciles is never left out. The cost of one Heartbeat under the telemetry lock must not be the
	// node's to choose, and the validator already refuses a longer list.
	maxLocationsJudged = wire.MaxHeartbeatLocations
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
		// P6 (p6-ops 6.6): the four faults of the root chain, the local root zone and the host filter, each with the severity of its row.
		{store.HubAlertRootRefused, "warning"}, {store.HubAlertRootZoneRefused, "warning"},
		{store.HubAlertRootStaleIsolated, "critical"}, {store.HubAlertHostFilter, "warning"},
		// P6 (p6-catalog 11.2, 6.6): the node's catalogue version has not followed the released one for CatalogLagAfter. The hub decides it from the
		// Heartbeat and the released version it reads, not from a fault the node names.
		{store.HubAlertCatalogNodeLag, "warning"},
		// P6 (p6-catalog 11.2, 6.6): the node's catalogue version has not followed the released one for CatalogLagAfter. The hub decides it from the Heartbeat
		// and the released version it reads, not from a fault the node names.
		{store.HubAlertCatalogNodeLag, "warning"},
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
	case hubv1.NodeFault_NODE_FAULT_ROOT_REFUSED:
		return store.HubAlertRootRefused
	case hubv1.NodeFault_NODE_FAULT_ROOT_ZONE_REFUSED:
		return store.HubAlertRootZoneRefused
	case hubv1.NodeFault_NODE_FAULT_ROOT_STALE_ISOLATED:
		return store.HubAlertRootStaleIsolated
	case hubv1.NodeFault_NODE_FAULT_HOST_FILTER:
		return store.HubAlertHostFilter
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
	calm    map[calmKey]time.Time     // when a raised condition was first seen gone; see nodeCond
	lag     map[uuid.UUID]lagSeen     // since when a node's catalogue version has differed from the released one
	upgrade map[uuid.UUID]upgradeSeen // since when a node's upgrade has had a version and no success
	// unknown holds the fault values of each node that this shared does not define and the hub has already logged, so each is written
	// once for a node (G-XG-32). It holds at most wire.MaxHeartbeatFaults values for a node: a node that cycles through values past that
	// is counted and not remembered.
	unknown map[uuid.UUID]map[hubv1.NodeFault]struct{}
}

type calmKey struct {
	node uuid.UUID
	kind store.HubAlertKind
}

// lagSeen is the released version a node has been behind (or ahead of) and since when. A new release starts the 30 minutes again: the node has not
// yet been given the time the new version takes to reach it.
type lagSeen struct {
	released uint64
	since    time.Time
}

type upgradeSeen struct {
	version string
	since   time.Time
}

func newP4bState(t *Telemetry) *p4bState {
	s := &p4bState{open: map[store.HubAlertKind]*hubalert.Open{}, down: map[uuid.UUID]map[uint32]time.Time{},
		pending: map[uuid.UUID]*pendingStates{}, written: map[uuid.UUID]stateWritten{},
		calm: map[calmKey]time.Time{}, upgrade: map[uuid.UUID]upgradeSeen{}, lag: map[uuid.UUID]lagSeen{},
		unknown: map[uuid.UUID]map[hubv1.NodeFault]struct{}{}}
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
	delete(t.p4b.upgrade, node)
	delete(t.p4b.unknown, node)
	delete(t.p4b.lag, node)
	for _, k := range nodeKinds() {
		delete(t.p4b.calm, calmKey{node, k.kind})
	}
	t.mu.Unlock()
}

// p4bBeat judges one Heartbeat: it raises the alert of each condition that holds, ends the ones that do not (the first look at a
// key after the hub's own start ends once whatever an earlier run left open), and queues the states of the node's configs. The
// alert of a condition is one row while it is open, keyed by the node, and an acknowledged one comes back when the condition ends
// and appears again, because the end closes the row whatever its acknowledgement.
func (t *Telemetry) p4bBeat(node uuid.UUID, h *hubv1.Heartbeat) {
	now := t.cfg.Now()
	holds := map[store.HubAlertKind]bool{}
	var fresh []hubv1.NodeFault
	t.mu.Lock()
	for _, f := range h.Faults {
		if k := faultKind(f); k != "" {
			holds[k] = true
		} else if !wire.KnownNodeFault(f) {
			// A node on a newer shared reports a fault this hub has no name for. The rest of the Heartbeat is judged as usual and no
			// alert of a known kind comes of it: the value is counted, and logged once for the node (G-XG-32).
			t.unknownFault.add()
			seen := t.p4b.unknown[node]
			if _, ok := seen[f]; !ok && len(seen) < wire.MaxHeartbeatFaults {
				if seen == nil {
					seen = map[hubv1.NodeFault]struct{}{}
					t.p4b.unknown[node] = seen
				}
				seen[f] = struct{}{}
				fresh = append(fresh, f)
			}
		}
	}
	// A blocked upgrade is one with a version and no success (7.7) that names the configs the new release refused, or that has stayed
	// so for UpgradeBlockedAfter: the node sets the version at the start of a rebuild that is about to succeed (G-PG1-19).
	if u := h.XrayUpgrade; u != nil && u.Version != "" && !u.Ok {
		seen, ok := t.p4b.upgrade[node]
		if !ok || seen.version != u.Version {
			seen = upgradeSeen{version: u.Version, since: now}
			t.p4b.upgrade[node] = seen
		}
		// An alert this process raised and has not closed still holds while the node reports the same refusal: the wait is kept in
		// memory and starts again when the node was forgotten after a silence, which would otherwise close the row and raise it as a
		// new, unacknowledged one a few minutes later (GP-r1-5).
		// blocked is the node's own word that it gave up (G-PG1-19, shared 1.14.0): no wait. A node that never sets it is still judged by
		// the other three.
		if u.Blocked || len(u.FailedIds) > 0 || now.Sub(seen.since) >= UpgradeBlockedAfter || t.p4b.open[store.HubAlertXrayUpgradeBlocked].Raised(node.String()) {
			holds[store.HubAlertXrayUpgradeBlocked] = true
		}
	} else {
		delete(t.p4b.upgrade, node)
	}
	down := t.p4b.down[node]
	if down == nil {
		down = map[uint32]time.Time{}
		t.p4b.down[node] = down
	}
	seen := map[uint32]bool{}
	for i, l := range h.Locations {
		if i == maxLocationsJudged {
			break
		}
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
	if t.catalogLags(node, h, now) {
		holds[store.HubAlertCatalogNodeLag] = true
	}
	t.mu.Unlock()
	if t.cfg.Log != nil {
		for _, f := range fresh {
			t.cfg.Log.Warn("node reported a fault this hub does not know", logattr.ID("node", node), logattr.Int("fault", int(f)))
		}
	}
	live := t.nodeLive(node)
	for _, k := range nodeKinds() {
		t.nodeCond(node, k.kind, k.sev, holds[k.kind], live)
	}
	t.queueStates(node, h)
}

// catalogLags says whether the node's Heartbeat.catalog_version has differed from the released version for CatalogLagAfter (p6-catalog 11.2). The caller
// holds t.mu. With no released version known (no read yet, or no version current) nothing lags: a node cannot be behind a version that does not exist, and
// the pair routes' own rule (node_catalog_missing) is about the node, not this alert. "Differs" and not "is below": after a compensation the released
// version is an older one, and a node still on the failed newer one is as wrong as a node behind.
func (t *Telemetry) catalogLags(node uuid.UUID, h *hubv1.Heartbeat, now time.Time) bool {
	var released uint64
	if t.cfg.CatalogReleased != nil {
		if v, known := t.cfg.CatalogReleased(); known {
			released = v
		}
	}
	if released == 0 || h.CatalogVersion == released {
		delete(t.p4b.lag, node)
		return false
	}
	seen, ok := t.p4b.lag[node]
	if !ok || seen.released != released {
		seen = lagSeen{released: released, since: now}
		t.p4b.lag[node] = seen
	}
	return now.Sub(seen.since) >= CatalogLagAfter
}

// nodeLive says whether the hub still counts node among its members. A node that is not has been revoked or removed: the route that
// did so closed its alerts, and a raise after that would leave a row that nothing can close, since the node's stream ends and no
// later Heartbeat comes to end it. With no membership source, or none loaded yet, every node counts.
func (t *Telemetry) nodeLive(node uuid.UUID) bool {
	if t.cfg.Live == nil {
		return true
	}
	ids, known := t.cfg.Live()
	if !known {
		return true
	}
	for _, id := range ids {
		if id == node {
			return true
		}
	}
	return false
}

// sweepGone ends the alerts this process raised for a node that has left the membership since: the revoke route closed what was
// open then, and a Heartbeat that was judged in the seconds after it may have raised again. Without this such a row waits for an
// acknowledgement that nothing can cause.
func (t *Telemetry) sweepGone() {
	if t.cfg.Live == nil {
		return
	}
	ids, known := t.cfg.Live()
	if !known {
		return
	}
	member := make(map[string]bool, len(ids))
	for _, id := range ids {
		member[id.String()] = true
	}
	for _, k := range nodeKinds() {
		o := t.p4b.open[k.kind]
		for _, key := range o.Keys() {
			if member[key] {
				continue
			}
			o.Good(key)
			if id, err := uuid.Parse(key); err == nil {
				t.mu.Lock()
				delete(t.p4b.calm, calmKey{id, k.kind})
				t.mu.Unlock()
			}
		}
	}
}

// nodeCond is one condition of one node: raise when it appears, end when it has been gone for NodeClearAfter. Bad comes before the
// raise, as skew does: the writer may fail the insert before this goroutine runs again, and its note must find the state to clear. A
// raise that did not happen is undone with the func Raising returned and not with Good: Good would ask for a resolution, and when
// that is refused too it marks the alert raised with no row behind it, which silences the fault for as long as it lasts.
//
// A node that is not live (see nodeLive) raises nothing. The wait applies only to an alert this process raised: the first look at a
// key after the hub's start, and a key with nothing open, end at once, as before.
func (t *Telemetry) nodeCond(node uuid.UUID, kind store.HubAlertKind, sev string, holds, live bool) {
	o := t.p4b.open[kind]
	key := node.String()
	ck := calmKey{node, kind}
	if !holds {
		if o.Raised(key) {
			now := t.cfg.Now()
			t.mu.Lock()
			since, ok := t.p4b.calm[ck]
			if !ok {
				since = now
				t.p4b.calm[ck] = now
			}
			t.mu.Unlock()
			if now.Sub(since) < NodeClearAfter {
				return
			}
		}
		t.mu.Lock()
		delete(t.p4b.calm, ck)
		t.mu.Unlock()
		o.Good(key)
		return
	}
	t.mu.Lock()
	delete(t.p4b.calm, ck)
	t.mu.Unlock()
	if !live || o.Raised(key) {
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
