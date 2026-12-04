// Package hubproxy raises the alert proxy_unreachable (p4b-proxy 9.2): PROXY_IP of a node does not answer on port 443.
//
// The hub's prober makes a TCP connect to PROXY_IP in the same 5 s round as its DNS probe (hubprobe.ProxyResult) and the nodes do
// the same for their peers (PeerProbe.proxy_known and proxy_down). The alert needs both sides, because one observer behind a
// filtered path would call a healthy address unreachable for everyone: it is raised for X when the hub's own state of X is down
// and every node that has a known view of X has it down too, and it ends when the hub, or any one of those nodes, sees X up.
//
// The probe moves nothing. proxy_blocked stays the admin's switch (it changes the proxy answers of 4.4 and nothing else), and a
// filtered PROXY_IP changes no DNS answer, so this package has no way to write a node and the failover loop never sees its results.
//
// The alert is keyed by the node's dashed UUID (params.key), like every P4b node alert, so the node page finds it by the node.
package hubproxy

import (
	"context"
	"sync"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
	"github.com/Kup1ng/CtrlZ-Shared/zone"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubalert"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubprobe"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// BeatFresh is how old the latest Heartbeat of a node may be for its view of a peer to count. A node that went quiet still has a
// last PeerView on the hub, and a view from a minute ago is no evidence that the peer is down now, nor that it is up.
const BeatFresh = 30 * time.Second

// SweepEvery is how often the alerts of nodes that left the membership are looked for when no probe round comes to do it.
const SweepEvery = 30 * time.Second

// Beats is the hub's latest Heartbeat of each node (hubctl.Trackers).
type Beats interface {
	Latest(node uuid.UUID) (hb *hubv1.Heartbeat, at time.Time, found bool)
}

// Config is what a Monitor is built from.
type Config struct {
	// Nodes lists the nodes the hub probes: the non-revoked nodes of the latest membership.
	Nodes func() []uuid.UUID
	Beats Beats
	Now   func() time.Time
	// Known says a membership is loaded. A hub that has none yet knows nothing of who has left, which is not the same as every node
	// having left, so the timed sweep does nothing until it says yes. Nil means always known.
	Known func() bool
	// SweepEvery is the period of Run. Zero means the package's SweepEvery; a test sets it short.
	SweepEvery time.Duration
	// Raise queues an alert on the telemetry pool and says whether the queue took it; failed is called once, from the alert writer,
	// when the insert then failed. Resolve queues the end of one. Either may be nil, and then nothing is raised or ended.
	Raise   func(severity string, kind store.HubAlertKind, params map[string]string, failed func()) bool
	Resolve hubalert.Resolve
}

// Monitor holds the hub's proxy state of every node. Build it with New.
type Monitor struct {
	cfg  Config
	open *hubalert.Open

	// decide serializes a judgement with the sweeps. judge marks an alert open (Raising) and only then queues the raise, so a sweep that
	// ran in that gap would end an alert whose raise is still to come: the end finds no row, the raise then opens one, and with the node
	// gone from the membership nothing ever ends it (GTP-r1-5). It is held from the live list of Report through the raise, and by the
	// timed sweep; it is not mu, which judge must not hold while it calls out.
	decide sync.Mutex

	mu    sync.Mutex
	state map[uuid.UUID]*zone.Probe // the hub's own 3-round state of each node's PROXY_IP (SC 8a.4)
}

// New makes a Monitor.
func New(cfg Config) *Monitor {
	return &Monitor{cfg: cfg, open: hubalert.NewOpen(store.HubAlertProxyUnreachable, cfg.Resolve, cfg.Now), state: map[uuid.UUID]*zone.Probe{}}
}

// Report is the prober's callback for one completed connect. It records the round in the node's 3-round state and judges the node.
// A state that is still unknown, because fewer than three rounds have come, neither raises nor ends anything: the first round the
// hub can judge after its start is the first that ends an alert an earlier run left open (p4b-proxy 11).
func (m *Monitor) Report(r hubprobe.ProxyResult) {
	m.decide.Lock()
	defer m.decide.Unlock()
	live := m.sweep()
	m.mu.Lock()
	if !live[r.Node] {
		m.mu.Unlock()
		return
	}
	p := m.state[r.Node]
	if p == nil {
		p = &zone.Probe{}
		m.state[r.Node] = p
	}
	p.Round(r.At, r.OK)
	st := p.State(r.At)
	m.mu.Unlock()
	m.judge(r.Node, st, r.At)
}

// sweep ends the alert (the caller holds decide) of every node that left the membership and forgets its state, and returns the nodes that are in it. The revoke
// route closes the rows that exist when it runs, but a round judged after that, or a node that was powered off before the membership
// dropped it, may have raised one since (G-PG1-24). A round only comes for a node that is still in the membership, so when the last
// node leaves no round ever calls this again: Run does, from a timer.
func (m *Monitor) sweep() map[uuid.UUID]bool {
	live := map[uuid.UUID]bool{}
	for _, n := range m.cfg.Nodes() {
		live[n] = true
	}
	for _, key := range m.open.Keys() {
		if id, err := uuid.Parse(key); err != nil || !live[id] {
			m.open.Good(key)
		}
	}
	m.mu.Lock()
	for id := range m.state {
		if !live[id] {
			delete(m.state, id) // a node that left the membership is not kept
		}
	}
	m.mu.Unlock()
	return live
}

// Sweep is the timed form of the clean-up Report does with each round. It does nothing while no membership is loaded.
func (m *Monitor) Sweep() {
	if m.cfg.Known != nil && !m.cfg.Known() {
		return
	}
	m.decide.Lock()
	defer m.decide.Unlock()
	m.sweep()
}

// Run sweeps every Config.SweepEvery (SweepEvery by default) until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	every := m.cfg.SweepEvery
	if every <= 0 {
		every = SweepEvery
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Sweep()
		}
	}
}

// judge applies 9.2 to one node.
func (m *Monitor) judge(node uuid.UUID, hub zone.ProbeState, now time.Time) {
	key := node.String()
	switch hub {
	case zone.ProbeUnknown:
		return
	case zone.ProbeUp:
		m.open.Good(key)
		return
	}
	// The hub says down. Every node with a known view must say so too; one that sees it up ends the alert, and a node with no view
	// (it does not probe X, has no round yet, or has been quiet) counts for nothing either way.
	for _, n := range m.cfg.Nodes() {
		if n == node {
			continue
		}
		if known, down := m.viewOf(n, node, now); known && !down {
			m.open.Good(key)
			return
		}
	}
	if m.open.Raised(key) || m.cfg.Raise == nil {
		return
	}
	notRaised := m.open.Raising(key)
	if !m.cfg.Raise("warning", store.HubAlertProxyUnreachable, map[string]string{"key": key, "node_id": key}, notRaised) {
		notRaised()
	}
}

// viewOf is what node `from` last said of the PROXY_IP of `of`: whether it has a view and, if so, whether it is down.
func (m *Monitor) viewOf(from, of uuid.UUID, now time.Time) (known, down bool) {
	hb, at, ok := m.cfg.Beats.Latest(from)
	if !ok || hb == nil || now.Sub(at) > BeatFresh {
		return false, false
	}
	pv, err := wire.ValidatePeerView(hb.PeerView)
	if err != nil {
		return false, false
	}
	for _, p := range pv.Peers {
		if id, err := uuid.FromBytes(p.NodeId); err == nil && id == of && p.ProxyKnown {
			return true, p.ProxyDown
		}
	}
	return false, false
}
