// Package hubwatch raises the alert for an active node that has gone silent (p4-nodes 7.3).
//
// The proto has no alert message, so a node that has lost its Control stream cannot say so: the hub learns of it only from the
// Heartbeats that stop coming. The failover loop already acts on that (a dead node is withdrawn by F1), but it raises nothing about
// the node being gone, and an operator who looks at the alert list would not know. This does.
//
// The alert is keyed by the node (params.key), so it is one row while it is open. It is resolved when Heartbeats have come again for
// ClearAfter, not at the first one: a link that drops and returns in turn is one alert, not a row for each cycle. A hub that is not
// accepting streams (it does not hold the lease yet, or is a standby) judges nothing, because no node can reach it, and the grace of
// each node counts from the moment the hub began to accept. A key never heard from in this process is left as it is: an alert an
// earlier hub left open for a node that is still silent stays one row, and a hub that restarts often does not hide a dead node.
// The subject is the node's id only: no address, no tenant, no secret.
package hubwatch

import (
	"context"
	"sync"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubalert"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

const (
	// LostAfter is how long an active node may be silent before the alert: more than the 60 s after which the hub ends a stream that
	// sends no Heartbeat (5.8), so a stream that was ended and is opened again at once does not raise it.
	LostAfter = 90 * time.Second
	// ClearAfter is how long a node must have been heard, with no gap of more than BeatGap between Heartbeats (a node sends one every
	// 5 s), before its alert ends; Reraise is the least time between two raises for one node.
	ClearAfter = time.Minute
	BeatGap    = 15 * time.Second
	Reraise    = 5 * time.Minute
	// Every is the time between two passes.
	Every = 5 * time.Second
)

// Beats is the hub's latest Heartbeat of each node (hubctl.Trackers).
type Beats interface {
	Latest(node uuid.UUID) (hb *hubv1.Heartbeat, at time.Time, found bool)
}

// Config is what a Watch is built from.
type Config struct {
	// Nodes lists the active nodes: the non-revoked nodes of the latest membership.
	Nodes func() []uuid.UUID
	Beats Beats
	Now   func() time.Time
	// Accepting says whether the hub takes Control streams now; nil means it always does. While it does not, Pass does nothing.
	Accepting func() bool
	// Raise queues an alert on the telemetry pool and says whether the queue took it; failed is called once, from the alert writer, when
	// the insert then failed. Resolve queues the end of one. Either may be nil.
	Raise   func(severity string, kind store.HubAlertKind, params map[string]string, failed func()) bool
	Resolve hubalert.Resolve
}

// Watch holds the passes. Build it with New.
type Watch struct {
	cfg  Config
	open *hubalert.Open

	// Only Pass touches these, and one goroutine runs it.
	since  map[uuid.UUID]time.Time // when the watch first saw the node as active while accepting: a node never heard from is judged from here
	silent map[uuid.UUID]bool      // nodes the alert was raised for and that have not been cleared since
	good   map[uuid.UUID]time.Time // since when the node has been heard without a gap, for the nodes with an alert to end
	raised map[uuid.UUID]time.Time // when the alert of the node was last queued

	// lostMu guards lost: nodes whose queued raise the writer then failed to insert. The writer goroutine adds, Pass drains.
	lostMu sync.Mutex
	lost   map[uuid.UUID]bool
}

// New makes a Watch.
func New(cfg Config) *Watch {
	return &Watch{cfg: cfg, open: hubalert.NewOpen(store.HubAlertNodeStreamLost, cfg.Resolve, cfg.Now), since: make(map[uuid.UUID]time.Time), silent: make(map[uuid.UUID]bool),
		good: make(map[uuid.UUID]time.Time), raised: make(map[uuid.UUID]time.Time), lost: make(map[uuid.UUID]bool)}
}

// Run passes every Every until ctx ends.
func (w *Watch) Run(ctx context.Context) {
	t := time.NewTicker(Every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.Pass()
		}
	}
}

// Pass looks at every active node once. A node is silent when its latest Heartbeat, or the moment this process first saw the node
// as active while the hub accepted streams if that is later, is more than LostAfter ago: a hub that has just started, or a node just
// approved, gets the same grace as a node whose stream just dropped. A node that is no longer active has its open alert ended, so one
// that was revoked while silent does not stay on the list.
func (w *Watch) Pass() {
	// A raise the queue took and the writer then failed to insert is forgotten here, so the node is raised again (HA-r1-2). It is
	// done first and whatever the hub is doing, and in Pass because only Pass touches silent. The wait before the new raise is still
	// Reraise, counted from the failed one, so a database that stays down is asked once in five minutes for each node.
	w.lostMu.Lock()
	for n := range w.lost {
		delete(w.silent, n)
	}
	clear(w.lost)
	w.lostMu.Unlock()
	if a := w.cfg.Accepting; a != nil && !a() {
		// Nothing can have been heard, so nothing is judged; the grace starts again when the hub does accept.
		clear(w.since)
		clear(w.good)
		return
	}
	now := w.cfg.Now()
	nodes := w.cfg.Nodes()
	active := make(map[uuid.UUID]bool, len(nodes))
	for _, n := range nodes {
		active[n] = true
		first, ok := w.since[n]
		if !ok {
			first = now
			w.since[n] = now
		}
		ref := first
		_, at, found := w.cfg.Beats.Latest(n)
		// heard: a Heartbeat that came while this process was watching the node. One older than that may be from before the hub
		// started, and says nothing about whether the node is there now.
		heard := found && at.After(first)
		if heard {
			ref = at
		}
		id := n.String()
		switch {
		case now.Sub(ref) > LostAfter:
			delete(w.good, n)
			// Raised once, when the node is first found silent; the alert is one row while it is open (its key). A raise the queue
			// refused is asked again at the next pass, and one more often than every Reraise is held back.
			if !w.silent[n] && (w.raised[n].IsZero() || now.Sub(w.raised[n]) >= Reraise) {
				if w.cfg.Raise == nil || w.cfg.Raise("critical", store.HubAlertNodeStreamLost, map[string]string{"key": id, "node": id}, func() { w.insertFailed(n) }) {
					w.silent[n] = true
					w.raised[n] = now
				}
			}
			if w.silent[n] {
				w.open.Bad(id)
			}
		case heard && now.Sub(at) > BeatGap:
			// Heard since the start but not just now: the run of Heartbeats is broken, and counts again from the next one.
			delete(w.good, n)
		case heard:
			g, ok := w.good[n]
			if !ok {
				g = now
				w.good[n] = g
			}
			if now.Sub(g) >= ClearAfter {
				delete(w.silent, n)
				w.open.Good(id)
			}
		}
	}
	for n := range w.since {
		if !active[n] {
			delete(w.since, n)
			delete(w.silent, n)
			delete(w.good, n)
			delete(w.raised, n)
		}
	}
	for _, key := range w.open.Keys() {
		if id, err := uuid.Parse(key); err != nil || !active[id] {
			w.open.Good(key)
		}
	}
}

// insertFailed is the writer's note that the alert of n did not reach the database. It runs on the writer's goroutine, so it only
// records the node; the next Pass acts on it.
func (w *Watch) insertFailed(n uuid.UUID) {
	w.lostMu.Lock()
	w.lost[n] = true
	w.lostMu.Unlock()
}
