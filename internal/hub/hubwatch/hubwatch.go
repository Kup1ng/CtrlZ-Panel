// Package hubwatch raises the alert for an active node that has gone silent (p4-nodes 7.3).
//
// The proto has no alert message, so a node that has lost its Control stream cannot say so: the hub learns of it only from the
// Heartbeats that stop coming. The failover loop already acts on that (a dead node is withdrawn by F1), but it raises nothing about
// the node being gone, and an operator who looks at the alert list would not know. This does.
//
// The alert is keyed by the node (params.key), so it is one row while it is open, and it is resolved when a Heartbeat comes again.
// The subject is the node's id only: no address, no tenant, no secret.
package hubwatch

import (
	"context"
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
	// Raise queues an alert on the telemetry pool; Resolve queues the end of one. Either may be nil.
	Raise   func(severity string, kind store.HubAlertKind, params map[string]string)
	Resolve hubalert.Resolve
}

// Watch holds the passes. Build it with New.
type Watch struct {
	cfg  Config
	open *hubalert.Open

	// Only Pass touches these, and one goroutine runs it.
	since  map[uuid.UUID]time.Time // when the watch first saw the node as active: a node never heard from is judged from here
	silent map[uuid.UUID]bool      // nodes the alert was raised for and that have not been heard since
}

// New makes a Watch.
func New(cfg Config) *Watch {
	return &Watch{cfg: cfg, open: hubalert.NewOpen(store.HubAlertNodeStreamLost, cfg.Resolve), since: make(map[uuid.UUID]time.Time), silent: make(map[uuid.UUID]bool)}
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
// as active if that is later, is more than LostAfter ago: a hub that has just started, or a node just approved, gets the same grace
// as a node whose stream just dropped. A node that is no longer active has its open alert ended, so one that was revoked while
// silent does not stay on the list.
func (w *Watch) Pass() {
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
		if _, at, found := w.cfg.Beats.Latest(n); found && at.After(ref) {
			ref = at
		}
		id := n.String()
		if now.Sub(ref) > LostAfter {
			// Raised once, when the node is first found silent; the alert is one row while it is open (its key). A raise a full queue
			// dropped is not asked again: the next silence raises it.
			if !w.silent[n] {
				w.silent[n] = true
				if w.cfg.Raise != nil {
					w.cfg.Raise("critical", store.HubAlertNodeStreamLost, map[string]string{"key": id, "node": id})
				}
			}
			w.open.Bad(id)
			continue
		}
		delete(w.silent, n)
		w.open.Good(id)
	}
	for n := range w.since {
		if !active[n] {
			delete(w.since, n)
			delete(w.silent, n)
		}
	}
	for _, key := range w.open.Keys() {
		if id, err := uuid.Parse(key); err != nil || !active[id] {
			w.open.Good(key)
		}
	}
}
