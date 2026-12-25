package hub

import (
	"context"
	"crypto/x509"
	"errors"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubalert"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubfail"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubprobe"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubproxy"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubrev"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubrole"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubsign"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtel"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtrust"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubview"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubwatch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The wiring of 5.5 and 5.6: the log view, the revocations, the prober and the failover loop. They exist together or not at all
// (Stores.View and Stores.Eval both given), because each needs the others: the loop reads the view's membership, the release point
// reads the loop's last_table, and the revocations are derived from the entries the view reads.

// logView builds the view and the loop and returns what the NodeHub server takes from them: the Directory of 5.4 and the
// evaluator of 5.6. A Directory or Evaluator the caller gave in Deps wins (tests).
func (h *Hub) logView(d Deps, signer *hubsign.Signer) (hubtel.Directory, hubctl.Evaluator) {
	dir, eval := d.Directory, d.Evaluator
	if d.Stores.View == nil || d.Stores.Eval == nil {
		return dir, eval
	}
	h.view = hubview.New()
	h.fail = hubfail.New(hubfail.Config{
		Store: d.Stores.Eval, View: h.view, Beats: h.trackers, Lease: h.lease, Signer: signer,
		Alert: h.raise, Resolve: h.resolve,
		// An unknown zone counts as probing: the prober has nothing to probe through, so no round completes and Ready is false.
		Probing: h.probing(d),
		// The feed is built after the loop and is in place before either runs.
		Begun: func() bool { return h.feed == nil || h.feed.Begun() },
		Now:   d.Now, Log: d.Log,
	})
	if dir == nil {
		dir = h.view
	}
	if eval == nil {
		eval = h.fail
	}
	return dir, eval
}

// raise sends an alert through the telemetry pool's writer, or drops it where there is none. It says whether the alert was taken:
// with no telemetry there is nothing to raise, so it says yes and the caller keeps no retry for it. A caller whose alert was refused
// (a full queue) leaves its state unset and asks again at its next look.
func (h *Hub) raise(sev string, kind store.HubAlertKind, params map[string]string) bool {
	if h.tel == nil {
		return true
	}
	return h.tel.Raise(sev, kind, params)
}

// raiseNoted is raise for a caller that keeps state for a raise the queue took: failed tells it when the writer's insert then failed.
func (h *Hub) raiseNoted(sev string, kind store.HubAlertKind, params map[string]string, failed func()) bool {
	if h.tel == nil {
		return true
	}
	return h.tel.RaiseNoted(sev, kind, params, failed)
}

// resolve ends the open alert of a kind and a key through the telemetry pool's writer, in order after the raise that opened it. It says
// whether the request was taken: with no telemetry there is no alert to end, so it says yes and the caller keeps no state for it.
func (h *Hub) resolve(kind store.HubAlertKind, key string, failed func()) bool {
	if h.tel == nil {
		return true
	}
	return h.tel.Resolve(kind, key, failed)
}

// wireFailover connects the pieces that need the Control server, which is built after them.
func (h *Hub) wireFailover(d Deps) {
	if h.fail == nil {
		return
	}
	h.fail.SetSender(h.ctl)
	h.keeper = hubrev.New(h.ctl, keeperNodes{h}, d.Now, h.raise, d.Log)
	h.keeper.SetResolve(h.resolve)
	h.keeper.SetHead(h.view.Seq)
	h.watch = hubwatch.New(hubwatch.Config{Nodes: keeperNodes{h}.Pending, Beats: h.trackers, Now: d.Now, Raise: h.raiseNoted, Resolve: h.resolve, Accepting: h.accepting})
	h.prober = hubprobe.New(h.proberConfig(d, h.raiseNoted, h.resolve))
	if d.Release == nil {
		h.Roll.SetRelease(h.fail)
	}
	h.feed.Before = h.catch
	h.feed.Reload = func(ctx context.Context) error { return h.view.Load(ctx, d.Stores.View, h.arts) }
	// An admin ends the alert: ctrlz_fn.hub_alert_close does not know the kind (p4-nodes 5.5 item 8).
	h.feed.Stuck = func() bool {
		return h.raise("critical", store.HubAlertLogViewStuck, map[string]string{"key": notViewedKey})
	}
}

// notViewedKey is the key of the one alert about the hub's own log view: no node is its subject.
const notViewedKey = "hub"

// LogState is what the log feed says of the log, "" while it follows it: GET /healthz of the hub answers 503 with it (p4-nodes
// 5.5 item 7). A hub with no feed (a test that replaces the NodeHub server) has no log to follow.
func (h *Hub) LogState() string {
	if h.feed == nil {
		return ""
	}
	if s := h.feed.State(); s != hubctl.LogFollowing {
		return s.String()
	}
	return ""
}

// probing is the failover loop's Probing hook: an unknown zone counts as probing. A method of its own so that a test reads the closure
// the loop gets.
func (h *Hub) probing(d Deps) func() bool {
	return func() bool { zone, known := h.zones.get(d); return !known || zone != "" }
}

// proberConfig is the prober's wiring, with the alert sinks as parameters so that a test sees what the proxy part of a round raises.
// The proxy part (p4b-proxy 9.2) reports to its own monitor and never to the failover loop: a filtered PROXY_IP moves no DNS answer,
// so it must not reach F1 to F5.
func (h *Hub) proberConfig(d Deps, raise func(string, store.HubAlertKind, map[string]string, func()) bool, resolve hubalert.Resolve) hubprobe.Config {
	known := func() bool { _, ok := keeperNodes{h}.Members(); return ok }
	proxies := hubproxy.New(hubproxy.Config{Nodes: keeperNodes{h}.Pending, Known: known, Beats: h.trackers, Now: d.Now, Raise: raise, Resolve: resolve})
	h.proxies = proxies
	return hubprobe.Config{
		Targets:     h.fail.Targets,
		Zone:        func() string { zone, _ := h.zones.get(d); return zone },
		Roots:       h.zoneRoots,
		Report:      h.fail.Report,
		ReportProxy: proxies.Report,
		Dial:        d.ProbeDial,
		Now:         d.Now, Log: d.Log,
	}
}

// accepting, opened and headSent are the hooks the Control server calls; each is a no-op where there is no failover.
func (h *Hub) accepting() bool { return h.fail == nil || h.fail.Started() }

func (h *Hub) opened(node uuid.UUID) {
	if h.keeper != nil {
		h.keeper.Opened(node)
	}
	if h.acme != nil {
		h.acme.Opened(node)
	}
}

// acmeProber is the ACME relay's view of the prober. The relay is part of the Control stream's intake, which exists before the prober does
// (wireFailover builds that after the server), so it asks h.prober at the call and not at the construction.
type acmeProber struct{ h *Hub }

func (p acmeProber) TXT(ctx context.Context, addr netip.Addr, zoneName, name string) ([]string, error) {
	if p.h.prober == nil {
		return nil, errors.New("hub: no prober")
	}
	return p.h.prober.TXT(ctx, addr, zoneName, name)
}

func (h *Hub) headSent(node uuid.UUID, seq uint64, at time.Time) {
	if h.fail != nil {
		h.fail.NoteHead(node, seq, at)
	}
}

// catch is the feed's Before hook: it brings the view up to the entry, queues the entry's Revocations ahead of the roll, and ends
// the streams of a node the entry's table empties the SPKI of (G2 of 8a.9). The entries are applied in order, so a failure part
// way still announces what was applied.
func (h *Hub) catch(ctx context.Context, head store.HubLogHead, live bool) error {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	applied, err := h.view.Catch(cctx, h.deps.Stores.View, head.Seq)
	if !live {
		return err
	}
	for _, a := range applied {
		// Before the feed tells the roll that the entry was written, so the canary of a catalog entry knows which version to wait for.
		h.Roll.CatalogVersion(a.Seq, a.Catalog)
		if len(a.Revs) > 0 {
			h.keeper.Add(a)
		}
		for _, n := range a.Emptied {
			h.Streams.Kill(n)
		}
	}
	return err
}

// keeperNodes tells the revocation keeper which nodes have to catch up and how far each has.
type keeperNodes struct{ h *Hub }

// Pending is the non-revoked nodes of the hub's latest membership.
func (k keeperNodes) Pending() []uuid.UUID {
	out, _ := k.Members()
	return out
}

// Members is Pending with a flag that says whether any membership is loaded: a hub that has none yet knows nothing of who is
// revoked, which is not the same as every node being revoked.
func (k keeperNodes) Members() ([]uuid.UUID, bool) {
	if k.h.view == nil {
		return nil, false
	}
	t, _, ok := k.h.view.Membership()
	if !ok {
		return nil, false
	}
	var out []uuid.UUID
	for _, n := range t.Nodes {
		if len(n.SpkiSha256) == 0 {
			continue
		}
		if id, err := uuid.FromBytes(n.NodeId); err == nil {
			out = append(out, id)
		}
	}
	return out, true
}

func (k keeperNodes) Applied(node uuid.UUID) (uint64, bool) {
	hb, _, ok := k.h.trackers.Latest(node)
	if !ok || hb == nil {
		return 0, false
	}
	return hb.AppliedSeq, true
}

// zoneRoots is the pool the probes verify the zone certificate against: the zone CA, and the public roots too whenever the hub is
// set up to serve uploaded wildcards (hubctl.Wildcards), since a zone that an upload covers is served with a public chain and the
// rest with the zone CA's. The roots are added whether or not a row is active now, on purpose: an upload reaches a node within
// seconds, and a probe in that gap must not read a public chain as a failure and move the node. The cost is that a probe of a
// private-CA zone also accepts a public chain for the zone name, which only a holder of such a certificate can present. A hub with no zone CA yet gets an empty pool of its own, which no certificate chains to: a probe fails closed, and
// a nil pool would have meant the system's roots.
func (h *Hub) zoneRoots() *x509.CertPool {
	pool := x509.NewCertPool()
	if h.publicRoots != nil {
		pool = h.publicRoots.Clone()
	}
	if z := h.CAs.Zone(); z != nil {
		pool.AddCert(z.Cert())
	}
	return pool
}

// zoneCache is the zone the prober probes through and the live zones the ACME relay follows, from domain_settings read at most every 30 s.
//
// Three answers are told apart (H-r1-5, H-r1-10). A zone is live. No zone is live, which is a fact about the settings and lets
// the hub decide with no probe round (SC 8a.11 L4). Nothing is known yet, because no read has succeeded: that is not "no zone",
// so the hub is not ready on the strength of it. Every attempt, a failed one or an empty answer too, sets the deadline of the next
// read, so a database that is slow or down costs one read of 2 s per window and not one per call.
//
// What is kept is the settings row, not the answers computed from it (T345F-SEC-r2-1). The probe zone and the live list move with the clock
// (transition_until minus ProbeLead, and transition_until), and EnsureZone and the config pass move with the same clock whether or not this
// cache could read. Answers stored at read time would stay on the old zone after those instants while a read keeps failing: the zone CA
// is reissued without the old zone and the nodes drop it, and every probe of every node would still ask for it. Computing from the row on
// each call makes the two switches happen on time with the database down; a read is only needed to see the settings change.
//
// The probe zone is hubtrust.ProbeZone (T-345): it is not the first of the sorted live zones, which depends on how two zone names
// compare and not on which one the nodes hold a leaf for. The cache still reads again at the two instants where that answer or the live
// list changes by itself, so the row it holds is fresh when they pass.
type zoneCache struct {
	row  atomic.Pointer[store.HubZones] // the last successful read; nil until one has succeeded
	next atomic.Int64                   // unix nanos before which no read is made, 0 for none
	last atomic.Int64                   // unix nanos of the highest clock any call has seen since the last read attempt, 0 for none
}

const (
	zoneEvery = 30 * time.Second
	zoneRetry = 5 * time.Second // the window after a failed read
	// zoneSlack is how far behind the highest clock seen a call may be before it counts as a clock step back. The prober, the role check
	// and live() call get at the same time: one that read the clock just before another stored a later value is reordering, not a step,
	// and must not cost a second read of 2 s.
	zoneSlack = time.Second
)

// seen raises last to now, never lowers it: a call that notices a step back must not hide the step from the next one (T345F-SEC-R5-2).
func (z *zoneCache) seen(now time.Time) {
	n := now.UnixNano()
	for {
		l := z.last.Load()
		if n <= l || z.last.CompareAndSwap(l, n) {
			return
		}
	}
}

// answer computes the probe zone and the live zones from the last row at now. known is false until a read has succeeded.
func (z *zoneCache) answer(now time.Time) (zone string, live []string, known bool) {
	row := z.row.Load()
	if row == nil {
		return "", nil, false
	}
	return hubtrust.ProbeZone(*row, now), hubtrust.LiveZones(*row, now), true
}

// live returns every live zone at the clock's now, from the row get keeps current (read again at most as often as get reads, so a
// caller that asks every second does not make the hub read every second).
func (z *zoneCache) live(d Deps) []string {
	z.get(d)
	_, live, _ := z.answer(d.Now())
	return live
}

// get returns the zone to probe through and whether the answer is known.
func (z *zoneCache) get(d Deps) (zone string, known bool) {
	now := d.Now()
	// A clock that stepped back (now is more than zoneSlack before the highest clock any call has seen) is not waited out: next is an
	// absolute instant, so after a step of D it would hide a settings change for up to D + 30 s. Every call raises the mark, not only a
	// read, so a step that does not reach the last read but does reach a later cached call is still seen (T345F-SEC-R5-2). One read at
	// the stepped-back clock sets both marks again (T345F-SEC-r3-1). The probe zone itself still follows the clock, as ProbeZone is a
	// function of the row and the time.
	if next, last := z.next.Load(), z.last.Load(); next != 0 && !now.Before(time.Unix(0, last).Add(-zoneSlack)) && now.Before(time.Unix(0, next)) {
		z.seen(now)
		zone, _, known = z.answer(now)
		return zone, known
	}
	z.last.Store(now.UnixNano()) // a read resets the mark to this clock, so a step back is read once and not at every call
	// No lock is held across the read: two callers that read at once both store the same row.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	zs, err := d.Stores.Control.HubLiveZones(ctx)
	if err != nil {
		z.next.Store(now.Add(zoneRetry).UnixNano())
		zone, _, known = z.answer(now) // the last row stands, moved to now; unknown until the first read succeeds
		return zone, known
	}
	deadline := now.Add(zoneEvery)
	if at := hubtrust.NextZoneChange(zs, now); !at.IsZero() && at.Before(deadline) {
		deadline = at
	}
	z.row.Store(&zs)
	z.next.Store(deadline.UnixNano())
	zone, _, known = z.answer(now)
	return zone, known
}

// keepRevocations ticks the revocation keeper once a second: it drops what every node has applied, sends again to the nodes that lag
// and alerts for the ones 60 s behind.
func (h *Hub) keepRevocations(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			func() {
				defer safego.Keep(h.deps.Log, unitCtl)
				h.keeper.Tick()
			}()
		}
	}
}

// wireRole builds the role check of SC 5.2b (D82). It needs the zone and the control pool and nothing of the failover loop. Its alerts go
// through the telemetry pool's writer like every other, and a change of the hold reaches the node's streams through the Control server,
// which is built after it (the closure is called only once the hub runs).
func (h *Hub) wireRole(d Deps) { h.role = hubrole.New(h.roleConfig(d)) }

// roleConfig is the role check's wiring, apart from its construction so that a test sees which zone the check asks about.
func (h *Hub) roleConfig(d Deps) hubrole.Config {
	return hubrole.Config{
		Store: d.Stores.Control,
		Probe: hubprobe.New(hubprobe.Config{Dial: d.ProbeDial, Now: d.Now, Log: d.Log}),
		Zone:  func() string { zone, _ := h.zones.get(d); return zone },
		Notify: func(node uuid.UUID, held bool, digest []byte) {
			if h.ctl != nil {
				h.ctl.RoleHold(node, held, digest)
			}
		},
		// FreeBindFailed (D83 choice 2, SC 5.2b): the node's open stream reports NODE_FAULT_FREE_BIND_FAILED in its latest Heartbeat. With no
		// stream, no Heartbeat yet, or the hub not yet built (h.ctl nil), the answer is false and a silent FREE_IP keeps the node held.
		FreeBindFailed: func(node uuid.UUID) bool {
			if h.ctl == nil {
				return false
			}
			return freeBindFault(h.ctl.HasFault)(node)
		},
		Raise: h.raiseNoted, Resolve: h.resolve, Now: d.Now, Log: d.Log,
	}
}

// freeBindFault is the question the role check asks of the Control server: does this node's stream report FREE_BIND_FAILED. It is a
// function of the server's HasFault so that a test can pin the node and the fault it passes without opening a stream.
func freeBindFault(has func(uuid.UUID, hubv1.NodeFault) bool) func(uuid.UUID) bool {
	return func(node uuid.UUID) bool {
		return has(node, hubv1.NodeFault_NODE_FAULT_FREE_BIND_FAILED)
	}
}
