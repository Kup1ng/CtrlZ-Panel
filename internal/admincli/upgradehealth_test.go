package admincli_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admincli"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtel"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Container test: it runs on GitHub (D69). T-354 against the parts that decide it for real: the hub's writer of a node's row (hubtel.BeatPass
// over the hub's pool, at its real pace), `ctrlz-admin nodes` and `node-target` over Postgres, and the host tool's own judgement over them, on
// a config log that keeps changing. The unit tests of internal/hostops model that pace; only this shows the model is what the panel does.
// The clock is the test's and a wait moves the world, so the 75 s of lag and the 120 s window are the real numbers.

// liveWorld is one node on a panel whose tenants keep changing things: an entry every 3 s, a Heartbeat every 5 s that names what the node
// had applied 8 s before, and the hub's pass every 5 s. A raised node restarts on the new bundle 30 s later.
type liveWorld struct {
	t        *testing.T
	r        *rig
	trackers *hubctl.Trackers
	hub      *hubtel.Telemetry
	node     uuid.UUID

	now     time.Time
	ticks   int
	written []time.Time // written[i] is when entry i+1 was written
	raised  time.Time   // when the host tool raised the target, zero before
	// stuck makes the new build apply nothing: the node keeps what it had applied when it restarted.
	stuck  bool
	frozen int

	// peer is a second node that runs the new bundle already, so it is never raised (the database paces raises by its own clock, which this
	// world does not move); uuid.Nil for none. cut and peerCut say what each node's Heartbeat reports of itself. peerSilent is the peer
	// whose dns says nothing to its agent: its Heartbeat is fresh, does not call the node isolated and lists no resolve path.
	peer         uuid.UUID
	cut, peerCut bool
	peerSilent   bool
	// muteOnNew is the node whose new bundle's dns says nothing to its agent, so its Heartbeats after the restart list no path.
	muteOnNew bool
	// holdAtRaise makes the admin's hold fall on the node as it is raised.
	holdAtRaise bool
}

func newLiveWorld(t *testing.T, stuck bool) *liveWorld {
	t.Helper()
	r := newRig(t)
	r.env.Exec(t, `TRUNCATE ctrlz.nodes CASCADE`)
	w := &liveWorld{t: t, r: r, stuck: stuck, now: time.Now().UTC().Truncate(time.Second)}
	w.node = r.addNode(1, "active", installed(7))
	clock := func() time.Time { return w.now }
	w.trackers = hubctl.NewTrackers(clock)
	w.hub = hubtel.New(hubtel.Config{Trackers: w.trackers, Store: r.env.DB.Store(r.env.Ctx, t, store.RoleHub), Now: clock})
	return w
}

// restarted says the node runs the new bundle.
func (w *liveWorld) restarted() bool {
	return !w.raised.IsZero() && !w.now.Before(w.raised.Add(30*time.Second))
}

// applied is the newest entry written at least 8 s ago.
func (w *liveWorld) applied() int {
	n := len(w.written)
	for n > 0 && w.written[n-1].After(w.now.Add(-8*time.Second)) {
		n--
	}
	return n
}

func (w *liveWorld) heartbeat() *hubv1.Heartbeat {
	version, applied := uint64(7), w.applied()
	if w.restarted() {
		version = 8
		if w.stuck {
			if w.frozen == 0 {
				w.frozen = applied
			}
			applied = w.frozen
		}
	}
	return &hubv1.Heartbeat{
		NodeTime: w.now.Unix(), NodeVersion: fmt.Sprintf("v%d", version), AppliedSeq: uint64(applied),
		Bundles: []*hubv1.BundleReport{{
			Kind: signv1.Kind_KIND_NODE, Version: version, InstalledVersion: version,
			State: hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY,
		}},
	}
}

// report sets what a Heartbeat says of resolving, as a node in recursive mode says it: one path, the local Unbound, and `isolated`
// when that one is down.
func report(hb *hubv1.Heartbeat, cut bool) *hubv1.Heartbeat {
	local := wire.LocalUnboundID()
	hb.Isolated = cut
	hb.Upstreams = []*hubv1.UpstreamHealth{{Id: local[:], Healthy: !cut}}
	return hb
}

// sleep is the host tool's wait: the world goes on meanwhile.
func (w *liveWorld) sleep(d time.Duration) {
	w.t.Helper()
	for range int(d / time.Second) {
		w.now = w.now.Add(time.Second)
		w.ticks++
		if w.ticks%3 == 0 {
			seq := len(w.written) + 1
			w.r.env.Exec(w.t, `INSERT INTO ctrlz.config_log (seq, class, entry_hash, payload)
			  VALUES ($1::bigint, 'policy', sha256(convert_to($1::bigint::text, 'UTF8')), '\x00')`, seq)
			w.written = append(w.written, w.now)
		}
		if w.ticks%5 == 0 {
			own := w.heartbeat()
			if !w.muteOnNew || !w.restarted() {
				report(own, w.cut)
			}
			w.trackers.Take(w.node, own)
			if w.peer != uuid.Nil {
				hb := &hubv1.Heartbeat{
					NodeTime: w.now.Unix(), NodeVersion: "v8", AppliedSeq: uint64(w.applied()),
					Bundles: []*hubv1.BundleReport{{
						Kind: signv1.Kind_KIND_NODE, Version: 8, InstalledVersion: 8, State: hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY,
					}},
				}
				if !w.peerSilent {
					report(hb, w.peerCut)
				}
				w.trackers.Take(w.peer, hb)
			}
			w.hub.BeatPass(w.r.env.Ctx)
		}
	}
}

// Do is the host tool's `admin` verb: the real command, with the world's clock.
func (w *liveWorld) Do(ctx context.Context, verb string, args ...string) ([]byte, error) {
	if verb != "admin" {
		return nil, errors.New("only the admin verb is here")
	}
	var out, errb bytes.Buffer
	env := w.r.cliEnv(&out, &errb)
	env.Now = func() time.Time { return w.now }
	code := admincli.RunWith(ctx, args, env)
	if code != 0 {
		return out.Bytes(), fmt.Errorf("exit %d: %s", code, errb.String())
	}
	if args[0] == "node-target" && args[len(args)-1] != "--clear" {
		w.raised = w.now
		if w.holdAtRaise {
			w.r.env.Exec(w.t, `UPDATE ctrlz.nodes SET dns_withdrawn = true, dns_hold = true WHERE id = $1`, w.node)
		}
	}
	return out.Bytes(), nil
}

// A healthy node passes the preflight and its step while the log changes every 3 s, and a node whose new build applies nothing does not.
// Mutation: asking applied_seq == head refuses the healthy node in the preflight; judging the step against the head the wait began with
// alone, or not at all, lets the stuck node pass.
func TestUpgradeNodeHealthOverTheRealHubWriterAndListing(t *testing.T) {
	for name, stuck := range map[string]bool{"healthy": false, "stuck on the new build": true} {
		t.Run(name, func(t *testing.T) {
			w := newLiveWorld(t, stuck)
			w.sleep(2 * time.Minute)
			admin := hostops.ComposeNodeAdmin{Compose: w}
			clk := hostops.NodeClock{Now: func() time.Time { return w.now }, Sleep: w.sleep}
			ns, err := admin.Nodes(w.r.env.Ctx)
			if err != nil || len(ns) != 1 {
				t.Fatalf("the listing: %+v, %v", ns, err)
			}
			// Mutation: a listing that does not carry `resolves`, or reads a key the hub does not write.
			if ns[0].Resolves == nil || !*ns[0].Resolves {
				t.Fatalf("the listing does not show the path the node reported: %+v", ns[0])
			}
			if ns[0].AppliedSeq == 0 || ns[0].AppliedSeq >= ns[0].Head {
				t.Fatalf("the stored applied_seq %d does not trail the head %d, so this proves nothing", ns[0].AppliedSeq, ns[0].Head)
			}
			if err := hostops.NodePreflight(w.r.env.Ctx, admin, nil, clk, t.Logf); err != nil {
				t.Fatalf("the preflight refused a node that keeps up: %v", err)
			}
			err = hostops.NodePhase(w.r.env.Ctx, admin, 8, nil, clk, t.Logf)
			if !stuck {
				if err != nil {
					t.Fatalf("a healthy node ended the phase: %v", err)
				}
				return
			}
			var stop *hostops.NodeStop
			if !errors.As(err, &stop) || stop.Word != "node_timeout" || stop.Node != w.node.String() {
				t.Fatalf("got %v, want node_timeout at the stuck node", err)
			}
		})
	}
}

// T-354 while the outside is cut (p7-admin-ops 10.12), over the parts that decide it for real: `isolated` and `resolves` are what the hub
// stored from a Heartbeat and `ctrlz-admin nodes` prints, and `dns_hold` is the row's. With both nodes isolated the preflight passes and
// the step ends, also when the admin's hold falls on the node in its step, and also when the other node's dns says nothing at all; with one
// isolated beside one that resolves, the preflight refuses and says why. A new bundle whose dns says nothing ends the step under a cut too:
// the node was isolated before its raise, and the hub's row of it has to lose the paths it listed then.
// Mutations: excusing a silent dns because the node could not resolve before, or a writer that keeps the paths of the last report, ends
// that step well; a listing that does not carry `isolated` passes the last; one whose `dns_hold` the host tool does not read ends a cut in
// node_timeout; refusing every isolated node refuses a cut; taking a node that lists no path for a witness refuses the silent peer.
func TestUpgradeUnderACutOverTheRealHubWriterAndListing(t *testing.T) {
	for name, c := range map[string]struct{ peerCut, peerSilent, alone, muteOnNew bool }{
		"the outside is cut":                   {peerCut: true},
		"the other node's dns is dead":         {peerSilent: true},
		"one node alone cannot resolve":        {alone: true},
		"cut, and the new dns reports nothing": {peerCut: true, muteOnNew: true},
	} {
		t.Run(name, func(t *testing.T) {
			w := newLiveWorld(t, false)
			w.peer = w.r.addNode(2, "active", installed(8))
			w.cut, w.peerCut, w.peerSilent, w.holdAtRaise, w.muteOnNew = true, c.peerCut, c.peerSilent, true, c.muteOnNew
			w.sleep(2 * time.Minute)
			admin := hostops.ComposeNodeAdmin{Compose: w}
			clk := hostops.NodeClock{Now: func() time.Time { return w.now }, Sleep: w.sleep}
			err := hostops.NodePreflight(w.r.env.Ctx, admin, nil, clk, t.Logf)
			if c.alone {
				var stop *hostops.NodeStop
				if !errors.As(err, &stop) || stop.Word != "node_not_ready" || stop.Node != w.node.String() ||
					len(stop.Why) != 1 || !strings.Contains(stop.Why[0], "isolated while node n2 resolves") {
					t.Fatalf("got %v %+v, want node_not_ready at the node that alone cannot resolve", err, stop)
				}
				return
			}
			if err != nil {
				t.Fatalf("the preflight refused a fleet that is cut off as a whole: %v", err)
			}
			err = hostops.NodePhase(w.r.env.Ctx, admin, 8, nil, clk, t.Logf)
			if c.muteOnNew {
				var stop *hostops.NodeStop
				if !errors.As(err, &stop) || stop.Word != "node_timeout" || stop.Node != w.node.String() ||
					len(stop.Why) != 1 || !strings.Contains(stop.Why[0], "its dns reports nothing") {
					t.Fatalf("got %v %+v, want node_timeout at the node whose new dns says nothing", err, stop)
				}
				return
			}
			if err != nil {
				t.Fatalf("the phase under a cut: %v", err)
			}
			if w.raised.IsZero() {
				t.Fatal("no node was raised, so the step proves nothing")
			}
		})
	}
}
