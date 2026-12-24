package admincli_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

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
			w.trackers.Take(w.node, w.heartbeat())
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
			if ns[0].AppliedSeq == 0 || ns[0].AppliedSeq >= ns[0].Head {
				t.Fatalf("the stored applied_seq %d does not trail the head %d, so this proves nothing", ns[0].AppliedSeq, ns[0].Head)
			}
			if err := hostops.NodePreflight(w.r.env.Ctx, admin, nil, clk); err != nil {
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
