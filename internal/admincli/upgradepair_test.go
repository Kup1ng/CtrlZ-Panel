package admincli_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admincli"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// Container test: it runs on GitHub (D69). What the host tool reads of the global pair before a raise, and which word a raise is refused
// with, are decided by `ctrlz-admin nodes`, `node-target` and ctrlz_fn.admin_set_node_target over Postgres. The unit tests of
// internal/hostops model both; this holds the model to them (p7-admin-ops 10.12.9).

// pairWorld is the global pair on a panel: the primary below the version and the fallback at it, so the next raise is the primary's.
type pairWorld struct {
	r            *rig
	primary      uuid.UUID
	fallback     uuid.UUID
	now          time.Time
	fallbackDead bool // the fallback's heartbeat is not written any more
}

func healthyAt(v int) string {
	return fmt.Sprintf(`{"node_version":"v%d","upstreams":[{"id":"aa","healthy":true,"latency_ms":3}],`+
		`"bundles":[{"kind":"node","version":%d,"state":"ready","code":"","installed_version":%d}]}`, v, v, v)
}

func newPairWorld(t *testing.T) *pairWorld {
	t.Helper()
	r := newRig(t)
	r.env.Exec(t, `UPDATE ctrlz.public_settings SET global_pair_id = NULL`)
	r.env.Exec(t, `TRUNCATE ctrlz.node_pairs, ctrlz.nodes CASCADE`)
	w := &pairWorld{r: r, now: time.Now().UTC().Truncate(time.Second)}
	w.primary, w.fallback = r.addNode(1, "active", healthyAt(7)), r.addNode(2, "active", healthyAt(8))
	var pair uuid.UUID
	r.env.Scan(t, `INSERT INTO ctrlz.node_pairs (primary_node_id, fallback_node_id) VALUES ($1, $2) RETURNING id`, []any{w.primary, w.fallback}, &pair)
	// The truncate emptied public_settings too, which references node_pairs, so the singleton is written back.
	r.env.Exec(t, `INSERT INTO ctrlz.public_settings (singleton, global_pair_id) VALUES (true, $1)
	  ON CONFLICT (singleton) DO UPDATE SET global_pair_id = EXCLUDED.global_pair_id`, pair)
	w.sleep(0)
	return w
}

// mutePrimary leaves the primary speaking, below the version, with no resolve path: the Heartbeat of a dns that says nothing.
func (w *pairWorld) mutePrimary() {
	w.r.env.Exec(w.r.t, `UPDATE ctrlz.nodes SET version_info = $2::jsonb WHERE id = $1`, w.primary,
		`{"node_version":"v7","upstreams":[],"bundles":[{"kind":"node","version":7,"state":"ready","code":"","installed_version":7}]}`)
}

// sleep is the host tool's wait: the nodes that speak go on speaking.
func (w *pairWorld) sleep(d time.Duration) {
	w.now = w.now.Add(d)
	w.r.env.Exec(w.r.t, `UPDATE ctrlz.nodes SET last_heartbeat_at = $1 WHERE id = $2 OR (id = $3 AND NOT $4)`,
		w.now, w.primary, w.fallback, w.fallbackDead)
}

// Do is the host tool's `admin` verb: the real command, with the world's clock.
func (w *pairWorld) Do(ctx context.Context, verb string, args ...string) ([]byte, error) {
	if verb != "admin" {
		return nil, errors.New("only the admin verb is here")
	}
	var out, errb strings.Builder
	env := w.r.cliEnv(&out, &errb)
	env.Now = func() time.Time { return w.now }
	if code := admincli.RunWith(ctx, args, env); code != 0 {
		return []byte(out.String()), fmt.Errorf("exit %d: %s", code, errb.String())
	}
	return []byte(out.String()), nil
}

func (w *pairWorld) raiseNodes() error {
	clk := hostops.NodeClock{Now: func() time.Time { return w.now }, Sleep: w.sleep}
	return hostops.NodePhase(w.r.env.Ctx, hostops.ComposeNodeAdmin{Compose: w}, 8, nil, clk, w.r.t.Logf)
}

// The primary is not raised while the fallback is silent or withdrawn, as the real listing shows each, also when the primary's own dns
// reports nothing: it stays in DNS.
// Mutations: a listing that does not carry `global_role` or `dns_withdrawn`, or a host tool that reads another key, raises the primary;
// passing any node that reports no path raises it in the last two.
func TestUpgradeDoesNotRaiseThePrimaryWhileTheFallbackDoesNotServe(t *testing.T) {
	silent := func(w *pairWorld) {
		w.fallbackDead = true
		w.r.env.Exec(w.r.t, `UPDATE ctrlz.nodes SET last_heartbeat_at = $2 WHERE id = $1`, w.fallback, w.now.Add(-10*time.Minute))
	}
	withdrawn := func(w *pairWorld) {
		w.r.env.Exec(w.r.t, `UPDATE ctrlz.nodes SET dns_withdrawn = true WHERE id = $1`, w.fallback)
	}
	for name, c := range map[string]struct {
		set func(w *pairWorld)
		why string
	}{
		"silent":                           {silent, "no fresh heartbeat"},
		"withdrawn":                        {withdrawn, "withdrawn from DNS"},
		"mute primary, silent fallback":    {func(w *pairWorld) { w.mutePrimary(); silent(w) }, "no fresh heartbeat"},
		"mute primary, withdrawn fallback": {func(w *pairWorld) { w.mutePrimary(); withdrawn(w) }, "withdrawn from DNS"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newPairWorld(t)
			c.set(w)
			err := w.raiseNodes()
			var stop *hostops.NodeStop
			if !errors.As(err, &stop) || stop.Word != "node_not_ready" || stop.Node != w.fallback.String() ||
				len(stop.Why) != 3 || !strings.Contains(stop.Why[0], c.why) {
				t.Fatalf("got %v %+v, want node_not_ready at the fallback", err, stop)
			}
			if v := w.r.targetOf(w.primary); v != nil {
				t.Errorf("the primary was asked to run %d", *v)
			}
		})
	}
}

// A primary whose dns reports no path, as the real listing reads a Heartbeat without upstreams, is asked before the serving fallback. No
// agent runs here, so its step times out; the targets say who was asked.
// Mutations: a listing that calls such a node resolving, or an order by the withdrawal alone, asks neither node.
func TestUpgradeRaisesAMutePrimaryBeforeTheServingFallback(t *testing.T) {
	w := newPairWorld(t)
	w.mutePrimary()
	w.r.env.Exec(t, `UPDATE ctrlz.nodes SET version_info = $2::jsonb WHERE id = $1`, w.fallback, healthyAt(7))
	err := w.raiseNodes()
	var stop *hostops.NodeStop
	if !errors.As(err, &stop) || stop.Word != "node_timeout" || stop.Node != w.primary.String() {
		t.Fatalf("got %v %+v, want the primary's own step to time out", err, stop)
	}
	if v := w.r.targetOf(w.primary); v == nil || *v != 8 {
		t.Errorf("the primary was not asked: %v", v)
	}
	if v := w.r.targetOf(w.fallback); v != nil {
		t.Errorf("the serving fallback was asked to run %d", *v)
	}
}

// A raise refused with other_node_pending ends the run at the node that holds the target, and the command it prints takes that target
// back through the real function.
// Mutation: a host tool whose rule for "holds a target" differs from the function's names no node here.
func TestUpgradeNamesTheNodeThatHoldsTheTarget(t *testing.T) {
	w := newPairWorld(t)
	w.r.env.Exec(t, `UPDATE ctrlz.nodes SET target_version = 9, target_set_at = now() - interval '1 hour' WHERE id = $1`, w.fallback)
	err := w.raiseNodes()
	var stop *hostops.NodeStop
	clearIt := "`ctrlz-admin node-target " + w.fallback.String() + " --clear`"
	if !errors.As(err, &stop) || stop.Node != w.fallback.String() || stop.Word != "node_failed" || len(stop.Why) != 3 ||
		!strings.Contains(stop.Why[0], "(other_node_pending)") || !strings.Contains(stop.Why[2], clearIt) {
		t.Fatalf("got %v %+v, want the stop at the node that holds the target", err, stop)
	}
	if v := w.r.targetOf(w.fallback); v == nil || *v != 9 {
		t.Errorf("the run changed the other node's target: %v", v)
	}
	if code := w.r.run("node-target", w.fallback.String(), "--clear"); code != 0 {
		t.Fatalf("clear: exit %d: %s", code, w.r.errb.String())
	}
	if v := w.r.targetOf(w.fallback); v != nil {
		t.Errorf("the target is still %d", *v)
	}
}
