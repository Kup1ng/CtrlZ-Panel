package store_test

import (
	"fmt"
	"sort"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// nodes.target_version replaces the node's own want of kind node in wanted_bundles and in the gate of FetchBundle (p7-admin-ops 10.3): same
// staged-or-active rule, one node's target is nothing to another, and a target whose bundle is not held offers no node bundle and does not fall
// back to the want it replaced. The raise itself goes through admin_set_node_target, as it does in production. Container test: it runs on
// GitHub (D69).
func TestP7TargetReplacesTheNodeWantInTheHubRead(t *testing.T) {
	ctx, db := p6Setup(t)
	admin := db.Store(ctx, t, store.RoleAdmin)
	worker := db.Store(ctx, t, store.RoleWorker)
	hub := db.Store(ctx, t, store.RoleHub)
	op := uuid.MustParse(p6Operator)
	a, b := uuid.New(), uuid.New()
	for i, id := range []uuid.UUID{a, b} {
		if err := db.Exec(ctx, `INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip, version_info) VALUES ($1, $2, $3, 'active', $4,
		  '{"bundles":[{"kind":"node","version":10,"state":"ready","code":"","installed_version":10}]}')`,
			id, i+1, fmt.Sprintf("n%d", i+1), fmt.Sprintf("192.0.2.%d", i+1)); err != nil {
			t.Fatal(err)
		}
	}
	global(t, ctx, worker, func(g store.GlobalTx) error {
		for _, v := range []int64{10, 11, 12} {
			if _, err := g.BundleStage(store.BundleStage{Kind: "node", Version: v, SHA256: make([]byte, 32), ManifestSHA256: make([]byte, 32),
				StoreRef: fmt.Sprintf("node/%d", v), Origin: "upload", Signer: "offline", SizeBytes: 10}); err != nil {
				return err
			}
		}
		return nil
	})
	global(t, ctx, admin, func(g store.GlobalTx) error {
		if err := g.NodeBundleWantSet(a, "node", 10, op); err != nil {
			return err
		}
		return g.NodeBundleWantSet(b, "node", 10, op)
	})
	words := func(n uuid.UUID) string {
		rows, err := hub.HubWantedBundles(ctx, n)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rows {
			out = append(out, fmt.Sprintf("%s:%d", r.Kind, r.Version))
		}
		sort.Strings(out)
		return fmt.Sprint(out)
	}
	target := func(n uuid.UUID, v int64) {
		t.Helper()
		var out string
		global(t, ctx, admin, func(g store.GlobalTx) (err error) {
			out, err = g.AdminSetNodeTarget(n, &v)
			return err
		})
		if out != "ok" {
			t.Fatalf("raise to %d: %s", v, out)
		}
	}

	// No target: the own want, as before P7.
	if got := words(a); got != "[node:10]" {
		t.Fatalf("no target: %s", got)
	}
	r, err := hub.HubConfigLoad(ctx, a)
	if err != nil || r.TargetVersion != 0 {
		t.Fatalf("no target read: %+v %v", r.TargetVersion, err)
	}

	// A target replaces the want: the node bundle on offer is the target, never both, and the config read says the same as the gate.
	target(a, 11)
	if got := words(a); got != "[node:11]" {
		t.Fatalf("target 11: %s", got)
	}
	if got := words(b); got != "[node:10]" {
		t.Fatalf("another node's target reached b: %s", got)
	}
	r, err = hub.HubConfigLoad(ctx, a)
	if err != nil || r.TargetVersion != 11 || len(r.Wanted) != 1 || r.Wanted[0].Kind != "node" || r.Wanted[0].Version != 11 {
		t.Fatalf("config read: target %d wanted %+v err %v", r.TargetVersion, r.Wanted, err)
	}
	rb, err := hub.HubConfigLoad(ctx, b)
	if err != nil || rb.TargetVersion != 0 {
		t.Fatalf("b's config read: %d %v", rb.TargetVersion, err)
	}

	// A target that is not held offers no node bundle, and the replaced want does not come back (the order is to install the target).
	if err := db.Exec(ctx, `UPDATE ctrlz.nodes SET target_version = 99 WHERE id = $1`, a); err != nil {
		t.Fatal(err)
	}
	if got := words(a); got != "[]" {
		t.Fatalf("an unheld target: %s", got)
	}
	// One that the worker put aside stops being offered as a want does.
	if err := db.Exec(ctx, `UPDATE ctrlz.nodes SET target_version = 12 WHERE id = $1`, a); err != nil {
		t.Fatal(err)
	}
	global(t, ctx, worker, func(g store.GlobalTx) error {
		bu, err := g.BundleGet("node", 12)
		if err != nil {
			return err
		}
		_, err = g.BundleSetState(bu.ID, "failed", nil, "files_missing")
		return err
	})
	if got := words(a); got != "[]" {
		t.Fatalf("a failed target: %s", got)
	}

	// A clear gives the node its own want back.
	global(t, ctx, admin, func(g store.GlobalTx) error {
		out, err := g.AdminSetNodeTarget(a, nil)
		if err == nil && out != "ok" {
			t.Fatalf("clear: %s", out)
		}
		return err
	})
	if got := words(a); got != "[node:10]" {
		t.Fatalf("after a clear: %s", got)
	}
}
