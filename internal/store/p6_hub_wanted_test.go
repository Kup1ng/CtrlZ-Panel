package store_test

import (
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// HubWantedBundles is the gate of FetchBundle and the wanted_bundles of NodeConfig (p6-ops 7.1), read as the hub's own login: the active geoip and
// dnsroot are every node's, a node's own want counts only while its version is staged or active, and another node's want is nothing to this one.
// Container test: it runs on GitHub (D69).
func TestP6HubWantedBundles(t *testing.T) {
	ctx, db := p6Setup(t)
	admin := db.Store(ctx, t, store.RoleAdmin)
	worker := db.Store(ctx, t, store.RoleWorker)
	hub := db.Store(ctx, t, store.RoleHub)
	op := uuid.MustParse(p6Operator)
	a, b := uuid.New(), uuid.New()
	for i, id := range []uuid.UUID{a, b} {
		if err := db.Exec(ctx, `INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip) VALUES ($1, $2, $3, 'active', $4)`,
			id, i+1, fmt.Sprintf("n%d", i+1), fmt.Sprintf("192.0.2.%d", i+1)); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now()
	stage := func(g store.GlobalTx, kind string, v int64) error {
		_, err := g.BundleStage(store.BundleStage{Kind: kind, Version: v, SHA256: make([]byte, 32), ManifestSHA256: make([]byte, 32),
			StoreRef: fmt.Sprintf("%s/%d", kind, v), Origin: "upload", Signer: "offline", SizeBytes: 10})
		return err
	}
	global(t, ctx, worker, func(g store.GlobalTx) error {
		for _, s := range []struct {
			kind string
			v    int64
		}{{"geoip", 1}, {"geoip", 2}, {"dnsroot", 5}, {"node", 10}, {"node", 11}, {"xray", 3}, {"unbound", 4}, {"services", 8}} {
			if err := stage(g, s.kind, s.v); err != nil {
				return err
			}
		}
		// geoip 2 and dnsroot 5 are the active ones; geoip 1 is previous.
		for _, v := range []int64{1, 2} {
			if err := g.BundleActivate("geoip", v, at); err != nil {
				return err
			}
		}
		return g.BundleActivate("dnsroot", 5, at)
	})
	global(t, ctx, admin, func(g store.GlobalTx) error {
		for _, w := range []struct {
			n    uuid.UUID
			kind string
			v    int64
		}{{a, "node", 10}, {a, "xray", 3}, {b, "node", 11}} {
			if err := g.NodeBundleWantSet(w.n, w.kind, w.v, op); err != nil {
				return err
			}
		}
		return nil
	})
	words := func(n uuid.UUID) []string {
		rows, err := hub.HubWantedBundles(ctx, n)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rows {
			out = append(out, fmt.Sprintf("%s:%d", r.Kind, r.Version))
		}
		sort.Strings(out)
		return out
	}
	eq := func(got, want []string) {
		t.Helper()
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("wanted %v, want %v", got, want)
		}
	}
	// Node a: the two active data bundles and its own two wants (a staged node bundle, a staged xray). geoip 1 (previous) is nobody's.
	eq(words(a), []string{"dnsroot:5", "geoip:2", "node:10", "xray:3"})
	// Node b has its own node want, not a's.
	eq(words(b), []string{"dnsroot:5", "geoip:2", "node:11"})
	// A node that has no row is told the two data bundles and nothing of anyone's want.
	eq(words(uuid.New()), []string{"dnsroot:5", "geoip:2"})

	// A want whose version is failed, or whose row was removed, is no longer offered; a want for a version that never existed never was.
	global(t, ctx, worker, func(g store.GlobalTx) error {
		bu, err := g.BundleGet("xray", 3)
		if err != nil {
			return err
		}
		_, err = g.BundleSetState(bu.ID, "failed", nil, "files_missing")
		return err
	})
	global(t, ctx, admin, func(g store.GlobalTx) error { return g.NodeBundleWantSet(b, "unbound", 99, op) })
	eq(words(a), []string{"dnsroot:5", "geoip:2", "node:10"})
	eq(words(b), []string{"dnsroot:5", "geoip:2", "node:11"})

	// The read in the config snapshot says the same as the gate.
	r, err := hub.HubConfigLoad(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, w := range r.Wanted {
		got = append(got, fmt.Sprintf("%s:%d", w.Kind, w.Version))
	}
	sort.Strings(got)
	eq(got, []string{"dnsroot:5", "geoip:2", "node:10"})
}
