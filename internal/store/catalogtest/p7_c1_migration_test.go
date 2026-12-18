package catalogtest_test

import (
	"fmt"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// TestP7C1NodeAheadOfLogCloses: node_alert_close (migration 0175) ends node_ahead_of_log of one node and no other row, the kinds it already
// closed are still closed (the body is repeated whole), a worker kind is not, and the worker cannot call it. A migration that dropped one of
// the thirteen older kinds, or forgot the new one, fails here.
func TestP7C1NodeAheadOfLogCloses(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	alert := func(kind, key string) {
		h.exec(`INSERT INTO ctrlz.alerts (severity, kind, params) VALUES ('critical', $1, jsonb_build_object('key', $2::text))`, kind, key)
	}
	open := func(kind, key string) int {
		return h.one(`SELECT count(*) FROM ctrlz.alerts WHERE kind = $1 AND params ->> 'key' = $2 AND resolved_at IS NULL`, kind, key)
	}
	call := func(role, kind, node string) string {
		got, code := h.texts(role, nil, fmt.Sprintf(`SELECT ctrlz_fn.node_alert_close('%s', '%s')::text`, kind, node))
		if code != "" {
			return code
		}
		return got[0]
	}
	closeAs := func(kind, node string) string {
		return h.commitAs(h.super, "hub", fmt.Sprintf(`SELECT ctrlz_fn.node_alert_close('%s', '%s')`, kind, node))
	}
	old := []string{"nft_failed", "xray_down", "block_key_missing", "grants_full", "xray_stuck", "location_down", "xray_upgrade_blocked", "proxy_unreachable",
		"root_refused", "root_zone_refused", "root_stale_isolated", "host_filter", "catalog_node_lag"}
	for _, k := range append([]string{"node_ahead_of_log", "update_failed"}, old...) {
		alert(k, nodeC1)
	}
	alert("node_ahead_of_log", nodeC2)
	for _, k := range append([]string{"node_ahead_of_log"}, old...) {
		if got := call("hub", k, nodeC1); got != "1" {
			t.Errorf("the hub closes %s rows of %s, want 1", got, k)
		}
	}
	if got := call("hub", "update_failed", nodeC1); got != "0" {
		t.Errorf("the hub closes %s rows of a worker kind, want 0", got)
	}
	if got := call("worker", "node_ahead_of_log", nodeC1); got != "42501" {
		t.Errorf("the worker calls node_alert_close: %q, want 42501", got)
	}
	want(t, "the hub closes node_ahead_of_log of node 1", closeAs("node_ahead_of_log", nodeC1), "")
	if open("node_ahead_of_log", nodeC1) != 0 {
		t.Errorf("the alert of node 1 is still open")
	}
	if open("node_ahead_of_log", nodeC2) != 1 {
		t.Errorf("the alert of another node was closed")
	}
	if open("update_failed", nodeC1) != 1 {
		t.Errorf("an alert of a kind outside the list was closed")
	}
}
