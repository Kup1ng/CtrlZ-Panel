package catalogtest_test

import (
	"fmt"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// TestP4HubAlertClose: ctrlz_fn.hub_alert_close (0106, 0107, 0120), EXECUTE for the hub alone, the eighteen kinds the hub raises and
// ends and no other, the open row of one kind and one key. The key is text because some of the kinds are about the hub and not about a
// node. The four ingest kinds that record a loss (0120) are asked for here too, and nothing closes.
func TestP4HubAlertClose(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	alert := func(kind, key string) {
		h.exec(`INSERT INTO ctrlz.alerts (severity, kind, params) VALUES ('warning', $1, jsonb_build_object('key', $2::text))`, kind, key)
	}
	open := func(kind, key string) int {
		return h.one(`SELECT count(*) FROM ctrlz.alerts WHERE kind = $1 AND params ->> 'key' = $2 AND resolved_at IS NULL`, kind, key)
	}
	kinds := []string{"node_stream_lost", "node_clock_skew", "node_revocation_pending", "node_cannot_resolve", "failover_withdrawal",
		"failover_withdrawal_resolve", "failover_event_not_committed", "zone_invalid", "wildcard_unusable", "nts_leaf_written",
		// 0107 (D82) and 0120 (P5F, the kinds of the analytics ingest that describe a state which ends).
		"node_address_role", "node_outdated_free", "hub_wal_full", "clickhouse_disk", "ingest_stopped", "ingest_delayed", "node_log_budget",
		"node_spool_dropping"}
	// The ingest kinds that record a loss and the kinds an admin alone acknowledges: the function closes none of them.
	ackOnly := []string{"ingest_block_dropped", "ingest_checkpoint_lost", "ingest_wal_dropped", "log_batch_refused", "ingest_refused_after_restore", "cert_row_refused",
		"node_ca_changed", "zone_ca_reissued", "failover_flapping", "node_quarantine_two_nodes"}
	for _, k := range ackOnly {
		alert(k, nodeC1)
	}
	for _, k := range kinds {
		alert(k, nodeC1)
	}
	alert("node_stream_lost", nodeC2)
	alert("xray_down", nodeC1) // a kind of node_alert_close, not of this function
	alert("something_else", nodeC1)
	call := func(role, kind, key string) string {
		got, code := h.texts(role, nil, fmt.Sprintf(`SELECT ctrlz_fn.hub_alert_close('%s', '%s')::text`, kind, key))
		if code != "" {
			return code
		}
		return got[0]
	}
	// h.texts rolls back, so the closing itself goes through commitAs and the rows are read after it.
	closeAs := func(kind, key string) string {
		return h.commitAs(h.super, "hub", fmt.Sprintf(`SELECT ctrlz_fn.hub_alert_close('%s', '%s')`, kind, key))
	}
	for _, k := range kinds {
		if got := call("hub", k, nodeC1); got != "1" {
			t.Errorf("the hub closes %s rows of %s, want 1", got, k)
		}
	}
	for _, k := range append([]string{"xray_down", "something_else"}, ackOnly...) {
		if got := call("hub", k, nodeC1); got != "0" {
			t.Errorf("the hub closes %s rows of %s, which is not one of its kinds, want 0", got, k)
		}
	}
	if got := call("hub", "node_stream_lost", "hub"); got != "0" {
		t.Errorf("the hub closes %s rows of a key with none, want 0", got)
	}
	want(t, "the hub closes node_stream_lost of node 1", closeAs("node_stream_lost", nodeC1), "")
	if open("node_stream_lost", nodeC1) != 0 {
		t.Errorf("the alert is still open")
	}
	if open("node_stream_lost", nodeC2) != 1 || open("node_clock_skew", nodeC1) != 1 || open("xray_down", nodeC1) != 1 {
		t.Errorf("an alert of another node or kind was closed")
	}
	if got := call("hub", "node_stream_lost", nodeC1); got != "0" {
		t.Errorf("a second close touches %s rows, want 0", got)
	}
	// A closed alert is a row of its own: the condition may come back as a new open one, and a repeat of a raise while one is open
	// is a no-op for the writer's ON CONFLICT DO NOTHING.
	ins := `INSERT INTO ctrlz.alerts (severity, kind, params) VALUES ('warning', 'node_stream_lost', jsonb_build_object('key', '` + nodeC1 + `'::text)) ON CONFLICT DO NOTHING`
	want(t, "an open alert after the close, and the same one raised again while it is open", h.seq("hub", nil, ins, ins), "")
	// The hub keeps INSERT only.
	want(t, "the hub updates an alert", h.seq("hub", nil, `UPDATE ctrlz.alerts SET resolved_at = now()`), "42501")
	// Nobody else calls it.
	for _, r := range []string{"admin", "worker", "compiler", "tenant", "keytool", "domain_apply"} {
		if got := call(r, "node_stream_lost", nodeC2); got != "42501" {
			t.Errorf("%s calls hub_alert_close: %q, want 42501", r, got)
		}
	}
	var acl string
	if err := h.super.QueryRow(h.ctx, `SELECT coalesce(string_agg(DISTINCT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END, ','), '')
		FROM pg_proc p, aclexplode(p.proacl) a WHERE p.proname = 'hub_alert_close' AND a.privilege_type = 'EXECUTE' AND a.grantee <> p.proowner`).Scan(&acl); err != nil {
		t.Fatal(err)
	}
	if acl != "ctrlz_hub" {
		t.Errorf("EXECUTE is held by %q, want the hub alone", acl)
	}
}

// TestP4HubCutAlertsClose: ctrlz_fn.hub_cut_alerts_close (0201), EXECUTE for the hub alone. It ends the open alert of a cut with no open
// row and the shared alert of a node with no open cut that lacks an alert of its own, and no other row.
func TestP4HubCutAlertsClose(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	const epA, epB, epC = "0190a000-0000-7000-8000-00000000000a", "0190a000-0000-7000-8000-00000000000b", "0190a000-0000-7000-8000-00000000000c"
	row := func(node, endpoint, section string, alerted, cleared bool) {
		h.exec(`INSERT INTO ctrlz.node_quarantine (node_id, seq, item, reason, section, cut_alerted, cleared_at)
			VALUES ($1, 1, replace($2::text, '-', ''), 'bad_section', $3, $4, CASE WHEN $5 THEN now() END)`, node, endpoint, section, alerted, cleared)
	}
	alert := func(kind, key, node, endpoint string) {
		h.exec(`INSERT INTO ctrlz.alerts (severity, kind, params)
			VALUES ('critical', $1, jsonb_build_object('key', $2::text, 'node_id', $3::text, 'endpoint_id', $4::text))`, kind, key, node, endpoint)
	}
	open := func(kind, key string) int {
		return h.one(`SELECT count(*) FROM ctrlz.alerts WHERE kind = $1 AND params ->> 'key' = $2 AND resolved_at IS NULL`, kind, key)
	}
	// Node 1: A is cut, B was and is over, C has a row of another section only, and one open cut has no alert of its own.
	row(nodeC1, epA, "policy_cut", true, false)
	row(nodeC1, epB, "policy_cut", true, true)
	row(nodeC1, epC, "", false, false)
	row(nodeC1, "0190a000-0000-7000-8000-00000000000d", "policy_cut", false, false)
	// Node 2: one open cut, with its alert.
	row(nodeC2, epB, "policy_cut", true, false)
	for _, e := range []string{epA, epB, epC} {
		alert("endpoint_dns_cut", nodeC1+":"+e, nodeC1, e)
	}
	alert("endpoint_dns_cut", nodeC2+":"+epA, nodeC2, epA)
	alert("endpoint_dns_cut", nodeC2+":"+epB, nodeC2, epB)
	alert("endpoint_dns_cut_many", nodeC1, nodeC1, "")
	alert("endpoint_dns_cut_many", nodeC2, nodeC2, "")
	alert("node_stream_lost", nodeC1, nodeC1, "")

	const call = `SELECT ctrlz_fn.hub_cut_alerts_close()::text`
	for _, r := range []string{"admin", "worker", "compiler", "tenant", "keytool", "domain_apply"} {
		if _, code := h.texts(r, nil, call); code != "42501" {
			t.Errorf("%s calls hub_cut_alerts_close: %q, want 42501", r, code)
		}
	}
	// B and C of node 1 (the cleared row, the other section), A of node 2 (node 1's row is not its own) and the shared alert of node 2.
	if got, code := h.texts("hub", nil, call); code != "" || got[0] != "4" {
		t.Fatalf("closed %v (%s), want 4", got, code)
	}
	want(t, "the hub ends the cut alerts", h.commitAs(h.super, "hub", call), "")
	for _, c := range []struct {
		kind, key string
		open      int
	}{
		{"endpoint_dns_cut", nodeC1 + ":" + epA, 1}, {"endpoint_dns_cut", nodeC1 + ":" + epB, 0}, {"endpoint_dns_cut", nodeC1 + ":" + epC, 0},
		{"endpoint_dns_cut", nodeC2 + ":" + epA, 0}, {"endpoint_dns_cut", nodeC2 + ":" + epB, 1},
		{"endpoint_dns_cut_many", nodeC1, 1}, {"endpoint_dns_cut_many", nodeC2, 0}, {"node_stream_lost", nodeC1, 1},
	} {
		if got := open(c.kind, c.key); got != c.open {
			t.Errorf("%s %s: %d open, want %d", c.kind, c.key, got, c.open)
		}
	}
}

// TestP4HubAlertEventIsBornResolved: the INSERT the hub uses for an event alert (store.qHubAlertEvent) is allowed by the hub's
// table-level INSERT on alerts, with resolved_at in it, and leaves no open row. The hub still holds no UPDATE. This is the grant only: that
// Store.HubAlert picks this query for the event kinds is TestHubAlertEventIsBornResolvedAndAConditionStaysOpen in internal/store.
func TestP4HubAlertEventIsBornResolved(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	want(t, "the hub inserts a resolved event", h.commitAs(h.super, "hub",
		`INSERT INTO ctrlz.alerts (severity, kind, params, resolved_at) VALUES ('info', 'failover_failback', '{"row":"r"}'::jsonb, pg_catalog.now()) ON CONFLICT DO NOTHING`), "")
	if got := h.one(`SELECT count(*) FROM ctrlz.alerts WHERE kind = 'failover_failback' AND resolved_at IS NULL`); got != 0 {
		t.Errorf("an event alert left %d open rows", got)
	}
	if got := h.one(`SELECT count(*) FROM ctrlz.alerts WHERE kind = 'failover_failback' AND resolved_at IS NOT NULL`); got != 1 {
		t.Errorf("the event alert is not in the table as a resolved row: %d", got)
	}
}
