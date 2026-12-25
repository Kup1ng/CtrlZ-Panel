package adminapi

import (
	"testing"
	"time"
)

// TestXrayReleasesSaysWhetherTheCoreRuns walks one node through the four states of core on GET /xray/releases and checks that the other
// node never takes its state: a node with no Heartbeat is unknown, one that reports a release is running, the reported xray_down fault
// makes it stopped (with the open alert's opening time when there is one), an acknowledged alert keeps it stopped (P4bXS r2-1), a fault
// that ended makes it running again, a stale report beats the fault, and a node with no release is not_installed even with a fault. Fails
// if any link of xraycore.Of's order, the flag read, the alert read or its key match breaks.
func TestXrayReleasesSaysWhetherTheCoreRuns(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	type nodeCore struct {
		NodeID    string  `json:"node_id"`
		Core      string  `json:"core"`
		CoreSince *string `json:"core_since"`
	}
	read := func() map[string]nodeCore {
		t.Helper()
		var rel struct {
			Nodes []nodeCore `json:"nodes"`
		}
		b.get("/xray/releases").want(200, "").json(&rel)
		out := map[string]nodeCore{}
		for _, n := range rel.Nodes {
			out[n.NodeID] = n
		}
		return out
	}
	want := func(step string, node, core string, since bool) nodeCore {
		t.Helper()
		got, ok := read()[node]
		if !ok || got.Core != core || (got.CoreSince != nil) != since {
			t.Fatalf("%s: node %s is %+v, want core %q and core_since set=%v", step, node, got, core, since)
		}
		return got
	}
	setNode := func(id, versionInfo, heartbeat string) {
		t.Helper()
		r.env.Exec(t, `UPDATE ctrlz.nodes SET version_info = $2::jsonb, last_heartbeat_at = `+heartbeat+` WHERE id = $1`, id, versionInfo)
	}
	const installed = `{"xray_version":"v26.11.9"}`
	const installedDown = `{"xray_version":"v26.11.9","xray_down":true}`

	setNode(seedNode1, `{}`, `NULL`)
	setNode(seedNode2, `{}`, `NULL`)
	want("never reported", seedNode1, "unknown", false)
	want("never reported (2)", seedNode2, "unknown", false)

	setNode(seedNode1, installed, `now()`)
	want("reports a release", seedNode1, "running", false)

	setNode(seedNode1, installedDown, `now()`)
	want("fault reported, alert not raised yet", seedNode1, "stopped", false)
	opened := time.Now().UTC().Add(-20 * time.Minute).Truncate(time.Second)
	r.env.Exec(t, `INSERT INTO ctrlz.alerts (severity, kind, params, created_at) VALUES ('critical', 'xray_down', jsonb_build_object('key', $1::text), $2)`, seedNode1, opened)
	got := want("xray_down open", seedNode1, "stopped", true)
	since, err := time.Parse(time.RFC3339, *got.CoreSince)
	if err != nil || !since.Equal(opened) {
		t.Fatalf("core_since %q (%v) is not the alert's opening %v", *got.CoreSince, err, opened)
	}
	// An admin acknowledges the alert on the Alerts page: the row closes while the node still reports the fault. The core is still stopped,
	// only the time is gone.
	r.env.Exec(t, `UPDATE ctrlz.alerts SET resolved_at = now() WHERE kind = 'xray_down' AND params ->> 'key' = $1`, seedNode1)
	want("alert acknowledged, fault still reported", seedNode1, "stopped", false)
	r.env.Exec(t, `UPDATE ctrlz.alerts SET resolved_at = NULL WHERE kind = 'xray_down' AND params ->> 'key' = $1`, seedNode1)
	want("alert reopened", seedNode1, "stopped", true)
	// The alert is the first node's: the second node, with a release and a recent report, runs.
	setNode(seedNode2, installed, `now()`)
	want("alert of the other node", seedNode2, "running", false)
	// An open alert with no fault in the report is no stop: the hub closes the row when the fault ends, and the report is the fact.
	setNode(seedNode2, installed, `now()`)
	r.env.Exec(t, `INSERT INTO ctrlz.alerts (severity, kind, params) VALUES ('critical', 'xray_down', jsonb_build_object('key', $1::text))`, seedNode2)
	want("alert open, report without the fault", seedNode2, "running", false)
	r.env.Exec(t, `UPDATE ctrlz.alerts SET resolved_at = now() WHERE kind = 'xray_down' AND params ->> 'key' = $1`, seedNode2)

	// A node whose agent set the fault has the same alert kind under another key: it must not stop this node.
	r.env.Exec(t, `INSERT INTO ctrlz.alerts (severity, kind, params) VALUES ('warning', 'xray_stuck', jsonb_build_object('key', $1::text))`, seedNode2)
	want("another kind on node 2", seedNode2, "running", false)

	// No release: nothing can be down.
	setNode(seedNode2, `{"xray_down":true}`, `now()`)
	r.env.Exec(t, `INSERT INTO ctrlz.alerts (severity, kind, params) VALUES ('critical', 'xray_down', jsonb_build_object('key', $1::text))`, seedNode2)
	want("no release, fault and alert open", seedNode2, "not_installed", false)

	// A report older than the Nodes page's limit says nothing about the core, whatever the alert holds.
	setNode(seedNode1, installedDown, `now() - interval '10 minutes'`)
	want("stale report", seedNode1, "unknown", false)

	// The agent clears the fault after a quiet hour: the report no longer carries it and the hub closes the alert. Running again.
	setNode(seedNode1, installed, `now()`)
	r.env.Exec(t, `UPDATE ctrlz.alerts SET resolved_at = now() WHERE kind = 'xray_down' AND params ->> 'key' = $1`, seedNode1)
	want("alert closed", seedNode1, "running", false)
}

// TestXrayReleasesSaysWhyTheCoreIsStopped walks the reasons of a stopped core on GET /xray/releases (P4bXS2): the nft_failed fault in
// version_info stops the core for the reason guard_off, dated by the open nft_failed alert and not by another kind's; an acknowledged alert
// keeps the reason; two faults at once give crashed with the crash alert's time; and a node that is running, not installed or not heard from
// carries no reason at all. Node 2 never takes node 1's reason or time. Fails if the flag is not read, the alert of the wrong kind dates the
// row, the order of the reasons changes, or a reason is sent with a state that is not stopped.
func TestXrayReleasesSaysWhyTheCoreIsStopped(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	type nodeCore struct {
		NodeID     string  `json:"node_id"`
		Core       string  `json:"core"`
		CoreReason *string `json:"core_reason"`
		CoreSince  *string `json:"core_since"`
	}
	read := func() map[string]nodeCore {
		t.Helper()
		var rel struct {
			Nodes []nodeCore `json:"nodes"`
		}
		b.get("/xray/releases").want(200, "").json(&rel)
		out := map[string]nodeCore{}
		for _, n := range rel.Nodes {
			out[n.NodeID] = n
		}
		return out
	}
	want := func(step, node, core, reason string, since *time.Time) {
		t.Helper()
		got, ok := read()[node]
		gotReason := ""
		if got.CoreReason != nil {
			gotReason = *got.CoreReason
		}
		if !ok || got.Core != core || gotReason != reason || (got.CoreSince != nil) != (since != nil) {
			t.Fatalf("%s: node %s is %+v (reason %q), want core %q, reason %q, core_since set=%v", step, node, got, gotReason, core, reason, since != nil)
		}
		if since != nil {
			at, err := time.Parse(time.RFC3339, *got.CoreSince)
			if err != nil || !at.Equal(*since) {
				t.Fatalf("%s: core_since %q (%v) is not %v", step, *got.CoreSince, err, since)
			}
		}
	}
	setNode := func(id, versionInfo, heartbeat string) {
		t.Helper()
		r.env.Exec(t, `UPDATE ctrlz.nodes SET version_info = $2::jsonb, last_heartbeat_at = `+heartbeat+` WHERE id = $1`, id, versionInfo)
	}
	openAlert := func(kind, node string, at time.Time) {
		t.Helper()
		r.env.Exec(t, `INSERT INTO ctrlz.alerts (severity, kind, params, created_at) VALUES ('critical', $1, jsonb_build_object('key', $2::text), $3)`, kind, node, at)
	}
	closeAlert := func(kind, node string) {
		t.Helper()
		r.env.Exec(t, `UPDATE ctrlz.alerts SET resolved_at = now() WHERE kind = $1 AND params ->> 'key' = $2`, kind, node)
	}
	const guardOnly = `{"xray_version":"v26.11.9","nft_failed":true}`
	const both = `{"xray_version":"v26.11.9","xray_down":true,"nft_failed":true}`
	const installed = `{"xray_version":"v26.11.9"}`
	guardOpened := time.Now().UTC().Add(-7 * time.Minute).Truncate(time.Second)
	crashOpened := time.Now().UTC().Add(-40 * time.Minute).Truncate(time.Second)

	// The guard fault alone: stopped for guard_off, with no time until its alert is open.
	setNode(seedNode1, guardOnly, `now()`)
	setNode(seedNode2, installed, `now()`)
	want("guard fault, no alert", seedNode1, "stopped", "guard_off", nil)
	want("the other node runs", seedNode2, "running", "", nil)
	// Another kind's alert on the node does not date it, and this alert on the other node does not either.
	openAlert("xray_down", seedNode1, crashOpened)
	want("an xray_down alert without the xray_down fault", seedNode1, "stopped", "guard_off", nil)
	closeAlert("xray_down", seedNode1)
	openAlert("nft_failed", seedNode1, guardOpened)
	want("guard fault, nft_failed alert open", seedNode1, "stopped", "guard_off", &guardOpened)
	want("node 2 does not take node 1's alert", seedNode2, "running", "", nil)
	// Acknowledged: the row closes while the fault is still reported, so the reason stays and the time goes.
	closeAlert("nft_failed", seedNode1)
	want("guard alert acknowledged, fault still reported", seedNode1, "stopped", "guard_off", nil)

	// Two faults at once: crashed first, dated by the crash alert, while the guard alert is also open.
	r.env.Exec(t, `UPDATE ctrlz.alerts SET resolved_at = NULL WHERE kind = 'nft_failed' AND params ->> 'key' = $1`, seedNode1)
	openAlert("xray_down", seedNode1, crashOpened)
	setNode(seedNode1, both, `now()`)
	want("both faults, both alerts", seedNode1, "stopped", "crashed", &crashOpened)
	// The crash alert acknowledged: still crashed, and the guard alert's time is not borrowed for it.
	closeAlert("xray_down", seedNode1)
	want("both faults, crash alert acknowledged", seedNode1, "stopped", "crashed", nil)

	// The guard fault ends: the report no longer carries it and the page is running again, with no reason.
	setNode(seedNode1, installed, `now()`)
	want("fault ended", seedNode1, "running", "", nil)

	// No reason on a state that is not stopped: no release, and a report that is too old.
	setNode(seedNode2, `{"nft_failed":true}`, `now()`)
	want("no release with the guard fault", seedNode2, "not_installed", "", nil)
	setNode(seedNode2, guardOnly, `now() - interval '10 minutes'`)
	want("stale report with the guard fault", seedNode2, "unknown", "", nil)
}
