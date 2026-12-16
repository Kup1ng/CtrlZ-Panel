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
