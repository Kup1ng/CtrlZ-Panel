package hubtel

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// The key and its words are what ctrlz-admin nodes and the rolling upgrade read: a rename on either side would show as "not reported" and never
// as an error, so the words of the six states are pinned here (p7-admin-ops 10.3).
func TestVersionInfoCarriesNodeUpgradeWithItsWords(t *testing.T) {
	want := map[hubv1.NodeUpgradeState]string{
		hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_IDLE:        "idle",
		hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REQUESTED:   "requested",
		hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_OK:          "ok",
		hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_ROLLED_BACK: "rolled_back",
		hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_FAILED:      "failed",
		hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REFUSED:     "refused",
	}
	for state, word := range want {
		w, ps := newP4bWorld(t)
		w.tr.Take(id(1), hb(w, func(h *hubv1.Heartbeat) {
			h.NodeUpgrade = &hubv1.NodeUpgrade{Target: 202612160000, State: state, Error: "unit_failed"}
		}))
		w.tel.BeatPass(context.Background())
		var got struct {
			NodeUpgrade *struct {
				Target uint64 `json:"target"`
				State  string `json:"state"`
				Error  string `json:"error"`
			} `json:"node_upgrade"`
		}
		if err := json.Unmarshal(ps.beats[0].VersionInfo, &got); err != nil {
			t.Fatal(err)
		}
		if got.NodeUpgrade == nil || got.NodeUpgrade.State != word || got.NodeUpgrade.Target != 202612160000 || got.NodeUpgrade.Error != "unit_failed" {
			t.Fatalf("state %v: node_upgrade %+v in %s", state, got.NodeUpgrade, ps.beats[0].VersionInfo)
		}
	}
}

// A node of an earlier build reports none: the key is absent, so the admin reads "not reported" and not a state that was never said.
func TestNoNodeUpgradeReportLeavesNoKey(t *testing.T) {
	w, ps := newP4bWorld(t)
	w.tr.Take(id(1), hb(w, nil))
	w.tel.BeatPass(context.Background())
	if strings.Contains(string(ps.beats[0].VersionInfo), "node_upgrade") {
		t.Fatalf("version_info %s", ps.beats[0].VersionInfo)
	}
}

// A state of a later shared passes the validator and costs the node nothing but this one key: the rest is kept and the report is counted.
func TestAnUnknownNodeUpgradeStateIsSkippedAndCounted(t *testing.T) {
	w, ps := newP4bWorld(t)
	n := id(1)
	bad := func(h *hubv1.Heartbeat) {
		h.NodeUpgrade = &hubv1.NodeUpgrade{State: hubv1.NodeUpgradeState(77)}
		h.Qps = 12
	}
	w.tr.Take(n, hb(w, bad))
	w.tel.Offer(n, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: hb(w, bad)}})
	w.tel.BeatPass(context.Background())
	if s := string(ps.beats[0].VersionInfo); strings.Contains(s, "node_upgrade") || !strings.Contains(s, `"qps":12`) {
		t.Fatalf("version_info %s", s)
	}
	if c := w.tel.Stats()["unknown_bundle"]; c < 1 {
		t.Fatalf("counted %d", c)
	}
}

// A change of the report is written at once, not at the 30 s pace of the other fields: the rolling upgrade waits on it, and a step that
// shows the old state for half a minute would be judged on a lie.
func TestANodeUpgradeChangeIsWrittenAtOnce(t *testing.T) {
	w, ps := newP4bWorld(t)
	n := id(1)
	w.tr.Take(n, hb(w, func(h *hubv1.Heartbeat) {
		h.NodeUpgrade = &hubv1.NodeUpgrade{Target: 5, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REQUESTED}
	}))
	w.tel.BeatPass(context.Background())
	w.clk.add(5 * time.Second)
	w.tr.Take(n, hb(w, func(h *hubv1.Heartbeat) {
		h.NodeUpgrade = &hubv1.NodeUpgrade{Target: 5, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REQUESTED}
	}))
	w.tel.BeatPass(context.Background())
	if len(ps.beats) != 1 {
		t.Fatalf("the same report was written again inside 30 s: %d writes", len(ps.beats))
	}
	w.clk.add(5 * time.Second)
	w.tr.Take(n, hb(w, func(h *hubv1.Heartbeat) {
		h.NodeUpgrade = &hubv1.NodeUpgrade{Target: 5, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_FAILED, Error: "dns_down"}
	}))
	w.tel.BeatPass(context.Background())
	if len(ps.beats) != 2 || !strings.Contains(string(ps.beats[1].VersionInfo), `"state":"failed"`) {
		t.Fatalf("the change was not written at once: %d writes", len(ps.beats))
	}
}

// The error text is bounded again at the hub, whatever reaches it.
func TestNodeUpgradeErrorIsBoundedAtTheHub(t *testing.T) {
	r := upgradeReport(&hubv1.NodeUpgrade{State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_FAILED, Error: strings.Repeat("a", 500)})
	if r == nil || len(r.Error) != 64 {
		t.Fatalf("%+v", r)
	}
}
