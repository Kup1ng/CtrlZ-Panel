package hubtel

import (
	"strconv"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// The node_upgrade key of version_info (p7-admin-ops 10.3): where the root upgrade unit of the node stands on the version the hub asked for.
// ctrlz-admin nodes prints it and the rolling upgrade of `ctrlz upgrade` reads it to decide when a step has ended, so it is written the moment
// it changes (upgradeKey), not at the pace of the other fields.

type nodeUpgradeJSON struct {
	Target uint64 `json:"target"`
	State  string `json:"state"`
	Error  string `json:"error"`
}

// upgradeStateWord is the lower-case word of a state, never the number of an enum that a later shared may extend. "" is a state this shared
// does not define.
func upgradeStateWord(s hubv1.NodeUpgradeState) string {
	switch s {
	case hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_IDLE:
		return "idle"
	case hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REQUESTED:
		return "requested"
	case hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_OK:
		return "ok"
	case hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_ROLLED_BACK:
		return "rolled_back"
	case hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_FAILED:
		return "failed"
	case hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REFUSED:
		return "refused"
	}
	return ""
}

// upgradeReport is the key of version_info for a Heartbeat, or nil for "not reported": a node of an earlier build sends none, and a state this
// shared does not define is a later shared's, skipped by the caller and counted (G-XG-32) so one report does not cost the node its Heartbeat.
// The error text is printable ASCII of at most 64 bytes by the validator; it is cut again here so that no caller can store more.
func upgradeReport(u *hubv1.NodeUpgrade) *nodeUpgradeJSON {
	if u == nil || !wire.KnownNodeUpgradeState(u.GetState()) {
		return nil
	}
	w := upgradeStateWord(u.GetState())
	if w == "" {
		return nil
	}
	e := u.GetError()
	if len(e) > wire.MaxUpgradeError {
		e = e[:wire.MaxUpgradeError]
	}
	return &nodeUpgradeJSON{Target: u.GetTarget(), State: w, Error: e}
}

// upgradeKey is what the Heartbeat says of node_upgrade, for the "write at once" comparison of beatLoop.
func upgradeKey(h *hubv1.Heartbeat) string {
	r := upgradeReport(h.NodeUpgrade)
	if r == nil {
		return ""
	}
	return r.State + ":" + strconv.FormatUint(r.Target, 10) + ":" + r.Error
}

// p7Beat counts a node_upgrade this shared does not define. The rest of the message is judged as usual.
func (t *Telemetry) p7Beat(h *hubv1.Heartbeat) {
	if h.NodeUpgrade != nil && upgradeReport(h.NodeUpgrade) == nil {
		t.unknownBundle.add()
	}
}
