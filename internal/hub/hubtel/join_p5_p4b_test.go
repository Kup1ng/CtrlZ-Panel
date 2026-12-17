package hubtel

import (
	"encoding/json"
	"testing"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// The join of P5 B2 (the spool fields of a Heartbeat) and P4b B7 (bind_error and the Xray fields): one Heartbeat carrying both reaches
// nodes.version_info whole, and neither side's key displaces the other's. The merge of beat.go put the two sets of fields into one
// struct by hand, so this keeps a later edit of either side from dropping the other's.
func TestOneHeartbeatCarriesTheSpoolFieldsAndTheP4bFieldsIntoVersionInfo(t *testing.T) {
	w := newWorld(t)
	h := hb(w, func(h *hubv1.Heartbeat) {
		h.SpoolBytes, h.SpoolDroppedRows = 8192, 50
		h.BindError, h.XrayVersion = hubv1.BindError_BIND_ERROR_PROXY_FAILED, "v26.10.31"
		h.Proxy = &hubv1.ProxyState{Listening: true, OpenConnections: 3}
	})
	in, err := beatOf(h)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(in.VersionInfo, &m); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{"spool_bytes": 8192.0, "spool_dropped_rows": 50.0, "bind_error": "proxy_failed", "xray_version": "v26.10.31"} {
		if m[k] != want {
			t.Errorf("version_info[%q] = %v, want %v", k, m[k], want)
		}
	}
	if _, ok := m["proxy"]; !ok {
		t.Error("version_info lost the proxy object")
	}
	// The one Offer reads the spool count and the p4b faults side by side: a spool that dropped rows raises its own alert and a fault
	// of B7 raises its own, so two alerts for one Heartbeat and not one.
	w.tel.Offer(id(1), &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: hb(w, func(h *hubv1.Heartbeat) { h.SpoolDroppedRows = 1 })}})
	before := len(w.tel.alerts)
	w.tel.Offer(id(1), &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: hb(w, func(h *hubv1.Heartbeat) {
		h.SpoolDroppedRows = 9
		h.Faults = []hubv1.NodeFault{hubv1.NodeFault_NODE_FAULT_NFT_FAILED}
	})}})
	if got := len(w.tel.alerts) - before; got != 2 {
		t.Fatalf("one Heartbeat with a rise in spool_dropped_rows and an NFT fault queued %d alerts, want 2", got)
	}
}
