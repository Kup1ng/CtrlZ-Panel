package hubtel

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// The join of P4b B10P (hubproxy raises and ends proxy_unreachable on its own, from the prober) and the Heartbeat path of B7 and P5 B2
// (which ends every kind of nodeKinds the first time it looks at a node, and raises the spool alert beside the faults). The kinds
// stay distinct: a Heartbeat, the first one after the hub's start included, must neither close nor raise a proxy_unreachable alert,
// or the prober's alert would end with the next Heartbeat of the node it names.
func TestAHeartbeatNeverClosesOrRaisesTheProberOwnProxyAlert(t *testing.T) {
	w, ps := newP4bWorld(t)
	n := id(1)
	beat(w, n, nil)
	beat(w, n, func(h *hubv1.Heartbeat) {
		h.SpoolDroppedRows = 5
		h.BindError = hubv1.BindError_BIND_ERROR_PROXY_FAILED
		h.Faults = []hubv1.NodeFault{hubv1.NodeFault_NODE_FAULT_NFT_FAILED, hubv1.NodeFault_NODE_FAULT_XRAY_DOWN}
	})
	beat(w, n, nil)
	for _, c := range ps.closes() {
		if strings.HasPrefix(c, string(store.HubAlertProxyUnreachable)+"/") {
			t.Fatalf("a Heartbeat closed the prober's alert: %v", ps.closes())
		}
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, k := range ps.alerts {
		if k == store.HubAlertProxyUnreachable {
			t.Fatalf("a Heartbeat raised proxy_unreachable: %v", ps.alerts)
		}
	}
}

// The Resolve and Addresses tabs of B10P read nodes.version_info by key (internal/adminapi routes_resolver.go: upstreams[].id as 32
// hex characters with healthy and latency_ms, and bind_error as one of four names). The writer is beatOf; this pins the names the two
// share, beside the spool keys of B2, so a rename on either side breaks here and not as a page that quietly shows nothing.
func TestVersionInfoKeepsTheKeysTheResolveAndAddressTabsRead(t *testing.T) {
	w := newWorld(t)
	up := []byte{0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0}
	in, err := beatOf(hb(w, func(h *hubv1.Heartbeat) {
		h.Upstreams = []*hubv1.UpstreamHealth{{Id: up, Healthy: true, LatencyMs: 42}}
		h.BindError = hubv1.BindError_BIND_ERROR_DNS_NOT_LOCAL
		h.SpoolBytes = 1
	}))
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Upstreams []struct {
			ID        string `json:"id"`
			Healthy   *bool  `json:"healthy"`
			LatencyMS *int   `json:"latency_ms"`
		} `json:"upstreams"`
		BindError  string  `json:"bind_error"`
		SpoolBytes *uint64 `json:"spool_bytes"`
	}
	if err := json.Unmarshal(in.VersionInfo, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Upstreams) != 1 || m.Upstreams[0].ID != "a1a2a3a4a5a6a7a8a9aaabacadaeafb0" || m.Upstreams[0].Healthy == nil || !*m.Upstreams[0].Healthy ||
		m.Upstreams[0].LatencyMS == nil || *m.Upstreams[0].LatencyMS != 42 {
		t.Fatalf("upstreams as the Resolve tab reads them: %+v", m.Upstreams)
	}
	if m.BindError != "dns_not_local" {
		t.Fatalf("bind_error %q, want dns_not_local", m.BindError)
	}
	if m.SpoolBytes == nil || *m.SpoolBytes != 1 {
		t.Fatal("spool_bytes is missing beside the keys of B10P")
	}
}
