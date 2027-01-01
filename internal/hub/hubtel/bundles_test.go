package hubtel

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// sevStore remembers the severity each kind was raised at.
type sevStore struct {
	*p4bStore
	sev map[store.HubAlertKind]string
}

func (s *sevStore) HubAlert(ctx context.Context, sev string, k store.HubAlertKind, p map[string]string) error {
	s.mu.Lock()
	if s.sev == nil {
		s.sev = map[store.HubAlertKind]string{}
	}
	s.sev[k] = sev
	s.mu.Unlock()
	return s.fakeStore.HubAlert(ctx, sev, k, p)
}

// The P6 keys of version_info are what internal/adminapi parseNodeBundleInfo reads; a rename on either side would show as a missing value on the
// Nodes page and never as an error, so the keys and their words are pinned here.
func TestVersionInfoCarriesTheBundleRootAndOSKeys(t *testing.T) {
	w, ps := newP4bWorld(t)
	n := id(1)
	w.tr.Take(n, hb(w, func(h *hubv1.Heartbeat) {
		h.Bundles = []*hubv1.BundleReport{
			{Kind: signv1.Kind_KIND_GEOIP, Version: 202611250000, State: hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY, InstalledVersion: 202611250000},
			{Kind: signv1.Kind_KIND_OS_DEBS, Version: 202611260000, State: hubv1.BundleReportState_BUNDLE_REPORT_STATE_FAILED, Code: "no_space"},
		}
		h.RootVersion = 3
		h.RootZone = &hubv1.RootZoneReport{State: hubv1.RootZoneState_ROOT_ZONE_STATE_STALE_ONLINE, Serial: 2026112500, ExpiresAt: 1798000000}
		h.RebootRequired = true
		h.OsVersion = "ubuntu-24.04.1"
	}))
	w.tel.BeatPass(context.Background())
	if len(ps.beats) != 1 {
		t.Fatalf("%d writes", len(ps.beats))
	}
	var got map[string]any
	if err := json.Unmarshal(ps.beats[0].VersionInfo, &got); err != nil {
		t.Fatal(err)
	}
	b, _ := got["bundles"].([]any)
	if len(b) != 2 {
		t.Fatalf("bundles %v", got["bundles"])
	}
	first := b[0].(map[string]any)
	if first["kind"] != "geoip" || first["state"] != "ready" || first["version"].(float64) != 202611250000 || first["installed_version"].(float64) != 202611250000 {
		t.Fatalf("first bundle %v", first)
	}
	second := b[1].(map[string]any)
	if second["kind"] != "os_debs" || second["state"] != "failed" || second["code"] != "no_space" {
		t.Fatalf("second bundle %v", second)
	}
	rz, _ := got["root_zone"].(map[string]any)
	if rz["state"] != "stale_online" || rz["serial"].(float64) != 2026112500 || rz["expires_at"].(float64) != 1798000000 {
		t.Fatalf("root_zone %v", got["root_zone"])
	}
	if got["root_version"].(float64) != 3 || got["reboot_required"] != true || got["os_version"] != "ubuntu-24.04.1" {
		t.Fatalf("version_info %s", ps.beats[0].VersionInfo)
	}
}

// A Heartbeat of a node ahead of this shared (a kind or a state it adds) costs the node its other fields never: the item is skipped and counted
// and the rest is kept (SH14-r1-3).
func TestAnUnknownBundleKindOrStateIsSkippedAndCounted(t *testing.T) {
	w, ps := newP4bWorld(t)
	n := id(1)
	w.tr.Take(n, hb(w, func(h *hubv1.Heartbeat) {
		h.Bundles = []*hubv1.BundleReport{
			{Kind: signv1.Kind(99), Version: 5, State: hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY},
			{Kind: signv1.Kind_KIND_NODE, Version: 6, State: hubv1.BundleReportState(77)},
			{Kind: signv1.Kind_KIND_UNBOUND, Version: 7, State: hubv1.BundleReportState_BUNDLE_REPORT_STATE_FETCHING},
		}
		h.RootZone = &hubv1.RootZoneReport{State: hubv1.RootZoneState(9)}
		h.RootVersion = 2
	}))
	w.tel.Offer(n, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: hb(w, func(h *hubv1.Heartbeat) {
		h.Bundles = []*hubv1.BundleReport{{Kind: signv1.Kind(99), Version: 5, State: hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY}}
		h.RootZone = &hubv1.RootZoneReport{State: hubv1.RootZoneState(9)}
	})}})
	w.tel.BeatPass(context.Background())
	var got struct {
		Bundles     []bundleJSON  `json:"bundles"`
		RootZone    *rootZoneJSON `json:"root_zone"`
		RootVersion uint64        `json:"root_version"`
	}
	if err := json.Unmarshal(ps.beats[0].VersionInfo, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Bundles) != 1 || got.Bundles[0].Kind != "unbound" || got.RootZone != nil || got.RootVersion != 2 {
		t.Fatalf("kept %+v", got)
	}
	if c := w.tel.Stats()["unknown_bundle"]; c < 2 {
		t.Fatalf("counted %d", c)
	}
}

// The four faults of P6 are alerts of their own kind with the severity of 6.6, keyed by the node, and end like the P4b ones.
func TestTheFourRootAndHostFaultsRaiseTheirKindsWithTheirSeverity(t *testing.T) {
	w := newWorld(t)
	ps := &sevStore{p4bStore: newP4bStore()}
	w.fs = ps.fakeStore
	w.tel = New(Config{Trackers: w.tr, Store: ps, Outside: ps, Directory: w.dir, Now: w.clk.now})
	n := id(1)
	want := map[hubv1.NodeFault]struct {
		kind store.HubAlertKind
		sev  string
	}{
		hubv1.NodeFault_NODE_FAULT_ROOT_REFUSED:        {store.HubAlertRootRefused, "warning"},
		hubv1.NodeFault_NODE_FAULT_ROOT_ZONE_REFUSED:   {store.HubAlertRootZoneRefused, "warning"},
		hubv1.NodeFault_NODE_FAULT_ROOT_STALE_ISOLATED: {store.HubAlertRootStaleIsolated, "critical"},
		hubv1.NodeFault_NODE_FAULT_HOST_FILTER:         {store.HubAlertHostFilter, "warning"},
	}
	var faults []hubv1.NodeFault
	for f := range want {
		faults = append(faults, f)
	}
	beat(w, n, nil)
	beat(w, n, func(h *hubv1.Heartbeat) { h.Faults = faults })
	ps.mu.Lock()
	raised := map[store.HubAlertKind]string{}
	for k, sev := range ps.sev {
		raised[k] = sev
	}
	ps.mu.Unlock()
	for _, x := range want {
		if raised[x.kind] != x.sev {
			t.Fatalf("%s raised at %q, want %q", x.kind, raised[x.kind], x.sev)
		}
		if !store.HubAlertIsNodeKind(x.kind) {
			t.Fatalf("%s is not closed by node_alert_close", x.kind)
		}
	}
	before := len(ps.closes())
	beat(w, n, nil) // the condition is gone: the wait of NodeClearAfter starts
	if len(ps.closes()) != before {
		t.Fatal("closed before NodeClearAfter")
	}
	w.clk.add(NodeClearAfter + time.Second)
	beat(w, n, nil)
	if len(ps.closes()) != before+len(faults) {
		t.Fatalf("closed %d, want %d", len(ps.closes())-before, len(faults))
	}
}
