package hubtel

import (
	"strconv"
	"strings"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// The P6 keys of version_info (p6-ops 7.4): the bundles a node was told to fetch, its root version, its local root zone and its OS state.
// A Heartbeat of a node from before P6 carries none, and the keys are then empty or zero, which the admin's readers take as "not reported".

// maxBundleReports is the most items of Heartbeat.bundles the hub keeps: the validator holds a message to the same number (a kind at most once,
// the six fetchable kinds), so a longer list is already refused before it gets here.
const maxBundleReports = wire.MaxBundleItems

type bundleJSON struct {
	Kind             string `json:"kind"`
	Version          uint64 `json:"version"`
	State            string `json:"state"`
	Code             string `json:"code"`
	InstalledVersion uint64 `json:"installed_version"`
}

type rootZoneJSON struct {
	State     string `json:"state"`
	Serial    uint32 `json:"serial"`
	ExpiresAt int64  `json:"expires_at"`
}

// bundleKindWord is the word of a fetchable kind. The proto name would do, but a word of our own does not change when a later shared renames
// or adds a value, and an unknown kind is skipped by the caller before this is asked.
func bundleKindWord(k signv1.Kind) string {
	switch k {
	case signv1.Kind_KIND_GEOIP:
		return "geoip"
	case signv1.Kind_KIND_DNSROOT:
		return "dnsroot"
	case signv1.Kind_KIND_NODE:
		return "node"
	case signv1.Kind_KIND_XRAY:
		return "xray"
	case signv1.Kind_KIND_UNBOUND:
		return "unbound"
	case signv1.Kind_KIND_OS_DEBS:
		return "os_debs"
	}
	return ""
}

func bundleStateWord(s hubv1.BundleReportState) string {
	switch s {
	case hubv1.BundleReportState_BUNDLE_REPORT_STATE_FETCHING:
		return "fetching"
	case hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY:
		return "ready"
	case hubv1.BundleReportState_BUNDLE_REPORT_STATE_FAILED:
		return "failed"
	}
	return ""
}

func rootZoneStateWord(s hubv1.RootZoneState) string {
	switch s {
	case hubv1.RootZoneState_ROOT_ZONE_STATE_NONE:
		return "none"
	case hubv1.RootZoneState_ROOT_ZONE_STATE_FRESH:
		return "fresh"
	case hubv1.RootZoneState_ROOT_ZONE_STATE_STALE_ONLINE:
		return "stale_online"
	case hubv1.RootZoneState_ROOT_ZONE_STATE_STALE_ISOLATED:
		return "stale_isolated"
	}
	return ""
}

// bundleReports turns Heartbeat.bundles into the rows of version_info. An item whose kind or state this shared does not define is a later
// shared's and is skipped (SH14-r1-3); the count of the skipped is returned so the caller can count them. Never nil, so the key is a list.
func bundleReports(in []*hubv1.BundleReport) (out []bundleJSON, skipped int) {
	out = []bundleJSON{}
	for _, b := range in {
		kind, state := bundleKindWord(b.GetKind()), bundleStateWord(b.GetState())
		if kind == "" || state == "" || !wire.KnownBundleKind(b.GetKind()) || !wire.KnownBundleState(b.GetState()) {
			skipped++
			continue
		}
		if len(out) == maxBundleReports {
			skipped++
			continue
		}
		out = append(out, bundleJSON{Kind: kind, Version: b.GetVersion(), State: state, Code: b.GetCode(), InstalledVersion: b.GetInstalledVersion()})
	}
	return out, skipped
}

// rootZoneReport is the root zone key, or nil for a node that reports none or a state this shared does not define.
func rootZoneReport(r *hubv1.RootZoneReport) *rootZoneJSON {
	if r == nil || !wire.KnownRootZoneState(r.GetState()) {
		return nil
	}
	w := rootZoneStateWord(r.GetState())
	if w == "" {
		return nil
	}
	return &rootZoneJSON{State: w, Serial: r.GetSerial(), ExpiresAt: r.GetExpiresAt()}
}

// bundleKey is what a Heartbeat says of the P6 keys that are written the moment they change, with the bound of p4bKey: an admin who asks a node
// for a bundle sees the node's answer in seconds, and a root that was refused shows at once.
func bundleKey(h *hubv1.Heartbeat) string {
	var sb strings.Builder
	rows, _ := bundleReports(h.Bundles)
	for _, b := range rows {
		sb.WriteString(b.Kind + ":" + strconv.FormatUint(b.Version, 10) + ":" + b.State + ":" + b.Code + ":" + strconv.FormatUint(b.InstalledVersion, 10) + ";")
	}
	sb.WriteString("|" + strconv.FormatUint(h.RootVersion, 10) + "|" + strconv.FormatBool(h.RebootRequired) + "|" + h.OsVersion)
	if z := rootZoneReport(h.RootZone); z != nil {
		sb.WriteString("|" + z.State)
	}
	return sb.String()
}

// p6Beat counts what a Heartbeat says that this shared does not define (a bundle report of a later kind or state, a root zone state above
// the four). The rest of the message is judged as usual and nothing about it is an error of the node (SH14-r1-3).
func (t *Telemetry) p6Beat(h *hubv1.Heartbeat) {
	if _, skipped := bundleReports(h.Bundles); skipped > 0 {
		t.unknownBundle.add()
	}
	if h.RootZone != nil && rootZoneReport(h.RootZone) == nil {
		t.unknownBundle.add()
	}
}
