// Package xraycore says whether a node's Xray core runs, and why not, from what the panel already holds: the node's last Heartbeat, with
// its xray_down and nft_failed faults, and the open hub alerts that date them. It is a display of data the hub wrote, not a probe of the
// process (p4b-proxy 13.1, GET /xray/releases).
package xraycore

import "time"

// State is the answer for one node. The strings are the values of the enum `core` in XrayNodeRelease.
type State string

const (
	// Running: the node reports an installed release and no fault that stops the core. It does not prove the process is up this second: the
	// agent sets xray_down from the third end of the core (or the third rewrite of a file that does not start) and clears it after a quiet hour.
	Running State = "running"
	// Stopped: the node's last Heartbeat carries a fault that leaves the core not running (see Reason). All locations of the node are
	// unhealthy then and its Redirects act as Bypass, while the agent keeps starting the core again by itself, or does so once the cause is gone.
	Stopped State = "stopped"
	// NotInstalled: the node reports no Xray release, so there is no core to run (a release arrives through bundles:fetch).
	NotInstalled State = "not_installed"
	// Unknown: the node never reported, or not recently, so neither a running core nor an alert can be trusted.
	Unknown State = "unknown"
)

// Reason says why a stopped core is stopped. The strings are the values of the enum `core_reason` in XrayNodeRelease. It is empty unless
// the state is Stopped.
type Reason string

const (
	// Crashed: the agent reports xray_down. The core ended three times in a row, or a file that does not start was rewritten three times.
	Crashed Reason = "crashed"
	// GuardOff: the agent reports nft_failed. The nftables guard is off after a failed or rejected apply, and the agent stops both slots on
	// purpose, with no xray_down fault, until a table applies again. A table that is merely missing is applied again within seconds and never
	// reaches the report, so only a table the agent could not apply shows here.
	GuardOff Reason = "guard_off"
)

// StaleAfter is how long without a Heartbeat makes a node "out of touch". It is the number of the Nodes page (STALE_AFTER_MS in
// packages/api-client/src/admin/hooks/nodes.ts: the hub waits 60 s between Heartbeats, so two missed ones, plus half of one). The page is
// TypeScript and this is Go, so a test reads that constant and holds the two equal: change both or neither.
const StaleAfter = 150 * time.Second

// Facts is what the panel holds of one node. A fault is the fact (the flag the hub wrote from the last Heartbeat's faults), and the
// *Since time only dates it: an admin who acknowledges an alert closes its row while the fault still holds, so a nil time says nothing about
// the fault.
type Facts struct {
	// LastHeartbeat is nil when the node never reported.
	LastHeartbeat *time.Time
	// Installed is the release the node reports, empty for none.
	Installed string
	// XrayDown is version_info.xray_down, and DownSince the opening of the open xray_down alert (nil when closed or not raised yet).
	XrayDown  bool
	DownSince *time.Time
	// NFTFailed is version_info.nft_failed, and GuardSince the opening of the open nft_failed alert.
	NFTFailed  bool
	GuardSince *time.Time
}

// Of decides the state and, for Stopped, the reason and since when. The order is the point: a node that has not reported recently is
// Unknown whatever an old alert or fault says (a stale report cannot say the core runs, and an alert that nobody closed may be old); a node
// with no release has no core to be down (NotInstalled beats a reason); only then do the reported faults make it Stopped.
//
// With both faults at once the reason is Crashed, then GuardOff. Crashed first, because it is the case the owner asked to see (a crafted
// certificate that ends the core), and the guard case ends with the node's own firewall table; the time is that reason's own, so the line
// never dates a crash with the opening of another alert. A clock that is wrong reads as recent, never as a fault, as contactState on the
// Nodes page does.
func Of(now time.Time, f Facts) (state State, reason Reason, since *time.Time) {
	if f.LastHeartbeat == nil || now.Sub(*f.LastHeartbeat) >= StaleAfter {
		return Unknown, "", nil
	}
	if f.Installed == "" {
		return NotInstalled, "", nil
	}
	switch {
	case f.XrayDown:
		return Stopped, Crashed, utc(f.DownSince)
	case f.NFTFailed:
		return Stopped, GuardOff, utc(f.GuardSince)
	}
	return Running, "", nil
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := t.UTC()
	return &v
}
