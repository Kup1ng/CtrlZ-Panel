// Package xraycore says whether a node's Xray core runs, from what the panel already holds: the node's last Heartbeat, with its
// xray_down fault, and the open xray_down alert that dates it. It is a display of data the hub wrote, not a probe of the process (p4b-proxy 13.1, GET /xray/releases).
package xraycore

import "time"

// State is the answer for one node. The strings are the values of the enum `core` in XrayNodeRelease.
type State string

const (
	// Running: the node reports an installed release and no xray_down fault. It does not prove the process is up this second: the agent
	// sets the fault from the third end of the core (or the third rewrite of a file that does not start) and clears it after a quiet hour.
	Running State = "running"
	// Stopped: the node's last Heartbeat carries the xray_down fault. All locations of the node are unhealthy then
	// and its Redirects act as Bypass, while the agent keeps starting the core again by itself.
	Stopped State = "stopped"
	// NotInstalled: the node reports no Xray release, so there is no core to run (a release arrives through bundles:fetch).
	NotInstalled State = "not_installed"
	// Unknown: the node never reported, or not recently, so neither a running core nor an alert can be trusted.
	Unknown State = "unknown"
)

// StaleAfter is how long without a Heartbeat makes a node "out of touch". It is the number of the Nodes page (STALE_AFTER_MS in
// packages/api-client/src/admin/hooks/nodes.ts: the hub waits 60 s between Heartbeats, so two missed ones, plus half of one). The page is
// TypeScript and this is Go, so a test reads that constant and holds the two equal: change both or neither.
const StaleAfter = 150 * time.Second

// Of decides the state. The order is the point: a node that has not reported recently is Unknown whatever an old alert or version says
// (a stale report cannot say the core runs, and an alert that nobody closed may be old); a node with no release has no core to be down;
// only then does the reported xray_down fault make it Stopped. The fault, not the alert row, is the fact: an admin who acknowledges the
// alert closes the row while the fault still holds. since is when the open alert was opened, set for Stopped only and nil when the alert
// is closed or not raised yet.
//
// A clock that is wrong reads as recent, never as a fault, as contactState on the Nodes page does.
func Of(now time.Time, lastHeartbeat *time.Time, installed string, faultDown bool, downSince *time.Time) (state State, since *time.Time) {
	if lastHeartbeat == nil || now.Sub(*lastHeartbeat) >= StaleAfter {
		return Unknown, nil
	}
	if installed == "" {
		return NotInstalled, nil
	}
	if faultDown {
		if downSince == nil {
			return Stopped, nil
		}
		t := downSince.UTC()
		return Stopped, &t
	}
	return Running, nil
}
