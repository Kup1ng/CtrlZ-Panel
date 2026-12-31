// Package hostfw is the node file of the host firewall (p6-ops 9.5): /srv/ctrlz/hostfw/nodes.json, which the worker writes and
// `ctrlz-host firewall apply` reads as root. It holds the one format and the one judgement of it, so the writer and the reader
// cannot disagree.
//
// The reader treats the file as hostile: the worker parses outside data and a worker that ran foreign code must not widen what
// the host accepts or lets out. So a value is one plain address, a set is small, the hub's probe sets may not name a private
// address (outside a lab build), and one bad value refuses the whole file. A refusal names the rule it broke and never the
// value, because the file comes from a process that may have run foreign code (the failure text reaches the journal and an
// alert).
package hostfw

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/netclass"
)

// File limits (p6-ops 9.5).
const (
	// MaxBytes is the size of the file a reader accepts.
	MaxBytes = 64 << 10
	// MaxAddrs is the most addresses in one set.
	MaxAddrs = 64
	// MaxAge is how old written_at may be before the file no longer becomes the last loaded one, and MaxAhead how far in front
	// of the host's clock.
	MaxAge   = 3 * time.Minute
	MaxAhead = time.Minute
)

// File is the node file as it is written. Each set holds addresses without a prefix.
type File struct {
	// Nodes are the dns_advertised_ip and panel_source_ip of each pending or active node, and its dns_bind_ip when that is
	// public or equals dns_advertised_ip: the sources of TCP 4460 and UDP 123, and the chrony allow list.
	Nodes []string `json:"nodes"`
	// Sources9443 are the sources of the hub's TCP 9443: the nodes, the bound_ip of each issued enrolment, the Enroll source of
	// each enrolment that has no certificate yet.
	Sources9443 []string `json:"sources_9443"`
	// Probes are the dns_advertised_ip of each pending or active node: where the hub's prober connects (853, 443 and 53).
	Probes []string `json:"probes"`
	// RoleProbes are the free_advertised_ip of each node that has one: TCP 53 alone.
	RoleProbes []string `json:"role_probes"`
	// RetiredEnrolOpen is the enrol_open of the releases before ENROLLIP, which opened 9443 to every address. Nothing here
	// writes it and nothing reads its value. The name stays known because a file with an unknown field is refused whole:
	// during an upgrade a worker of the release before still writes it, and a refusal would freeze the sets and raise
	// host_firewall for a day. A host tool of the release before reads the missing field as false (p6-ops 9.5).
	RetiredEnrolOpen *bool     `json:"enrol_open,omitempty"`
	WrittenAt        time.Time `json:"written_at"`
}

// Sets are the four sets after the judgement, as addresses.
type Sets struct {
	Nodes, Sources9443, Probes, RoleProbes []netip.Addr
}

// Marshal writes the file the way the worker does: stable order, no space to guess at.
func Marshal(f File) ([]byte, error) {
	for _, s := range [][]string{f.Nodes, f.Sources9443, f.Probes, f.RoleProbes} {
		if len(s) > MaxAddrs {
			return nil, errors.New("hostfw: a set has more than 64 addresses")
		}
	}
	b, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxBytes {
		return nil, errors.New("hostfw: the file is over 64 KiB")
	}
	return b, nil
}

// RuleError is a refusal. Its text is a fixed rule, never a value of the file.
type RuleError struct{ Rule string }

func (e *RuleError) Error() string { return e.Rule }

func refuse(rule string) error { return &RuleError{Rule: rule} }

// Parse judges the bytes of a node file. lab lets the probe sets hold private addresses (a lab build only). An error is a
// *RuleError and the file is refused whole.
func Parse(b []byte, lab bool) (Sets, time.Time, error) {
	if len(b) > MaxBytes {
		return Sets{}, time.Time{}, refuse("nodes.json: over 64 KiB")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return Sets{}, time.Time{}, refuse("nodes.json: not the expected JSON")
	}
	if dec.More() {
		return Sets{}, time.Time{}, refuse("nodes.json: not the expected JSON")
	}
	if f.WrittenAt.IsZero() {
		return Sets{}, time.Time{}, refuse("nodes.json: written_at is missing")
	}
	var s Sets
	var err error
	if s.Nodes, err = addrs(f.Nodes, "nodes", false, lab); err != nil {
		return Sets{}, time.Time{}, err
	}
	if s.Sources9443, err = addrs(f.Sources9443, "sources_9443", false, lab); err != nil {
		return Sets{}, time.Time{}, err
	}
	if s.Probes, err = addrs(f.Probes, "probes", true, lab); err != nil {
		return Sets{}, time.Time{}, err
	}
	if s.RoleProbes, err = addrs(f.RoleProbes, "role_probes", true, lab); err != nil {
		return Sets{}, time.Time{}, err
	}
	return s, f.WrittenAt, nil
}

// addrs judges one set. Every value is one address with no prefix, unicast and neither loopback, link-local nor unspecified; at
// most 64 values; and a probe set holds no address of another class than public outside a lab build, so a forged file cannot turn
// the hub's accept toward a container or a private network.
func addrs(in []string, name string, probe, lab bool) ([]netip.Addr, error) {
	if len(in) > MaxAddrs {
		return nil, refuse("nodes.json: more than 64 addresses in " + name)
	}
	seen := map[netip.Addr]bool{}
	out := make([]netip.Addr, 0, len(in))
	for _, v := range in {
		a, err := netip.ParseAddr(v)
		if err != nil || a.Zone() != "" || a.Is4In6() {
			return nil, refuse("nodes.json: " + name + " holds a value that is not an address")
		}
		if !a.IsGlobalUnicast() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() {
			return nil, refuse("nodes.json: " + name + " holds an address that is not a unicast address")
		}
		if probe && !lab && !netclass.IsPublic(a) {
			return nil, refuse("nodes.json: " + name + " holds an address that is not public")
		}
		if seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	return out, nil
}

// Fresh says the file's own clock is believable against the host's: not older than MaxAge and not more than MaxAhead in front.
// A file that is not fresh keeps its sets (a restore stops the worker, and the nodes must keep the hub and chrony through it)
// and does not become the last loaded file.
func Fresh(writtenAt, now time.Time) bool {
	return now.Sub(writtenAt) <= MaxAge && writtenAt.Sub(now) <= MaxAhead
}

// StatePath is what `firewall apply` keeps for the worker, which reads it (the directory is mounted read-only into it) to raise or
// close the host_firewall alert (p6-ops 9.5). It is in no backup.
const StatePath = "/var/lib/ctrlz-host/firewall.json"

// StandFor is how long host_firewall stands after the last failure or the last table something else changed.
const StandFor = 24 * time.Hour

// StaleAfter is how old checked_at may be on a release before a dead timer shows as a failure.
const StaleAfter = 5 * time.Minute

// State is firewall.json. A failure names its input and the rule it broke, never a value.
type State struct {
	// CheckedAt is the end of the last run, written by every run.
	CheckedAt time.Time `json:"checked_at"`
	// Failures are the failures of the last run; empty when it was clean.
	Failures []string `json:"failures"`
	// LastFailureAt is the last run that had a failure, and TableChangedAt the last time the loaded table was not the one
	// last loaded (something else changed it).
	LastFailureAt  time.Time `json:"last_failure_at"`
	TableChangedAt time.Time `json:"table_changed_at"`
	// InputChanged is the last change of each input, by the input's name ("resolvers", "egress_proxy", "firewall.conf") and a
	// time; a value is never kept. A worker created before the last change of resolvers or egress_proxy is recreated.
	InputChanged map[string]time.Time `json:"input_changed"`
	// ListingSHA256 is the hash of `nft -s -n list table` at the last load, to find a table that something else changed.
	ListingSHA256 string `json:"listing_sha256"`
	// ChronyRestartedAt is the last try-restart of chrony, at most one a minute.
	ChronyRestartedAt time.Time `json:"chrony_restarted_at"`
	// ChronyRestartPending says the allow file changed inside the minute after a restart: the next run after it restarts chrony.
	ChronyRestartPending bool `json:"chrony_restart_pending"`
	// Sets are the sets of the last accepted node file, kept so a refused or stale file leaves the nodes their access.
	Sets *File `json:"sets,omitempty"`
}

// Standing reports whether host_firewall stands: a failure in the last run, or a failure or a changed table in the last 24
// hours; on a release also while the state is missing or older than five minutes. A zero State is a missing one.
func (s State) Standing(now time.Time, release bool) bool {
	if release && (s.CheckedAt.IsZero() || now.Sub(s.CheckedAt) > StaleAfter) {
		return true
	}
	if len(s.Failures) > 0 {
		return true
	}
	for _, t := range []time.Time{s.LastFailureAt, s.TableChangedAt} {
		if !t.IsZero() && now.Sub(t) < StandFor {
			return true
		}
	}
	return false
}
