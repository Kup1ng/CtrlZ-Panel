package hostcheck

import (
	"fmt"
	"strings"
)

// The refusals of p6-ops 9.3 step 1 after the four of Basic. The codes do not change: an owner's script reads them. 30 to 32 are
// the restore, the lock and "the operator said no" of the host tool, so these go around them.
const (
	CodeRootHash    = 24
	CodeGrant       = 25
	CodeArchive     = 26
	CodeResources   = 27
	CodePortsInUse  = 28
	CodeClock       = 29
	CodeEngine      = 33
	CodeDaemonJSON  = 34
	CodeSubnetInUse = 35
)

// The floors of D31 (p6-ops 9.3 step 1). The floor of the memory is MiniMinMemKiB (profile.go).
const (
	MinCPUs = 2
	// MinMemKiB is where the profile small begins (7.5 GiB). It was the floor of an install before the profile mini, and the name
	// is what `adopt check` reads for its note about a server below it.
	MinMemKiB     = 7864320
	MinFreeDiskGB = 40
)

// InstallPorts are the host ports an install needs free: 80, 443, 9443 and 4460 over TCP and 123 over UDP.
func InstallPorts() (tcp, udp []int) { return []int{80, 443, 4460, 9443}, []int{123} }

// ForeignEngines are the packages of a container engine from another source (docker.io, podman-docker, containerd and runc of
// Ubuntu): the Docker of the release's debs/ replaces none of them.
func ForeignEngines() []string { return []string{"docker.io", "podman-docker", "containerd", "runc"} }

// InstallFacts is what the checks after the four judge, read once (hostops.ReadInstallFacts) and judged as a value.
type InstallFacts struct {
	Basic Facts
	// RootHashMismatch: the hash of the --root file is not the one given. GrantMissing names a role ("policy" or "catalog") whose
	// grant in that root does not name this host's key. ArchiveError is the reason the archive's first entry does not verify.
	RootHashMismatch bool
	GrantMissing     string
	ArchiveError     string

	NCPU        int
	MemKiB      int64
	FreeDiskGiB int64
	// Profile is --profile, "" when it was not given; KeptProfile is the CTRLZ_PROFILE of a compose.env that the host already has,
	// which the install keeps.
	Profile     string
	KeptProfile string
	// OwnInstalled says /opt/ctrlz/current exists: the disk, the ports and the subnets are then our own and are not checked.
	OwnInstalled bool
	TCPInUse     []int
	UDPInUse     []int
	// ClockBeforeCreated: the host's clock is earlier than the manifest's created_at.
	ClockBeforeCreated bool
	// EnginePackages are the installed packages among ForeignEngines.
	EnginePackages []string
	// DaemonJSONForeign: /etc/docker/daemon.json exists and is not the one the installer wrote.
	DaemonJSONForeign bool
	// SubnetsInUse are the fixed subnets of Compose that a route of the host already holds.
	SubnetsInUse []string
	// Restore leaves out the grant check (the old keys are brought by P7 9.6).
	Restore bool
}

// Install runs the refusals in the order of 9.3 step 1 and returns the first, or nil. Nothing is touched before they all pass.
func Install(f InstallFacts) *Refusal {
	if r := Basic(f.Basic); r != nil {
		return r
	}
	if f.RootHashMismatch {
		return &Refusal{CodeRootHash, "the root file does not have the hash you gave with --root-hash: copy root.json from the offline machine again"}
	}
	if !f.Restore && f.GrantMissing != "" {
		return &Refusal{CodeGrant, fmt.Sprintf("the %s grant of this root does not name this host's %s_key: make the root from `ctrlz-host keys` of this host", f.GrantMissing, f.GrantMissing)}
	}
	if f.ArchiveError != "" {
		return &Refusal{CodeArchive, "the first entry of the release file does not verify against the root: " + f.ArchiveError}
	}
	if f.NCPU < MinCPUs {
		return &Refusal{CodeResources, fmt.Sprintf("this host has %d CPUs; the panel needs at least %d", f.NCPU, MinCPUs)}
	}
	// A profile that is kept is not judged: an existing server runs it already, whatever the rule says about a new one.
	want := f.Profile
	if want == f.KeptProfile {
		want = ""
	}
	if _, r := ChooseProfile(want, f.MemKiB); r != nil {
		return r
	}
	if !f.OwnInstalled && f.FreeDiskGiB < MinFreeDiskGB {
		return &Refusal{CodeResources, fmt.Sprintf("this host has %d GiB of free disk; the panel needs at least %d", f.FreeDiskGiB, MinFreeDiskGB)}
	}
	if !f.OwnInstalled {
		tcp, udp := InstallPorts()
		if p := firstIn(tcp, f.TCPInUse); p != 0 {
			return &Refusal{CodePortsInUse, fmt.Sprintf("TCP port %d is in use on this host", p)}
		}
		if p := firstIn(udp, f.UDPInUse); p != 0 {
			return &Refusal{CodePortsInUse, fmt.Sprintf("UDP port %d is in use on this host", p)}
		}
	}
	if f.ClockBeforeCreated {
		return &Refusal{CodeClock, "this host's clock is earlier than the release was made: set the time (the panel has no time source before chrony starts)"}
	}
	if len(f.EnginePackages) > 0 {
		return &Refusal{CodeEngine, "a container engine from another source is installed (" + strings.Join(f.EnginePackages, ", ") + "): remove it; the release brings its own Docker"}
	}
	if f.DaemonJSONForeign {
		return &Refusal{CodeDaemonJSON, "/etc/docker/daemon.json exists and is not ours: move it away, the installer writes its own"}
	}
	if !f.OwnInstalled && len(f.SubnetsInUse) > 0 {
		return &Refusal{CodeSubnetInUse, "a subnet of the Compose networks is already in use on this host: " + strings.Join(f.SubnetsInUse, ", ")}
	}
	return nil
}

func firstIn(want, have []int) int {
	for _, w := range want {
		for _, h := range have {
			if w == h {
				return w
			}
		}
	}
	return 0
}
