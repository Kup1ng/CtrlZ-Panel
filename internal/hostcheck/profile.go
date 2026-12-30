package hostcheck

import "fmt"

// The one place where the memory of a host becomes a Compose profile (p6-ops 9.11). `install`, `install --restore` and
// scripts/select-profile.sh follow it; `restore full` and `upgrade` choose nothing and keep what compose.env holds. A test runs the
// script over the same sizes and fails when the two disagree.

// The profiles, smallest first. Each is a file deploy/compose/profiles/<name>.env.
const (
	ProfileMini     = "mini"
	ProfileSmall    = "small"
	ProfileStandard = "standard"
)

// The lower edge of each profile in KiB, the unit of MemTotal in /proc/meminfo.
const (
	// MiniMinMemKiB is the floor of an install, 5.5 GiB. A server sold as 6 GB reports less than 6 GiB of MemTotal, since the
	// firmware and the kernel keep a part (the owner's reads 5925 MiB), so the edge is below it and leaves a hypervisor that keeps
	// a little more its room.
	MiniMinMemKiB = 5<<20 + 1<<19
	// StandardMinMemKiB is 12 GiB.
	StandardMinMemKiB = 12 << 20
)

// HostShareMiB is what a profile leaves to everything that is not a container: the kernel, systemd with journald and udevd, sshd,
// chrony, dockerd with containerd and its shims, the host tool, and the page cache of their files. A test node at rest, with its two
// services and Docker, used about 470 MiB (Plan.md, T-374); this is about twice that. The budget test of internal/lint adds it to
// the container limits.
const HostShareMiB = 896

// Profiles are the names in order of size.
func Profiles() []string { return []string{ProfileMini, ProfileSmall, ProfileStandard} }

// rank is the place of a profile in Profiles, from 1; 0 is a name that is no profile.
func rank(name string) int {
	for i, p := range Profiles() {
		if p == name {
			return i + 1
		}
	}
	return 0
}

// KnownProfile says whether name is a profile.
func KnownProfile(name string) bool { return rank(name) != 0 }

// ProfileFor is the largest profile a host with this much memory may run, "" below the floor.
func ProfileFor(memKiB int64) string {
	switch {
	case memKiB >= StandardMinMemKiB:
		return ProfileStandard
	case memKiB >= MinMemKiB:
		return ProfileSmall
	case memKiB >= MiniMinMemKiB:
		return ProfileMini
	}
	return ""
}

// ChooseProfile is the profile of a new compose.env: ProfileFor when want is empty, else want, which may name a smaller profile
// than the memory allows and never a larger one.
func ChooseProfile(want string, memKiB int64) (string, *Refusal) {
	allowed := ProfileFor(memKiB)
	if allowed == "" {
		// In MiB and not in rounded GiB: a host just under the floor must not read "has 5.5 GiB, needs 5.5".
		return "", &Refusal{CodeResources, fmt.Sprintf("this host has %d MiB of memory; the panel needs at least %d MiB (5.5 GiB), which a server sold as 6 GB has",
			memKiB/1024, int64(MiniMinMemKiB)/1024)}
	}
	if want == "" {
		return allowed, nil
	}
	if !KnownProfile(want) {
		return "", &Refusal{CodeResources, "the profile is mini, small or standard"}
	}
	if rank(want) > rank(allowed) {
		return "", &Refusal{CodeResources, fmt.Sprintf("this host has %d MiB of memory, which allows --profile %s at most, not %s",
			memKiB/1024, allowed, want)}
	}
	return want, nil
}
