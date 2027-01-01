package hostcheck

import (
	"strings"
	"testing"
)

// The memory of a host and the profile it gets, at both sides of each edge. The owner's panel server reads 5925 MiB.
//
// Mutations: an edge moved by one KiB or written in MiB; >= turned to >; the floor left at the 7.5 GiB of small.
func TestProfileForAtBothSidesOfEachEdge(t *testing.T) {
	for _, c := range []struct {
		mem  int64
		want string
	}{
		{0, ""},
		{4 << 20, ""},
		{5767167, ""},
		{5767168, "mini"},
		{6067412, "mini"}, // MemTotal of the owner's panel server
		{6 << 20, "mini"},
		{7864319, "mini"},
		{7864320, "small"},
		{8 << 20, "small"},
		{12582911, "small"},
		{12582912, "standard"},
		{64 << 20, "standard"},
	} {
		if got := ProfileFor(c.mem); got != c.want {
			t.Errorf("%d KiB: %q, want %q", c.mem, got, c.want)
		}
	}
}

// --profile may name a smaller profile than the memory allows and never a larger one, and below the floor nothing is taken.
//
// Mutations: the rank comparison turned round or made >=; an unknown name accepted; the floor skipped for a named profile.
func TestChooseProfile(t *testing.T) {
	for _, c := range []struct {
		want string
		mem  int64
		got  string // "" for a refusal
	}{
		{"", 6067412, "mini"},
		{"mini", 6067412, "mini"},
		{"small", 6067412, ""},
		{"standard", 6067412, ""},
		{"mini", 7864320, "mini"},
		{"small", 7864320, "small"},
		{"standard", 12582911, ""},
		{"mini", 64 << 20, "mini"},
		{"small", 64 << 20, "small"},
		{"standard", 64 << 20, "standard"},
		{"huge", 64 << 20, ""},
		{"mini", 5767167, ""},
		{"", 5767167, ""},
	} {
		got, r := ChooseProfile(c.want, c.mem)
		if c.got == "" {
			if r == nil || r.Code != CodeResources || got != "" {
				t.Errorf("--profile %q on %d KiB: %q %v, want a refusal with code %d", c.want, c.mem, got, r, CodeResources)
			}
			continue
		}
		if r != nil || got != c.got {
			t.Errorf("--profile %q on %d KiB: %q %v, want %q", c.want, c.mem, got, r, c.got)
		}
	}
}

// The refusals name the numbers in MiB, so that a host just under the floor does not read "has 5.5 GiB, needs 5.5".
//
// Mutations: the memory or the floor left out of the text; the memory printed in rounded GiB.
func TestTheRefusalsOfTheMemoryNameTheNumbers(t *testing.T) {
	_, r := ChooseProfile("", 5767167)
	if r == nil || r.Reason != "this host has 5631 MiB of memory; the panel needs at least 5632 MiB (5.5 GiB), which a server sold as 6 GB has" {
		t.Errorf("under the floor: %v", r)
	}
	_, r = ChooseProfile("small", 5925<<10)
	if r == nil || r.Reason != "this host has 5925 MiB of memory, which allows --profile mini at most, not small" {
		t.Errorf("a profile too large: %v", r)
	}
	_, r = ChooseProfile("huge", 64<<20)
	if r == nil || !strings.Contains(r.Reason, "mini, small or standard") {
		t.Errorf("an unknown name: %v", r)
	}
}

// Step 1 of `install` refuses on the memory before anything changes: under the floor, and a --profile the memory does not allow.
// A profile that the host's compose.env already holds is not judged.
//
// Mutations: the memory check of Install removed; KeptProfile ignored, so a repair install over a server that runs small on
// 5925 MiB is refused; Profile ignored.
func TestInstallRefusesAProfileTheMemoryDoesNotAllow(t *testing.T) {
	at := func(mem int64, profile, kept string) *Refusal {
		f := goodInstall()
		f.MemKiB, f.Profile, f.KeptProfile = mem, profile, kept
		return Install(f)
	}
	if r := at(MiniMinMemKiB, "", ""); r != nil {
		t.Errorf("the floor is refused: %v", r)
	}
	for _, r := range []*Refusal{at(MiniMinMemKiB-1, "", ""), at(MiniMinMemKiB-1, "", "small"), at(5925<<10, "small", ""), at(5925<<10, "small", "mini"), at(MinMemKiB, "standard", "")} {
		if r == nil || r.Code != CodeResources {
			t.Errorf("got %v, want a refusal with code %d", r, CodeResources)
		}
	}
	if r := at(5925<<10, "small", "small"); r != nil {
		t.Errorf("a repair install over a server that runs small on 5925 MiB is refused: %v", r)
	}
}

// A compose.env is kept by install, so a --profile it does not hold would change nothing: refused under its own code. A second SSH
// port and a port other than 22 are refused, 22 alone and an unknown set are not. Mutations: either refusal removed, or the profile
// judged on a host with no compose.env.
func TestInstallRefusesAKeptProfileAndAClosedSSHPort(t *testing.T) {
	with := func(mut func(*InstallFacts)) *Refusal {
		f := goodInstall()
		mut(&f)
		return Install(f)
	}
	for name, c := range map[string]struct {
		mut  func(*InstallFacts)
		code int
	}{
		"another profile":   {func(f *InstallFacts) { f.ComposeEnv, f.KeptProfile, f.Profile = true, "small", "mini" }, CodeProfileKept},
		"no kept profile":   {func(f *InstallFacts) { f.ComposeEnv, f.Profile = true, "mini" }, CodeProfileKept},
		"the same profile":  {func(f *InstallFacts) { f.ComposeEnv, f.KeptProfile, f.Profile = true, "small", "small" }, 0},
		"no compose.env":    {func(f *InstallFacts) { f.Profile = "mini" }, 0},
		"port 2222":         {func(f *InstallFacts) { f.SSHPorts = []int{2222} }, CodeSSHPort},
		"ports 22 and 2222": {func(f *InstallFacts) { f.SSHPorts = []int{22, 2222} }, CodeSSHPort},
		"port 22":           {func(f *InstallFacts) { f.SSHPorts = []int{22} }, 0},
		"no port read":      {func(f *InstallFacts) { f.SSHUnread = true }, 0},
	} {
		r := with(c.mut)
		if (r == nil) != (c.code == 0) || (r != nil && r.Code != c.code) {
			t.Errorf("%s: %v, want code %d", name, r, c.code)
		}
	}
}
