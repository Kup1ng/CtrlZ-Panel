package hostcheck

import "testing"

const ubuntu = "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n"

func good() Facts { return Facts{Euid: 0, OSRelease: ubuntu, Arch: "amd64", PID1: "systemd"} }

func TestBasicAcceptsAnUbuntu2404Host(t *testing.T) {
	if r := Basic(good()); r != nil {
		t.Fatalf("a good host was refused: %v", r)
	}
	f := good()
	f.OSRelease = "ID='ubuntu'\nVERSION_ID=24.04\n" // quoting does not matter
	if r := Basic(f); r != nil {
		t.Errorf("single quotes and no quotes: %v", r)
	}
}

func TestEachCheckRefusesWithItsOwnCodeAndInOrder(t *testing.T) {
	mut := func(m func(*Facts)) Facts { f := good(); m(&f); return f }
	cases := []struct {
		name string
		f    Facts
		code int
	}{
		{"not root", mut(func(f *Facts) { f.Euid = 1000 }), CodeNotRoot},
		{"Windows euid", mut(func(f *Facts) { f.Euid = -1 }), CodeNotRoot},
		{"Ubuntu 22.04", mut(func(f *Facts) { f.OSRelease = "ID=ubuntu\nVERSION_ID=\"22.04\"\n" }), CodeNotUbuntu},
		{"Ubuntu 26.04", mut(func(f *Facts) { f.OSRelease = "ID=ubuntu\nVERSION_ID=\"26.04\"\n" }), CodeNotUbuntu},
		{"Debian", mut(func(f *Facts) { f.OSRelease = "ID=debian\nVERSION_ID=\"12\"\n" }), CodeNotUbuntu},
		{"a derivative that says it is like Ubuntu", mut(func(f *Facts) { f.OSRelease = "ID=pop\nID_LIKE=ubuntu\nVERSION_ID=\"24.04\"\n" }), CodeNotUbuntu},
		{"no os-release", mut(func(f *Facts) { f.OSRelease = "" }), CodeNotUbuntu},
		{"arm64", mut(func(f *Facts) { f.Arch = "arm64" }), CodeNotAMD64},
		{"init is not systemd", mut(func(f *Facts) { f.PID1 = "sh" }), CodeNoSystemd},
		// Several faults at once: the first in the order is reported.
		{"not root and not Ubuntu", mut(func(f *Facts) { f.Euid = 5; f.OSRelease = "" }), CodeNotRoot},
		{"not Ubuntu and not amd64", mut(func(f *Facts) { f.OSRelease = ""; f.Arch = "arm64" }), CodeNotUbuntu},
	}
	for _, c := range cases {
		r := Basic(c.f)
		if r == nil || r.Code != c.code {
			t.Errorf("%s: got %v, want code %d", c.name, r, c.code)
		}
	}
}

func TestAValueFromTheFileIsShownShortAndSafe(t *testing.T) {
	r := Basic(Facts{Euid: 0, OSRelease: "ID=\x1b[2Jevil_______________________________\nVERSION_ID=1\n", Arch: "amd64", PID1: "systemd"})
	if r == nil {
		t.Fatal("accepted")
	}
	for _, c := range []byte(r.Reason) {
		if c < 0x20 || c > 0x7e {
			t.Errorf("reason carries byte %#x: %q", c, r.Reason)
		}
	}
	if len(r.Reason) > 120 {
		t.Errorf("reason is %d bytes", len(r.Reason))
	}
}

func goodInstall() InstallFacts {
	return InstallFacts{
		Basic: Facts{Euid: 0, OSRelease: "ID=ubuntu\nVERSION_ID=\"24.04\"\n", Arch: "amd64", PID1: "systemd"},
		NCPU:  2, MemKiB: MinMemKiB, FreeDiskGiB: 40,
	}
}

func TestInstallRefusalsInTheOrderOf93(t *testing.T) {
	if r := Install(goodInstall()); r != nil {
		t.Fatalf("a good host is refused: %v", r)
	}
	type c struct {
		name string
		mut  func(*InstallFacts)
		code int
	}
	cases := []c{
		{"not root", func(f *InstallFacts) { f.Basic.Euid = 1000 }, CodeNotRoot},
		{"root hash", func(f *InstallFacts) { f.RootHashMismatch = true }, CodeRootHash},
		{"grant", func(f *InstallFacts) { f.GrantMissing = "catalog" }, CodeGrant},
		{"archive", func(f *InstallFacts) { f.ArchiveError = "signature" }, CodeArchive},
		{"cpu", func(f *InstallFacts) { f.NCPU = 1 }, CodeResources},
		{"memory", func(f *InstallFacts) { f.MemKiB = MiniMinMemKiB - 1 }, CodeResources},
		{"disk", func(f *InstallFacts) { f.FreeDiskGiB = 39 }, CodeResources},
		{"tcp port", func(f *InstallFacts) { f.TCPInUse = []int{9443} }, CodePortsInUse},
		{"udp port", func(f *InstallFacts) { f.UDPInUse = []int{123} }, CodePortsInUse},
		{"clock", func(f *InstallFacts) { f.ClockBeforeCreated = true }, CodeClock},
		{"engine", func(f *InstallFacts) { f.EnginePackages = []string{"docker.io"} }, CodeEngine},
		{"daemon.json", func(f *InstallFacts) { f.DaemonJSONForeign = true }, CodeDaemonJSON},
		{"subnet", func(f *InstallFacts) { f.SubnetsInUse = []string{"10.213.77.0/24"} }, CodeSubnetInUse},
	}
	for _, tc := range cases {
		f := goodInstall()
		tc.mut(&f)
		r := Install(f)
		if r == nil || r.Code != tc.code {
			t.Errorf("%s: %v, want code %d", tc.name, r, tc.code)
		}
	}
	// The first refusal wins.
	f := goodInstall()
	f.Basic.Arch = "arm64"
	f.NCPU = 1
	if r := Install(f); r.Code != CodeNotAMD64 {
		t.Errorf("order: %v", r)
	}
}

func TestInstallOnAnInstalledHostSkipsDiskPortsAndSubnets(t *testing.T) {
	f := goodInstall()
	f.OwnInstalled = true
	f.FreeDiskGiB = 1
	f.TCPInUse = []int{80, 443, 9443, 4460}
	f.UDPInUse = []int{123}
	f.SubnetsInUse = []string{"10.213.78.0/24"}
	if r := Install(f); r != nil {
		t.Fatalf("our own ports and subnets are refused: %v", r)
	}
	f.NCPU = 1
	if r := Install(f); r == nil {
		t.Fatal("the CPU floor is skipped on an installed host")
	}
}

func TestRestoreLeavesOutTheGrantCheck(t *testing.T) {
	f := goodInstall()
	f.GrantMissing = "policy"
	f.Restore = true
	if r := Install(f); r != nil {
		t.Fatalf("%v", r)
	}
}
