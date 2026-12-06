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
