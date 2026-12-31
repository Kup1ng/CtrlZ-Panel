package hostfw

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func read(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// only fails when the directory holds another name than the node file: a temporary file left behind would pile up on the host.
func only(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 || ents[0].Name() != FileName {
		t.Fatalf("the directory holds %v, want %s alone", ents, FileName)
	}
}

// Mutation: not removing the temporary name first fails the write after a killed worker, for good (O_EXCL); writing without
// the rename leaves the temporary file.
func TestWriteFileReplacesAndSurvivesALeftOver(t *testing.T) {
	dir := t.TempDir()
	if Intact(dir) || !Present(dir) || Present(filepath.Join(dir, "absent")) {
		t.Fatal("an empty directory is present and holds no intact file")
	}
	if err := WriteFile(dir, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, tempName), []byte("half a fi"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(dir, []byte("two")); err != nil {
		t.Fatal(err)
	}
	if got := read(t, dir); got != "two" || !Intact(dir) {
		t.Fatalf("the file is %q", got)
	}
	only(t, dir)
}

// A directory at the name cannot be replaced. Mutation: reporting success, or leaving the temporary file, fails here.
func TestWriteFileFailsWhenADirectoryStandsInItsPlace(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, FileName), 0o755); err != nil {
		t.Fatal(err)
	}
	if Intact(dir) {
		t.Fatal("a directory is no intact file")
	}
	if err := WriteFile(dir, []byte("x")); err == nil {
		t.Fatal("a write over a directory succeeded")
	}
	only(t, dir)
}

// TestPanelSource holds the conditions of p6-ops 9.5 one by one. Each case fails when its condition is left out of
// PanelSource, and the two of the DNS bind address fail when it is dropped again for being that address: Build does not
// add a private bind address, so the node would be in no set once its certificate is issued. A public source is kept only
// when it is the address the admin wrote: without that a node that calls from a third public address is shut out after its
// certificate, and with any public source kept a shared NAT would be let in unasked.
func TestPanelSource(t *testing.T) {
	ip := netip.MustParseAddr
	adv := ip("185.12.64.7")
	proxies := []netip.Addr{ip("10.0.0.6"), ip("185.12.64.8"), {}, ip("fd00::6")}
	for _, c := range []struct{ what, from, want, bound string }{
		{"a private path", "10.20.0.7", "10.20.0.7", ""},
		{"a private IPv6 path", "fd00::7", "fd00::7", ""},
		{"carrier NAT space is not public", "100.64.1.2", "100.64.1.2", ""},
		{"a public source", "185.12.64.99", "", ""},
		{"the private DNS bind address, seen by Enroll", "10.0.0.5", "10.0.0.5", ""},
		{"the private DNS bind address, IPv4-mapped", "::ffff:10.0.0.5", "10.0.0.5", ""},
		{"the DNS advertised address", "185.12.64.7", "", ""},
		{"a proxy bind address", "10.0.0.6", "", ""},
		{"a proxy address over IPv6", "fd00::6", "", ""},
		{"loopback", "127.0.0.1", "", ""},
		{"link local", "fe80::1", "", ""},
		{"a form the column refuses", "64:ff9b::a00:1", "", ""},
		{"a public source the admin named", "185.12.64.99", "185.12.64.99", "185.12.64.99"},
		{"a public IPv6 source the admin named", "2a01:4f8::99", "2a01:4f8::99", "2a01:4f8::99"},
		{"a public source, another address named", "185.12.64.99", "", "185.12.64.98"},
		{"the named address, IPv4-mapped", "::ffff:185.12.64.99", "185.12.64.99", "185.12.64.99"},
		{"a proxy address the admin named", "185.12.64.8", "", "185.12.64.8"},
		{"the DNS address the admin named", "185.12.64.7", "", "185.12.64.7"},
	} {
		var bound netip.Addr
		if c.bound != "" {
			bound = ip(c.bound)
		}
		got := PanelSource(ip(c.from), adv, bound, proxies)
		want := netip.Addr{}
		if c.want != "" {
			want = ip(c.want)
		}
		if got != want {
			t.Errorf("%s: %s gave %v, want %v", c.what, c.from, got, want)
		}
	}
	if got := PanelSource(netip.Addr{}, adv, netip.Addr{}, nil); got.IsValid() {
		t.Errorf("no source gave %v", got)
	}
	// A lab node listens and advertises on one private address, and dials from it: it is a DNS address, held by the sets already.
	if got := PanelSource(ip("10.9.0.1"), ip("10.9.0.1"), ip("10.9.0.1"), nil); got.IsValid() {
		t.Errorf("the one address of a lab node gave %v", got)
	}
}
