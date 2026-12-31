package fetch

import "testing"

// A release build adds nothing to any class: no lab host, no lab port, no private range. A lab
// build (the ctrlz_lab tag, which the P4 fault tests and the vmlab job set) adds Pebble and the
// lab's private ranges, and still refuses the loopback and the metadata address.
func TestBuildRules(t *testing.T) {
	r := extraRules()
	c, err := New(Config{Class: ClassACME})
	if err != nil {
		t.Fatal(err)
	}
	if !labBuild {
		if len(r.hosts) != 0 || len(r.ports) != 0 || len(r.private) != 0 {
			t.Fatalf("a release binary carries lab rules: %+v", r)
		}
		if c.g.hosts["pebble"] || c.g.ports["14000"] || len(c.g.private) != 0 {
			t.Fatal("a release client reaches the lab")
		}
		if err := c.g.checkAddr("10.0.0.1:443"); err == nil {
			t.Fatal("a release client dials a private address")
		}
		return
	}
	if !c.g.hosts["pebble"] || !c.g.ports["14000"] {
		t.Fatal("the lab build lacks Pebble")
	}
	if err := c.g.checkAddr("10.1.2.3:14000"); err != nil {
		t.Fatalf("the lab range is refused: %v", err)
	}
	for _, a := range []string{"127.0.0.1:443", "169.254.169.254:443", "[::1]:443"} {
		if err := c.g.checkAddr(a); err == nil {
			t.Errorf("%s allowed in the lab", a)
		}
	}
}
