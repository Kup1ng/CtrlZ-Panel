package store

import "testing"

// Mutant: a mapped address is left in the IPv6 value (the profile that holds it stays frozen), moved over an IPv4 value that is
// set (the user's IPv4 answer changes), or a real IPv6 address is touched.
func TestFoldMapped(t *testing.T) {
	for _, c := range []struct{ name, v4, v6, want4, want6 string }{
		{"mapped, no IPv4", "", "::ffff:192.0.2.7", "192.0.2.7", ""},
		{"mapped prefix before something else", "", "::ffff:c000:207", "", "::ffff:c000:207"},
		{"mapped beside an IPv4", "198.51.100.1", "::ffff:192.0.2.7", "198.51.100.1", ""},
		{"real IPv6", "192.0.2.1", "2001:db8::1", "192.0.2.1", "2001:db8::1"},
		{"the deprecated compatible form is an IPv6 address", "", "::192.0.2.7", "", "::192.0.2.7"},
		{"nothing", "", "", "", ""},
	} {
		if v4, v6 := foldMapped(c.v4, c.v6); v4 != c.want4 || v6 != c.want6 {
			t.Errorf("%s: (%q, %q), want (%q, %q)", c.name, v4, v6, c.want4, c.want6)
		}
	}
}

// Mutant: the prefix length is kept as it was (a /120 of the mapped form is no IPv4 prefix), or a subnet shorter than the
// mapping is turned into one.
func TestFoldMappedSubnet(t *testing.T) {
	for _, c := range []struct{ name, v4, v6, want4, want6 string }{
		{"a mapped /120", "", "::ffff:192.0.2.0/120", "192.0.2.0/24", ""},
		{"a mapped host", "", "::ffff:192.0.2.7/128", "192.0.2.7/32", ""},
		{"beside an IPv4 subnet", "198.51.100.0/24", "::ffff:192.0.2.0/120", "198.51.100.0/24", ""},
		{"shorter than the mapping", "", "::/64", "", "::/64"},
		{"a real IPv6 subnet", "", "2001:db8::/56", "", "2001:db8::/56"},
	} {
		if v4, v6 := foldMappedSubnet(c.v4, c.v6); v4 != c.want4 || v6 != c.want6 {
			t.Errorf("%s: (%q, %q), want (%q, %q)", c.name, v4, v6, c.want4, c.want6)
		}
	}
}

// Mutant: one of the two address pairs of an options row is left out, so the block response or ECS stays compiled wrongly.
func TestFoldMappedOptions(t *testing.T) {
	o := OptionsRow{BlockV6: "::ffff:192.0.2.7", ECSV6: "::ffff:198.51.100.0/120"}
	foldMappedOptions(&o)
	if o.BlockV4 != "192.0.2.7" || o.BlockV6 != "" || o.ECSV4 != "198.51.100.0/24" || o.ECSV6 != "" {
		t.Errorf("block (%q, %q), ECS (%q, %q)", o.BlockV4, o.BlockV6, o.ECSV4, o.ECSV6)
	}
}
