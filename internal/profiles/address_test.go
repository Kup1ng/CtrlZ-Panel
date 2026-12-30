package profiles

import "testing"

// The save path refuses what the profile blob refuses: an IPv4-mapped address as an IPv6 one, however it is spelled. Mutant:
// parseIP takes it (the Redirect target then keeps the whole profile from the nodes).
func TestParseIPRefusesAMappedIPv4AsIPv6(t *testing.T) {
	for _, s := range []string{"::ffff:192.0.2.7", "::ffff:c000:207", "0:0:0:0:0:ffff:192.0.2.7", "::FFFF:192.0.2.7"} {
		if parseIP(s, false) {
			t.Errorf("%s was taken as an IPv6 address", s)
		}
		if parseIP(s, true) {
			t.Errorf("%s was taken as an IPv4 address", s)
		}
	}
	for _, s := range []string{"2001:db8::1", "::192.0.2.7", "::1", "64:ff9b::192.0.2.7"} {
		if !parseIP(s, false) {
			t.Errorf("%s is an IPv6 address", s)
		}
	}
}
