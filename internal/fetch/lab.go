//go:build ctrlz_lab

package fetch

import "net/netip"

// labBuild: see release.go.
const labBuild = true

// extraRules is the whole of the lab's exception (p6-ops 6.5): Pebble's host and port, and the
// private ranges of the lab network the VMs and Pebble sit on. This file is built only with the
// ctrlz_lab tag, so the strings below are absent from a release binary.
func extraRules() rules {
	return rules{
		hosts: []string{"pebble"},
		ports: []string{"14000"},
		private: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("172.16.0.0/12"),
			netip.MustParsePrefix("192.168.0.0/16"),
		},
	}
}
