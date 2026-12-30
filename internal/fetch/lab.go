//go:build ctrlz_lab

package fetch

import (
	"crypto/x509"
	"net/netip"
	"os"
)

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

// labRootsEnv names a PEM file with the roots of the lab's test CA: the one Pebble's API answers under (its minica root)
// and the one it issues from. It is the same variable internal/certcheck reads in a lab build. The name is not compiled
// into a release binary.
const labRootsEnv = "CTRLZ_LAB_ROOTS_FILE"

// addLabRoots lets a lab build's client trust Pebble's API, which the image's bundle never could.
func addLabRoots(p *x509.CertPool) {
	if path := os.Getenv(labRootsEnv); path != "" {
		if b, err := os.ReadFile(path); err == nil {
			p.AppendCertsFromPEM(b)
		}
	}
}
