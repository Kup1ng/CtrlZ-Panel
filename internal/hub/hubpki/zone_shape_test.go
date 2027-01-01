package hubpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

// T345F-SEC-R6-3: the node tells a private zone's bundle from a public chain by the shape of its CA (zonekeys.zoneCA in the node
// repository): a self-signed CA with critical permitted-DNS-domain constraints that name the zone exactly, and a leaf with exactly one
// non-wildcard name, the zone. If this output drifted (constraints not critical, an upper-case or dotted zone, a second plain name),
// every node would read its private zone as public, probe it against the system roots and see every peer down. The node tests hold a
// vector made by this code (internal/agent/zonekeys/testdata); this test pins the shape on this side, for a CA of one zone and a CA of
// the two zones of a domain-change window.
func TestIssuedShapeIsWhatTheNodeTakesAsAZoneCA(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, zones := range map[string][]string{
		"one zone":  {"dns.example.net"},
		"two zones": {"dns.example.net", "dns.old.example"},
	} {
		t.Run(name, func(t *testing.T) {
			ca, err := IssueZoneCA(key, zones, now)
			if err != nil {
				t.Fatal(err)
			}
			c := ca.Cert()
			if !c.IsCA || !c.PermittedDNSDomainsCritical || c.CheckSignatureFrom(c) != nil {
				t.Fatalf("the zone CA is not a self-signed CA with critical name constraints: %+v", c.PermittedDNSDomains)
			}
			for _, z := range zones {
				if z != strings.ToLower(z) || strings.HasSuffix(z, ".") {
					t.Fatalf("zone %q is not lower case and without a dot", z)
				}
				if !slices.Contains(c.PermittedDNSDomains, z) {
					t.Errorf("the CA does not permit %q exactly: %v", z, c.PermittedDNSDomains)
				}
				leaf, err := ca.IssueLeaf(z, now)
				if err != nil {
					t.Fatal(err)
				}
				var plain []string
				for _, n := range leaf.Names {
					if !strings.HasPrefix(n, "*.") {
						plain = append(plain, n)
					}
				}
				if len(plain) != 1 || plain[0] != z {
					t.Errorf("the leaf of %q has non-wildcard names %v, want exactly the zone", z, plain)
				}
			}
		})
	}
}
