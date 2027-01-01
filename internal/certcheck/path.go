package certcheck

import (
	"bytes"
	"crypto/x509"
	"slices"
	"strings"
)

// What is stored, sent to the nodes and written for Caddy is built from the path the verifier proved, never copied from
// the upload (finding node-keys-1). The verifier takes the upload's other certificates as an unordered pool, so it passes
// a bundle in any order, with duplicates and with strangers, while a node takes a bundle only when each certificate is
// signed by the one after it (Ctrl Z Node zonekeys). A bundle every node refuses would leave encrypted DNS with no
// certificate from the day the old leaf ends.

// servedPath picks the chain to serve from the paths x509.Verify found, each leaf first and anchor last. The anchor is
// left out: a client holds its roots itself, and a node from before T345F pinned any self-signed CA it was sent.
//
// A cross-signed intermediate gives several paths. The one that uses most of what the upload carries wins, so a
// cross-signature the admin or the authority put in the bundle is kept while it still verifies, and is dropped by itself
// once it, or the root behind it, no longer does. Between paths of one length the certificates listed first in the upload
// win, so the answer does not depend on the order the verifier happened to try.
//
// Nil means there is no path a node would take.
func servedPath(paths [][]*x509.Certificate, upload []*x509.Certificate) []*x509.Certificate {
	var best []*x509.Certificate
	var bestAt []int
	for _, p := range paths {
		if len(p) < 2 {
			continue // no issuer above the leaf: the leaf itself is in the pool of anchors, which no public root is
		}
		p = p[:len(p)-1]
		if !linked(p) {
			continue
		}
		at := make([]int, len(p))
		for i, c := range p {
			at[i] = slices.IndexFunc(upload, c.Equal)
		}
		if best == nil || len(p) > len(best) || len(p) == len(best) && slices.Compare(at, bestAt) < 0 {
			best, bestAt = p, at
		}
	}
	return best
}

// linked is the node's rule for a chain: every certificate is signed by the next. Go's verifier holds it for its own
// paths today; it is stated here, where the bytes are chosen, because the node is what has to take them.
func linked(chain []*x509.Certificate) bool {
	for i := 0; i+1 < len(chain); i++ {
		if chain[i].CheckSignatureFrom(chain[i+1]) != nil {
			return false
		}
	}
	return true
}

// exactZoneNames says whether the SANs are the three names of the zone, each once. It reads them as a node does: sorted as
// they are written, then compared without case. A leaf that covers the zone and repeats a name, or writes one in a mixed
// case that sorts elsewhere, is one every node refuses, so the panel must not take it either.
func exactZoneNames(sans []string, zone string) bool {
	got := slices.Sorted(slices.Values(sans))
	want := ZoneNames(zone)
	slices.Sort(want)
	return slices.EqualFunc(got, want, func(g, w string) bool { return strings.ToLower(g) == w })
}

// NamesNotExact says that the leaf of a stored chain covers the zone and is still refused for how its names are written
// (exactZoneNames). The hub asks it to tell such a row, which names the fault in an alert, from a row that is simply for
// another zone.
func NamesNotExact(chainPEM []byte, zone string) bool {
	chain, err := ParseChain(bytes.TrimSpace(chainPEM))
	if err != nil || len(chain) == 0 {
		return false
	}
	names := make([]string, len(chain[0].DNSNames))
	for i, n := range chain[0].DNSNames {
		names[i] = strings.ToLower(n)
	}
	return CoversZone(names, zone) && !exactZoneNames(chain[0].DNSNames, zone)
}
