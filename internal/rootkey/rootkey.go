// Package rootkey holds the root KSKs the panel trusts for the DNS root zone, compiled in (p6-ops 8.2).
//
// The list is the one place that says which root keys exist. The worker proves a fetched or uploaded root zone against Anchors, and the
// release builder holds the `dns-root-data` of a bundle to KSKs (internal/release), so the two cannot disagree about what a root key is.
// The node does not read this list: it trusts the `dns-root-data` of its own signed bundle (p6-ops 8.3).
package rootkey

import (
	"encoding/hex"

	"github.com/Kup1ng/CtrlZ-Shared/rootzone"
)

// CurrentTag is the key tag of the root KSK that signs since 2026-10-11 (p6-ops finding 5). A trust list without it does not validate the
// root, so no bundle that carries one ships.
const CurrentTag = 38696

// KSK names one root key by the DS record IANA publishes for it (digest type 2, SHA-256). The tag alone is 16 bits and names no key, so
// a check by tag would pass a DS of this tag made for another key.
type KSK struct {
	Tag       uint16
	Algorithm uint8
	// Digest is the DS digest in lower-case hex.
	Digest string
}

// KSKs is the current root KSK and the one before it, which IANA still publishes and which `dns-root-data` may still list. The tag 20326
// goes when a release drops it. It is a function and not a variable so no code can widen the list at run time.
func KSKs() []KSK {
	return []KSK{
		{CurrentTag, 8, "683d2d0acb8c9b712a1948b27f741219298d0a450d612c483af444a4c0fb2b16"},
		{20326, 8, "e06d44b80b8f1d39a95c0b0d7c65d08458e880409bbc683457104237c7f8ec8d"},
	}
}

// Anchors is KSKs in the form shared/rootzone takes. rootzone.Check trusts every anchor it is given, which is why the list is closed.
func Anchors() []rootzone.Anchor {
	ks := KSKs()
	out := make([]rootzone.Anchor, 0, len(ks))
	for _, k := range ks {
		d, err := hex.DecodeString(k.Digest)
		if err != nil || len(d) != 32 {
			// The literals above are fixed and a test reads them back; a broken one must not become an anchor with an empty digest.
			continue
		}
		out = append(out, rootzone.Anchor{Tag: k.Tag, Algorithm: k.Algorithm, DigestType: 2, Digest: d})
	}
	return out
}
