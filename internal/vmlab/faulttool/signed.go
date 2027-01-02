package main

// Signed names of the lab's authority. The node kit of the night asks the node's own Unbound for real signed names
// (example.com, ietf.org) and wants them authenticated, and the lab has neither those names nor their signatures. So the
// authority signs a few names with keys of its own, and each node gets the DS of each as a trust anchor of that name: the
// validation is the real one, only the root of trust is the lab's.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// signedZone is one name that is its own signed zone: its apex holds the key, an address and an SOA.
type signedZone struct {
	name string // lower case, with the final dot
	key  *dns.DNSKEY
	priv crypto.Signer
}

// newSignedZone derives the key from the name, so that the DS lines printed before the authority starts, and after it is
// started again, are of the keys it signs with. The names are made up for a lab that no network reaches: there is nothing to
// keep secret.
func newSignedZone(name string) (*signedZone, error) {
	name = dns.CanonicalName(name)
	if _, ok := dns.IsDomainName(name); !ok || name == "." {
		return nil, fmt.Errorf("a signed name is not a domain name")
	}
	seed := sha256.Sum256([]byte("ctrlz vmlab signed name\x00" + name))
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), seed[:])
	if err != nil {
		return nil, fmt.Errorf("the key of a signed name: %w", err)
	}
	pub, err := priv.PublicKey.Bytes()
	if err != nil {
		return nil, fmt.Errorf("the public key of a signed name: %w", err)
	}
	key := &dns.DNSKEY{Hdr: header(name, dns.TypeDNSKEY, authorityTTL), Flags: dns.ZONE | dns.SEP, Protocol: 3,
		// The wire form of the key is the two coordinates alone, without the leading 0x04 of the uncompressed point.
		Algorithm: dns.ECDSAP256SHA256, PublicKey: base64.StdEncoding.EncodeToString(pub[1:])}
	return &signedZone{name: name, key: key, priv: priv}, nil
}

// signedZones reads a comma-separated list of names.
func signedZones(list string) ([]*signedZone, error) {
	var out []*signedZone
	for _, n := range strings.Split(list, ",") {
		z, err := newSignedZone(n)
		if err != nil {
			return nil, err
		}
		out = append(out, z)
	}
	return out, nil
}

// signedReply answers a name that is signed here: its key, its address and its SOA with their signatures. Any other type is
// NODATA without a proof of absence, which a validator refuses; nothing in the lab asks for one.
func (z *signedZone) reply(m *dns.Msg, q dns.Question, answer []byte, dnssec bool) error {
	var rr dns.RR
	switch q.Qtype {
	case dns.TypeDNSKEY:
		k := *z.key
		k.Hdr = header(q.Name, dns.TypeDNSKEY, authorityTTL)
		rr = &k
	case dns.TypeA:
		rr = &dns.A{Hdr: header(q.Name, dns.TypeA, authorityTTL), A: answer}
	case dns.TypeSOA:
		rr = &dns.SOA{Hdr: header(q.Name, dns.TypeSOA, authorityTTL), Ns: "ns." + z.name, Mbox: "lab.invalid.",
			Serial: 1, Refresh: 1800, Retry: 900, Expire: 604800, Minttl: negativeTTL}
	default:
		return nil
	}
	m.Answer = []dns.RR{rr}
	if !dnssec {
		return nil
	}
	now := time.Now()
	sig := &dns.RRSIG{Hdr: header(q.Name, dns.TypeRRSIG, authorityTTL), TypeCovered: q.Qtype, Algorithm: z.key.Algorithm,
		Labels: uint8(dns.CountLabel(z.name)), OrigTtl: authorityTTL, KeyTag: z.key.KeyTag(), SignerName: z.name,
		// A day back, so that a node whose clock is behind the client's still takes it.
		Inception: uint32(now.Add(-24 * time.Hour).Unix()), Expiration: uint32(now.Add(30 * 24 * time.Hour).Unix())}
	if err := sig.Sign(z.priv, []dns.RR{rr}); err != nil {
		return fmt.Errorf("signing: %w", err)
	}
	m.Answer = append(m.Answer, sig)
	return nil
}

func (a *authority) signedZone(name string) *signedZone {
	i := slices.IndexFunc(a.signed, func(z *signedZone) bool { return z.name == name })
	if i < 0 {
		return nil
	}
	return a.signed[i]
}

// cmdAnchors prints the trust anchor of each signed name, in the form Unbound reads from its trust-anchor file.
func cmdAnchors(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("anchors", flag.ContinueOnError)
	list := fs.String("signed", "", "the signed names, comma separated")
	if err := parse(fs, args); err != nil || *list == "" {
		return errUsage
	}
	zones, err := signedZones(*list)
	if err != nil {
		return err
	}
	for _, z := range zones {
		ds := z.key.ToDS(dns.SHA256)
		fmt.Fprintf(stdout, "%s IN DS %d %d %d %s\n", z.name, ds.KeyTag, ds.Algorithm, ds.DigestType, ds.Digest)
	}
	return nil
}
