package store

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// These tests pin the memo of the wildcard choice (PT-r1-1, PT-r2-2) with real certificates and no database: the answer is kept for appleModeTTL
// under a key of the zone and the chains, and anything that changes the key, moves the clock back or replaces the roots recomputes it. The roots
// of the state are swapped for an empty pool between two calls, so a recomputation can only answer false and a reused answer can only be true:
// which one happened is what each step reads.

// memoCert makes a self-signed root and a wildcard leaf of it that covers the three names of zone, valid around now.
func memoCert(t *testing.T, zone string, now time.Time) (root *x509.Certificate, leafPEM string) {
	t.Helper()
	ca, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "memo root"}, NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(24 * time.Hour * 3650),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	cder, err := x509.CreateCertificate(rand.Reader, ctpl, ctpl, &ca.PublicKey, ca)
	if err != nil {
		t.Fatal(err)
	}
	root, err = x509.ParseCertificate(cder)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ltpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: zone}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour * 90),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{zone, "*." + zone, "*.verify." + zone}}
	lder, err := x509.CreateCertificate(rand.Reader, ltpl, root, &k.PublicKey, ca)
	if err != nil {
		t.Fatal(err)
	}
	return root, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: lder}))
}

func TestAppleStateWildcardChoiceMemo(t *testing.T) {
	const zone = "dns.memo.example.test"
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	root, leaf := memoCert(t, zone, t0)
	real := x509.NewCertPool()
	real.AddCert(root)
	empty := x509.NewCertPool()

	// fresh is a state whose roots verify the leaf. dropRoots makes every later computation false without touching the memo.
	fresh := func() *appleState {
		a := &appleState{}
		a.setRoots(real)
		return a
	}
	dropRoots := func(a *appleState) {
		a.mu.Lock()
		a.roots = empty
		a.mu.Unlock()
	}
	check := func(a *appleState, z string, chains []string, now time.Time, want bool, why string) {
		t.Helper()
		if got := a.public(z, chains, now); got != want {
			t.Errorf("%s: public = %v, want %v", why, got, want)
		}
	}

	t.Run("no chain is no wildcard", func(t *testing.T) {
		a := fresh()
		check(a, zone, nil, t0, false, "no rows")
		if a.memo.set {
			t.Error("an empty row set was memoised, and the roots were built for it")
		}
	})

	t.Run("reused inside the TTL, recomputed after it", func(t *testing.T) {
		a := fresh()
		check(a, zone, []string{leaf}, t0, true, "first choice")
		dropRoots(a)
		check(a, zone, []string{leaf}, t0.Add(appleModeTTL-time.Second), true, "inside the TTL the answer is reused")
		check(a, zone, []string{leaf}, t0.Add(appleModeTTL), false, "at the TTL it is computed again")
	})

	t.Run("a clock moved back recomputes", func(t *testing.T) {
		a := fresh()
		check(a, zone, []string{leaf}, t0, true, "first choice")
		dropRoots(a)
		check(a, zone, []string{leaf}, t0.Add(-time.Second), false, "an earlier now is not inside the TTL")
	})

	t.Run("another zone or another row set recomputes", func(t *testing.T) {
		a := fresh()
		check(a, zone, []string{leaf}, t0, true, "first choice")
		dropRoots(a)
		check(a, "dns.other.example.test", []string{leaf}, t0.Add(time.Second), false, "another zone")
		a = fresh()
		check(a, zone, []string{leaf}, t0, true, "first choice")
		dropRoots(a)
		check(a, zone, []string{leaf, leaf}, t0.Add(time.Second), false, "a changed row set")
	})

	t.Run("the key is length-prefixed", func(t *testing.T) {
		a := fresh()
		check(a, zone, []string{leaf}, t0, true, "first choice")
		dropRoots(a)
		// The same bytes joined, split between the zone and the chain at another place: one key if the lengths were not part of it.
		check(a, zone+leaf[:10], []string{leaf[10:]}, t0.Add(time.Second), false, "the same text cut elsewhere")
	})

	t.Run("setRoots clears the memo", func(t *testing.T) {
		a := fresh()
		check(a, zone, []string{leaf}, t0, true, "first choice")
		a.setRoots(empty)
		check(a, zone, []string{leaf}, t0.Add(time.Second), false, "new roots, same rows")
	})
}
