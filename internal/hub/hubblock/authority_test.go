package hubblock

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func mustAuth(t *testing.T, fill byte) *Authority {
	t.Helper()
	a, err := New(bytes.Repeat([]byte{fill}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func parse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// leaf mints what a node does: a certificate for names under an intermediate, with a key of its own.
func leaf(t *testing.T, im Intermediate, dns []string, ips []net.IP) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "leaf"}, DNSNames: dns, IPAddresses: ips,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parse(t, im.DER), &key.PublicKey, im.Key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func verifies(t *testing.T, leafDER []byte, im Intermediate, rootDER []byte, name string) bool {
	t.Helper()
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(parse(t, rootDER))
	inter.AddCert(parse(t, im.DER))
	_, err := parse(t, leafDER).Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: name, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err == nil
}

func TestTheRootKeyIsAFunctionOfSecretAndTenant(t *testing.T) {
	a, b := mustAuth(t, 1), mustAuth(t, 2)
	ta, tb := uuid.MustParse("00000000-0000-7000-8000-00000000000a"), uuid.MustParse("00000000-0000-7000-8000-00000000000b")
	s1, _ := a.RootSPKI(ta)
	s2, _ := a.RootSPKI(ta)
	if !bytes.Equal(s1, s2) || len(s1) != 32 {
		t.Fatal("the same secret and tenant gave two roots")
	}
	if other, _ := a.RootSPKI(tb); bytes.Equal(s1, other) {
		t.Fatal("two accounts share a root key")
	}
	if other, _ := b.RootSPKI(ta); bytes.Equal(s1, other) {
		t.Fatal("two secrets give one root key")
	}
	if bytes.Equal(a.Epoch(), b.Epoch()) || len(a.Epoch()) != 8 || !bytes.Equal(a.Epoch(), a.Epoch()) {
		t.Fatal("the epoch does not follow the secret")
	}
	if _, err := New(make([]byte, 31)); !errors.Is(err, ErrKey) {
		t.Fatal("a short secret was taken")
	}
}

func TestTheRootIsOursOnly(t *testing.T) {
	a := mustAuth(t, 1)
	tn := uuid.New()
	r, err := a.IssueRoot(tn, now)
	if err != nil {
		t.Fatal(err)
	}
	c := parse(t, r.DER)
	want, _ := a.RootSPKI(tn)
	if !c.IsCA || c.MaxPathLen != 1 || c.MaxPathLenZero || !bytes.Equal(r.SPKI, want) {
		t.Fatalf("root: CA %v pathlen %d", c.IsCA, c.MaxPathLen)
	}
	if c.NotAfter.Sub(c.NotBefore) < 9*365*24*time.Hour || len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatal("the root's life or usage")
	}
	if c.Subject.CommonName[:18] != "Ctrl Z Block Page " || len(c.Subject.CommonName) != len("Ctrl Z Block Page ")+8 {
		t.Fatalf("subject %q", c.Subject.CommonName)
	}
}

func TestAnIntermediateSignsBlockedNamesAndNeverOurOwn(t *testing.T) {
	a := mustAuth(t, 1)
	tn := uuid.New()
	r, _ := a.IssueRoot(tn, now)
	im, err := a.IssueIntermediate(tn, r.DER, []string{"dns.ctrl-z.org", "panel.ctrl-z.org", "admin.ctrl-z.org"}, now)
	if err != nil {
		t.Fatal(err)
	}
	c := parse(t, im.DER)
	if !c.IsCA || c.MaxPathLen != 0 || !c.MaxPathLenZero || c.NotAfter.Sub(c.NotBefore) > 8*24*time.Hour {
		t.Fatalf("intermediate: CA %v pathlen %d life %s", c.IsCA, c.MaxPathLen, c.NotAfter.Sub(c.NotBefore))
	}
	critical := false
	for _, e := range c.Extensions {
		if e.Id.String() == "2.5.29.30" {
			critical = e.Critical
		}
	}
	if !critical {
		t.Fatal("the name constraints are not critical")
	}
	if !verifies(t, leaf(t, im, []string{"bank.example"}, nil), im, r.DER, "bank.example") {
		t.Fatal("a blocked name does not verify")
	}
	// Our own names, at any depth, and an IP literal, are outside what the intermediate may sign.
	for _, name := range []string{"dns.ctrl-z.org", "x.dns.ctrl-z.org", "verify.dns.ctrl-z.org", "panel.ctrl-z.org", "a.admin.ctrl-z.org"} {
		if verifies(t, leaf(t, im, []string{name}, nil), im, r.DER, name) {
			t.Fatalf("a leaf for %s verifies", name)
		}
	}
	if verifies(t, leaf(t, im, []string{"bank.example"}, []net.IP{net.ParseIP("203.0.113.9")}), im, r.DER, "bank.example") {
		t.Fatal("a leaf with an IP address verifies")
	}
}

func TestOneAccountsLeafNeverVerifiesUnderAnothersRoot(t *testing.T) {
	a := mustAuth(t, 1)
	ta, tb := uuid.New(), uuid.New()
	ra, _ := a.IssueRoot(ta, now)
	rb, _ := a.IssueRoot(tb, now)
	ia, err := a.IssueIntermediate(ta, ra.DER, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	lf := leaf(t, ia, []string{"bank.example"}, nil)
	if !verifies(t, lf, ia, ra.DER, "bank.example") {
		t.Fatal("the leaf does not verify under its own root")
	}
	if verifies(t, lf, ia, rb.DER, "bank.example") {
		t.Fatal("A's leaf verifies under B's root")
	}
	// A root of B cannot be used to sign A's intermediate, nor can a root of another key.
	if _, err := a.IssueIntermediate(ta, rb.DER, nil, now); !errors.Is(err, ErrRoot) {
		t.Fatalf("an intermediate for A under B's root: %v", err)
	}
	if _, err := mustAuth(t, 9).IssueIntermediate(ta, ra.DER, nil, now); !errors.Is(err, ErrRoot) {
		t.Fatalf("an intermediate under the root of an older block_root_key: %v", err)
	}
}

func TestAnIntermediateNeverOutlivesItsRoot(t *testing.T) {
	a := mustAuth(t, 1)
	tn := uuid.New()
	r, _ := a.IssueRoot(tn, now)
	late := r.NotAfter.Add(-24 * time.Hour)
	im, err := a.IssueIntermediate(tn, r.DER, nil, late)
	if err != nil {
		t.Fatal(err)
	}
	if parse(t, im.DER).NotAfter.After(r.NotAfter) {
		t.Fatal("the intermediate ends after its root")
	}
	if _, err := a.IssueIntermediate(tn, r.DER, nil, r.NotAfter.Add(time.Hour)); !errors.Is(err, ErrRoot) {
		t.Fatal("an intermediate under an expired root")
	}
}

// A wildcard lies inside no subtree of the host it matches, so the parent of each excluded host is excluded too. The list
// itself is read: Go's verifier refuses such a wildcard with or without the parent, so no verification here can show the
// hole, which is in OpenSSL (tools/ostrust shows it on a runner). Mutations: the parent not added, or added without its
// ".parent" form; a public suffix excluded (every block page under "co.ir" would fail); a single label excluded.
func TestAnIntermediateExcludesTheParentAWildcardWouldStandUnder(t *testing.T) {
	a := mustAuth(t, 1)
	tn := uuid.New()
	r, _ := a.IssueRoot(tn, now)
	for _, tc := range []struct {
		host    string
		parents []string
		never   []string
	}{
		{"panel.ctrl-z.org", []string{"ctrl-z.org"}, []string{"org"}},
		{"a.b.example.ir", []string{"b.example.ir"}, []string{"example.ir", "ir"}},
		{"panel.example.co.ir", []string{"example.co.ir"}, []string{"co.ir", "ir"}},
		{"ctrlz.co.ir", nil, []string{"co.ir", "ir"}},
		{"ctrl-z.org", nil, []string{"org"}},
		{"panel.github.io", nil, []string{"github.io", "io"}},
		{"panel.localhost", nil, []string{"localhost"}},
	} {
		im, err := a.IssueIntermediate(tn, r.DER, []string{tc.host}, now)
		if err != nil {
			t.Fatal(err)
		}
		got := parse(t, im.DER).ExcludedDNSDomains
		want := []string{tc.host, "." + tc.host}
		for _, p := range tc.parents {
			want = append(want, p, "."+p)
		}
		slices.Sort(want)
		sorted := slices.Clone(got)
		slices.Sort(sorted)
		if !slices.Equal(sorted, want) {
			t.Errorf("%s: excluded %v, want %v", tc.host, got, want)
		}
		for _, n := range tc.never {
			if slices.Contains(got, n) || slices.Contains(got, "."+n) {
				t.Errorf("%s: %s is excluded", tc.host, n)
			}
		}
	}
}
