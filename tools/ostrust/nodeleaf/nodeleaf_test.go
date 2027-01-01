package nodeleaf

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubblock"
)

const testName = "blocked-site.test"

// issuer is an intermediate as the hub makes it, with its key, and a leaf key as a node's.
func issuer(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, *ecdsa.PrivateKey) {
	t.Helper()
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	auth, err := hubblock.New(secret)
	if err != nil {
		t.Fatal(err)
	}
	tenant := uuid.New()
	root, err := auth.IssueRoot(tenant, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	im, err := auth.IssueIntermediate(tenant, root.DER, []string{"panel.ostrust.test"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	inter, err := x509.ParseCertificate(im.DER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return inter, im.Key, key
}

func parse(t *testing.T, ders [][]byte) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	for _, der := range ders {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

// The leaf that tools/ostrust serves has the form of a node's, which testdata/node-leaf.txt holds. Mutations: another life or
// backdate, another key usage or extended usage, an extension more, the common name left out, the intermediate not sent.
func TestMintHasTheFormOfANodesLeaf(t *testing.T) {
	inter, issuerKey, key := issuer(t)
	for _, name := range []string{testName, "another-name.test"} {
		cert, err := Mint(Named(name), time.Now(), inter, issuerKey, key)
		if err != nil {
			t.Fatal(err)
		}
		got := Describe(name, parse(t, cert.Certificate))
		if !slices.Equal(got, Form()) {
			t.Fatalf("the leaf of %s has the form\n%s\nand testdata/node-leaf.txt holds\n%s", name, strings.Join(got, "\n"), strings.Join(Form(), "\n"))
		}
	}
}

// Form is a list a judge compares line by line, so each change that a node could make to its leaf has to show in it. Mutations:
// a field that Describe leaves out, or an alternative name of a kind it drops.
func TestDescribeShowsEachChangeOfALeaf(t *testing.T) {
	inter, issuerKey, key := issuer(t)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	weak, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	type change struct {
		edit func(*x509.Certificate)
		pub  crypto.PublicKey
	}
	cases := map[string]change{
		"a longer life":          {edit: func(c *x509.Certificate) { c.NotAfter = c.NotAfter.Add(time.Hour) }},
		"no backdate":            {edit: func(c *x509.Certificate) { c.NotBefore = c.NotBefore.Add(Backdate) }},
		"a key usage more":       {edit: func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageKeyEncipherment }},
		"no key usage":           {edit: func(c *x509.Certificate) { c.KeyUsage = 0 }},
		"client authentication":  {edit: func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth) }},
		"an unknown usage":       {edit: func(c *x509.Certificate) { c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3}} }},
		"a second name":          {edit: func(c *x509.Certificate) { c.DNSNames = append(c.DNSNames, "other.test") }},
		"another name":           {edit: func(c *x509.Certificate) { c.DNSNames = []string{"other.test"} }},
		"an address":             {edit: func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv4(192, 0, 2, 1)} }},
		"a name of another kind": {edit: func(c *x509.Certificate) { c.URIs = []*url.URL{{Scheme: "https", Host: testName}} }},
		"no common name":         {edit: func(c *x509.Certificate) { c.Subject = pkix.Name{} }},
		"another common name":    {edit: func(c *x509.Certificate) { c.Subject.CommonName = "other.test" }},
		"an organisation":        {edit: func(c *x509.Certificate) { c.Subject.Organization = []string{"x"} }},
		"a CA":                   {edit: func(c *x509.Certificate) { c.IsCA = true }},
		"no basic constraints":   {edit: func(c *x509.Certificate) { c.BasicConstraintsValid = false }},
		"an extension more": {edit: func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: []byte{5, 0}}}
		}},
		"a P-384 key": {pub: &p384.PublicKey},
		"an RSA key":  {pub: &weak.PublicKey},
	}
	describe := func(c change) []string {
		tmpl, err := template(Named(testName), time.Now(), inter.NotAfter)
		if err != nil {
			t.Fatal(err)
		}
		if c.edit != nil {
			c.edit(tmpl)
		}
		var pub crypto.PublicKey = &key.PublicKey
		if c.pub != nil {
			pub = c.pub
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, inter, pub, issuerKey)
		if err != nil {
			t.Fatal(err)
		}
		return Describe(testName, parse(t, [][]byte{der, inter.Raw}))
	}
	if got := describe(change{}); !slices.Equal(got, Form()) {
		t.Fatalf("the unchanged template has the form\n%s", strings.Join(got, "\n"))
	}
	for name, c := range cases {
		if got := describe(c); slices.Equal(got, Form()) {
			t.Errorf("%s does not show in the form", name)
		}
	}

	cert, err := Mint(Named(testName), time.Now(), inter, issuerKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sent := parse(t, cert.Certificate)
	for name, chain := range map[string][]*x509.Certificate{
		"no intermediate":        sent[:1],
		"the intermediate twice": {sent[0], sent[1], sent[1]},
		"nothing":                nil,
	} {
		if slices.Equal(Describe(testName, chain), Form()) {
			t.Errorf("%s does not show in the form", name)
		}
	}
	other, _, _ := issuer(t)
	if slices.Equal(Describe(testName, []*x509.Certificate{sent[0], other}), Form()) {
		t.Error("an intermediate that did not sign the leaf does not show in the form")
	}
}
