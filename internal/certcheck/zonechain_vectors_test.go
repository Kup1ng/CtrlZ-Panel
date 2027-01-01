package certcheck_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// testdata/zone-chain.json is the agreement between what the panel serves and what a node takes (finding node-keys-1). The
// bytes are fixed so that the same file can be run through zonekeys.Open in the Node repository; until then the node's rules
// are written out in the file and held here by nodeTakes. Write it again with
//
//	go test -run TestZoneChainVectors ./internal/certcheck -zone-chain-update
var updateZoneChain = flag.Bool("zone-chain-update", false, "write testdata/zone-chain.json again")

const zoneChainFile = "testdata/zone-chain.json"

type zoneChain struct {
	About     string    `json:"about"`
	NodeRules []string  `json:"node_rules"`
	Now       time.Time `json:"now"`
	Zone      string    `json:"zone"`
	LeafSeed  string    `json:"leaf_scalar_is_sha256_of"`
	// Certificates holds each PEM block once; a case names them, and its bytes are the blocks joined in that order.
	Certificates map[string]string `json:"certificates"`
	Cases        []zoneChainCase   `json:"cases"`
}

func (v *zoneChain) pem(t *testing.T, names []string) string {
	t.Helper()
	var b strings.Builder
	for _, n := range names {
		if v.Certificates[n] == "" {
			t.Fatalf("no certificate %q", n)
		}
		b.WriteString(v.Certificates[n])
	}
	return b.String()
}

type zoneChainCase struct {
	Name    string   `json:"name"`
	Trusted []string `json:"trusted"` // the public roots of this case
	// Upload is what an admin uploads, and what a panel from before the fix stored.
	Upload []string `json:"upload"`
	// Refused is the panel's answer for an upload it does not take: "invalid" or "not_public".
	Refused string `json:"panel_refuses,omitempty"`
	// Chain is what the panel stores and sends.
	Chain []string `json:"chain,omitempty"`
	// NodeTakesUpload is the node's answer for the upload sent as it is.
	NodeTakesUpload bool `json:"node_takes_upload"`
}

// leafKeyOf is the leaf's key: derived from a published text, so the file holds no private key.
func leafKeyOf(t *testing.T, seed string) *ecdsa.PrivateKey {
	t.Helper()
	d := sha256.Sum256([]byte(seed))
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// nodeTakes is zonekeys.Open of the Node repository for one live zone, without the seal.
func nodeTakes(chainPEM string, key *ecdsa.PrivateKey, zone string, now time.Time) bool {
	var chain []*x509.Certificate
	rest := []byte(chainPEM)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return false
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return false
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 || len(chain) > 8 || !key.PublicKey.Equal(chain[0].PublicKey) {
		return false
	}
	for i := 0; i+1 < len(chain); i++ {
		if chain[i].CheckSignatureFrom(chain[i+1]) != nil {
			return false
		}
	}
	sans := slices.Sorted(slices.Values(chain[0].DNSNames))
	want := []string{zone, "*." + zone, "*.verify." + zone}
	slices.Sort(want)
	if !slices.EqualFunc(sans, want, func(s, w string) bool { return strings.ToLower(s) == w }) {
		return false
	}
	return !now.Before(chain[0].NotBefore) && now.Before(chain[0].NotAfter)
}

func TestZoneChainVectors(t *testing.T) {
	if *updateZoneChain {
		writeZoneChain(t)
	}
	raw, err := os.ReadFile(zoneChainFile)
	if err != nil {
		t.Fatal(err)
	}
	var v zoneChain
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	// A file cut down to nothing would pass the loop below.
	if len(v.Cases) < 20 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
	key := leafKeyOf(t, v.LeafSeed)
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			upload := v.pem(t, c.Upload)
			if got := nodeTakes(upload, key, v.Zone, v.Now); got != c.NodeTakesUpload {
				t.Fatalf("the node takes the upload: %v, the file says %v", got, c.NodeTakesUpload)
			}
			roots := x509.NewCertPool()
			for _, name := range c.Trusted {
				roots.AppendCertsFromPEM([]byte(v.pem(t, []string{name})))
			}
			o := certcheck.Options{Roots: roots, KeyPublic: pub, MinLife: certcheck.MinUploadLife}
			scope := certcheck.Scope{Zones: []string{v.Zone}}
			res, err := certcheck.Check([]byte(upload), certcheck.Wildcard, scope, v.Now, o)
			switch c.Refused {
			case "invalid":
				if !errors.Is(err, certcheck.ErrInvalid) {
					t.Fatalf("got %v, want ErrInvalid", err)
				}
				return
			case "not_public":
				if !errors.Is(err, certcheck.ErrNotPublic) {
					t.Fatalf("got %v, want ErrNotPublic", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := v.pem(t, c.Chain)
			if res.ChainPEM != want {
				got, _ := certcheck.ParseChain([]byte(res.ChainPEM))
				var names []string
				for _, x := range got {
					names = append(names, x.Subject.CommonName+" issued by "+x.Issuer.CommonName)
				}
				t.Fatalf("the served chain is %q, want %v", names, c.Chain)
			}
			if !nodeTakes(res.ChainPEM, key, v.Zone, v.Now) {
				t.Fatal("the node refuses the served chain")
			}
			// What is stored is checked again on every read (Choose, the hub, domain-apply), so it must be a fixed point.
			again, err := certcheck.Check([]byte(res.ChainPEM), certcheck.Wildcard, scope, v.Now, o)
			if err != nil || again.ChainPEM != res.ChainPEM {
				t.Fatalf("the served chain checked again: %v", err)
			}
			// A row stored with the upload's bytes by an earlier release is put right by the read alone.
			row := certcheck.Row{State: "active", ChainPEM: upload}
			_, chosen, ok := certcheck.Choose([]certcheck.Row{row}, certcheck.Wildcard, scope, v.Now, certcheck.Options{Roots: roots})
			if !ok || chosen.ChainPEM != want {
				t.Fatalf("Choose over the stored upload: ok %v, not the served chain", ok)
			}
		})
	}
}

// The order the verifier happens to list its paths in must not decide the answer, and a path a node would refuse is none.
func TestServedPathDoesNotFollowTheOrderOfThePaths(t *testing.T) {
	raw, err := os.ReadFile(zoneChainFile)
	if err != nil {
		t.Fatal(err)
	}
	var v zoneChain
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(v.Cases, func(c zoneChainCase) bool { return c.Name == "two cross-signatures, the first listed wins" })
	if i < 0 {
		t.Fatal("the case is gone")
	}
	upload, err := certcheck.ParseChain([]byte(v.pem(t, v.Cases[i].Upload)))
	if err != nil {
		t.Fatal(err)
	}
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	for _, name := range v.Cases[i].Trusted {
		roots.AppendCertsFromPEM([]byte(v.pem(t, []string{name})))
	}
	for _, c := range upload[1:] {
		inter.AddCert(c)
	}
	paths, err := upload[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: v.Now})
	if err != nil || len(paths) < 2 {
		t.Fatalf("want two paths, got %d: %v", len(paths), err)
	}
	want := certcheck.EncodeChain(certcheck.ServedPath(paths, upload))
	slices.Reverse(paths)
	if got := certcheck.EncodeChain(certcheck.ServedPath(paths, upload)); got != want || want != v.pem(t, v.Cases[i].Chain) {
		t.Fatal("the answer changed with the order of the paths")
	}
	// Leaf, then a certificate that did not sign it, then the anchor.
	bad := [][]*x509.Certificate{{upload[0], upload[0], paths[0][len(paths[0])-1]}}
	if got := certcheck.ServedPath(bad, upload); got != nil {
		t.Fatalf("a path a node refuses was served: %d certificates", len(got))
	}
}

// writeZoneChain makes the test PKI and the cases. The expected answers are written here by hand, not taken from the code
// under test.
//
//	new (self-signed)  -> upper -> lower -> leaf
//	old (self-signed)  signs cross, which is new's name and key
//	third (self-signed) signs cross2, the same again
func writeZoneChain(t *testing.T) {
	t.Helper()
	const zone, seed = "dns.example.ir", "ctrlz zone-chain vector leaf"
	at := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	certs := map[string]string{}
	parsed := map[string]*x509.Certificate{}
	keys := map[string]*ecdsa.PrivateKey{}
	serial := int64(100)
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	add := func(name string, tpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) {
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		certs[name], parsed[name] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), c
	}
	caTpl := func(cn string, ends time.Time) *x509.Certificate {
		serial++
		return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, NotBefore: at.Add(-48 * time.Hour), NotAfter: ends,
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	}
	far := at.AddDate(20, 0, 0)
	ca := func(name, cn, keyName, parent string, ends time.Time) {
		if keys[keyName] == nil {
			keys[keyName] = newKey()
		}
		tpl := caTpl(cn, ends)
		if parent == "" {
			add(name, tpl, tpl, &keys[keyName].PublicKey, keys[keyName])
			return
		}
		add(name, tpl, parsed[parent], &keys[keyName].PublicKey, keys[parent])
	}
	ca("new", "vector new root", "new", "", far)
	ca("old", "vector old root", "old", "", far)
	ca("third", "vector third root", "third", "", far)
	ca("cross", "vector new root", "new", "old", far)
	ca("cross2", "vector new root", "new", "third", far)
	ca("crossEnded", "vector new root", "new", "old", at.Add(-time.Hour))
	ca("upper", "vector upper intermediate", "upper", "new", far)
	ca("lower", "vector lower intermediate", "lower", "upper", far)
	ca("lowerAgain", "vector lower intermediate", "lower", "upper", far)
	ca("stranger", "vector stranger", "stranger", "old", far)

	leafKey := leafKeyOf(t, seed)
	leaf := func(name string, key *ecdsa.PrivateKey, sans ...string) {
		serial++
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, DNSNames: sans,
			NotBefore: at.Add(-time.Hour), NotAfter: at.Add(90 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		add(name, tpl, parsed["lower"], &key.PublicKey, keys["lower"])
	}
	three := []string{zone, "*." + zone, "*.verify." + zone}
	leaf("leaf", leafKey, three...)
	leaf("otherLeaf", newKey(), three...)
	leaf("repeatedName", leafKey, zone, "*."+zone, "*.verify."+zone, zone)
	// "V" sorts before "d": a node sorts the names as they are written, so this one does not match.
	leaf("mixedCase", leafKey, zone, "*."+zone, "*.Verify."+zone)

	v := zoneChain{
		About: "What the panel serves for an uploaded or issued zone certificate, and what a node takes. Each case is one upload and the chain " +
			"the panel stores and sends for it, both as names of certificates. The leaf's P-256 private scalar is the SHA-256 of leaf_scalar_is_sha256_of. " +
			"Written by internal/certcheck zonechain_vectors_test.go.",
		NodeRules: []string{
			"the chain is PEM CERTIFICATE blocks only, at least 1 and at most 8, the leaf first",
			"the sealed key is PKCS#8 and is the key of the leaf",
			"each certificate is signed by the one after it (x509 CheckSignatureFrom); the last needs no issuer in the bundle",
			"the leaf's DNS names, sorted as written and compared without case, are exactly <zone>, *.<zone> and *.verify.<zone> of a live zone",
			"the leaf is valid now by the node's clock",
		},
		Now: at, Zone: zone, LeafSeed: seed,
		Certificates: certs,
	}
	f := strings.Fields
	ok := func(name, trusted, upload, chain string, nodeTakesUpload bool) {
		v.Cases = append(v.Cases, zoneChainCase{Name: name, Trusted: f(trusted), Upload: f(upload), Chain: f(chain), NodeTakesUpload: nodeTakesUpload})
	}
	no := func(name, trusted, upload, refused string, nodeTakesUpload bool) {
		v.Cases = append(v.Cases, zoneChainCase{Name: name, Trusted: f(trusted), Upload: f(upload), Refused: refused, NodeTakesUpload: nodeTakesUpload})
	}
	const plain = "leaf lower upper"
	ok("in order", "new", plain, plain, true)
	ok("intermediates swapped", "new", "leaf upper lower", plain, false)
	ok("an intermediate twice", "new", "leaf lower lower upper", plain, false)
	ok("the leaf twice", "new", "leaf leaf lower upper", plain, false)
	ok("an unrelated certificate", "new", "leaf lower stranger upper", plain, false)
	ok("a second leaf", "new", "leaf otherLeaf lower upper", plain, false)
	ok("the root included at the end", "new", "leaf lower upper new", plain, true)
	ok("the root in the middle", "new", "leaf new lower upper", plain, false)
	ok("cross-signed, both roots trusted: the cross-signature the upload carries is kept", "new old", "leaf lower upper cross", "leaf lower upper cross", true)
	ok("cross-signed, listed before the chain", "new old", "leaf cross lower upper", "leaf lower upper cross", false)
	ok("cross-signed, only the new root trusted", "new", "leaf lower upper cross", plain, true)
	ok("cross-signed, only the old root trusted", "old", "leaf upper cross lower", "leaf lower upper cross", false)
	ok("an ended cross-signature is dropped", "new old", "leaf lower upper crossEnded", plain, true)
	ok("the new root's own certificate beside its cross-signature", "old", "leaf lower upper new cross", "leaf lower upper cross", true)
	ok("two cross-signatures, the first listed wins", "old third", "leaf lower upper cross cross2", "leaf lower upper cross", false)
	ok("two cross-signatures the other way round", "old third", "leaf lower upper cross2 cross", "leaf lower upper cross2", false)
	ok("a reissued intermediate, the first listed wins", "new", "leaf lower lowerAgain upper", "leaf lower upper", false)
	ok("a reissued intermediate the other way round", "new", "leaf lowerAgain lower upper", "leaf lowerAgain upper", false)
	no("an intermediate missing", "new", "leaf upper", "not_public", false)
	no("an intermediate before the leaf", "new", "lower leaf upper", "invalid", false)
	no("a name of the leaf repeated", "new", "repeatedName lower upper", "invalid", false)
	no("a name of the leaf in a case that sorts elsewhere", "new", "mixedCase lower upper", "invalid", false)

	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(zoneChainFile, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
