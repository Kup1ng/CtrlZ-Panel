package growth_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

// pgCA is a throwaway certificate authority of a test and the server certificate it signs for the Postgres under test.
// Stage 2 of the growth path has the services check the database's certificate with sslmode verify-full, so the proof
// needs a real chain, a real name check and a second authority that must be refused.
type pgCA struct {
	CertPEM   []byte // the authority's certificate, what PGSSLROOTCERT names
	ServerPEM []byte // the server's certificate
	KeyPEM    []byte // the server's private key (PKCS #8)
	ca        *x509.Certificate
	caKey     *ecdsa.PrivateKey
}

// serverNames are the names the server certificate carries: the loopback addresses a test dials, and the name under
// which a container of the test reaches the primary through the host.
func serverNames() (ips []net.IP, dns []string) {
	return []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, []string{"localhost", "host.docker.internal"}
}

func newPGCA(t testing.TB) *pgCA {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ctrlz growth-path test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ips, dns := serverNames()
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "postgres"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: ips, DNSNames: dns,
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, ca, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	return &pgCA{
		CertPEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		ServerPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		KeyPEM:    pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		ca:        ca, caKey: caKey,
	}
}

// A container-free check of the fixture itself: the certificate verifies for the names the proof dials and for no other,
// and not under another authority. Without it a mistake here would show up as a TLS error inside a container run that
// nobody can read locally.
func TestTheTestCertificateVerifiesForItsNamesOnly(t *testing.T) {
	a, other := newPGCA(t), newPGCA(t)
	block, _ := pem.Decode(a.ServerPEM)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(a.ca)
	for _, name := range []string{"127.0.0.1", "::1", "localhost", "host.docker.internal"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: name}); err != nil {
			t.Errorf("the certificate does not verify for %s: %v", name, err)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "127.0.0.2"}); err == nil {
		t.Error("the certificate verifies for a name it does not carry")
	}
	otherPool := x509.NewCertPool()
	otherPool.AddCert(other.ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: otherPool, DNSName: "127.0.0.1"}); err == nil {
		t.Error("the certificate verifies under an authority that did not sign it")
	}
}
