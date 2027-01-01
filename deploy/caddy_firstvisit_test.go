package deploy_test

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// What the first sign-in page tells a new owner about the certificate warning (content/*/tech/first-login.mdx), read off the
// committed Caddyfile in a running edge: the admin name is answered with a certificate of the server's own authority, which no
// browser trusts, whose issuer and short life the page names; and the server does not answer for its address.
//
// The admin name is not a .localhost one: Caddy gives those a certificate of its own authority with or without local_certs.
//
// Mutations caught: local_certs dropped from the Caddyfile (no certificate for the name, the edge never gets ready) or an authority
// with another name set up; a certificate that lives for days, so "compare at the same time" is no longer what the page should
// say; the :443 catch-all gone, so a request for the address gets Caddy's empty 200.
func TestCaddyFirstVisitCertificate(t *testing.T) {
	const admin = "admin.example.com"
	l := newEdgeLab(t, "-e", "CTRLZ_ADMIN_HOST="+admin)

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", l.addr,
		&tls.Config{InsecureSkipVerify: true, ServerName: admin}) // the certificate is what is under test
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	chain := conn.ConnectionState().PeerCertificates
	leaf := chain[0]
	if cn := leaf.Issuer.CommonName; !strings.HasPrefix(cn, "Caddy Local Authority") {
		t.Errorf("the issuer of the admin certificate is %q; the page says it starts with Caddy Local Authority", cn)
	}
	if life := leaf.NotAfter.Sub(leaf.NotBefore); life > 13*time.Hour {
		t.Errorf("the certificate lives %v; the page says about 12 hours", life)
	}
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	_, err = leaf.Verify(x509.VerifyOptions{DNSName: admin, Intermediates: intermediates})
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		t.Errorf("a client with the system's authorities should not know the signer: %v", err)
	}

	// A browser that is given the address sends no name, and the edge holds no certificate to shake hands with. What reaches the
	// sites is therefore tried over a served name with the address as the Host: the catch-all must refuse it.
	req, err := http.NewRequest(http.MethodGet, "https://"+admin+"/fa/login", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "127.0.0.1"
	resp, err := l.client(t, admin, false).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < http.StatusBadRequest {
		t.Errorf("the edge answered %d for its address; the page says it answers the names only", resp.StatusCode)
	}
}
