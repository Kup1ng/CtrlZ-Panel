package clientdistro

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The lab is the instrument of the distribution test, so it is proved first, on loopback and with real clients: a lab that
// answered without counting, or that accepted any certificate's client, would make every verdict of the real run worthless.

const (
	stZone = "dns.ctrlz-lab.org"
	stHost = "abcdefghijklmnopqrstuvwxyz." + stZone
)

func testLab(t *testing.T) *lab {
	t.Helper()
	return startLab(t, labConfig{
		Zone: stZone, Host: stHost,
		Addr:   [2]string{"192.0.2.10", "192.0.2.11"},
		Listen: [2]string{"127.0.0.1", "127.0.0.2"},
		Token:  randomHex(t, 16),
	})
}

func (l *lab) pool(t *testing.T) *x509.CertPool {
	t.Helper()
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM([]byte(l.certs.caPEM)) {
		t.Fatal("the lab's CA is not a PEM certificate")
	}
	return p
}

func query(name string) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	return m
}

func answerOf(t *testing.T, r *dns.Msg) string {
	t.Helper()
	if r == nil || len(r.Answer) != 1 {
		t.Fatalf("want one answer, got %v", r)
	}
	a, ok := r.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("want an A record, got %v", r.Answer[0])
	}
	return a.A.String()
}

func (n *labNode) dotAddr() string { return listenAddr(n.cfg.Listen[n.idx], n.dotPort) }
func (n *labNode) dohURL() string {
	return "https://" + listenAddr(n.cfg.Listen[n.idx], n.dohPort) + "/" + n.cfg.Token
}

func dotClient(pool *x509.CertPool, name string) *dns.Client {
	return &dns.Client{Net: "tcp-tls", Timeout: 5 * time.Second, TLSConfig: &tls.Config{RootCAs: pool, ServerName: name}}
}

func TestLabAnswersOverDoTWithTheZoneCertificateAndCountsEachNode(t *testing.T) {
	l := testLab(t)
	for i, n := range l.nodes {
		r, _, err := dotClient(l.pool(t), stHost).Exchange(query("x1.verify."+stZone), n.dotAddr())
		if err != nil {
			t.Fatalf("%s: %v", nodeNames[i], err)
		}
		if got, want := answerOf(t, r), l.cfg.Addr[i]; got != want {
			t.Errorf("%s answered %s, want its own address %s", nodeNames[i], got, want)
		}
	}
	c := l.counts()
	if c.DoT != [2]int64{1, 1} || c.DoH != [2]int64{} || c.Plain != [2]int64{} {
		t.Errorf("counts after one DoT query per node: %+v", c)
	}
	// A name outside the zone does not exist, and a record type with no data is empty.
	r, _, err := dotClient(l.pool(t), stHost).Exchange(query("example.net"), l.nodes[0].dotAddr())
	if err != nil || r.Rcode != dns.RcodeNameError {
		t.Errorf("a name outside the zone: %v %v", r, err)
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn("x2."+stZone), dns.TypeAAAA)
	if r, _, err := dotClient(l.pool(t), stHost).Exchange(m, l.nodes[0].dotAddr()); err != nil || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
		t.Errorf("an AAAA of the zone: %v %v", r, err)
	}
}

func TestLabAClientThatChecksCertificatesNeverSendsAQueryToAWrongOne(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode certMode
	}{{"a certificate of an unknown authority", certForeign}, {"a name that is not the node's", certWrongName}} {
		t.Run(tc.name, func(t *testing.T) {
			l := testLab(t)
			l.setMode(tc.mode)
			_, _, err := dotClient(l.pool(t), stHost).Exchange(query("x1.verify."+stZone), l.nodes[0].dotAddr())
			if err == nil {
				t.Fatal("a client that trusts the lab CA took a certificate it must refuse")
			}
			c := l.counts()
			if c.DoT[0] != 0 || c.Hellos[0] == 0 {
				t.Errorf("the handshake must reach the node (hellos) and no query may follow it: %+v", c)
			}
			// The same client does take the good certificate: the refusal is about the certificate and nothing else.
			l.setMode(certGood)
			if _, _, err := dotClient(l.pool(t), stHost).Exchange(query("x2.verify."+stZone), l.nodes[0].dotAddr()); err != nil {
				t.Errorf("the good certificate: %v", err)
			}
		})
	}
}

func TestLabAnswersOverDoHOnTheTokenPathOnlyAndCountsBadPaths(t *testing.T) {
	l := testLab(t)
	n := l.nodes[1]
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{RootCAs: l.pool(t), ServerName: stHost},
	}}
	wire, err := query("x1.verify." + stZone).Pack()
	if err != nil {
		t.Fatal(err)
	}
	post := func(url string) (*http.Response, error) {
		return hc.Post(url, "application/dns-message", bytes.NewReader(wire))
	}
	resp, err := post(n.dohURL())
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || resp.ProtoMajor != 2 {
		t.Fatalf("status %d over HTTP/%d", resp.StatusCode, resp.ProtoMajor)
	}
	var m dns.Msg
	if err := m.Unpack(body); err != nil {
		t.Fatal(err)
	}
	if got := answerOf(t, &m); got != l.cfg.Addr[fallbackNode] {
		t.Errorf("answered %s", got)
	}
	bad, err := post("https://" + listenAddr(n.cfg.Listen[1], n.dohPort) + "/wrong")
	if err != nil {
		t.Fatal(err)
	}
	_ = bad.Body.Close()
	if bad.StatusCode != 404 {
		t.Errorf("a wrong path answered %d", bad.StatusCode)
	}
	c := l.counts()
	if c.DoH != [2]int64{0, 1} || c.BadPath != [2]int64{0, 1} {
		t.Errorf("counts: %+v", c)
	}
	// An unchecked client would have gone through; the wrong certificate must not.
	l.setMode(certForeign)
	hc.CloseIdleConnections()
	if r, err := post(n.dohURL()); err == nil {
		_ = r.Body.Close()
		t.Error("DoH over a certificate of an unknown authority was taken")
	}
}

func TestLabStoppedEncryptedServicesRefuseButThePlainPortStillAnswersAndCounts(t *testing.T) {
	l := testLab(t)
	n := l.nodes[0]
	// An open connection is cut by the stop, not only a new one refused.
	conn, err := tls.Dial("tcp", n.dotAddr(), &tls.Config{RootCAs: l.pool(t), ServerName: stHost})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	l.stopSecure(primaryNode)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Error("a stopped service left an open connection alive")
	}
	if c, err := net.DialTimeout("tcp", n.dotAddr(), time.Second); err == nil {
		_ = c.Close()
		t.Error("a stopped DoT service accepted a connection")
	}
	// Plain DNS, on UDP and on TCP, is what a falling-back client would reach.
	pu := listenAddr(n.cfg.Listen[0], n.udpPort)
	r, _, err := (&dns.Client{Timeout: 3 * time.Second}).Exchange(query("x1.verify."+stZone), pu)
	if err != nil || answerOf(t, r) != l.cfg.Addr[0] {
		t.Fatalf("plain UDP: %v %v", r, err)
	}
	r, _, err = (&dns.Client{Net: "tcp", Timeout: 3 * time.Second}).Exchange(query("x2.verify."+stZone), listenAddr(n.cfg.Listen[0], n.tcpPort))
	if err != nil || answerOf(t, r) != l.cfg.Addr[0] {
		t.Fatalf("plain TCP: %v %v", r, err)
	}
	if c := l.counts(); c.Plain[0] != 2 || c.DoT[0] != 0 {
		t.Errorf("counts: %+v", c)
	}
	// Start again: the node is where it was, so a client that remembers its address finds it.
	l.startSecure(t)
	if p := strconv.Itoa(n.dotPort); p == "0" || n.dotAddr() == "" {
		t.Fatal("no port remembered")
	}
	if _, _, err := dotClient(l.pool(t), stHost).Exchange(query("x3."+stZone), n.dotAddr()); err != nil {
		t.Errorf("after a restart: %v", err)
	}
	l.reset()
	if c := l.counts(); c != (labCounts{}) {
		t.Errorf("reset left %+v", c)
	}
}

func TestLabSetupCodeIsTheFormatOfTheScript(t *testing.T) {
	l := testLab(t)
	for _, doh := range []bool{false, true} {
		doc, err := decodeCode(l.setupCode(doh))
		if err != nil {
			t.Fatal(err)
		}
		if err := checkCodeShape(doc, doh, l.cfg); err != nil {
			t.Errorf("doh=%v: %v\n%s", doh, err, redactToken(doc, l.cfg.Token))
		}
	}
}
