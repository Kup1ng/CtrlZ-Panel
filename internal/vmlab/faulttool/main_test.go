package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/quic"
)

const testHints = `.                        3600000      NS    A.ROOT-SERVERS.NET.
A.ROOT-SERVERS.NET.      3600000      A     198.41.0.4
A.ROOT-SERVERS.NET.      3600000      AAAA  2001:503:ba3e::2:30
.                        3600000      NS    B.ROOT-SERVERS.NET.
B.ROOT-SERVERS.NET.      3600000      A     170.247.170.2
`

func testAuthority(t *testing.T) *authority {
	t.Helper()
	roots, err := readHints(strings.NewReader(testHints))
	if err != nil {
		t.Fatal(err)
	}
	a, err := newAuthority(roots, "vmlab-faults.com", "11.78.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func ask(a *authority, name string, t uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(name, t)
	return a.reply(q)
}

// The addresses the client machine takes are every root server address of the node's hints.
func TestAddrsAreEveryAddressOfTheHints(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"addrs"}, strings.NewReader(testHints), &out, &errOut); code != 0 {
		t.Fatalf("code %d, %q", code, errOut.String())
	}
	if got, want := out.String(), "170.247.170.2\n198.41.0.4\n2001:503:ba3e::2:30\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The authority answers as the root for everything. Mutations caught: NXDOMAIN for a name on the way (a resolver that minimises
// would stop there), no priming answer, an answer in a case other than the question's, no SOA in a negative answer.
func TestAuthorityAnswersAsTheRoot(t *testing.T) {
	a := testAuthority(t)
	r := ask(a, ".", dns.TypeNS)
	if len(r.Answer) != 2 || len(r.Extra) != 3 || !r.Authoritative {
		t.Fatalf("priming: %v", r)
	}
	r = ask(a, "Blk-E1.VMlab-Faults.Com.", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || r.Answer[0].Header().Name != "Blk-E1.VMlab-Faults.Com." ||
		r.Answer[0].(*dns.A).A.String() != "11.78.0.1" {
		t.Fatalf("a lab name: %v", r)
	}
	for name, qt := range map[string]uint16{
		"com.": dns.TypeNS, "vmlab-faults.com.": dns.TypeNS, "net.": dns.TypeA, "root-servers.net.": dns.TypeA,
		"ok.vmlab-faults.com.": dns.TypeAAAA, "a.root-servers.net.": dns.TypeTXT,
	} {
		if r := ask(a, name, qt); r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 || len(r.Ns) != 1 {
			t.Errorf("%s %s is not NODATA with an SOA: %v", name, dns.TypeToString[qt], r)
		}
	}
	if r := ask(a, "b.root-servers.net.", dns.TypeA); len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "170.247.170.2" {
		t.Errorf("a root server's address: %v", r)
	}
	for _, name := range []string{"example.com.", "org.", "xyzzy."} {
		if r := ask(a, name, dns.TypeA); r.Rcode != dns.RcodeNameError || len(r.Ns) != 1 {
			t.Errorf("%s is not NXDOMAIN with an SOA: %v", name, r)
		}
	}
}

func TestAuthorityServesOverUDPAndTCP(t *testing.T) {
	a := testAuthority(t)
	ctx, cancel := context.WithCancel(context.Background())
	bound := make(chan string, 1)
	defer cancel()
	done := make(chan error, 1)
	var at string
	// Port 0 is free for UDP only: a connection of another process can hold the same number for TCP, and then another one is drawn.
	for try := 1; at == ""; try++ {
		go func() { done <- a.serve(ctx, []string{"127.0.0.1"}, "0", func(s string) { bound <- s }) }()
		select {
		case at = <-bound:
		case err := <-done:
			if try == 10 || !strings.Contains(err.Error(), "address already in use") {
				t.Fatal(err)
			}
		}
	}
	for _, network := range []string{"udp", "tcp"} {
		q := new(dns.Msg)
		q.SetQuestion("ok.vmlab-faults.com.", dns.TypeA)
		r, _, err := (&dns.Client{Net: network, Timeout: 5 * time.Second}).Exchange(q, at)
		if err != nil || len(r.Answer) != 1 {
			t.Errorf("%s: %v %v", network, r, err)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

const testSNI = "aaaaaaaaaaaaaaaaaaaaaaaaaa.dns.lab.test"

// testPKI is a CA (PEM) and a leaf of it for testSNI.
func testPKI(t *testing.T) (caPEM string, leaf tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{testSNI}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func answerTo(q *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(q)
	m.Answer = []dns.RR{&dns.A{Hdr: header(q.Question[0].Name, dns.TypeA, 60), A: net.IPv4(11, 78, 0, 1)}}
	return m
}

// cookieServer answers UDP as the node answers a claim it has not validated: TC and a server cookie until the query carries it.
func cookieServer(t *testing.T, sendCookie bool) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := hex.EncodeToString([]byte("server-cookie-16"))
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		var client string
		valid := false
		for _, o := range q.IsEdns0().Option {
			if c, ok := o.(*dns.EDNS0_COOKIE); ok {
				client = c.Cookie[:16]
				valid = c.Cookie[16:] == server
			}
		}
		m := answerTo(q)
		if !valid {
			m.Answer, m.Truncated = nil, true
		}
		if sendCookie {
			m.SetEdns0(1232, false)
			m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: client + server}}
		}
		_ = w.WriteMsg(m)
	})
	s := &dns.Server{PacketConn: pc, Handler: h}
	ready := make(chan struct{})
	s.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = s.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = s.Shutdown() })
	return pc.LocalAddr().String()
}

func dotServer(t *testing.T, leaf tls.Certificate) string {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{leaf}, NextProtos: []string{"dot"}})
	if err != nil {
		t.Fatal(err)
	}
	s := &dns.Server{Listener: l, Net: "tcp-tls", Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(answerTo(q)) })}
	ready := make(chan struct{})
	s.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = s.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = s.Shutdown() })
	return l.Addr().String()
}

// dohServer answers on testSNI and the path /tok only, so a wrong path or server name is a failed question.
func dohServer(t *testing.T, leaf tls.Certificate) string {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/tok" || r.Host != testSNI || r.ProtoMajor != 2 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if err := q.Unpack(body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		wire, _ := answerTo(q).Pack()
		_, _ = w.Write(wire)
	}))
	s.EnableHTTP2 = true
	s.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

// quicServer serves DoQ or the two frames of HTTP/3 that the client sends, by the ALPN asked for.
func quicServer(t *testing.T, leaf tls.Certificate, proto string) string {
	t.Helper()
	ep, err := quic.Listen("udp", "127.0.0.1:0", &quic.Config{TLSConfig: &tls.Config{
		Certificates: []tls.Certificate{leaf}, NextProtos: []string{proto}, MinVersion: tls.VersionTLS13}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		c, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = ep.Close(c)
	})
	serveStream := func(st *quic.Stream) {
		br := bufio.NewReader(st)
		var wire []byte
		if proto == "doq" {
			var n [2]byte
			if _, err := io.ReadFull(br, n[:]); err != nil {
				return
			}
			wire = make([]byte, binary.BigEndian.Uint16(n[:]))
			if _, err := io.ReadFull(br, wire); err != nil {
				return
			}
		} else {
			// HEADERS, which must carry the path, then DATA.
			kind, _ := readVarint(br)
			n, _ := readVarint(br)
			head := make([]byte, n)
			if _, err := io.ReadFull(br, head); err != nil || kind != h3Headers || !bytes.Contains(head, []byte("/tok")) || head[0] != 0 || head[1] != 0 {
				return
			}
			var err error
			if wire, err = h3Body(br); err != nil {
				return
			}
		}
		q := new(dns.Msg)
		if err := q.Unpack(wire); err != nil || q.Id != 0 {
			return
		}
		out, _ := answerTo(q).Pack()
		if proto == "doq" {
			out = append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)
		} else {
			out = appendFrame(appendFrame(nil, h3Headers, fieldSection([][2]string{{":status", "200"}})), h3Data, out)
		}
		_, _ = st.Write(out)
		_ = st.Close()
	}
	go func() {
		for {
			conn, err := ep.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				for {
					st, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					if !st.IsReadOnly() {
						go serveStream(st)
					}
				}
			}()
		}
	}()
	return ep.LocalAddr().String()
}

func testAsker(t *testing.T, ca, proto, at string) (*asker, stream) {
	t.Helper()
	host, port, err := net.SplitHostPort(at)
	if err != nil {
		t.Fatal(err)
	}
	s := stream{Client: "e1", Question: "allowed", Proto: proto, Server: host, Name: "u-{n}.vmlab-faults.com", Type: "A", SNI: testSNI, Path: "/tok"}
	a, err := newAsker(plan{CA: ca, Streams: []stream{s}}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a.port = func(string) string { return port }
	return a, s
}

// Every protocol of the plan gets an answer from a server that speaks it, and only over a connection that verifies the node's
// certificate. Mutations caught: a protocol that dials the wrong way, a DoH path or server name left out, a certificate that
// is not checked. That the real node's listeners take these requests is shown by the lab, which alone runs them.
func TestEveryProtocolAsksAndReadsItsAnswer(t *testing.T) {
	ca, leaf := testPKI(t)
	otherCA, _ := testPKI(t)
	servers := map[string]string{
		"udp": cookieServer(t, true), "dot": dotServer(t, leaf), "doh": dohServer(t, leaf),
		"doq": quicServer(t, leaf, "doq"), "doh3": quicServer(t, leaf, "h3"),
	}
	for proto, at := range servers {
		a, s := testAsker(t, ca, proto, at)
		if outcome, answer := a.ask(context.Background(), s); outcome != "NOERROR" || answer != "11.78.0.1" {
			t.Errorf("%s: %s %s", proto, outcome, answer)
		}
		if proto == "udp" {
			continue
		}
		a, s = testAsker(t, otherCA, proto, at)
		a.timeout = 2 * time.Second
		if outcome, _ := a.ask(context.Background(), s); outcome == "NOERROR" {
			t.Errorf("%s: a certificate of another CA was accepted", proto)
		}
	}
}

// A server that sends no cookie with its TC leaves a UDP question unanswered over UDP, and the row says TC: it must never be
// filled in from TCP, or a dead UDP answer would hide.
func TestAUDPQuestionIsNeverAnsweredFromTCP(t *testing.T) {
	a, s := testAsker(t, "", "udp", cookieServer(t, false))
	if outcome, answer := a.ask(context.Background(), s); outcome != outTC || answer != "-" {
		t.Errorf("%s %s", outcome, answer)
	}
}

func TestAClosedPortAndASourceThatIsNotHere(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	at := l.Addr().String()
	_ = l.Close()
	a, s := testAsker(t, "", "tcp", at)
	if outcome, _ := a.ask(context.Background(), s); outcome != outClosed && outcome != outTimeout {
		t.Errorf("a closed port: %s", outcome)
	}
	// An address the machine does not have: the question was not asked, which the judge refuses wherever it stands.
	s.Source = "192.0.2.77"
	if outcome, _ := a.ask(context.Background(), s); outcome == "NOERROR" || outcome == outClosed || outcome == outTimeout {
		t.Errorf("a source that is not here: %s", outcome)
	}
}

// The rows of a run are the eight columns the judge reads, and name neither the server name nor the path.
func TestClientsWriteTheSeries(t *testing.T) {
	ca, leaf := testPKI(t)
	host, port, _ := net.SplitHostPort(dotServer(t, leaf))
	a, err := newAsker(plan{CA: ca, Streams: []stream{{Client: "e1", Question: "allowed", Proto: "dot", Server: host,
		Name: "ok.vmlab-faults.com", Type: "A", SNI: testSNI}}}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a.port = func(string) string { return port }
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	var out bytes.Buffer
	if err := a.loop(ctx, []stream{{Client: "e1", Question: "allowed", Proto: "dot", Server: host, Name: "ok.vmlab-faults.com",
		Type: "A", SNI: testSNI}}, 200*time.Millisecond, &out); err != nil {
		t.Fatal(err)
	}
	rows := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(rows) < 2 {
		t.Fatalf("rows: %q", out.String())
	}
	f := strings.Split(rows[0], "\t")
	if len(f) != 8 || f[1] != "e1" || f[2] != "dot" || f[4] != "allowed" || f[5] != "NOERROR" || f[6] != "11.78.0.1" || f[7] != "1" {
		t.Errorf("row: %q", rows[0])
	}
	if strings.Contains(out.String(), "aaaaaaaaaaaaaaaaaaaaaaaaaa") {
		t.Errorf("a server name is in the series: %q", out.String())
	}
}

func TestPlanIsHeldToItsShape(t *testing.T) {
	good := stream{Client: "e1", Question: "q", Proto: "doh3", Server: "10.77.0.111", Name: "a.b", Type: "A", SNI: "s", Path: "/p"}
	if _, err := newAsker(plan{Streams: []stream{good}}, time.Second); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*stream){
		"an unknown protocol": func(s *stream) { s.Proto = "gopher" },
		"an unknown type":     func(s *stream) { s.Type = "MX" },
		"no server":           func(s *stream) { s.Server = "" },
		"no question word":    func(s *stream) { s.Question = "" },
		"no server name":      func(s *stream) { s.SNI = "" },
		"no path":             func(s *stream) { s.Path = "" },
	} {
		s := good
		edit(&s)
		if _, err := newAsker(plan{Streams: []stream{s}}, time.Second); err == nil {
			t.Errorf("a plan with %s was accepted", name)
		}
	}
	if _, err := newAsker(plan{}, time.Second); err == nil {
		t.Error("an empty plan was accepted")
	}
}
