package clientdistro

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubpki"
)

// The lab of spec p7-admin-ops 13.8: two resolver nodes that a distribution's client script is pointed at, and the plain
// DNS servers that must stay silent. Each node is one address with three services,
//
//	DNS over TLS   (the port a resolver uses: 853)
//	DNS over HTTPS (443, one path that is the token of the setup code)
//	plain DNS      (53, UDP and TCP)
//
// and every service counts what it was asked, so a test can say which node answered, in what order, and that nothing
// reached a plain server. The plain servers answer too: a client that fell back to plain DNS would get its answer and
// the only trace would be the counter, which is why the counter is what the test reads.
//
// The certificates are the hub's own (hubpki), so the test judges the CA our product really issues: ten years, pathlen
// 0, critical name constraints, serverAuth only. A node can be made to present a wrong certificate and its encrypted
// services can be stopped while its plain port keeps answering.

// nodeIdx names the two nodes in the counters.
const (
	primaryNode  = 0
	fallbackNode = 1
)

var nodeNames = [2]string{"primary", "fallback"}

// certMode is the certificate a node presents.
type certMode int32

const (
	certGood certMode = iota
	// certForeign is the right names under a certificate that no authority this machine trusts signed.
	certForeign
	// certWrongName is signed by the real zone CA, for a name that is not the node's.
	certWrongName
)

// labConfig is where the lab listens and what it claims to be.
type labConfig struct {
	Zone string
	Host string
	// Addr is the address each node answers with and the setup code names; Listen is where it listens, which is the same
	// in the real run and a loopback address in the self-tests.
	Addr   [2]string
	Listen [2]string
	// Ports are 853, 443 and 53 in the real run; 0 asks for a free one per listener (the self-tests).
	DoTPort, DoHPort, PlainPort int
	Token                       string
}

// labCerts holds the zone CA and the three leaves.
type labCerts struct {
	ca        *hubpki.ZoneCA
	caKey     *ecdsa.PrivateKey
	caPEM     string
	good      tls.Certificate
	foreign   tls.Certificate
	wrongName tls.Certificate
}

func newLabCerts(t testing.TB, zone string) *labCerts {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := hubpki.IssueZoneCA(caKey, []string{zone}, now)
	if err != nil {
		t.Fatalf("the hub's zone CA for %s: %v", zone, err)
	}
	leaf, err := ca.IssueLeaf(zone, now)
	if err != nil {
		t.Fatalf("the hub's zone leaf: %v", err)
	}
	c := &labCerts{
		ca:    ca,
		caKey: caKey,
		caPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.CertDER()})),
		good:  tls.Certificate{Certificate: [][]byte{leaf.DER}, PrivateKey: leaf.Key},
	}
	// The right names, signed by nobody this machine knows: a self-signed certificate.
	fk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ftpl := labLeafTemplate(zone, []string{zone, "*." + zone, "*.verify." + zone}, now)
	fder, err := x509.CreateCertificate(rand.Reader, ftpl, ftpl, &fk.PublicKey, fk)
	if err != nil {
		t.Fatal(err)
	}
	c.foreign = tls.Certificate{Certificate: [][]byte{fder}, PrivateKey: fk}
	// The real CA, a name inside the zone (so the CA's constraints are met) that is not the node's name.
	wk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wtpl := labLeafTemplate("other."+zone, []string{"other." + zone}, now)
	wder, err := x509.CreateCertificate(rand.Reader, wtpl, ca.Cert(), &wk.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	c.wrongName = tls.Certificate{Certificate: [][]byte{wder}, PrivateKey: wk}
	return c
}

// strangerLeaf is a certificate of the zone's CA for names outside every zone, in the common name alone. The CA's name
// constraints do not reach a common name with a "*", and OpenSSL still matches it against a host (T367-S1-2).
func (c *labCerts) strangerLeaf(t testing.TB) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, labLeafTemplate("*.example.com", nil, time.Now()), c.ca.Cert(), &k.PublicKey, c.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func labLeafTemplate(cn string, names []string, now time.Time) *x509.Certificate {
	sn, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	return &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     names,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
}

func (c *labCerts) get(m certMode) *tls.Certificate {
	switch m {
	case certForeign:
		return &c.foreign
	case certWrongName:
		return &c.wrongName
	}
	return &c.good
}

// connSet closes every connection of a service, so a stopped service is stopped for the client that already holds one.
type connSet struct {
	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

func (s *connSet) add(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns == nil {
		s.conns = map[net.Conn]struct{}{}
	}
	s.conns[c] = struct{}{}
}

func (s *connSet) closeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.conns = nil
}

type trackListener struct {
	net.Listener
	set *connSet
}

func (l *trackListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.set.add(c)
	}
	return c, err
}

// labNode is one resolver node.
type labNode struct {
	idx  int
	cfg  *labConfig
	cert *labCerts
	ans  netip.Addr
	mode atomic.Int32

	dot, doh, plain atomic.Int64
	hellos          atomic.Int64
	badPath         atomic.Int64

	evMu   sync.Mutex
	events []string

	mu      sync.Mutex
	secure  *secureRun
	plainRn *plainRun
	// Ports are remembered from the first start, so a node that is stopped and started again is where its client expects it.
	dotPort, dohPort, udpPort, tcpPort int
}

type secureRun struct {
	set    *connSet
	dotSrv *dns.Server
	dotLn  net.Listener
	dohSrv *http.Server
	dohLn  net.Listener
}

type plainRun struct {
	udp *dns.Server
	tcp *dns.Server
}

// event records one query for the failure message of a test. It holds the transport, the name and the type, and never a
// path of a DNS over HTTPS request, which is the secret of the setup code.
func (n *labNode) event(transport string, q dns.Question) {
	n.evMu.Lock()
	defer n.evMu.Unlock()
	if len(n.events) < 200 {
		n.events = append(n.events, fmt.Sprintf("%s %s %s %s", nodeNames[n.idx], transport, dns.TypeToString[q.Qtype], q.Name))
	}
}

// reply answers a name of the zone with the node's own address, so a test that asks the machine which address it got
// learns which node answered; any other type of the zone has no data, and a name outside the zone does not exist.
func (n *labNode) reply(r *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(r)
	if len(r.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		return m
	}
	q := r.Question[0]
	name := strings.ToLower(dns.Fqdn(q.Name))
	zone := dns.Fqdn(n.cfg.Zone)
	if name != zone && !strings.HasSuffix(name, "."+zone) {
		m.Rcode = dns.RcodeNameError
		return m
	}
	if q.Qtype == dns.TypeA && q.Qclass == dns.ClassINET && n.ans.Is4() {
		a := n.ans.As4()
		m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: net.IP(a[:])})
	}
	return m
}

func (n *labNode) dnsHandler(counter *atomic.Int64, transport string) dns.Handler {
	return dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		counter.Add(1)
		if len(r.Question) > 0 {
			n.event(transport, r.Question[0])
		}
		_ = w.WriteMsg(n.reply(r))
	})
}

func (n *labNode) tlsConfig(protos []string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: protos,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			n.hellos.Add(1)
			return n.cert.get(certMode(n.mode.Load())), nil
		},
	}
}

func listenAddr(ip string, port int) string { return net.JoinHostPort(ip, strconv.Itoa(port)) }

func portOf(a net.Addr) int {
	switch v := a.(type) {
	case *net.TCPAddr:
		return v.Port
	case *net.UDPAddr:
		return v.Port
	}
	return 0
}

// startPlain opens the plain servers; they run until the lab closes.
func (n *labNode) startPlain() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.plainRn != nil {
		return nil
	}
	ip := n.cfg.Listen[n.idx]
	pc, err := net.ListenPacket("udp", listenAddr(ip, n.cfg.PlainPort))
	if err != nil {
		return fmt.Errorf("plain UDP on %s: %w", ip, err)
	}
	ln, err := net.Listen("tcp", listenAddr(ip, n.cfg.PlainPort))
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("plain TCP on %s: %w", ip, err)
	}
	n.udpPort, n.tcpPort = portOf(pc.LocalAddr()), portOf(ln.Addr())
	h := n.dnsHandler(&n.plain, "plain")
	r := &plainRun{udp: &dns.Server{PacketConn: pc, Handler: h}, tcp: &dns.Server{Listener: ln, Handler: h}}
	go func() { _ = r.udp.ActivateAndServe() }()
	go func() { _ = r.tcp.ActivateAndServe() }()
	n.plainRn = r
	return nil
}

// startSecure opens DNS over TLS and DNS over HTTPS.
func (n *labNode) startSecure() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.secure != nil {
		return nil
	}
	ip := n.cfg.Listen[n.idx]
	dotPort, dohPort := n.cfg.DoTPort, n.cfg.DoHPort
	if n.dotPort != 0 {
		dotPort, dohPort = n.dotPort, n.dohPort
	}
	set := &connSet{}
	dotRaw, err := net.Listen("tcp", listenAddr(ip, dotPort))
	if err != nil {
		return fmt.Errorf("DoT on %s: %w", ip, err)
	}
	dohRaw, err := net.Listen("tcp", listenAddr(ip, dohPort))
	if err != nil {
		_ = dotRaw.Close()
		return fmt.Errorf("DoH on %s: %w", ip, err)
	}
	n.dotPort, n.dohPort = portOf(dotRaw.Addr()), portOf(dohRaw.Addr())
	dotLn := tls.NewListener(&trackListener{Listener: dotRaw, set: set}, n.tlsConfig(nil))
	r := &secureRun{set: set, dotLn: dotLn, dohLn: dohRaw}
	r.dotSrv = &dns.Server{Listener: dotLn, Handler: n.dnsHandler(&n.dot, "dot")}
	r.dohSrv = &http.Server{
		Handler:           http.HandlerFunc(n.serveDoH),
		TLSConfig:         n.tlsConfig([]string{"h2", "http/1.1"}),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() { _ = r.dotSrv.ActivateAndServe() }()
	go func() { _ = r.dohSrv.ServeTLS(&trackListener{Listener: dohRaw, set: set}, "", "") }()
	n.secure = r
	return nil
}

// stopSecure ends the encrypted services and every connection a client holds to them; the plain port keeps answering.
func (n *labNode) stopSecure() {
	n.mu.Lock()
	r := n.secure
	n.secure = nil
	n.mu.Unlock()
	if r == nil {
		return
	}
	_ = r.dotLn.Close()
	_ = r.dohLn.Close()
	_ = r.dohSrv.Close()
	r.set.closeAll()
	_ = r.dotSrv.Shutdown()
}

func (n *labNode) stopAll() {
	n.stopSecure()
	n.mu.Lock()
	p := n.plainRn
	n.plainRn = nil
	n.mu.Unlock()
	if p != nil {
		_ = p.udp.Shutdown()
		_ = p.tcp.Shutdown()
	}
}

// serveDoH is RFC 8484 on the one path that is the token. A request for any other path is counted and refused, so the
// test can say that the client always used the path of its setup code.
func (n *labNode) serveDoH(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/"+n.cfg.Token {
		n.badPath.Add(1)
		http.NotFound(w, r)
		return
	}
	var wire []byte
	switch r.Method {
	case http.MethodPost:
		b, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		wire = b
	case http.MethodGet:
		b, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		if err != nil {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		wire = b
	default:
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	q := new(dns.Msg)
	if err := q.Unpack(wire); err != nil {
		http.Error(w, "bad message", http.StatusBadRequest)
		return
	}
	n.doh.Add(1)
	if len(q.Question) > 0 {
		n.event("doh", q.Question[0])
	}
	out, err := n.reply(q).Pack()
	if err != nil {
		http.Error(w, "pack", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(out)
}

// labCounts is what the lab saw, per node.
type labCounts struct {
	DoT, DoH, Plain, Hellos, BadPath [2]int64
}

// lab is the two nodes.
type lab struct {
	cfg   labConfig
	certs *labCerts
	nodes [2]*labNode
}

// startLab starts both nodes, plain and encrypted, and closes them with the test.
func startLab(t testing.TB, cfg labConfig) *lab {
	t.Helper()
	l := &lab{cfg: cfg, certs: newLabCerts(t, cfg.Zone)}
	l.cfg.Token = cfg.Token
	for i := range l.nodes {
		ans, err := netip.ParseAddr(cfg.Addr[i])
		if err != nil {
			t.Fatalf("lab address %q: %v", cfg.Addr[i], err)
		}
		l.nodes[i] = &labNode{idx: i, cfg: &l.cfg, cert: l.certs, ans: ans}
	}
	t.Cleanup(l.close)
	for _, n := range l.nodes {
		if err := n.startPlain(); err != nil {
			t.Fatalf("lab: %v", err)
		}
		if err := n.startSecure(); err != nil {
			t.Fatalf("lab: %v", err)
		}
	}
	return l
}

func (l *lab) close() {
	for _, n := range l.nodes {
		n.stopAll()
	}
}

func (l *lab) counts() labCounts {
	var c labCounts
	for i, n := range l.nodes {
		c.DoT[i], c.DoH[i], c.Plain[i] = n.dot.Load(), n.doh.Load(), n.plain.Load()
		c.Hellos[i], c.BadPath[i] = n.hellos.Load(), n.badPath.Load()
	}
	return c
}

// reset zeroes the counters, so a scenario judges only its own traffic.
func (l *lab) reset() {
	for _, n := range l.nodes {
		n.dot.Store(0)
		n.doh.Store(0)
		n.plain.Store(0)
		n.hellos.Store(0)
		n.badPath.Store(0)
		n.evMu.Lock()
		n.events = nil
		n.evMu.Unlock()
	}
}

// events is what the nodes were asked, in order of arrival per node, for a failure message.
func (l *lab) events() string {
	// The counters say what a list of queries cannot: a client that opened a TLS connection and left (a refused certificate),
	// or one that asked for a path that is not the token's.
	c := l.counts()
	summary := fmt.Sprintf("TLS hellos primary %d fallback %d, DoH requests on another path primary %d fallback %d",
		c.Hellos[primaryNode], c.Hellos[fallbackNode], c.BadPath[primaryNode], c.BadPath[fallbackNode])
	var out []string
	for _, n := range l.nodes {
		n.evMu.Lock()
		out = append(out, n.events...)
		n.evMu.Unlock()
	}
	if len(out) == 0 {
		return "(the lab saw no query)\n" + summary
	}
	if len(out) > 40 {
		out = append(out[:40], fmt.Sprintf("... and %d more", len(out)-40))
	}
	return strings.Join(out, "\n") + "\n" + summary
}

func (l *lab) setMode(m certMode) {
	for _, n := range l.nodes {
		n.mode.Store(int32(m))
	}
}

func (l *lab) stopSecure(idx ...int) {
	for _, i := range idx {
		l.nodes[i].stopSecure()
	}
}

func (l *lab) startSecure(t testing.TB) {
	t.Helper()
	for _, n := range l.nodes {
		if err := n.startSecure(); err != nil {
			t.Fatalf("lab: %v", err)
		}
	}
}

// setupCode is the code the script reads: base64url of one line of JSON in the order and with the fields of O12
// (p6-ops 9.9). The CA is in the code in every mode, as the spec says; nothing installs it without --trust-ca.
func (l *lab) setupCode(doh bool) string {
	ca, _ := json.Marshal(l.certs.caPEM)
	var b strings.Builder
	fmt.Fprintf(&b, `{"v":1,"host":%q,"primary":%q,"fallback":%q`, l.cfg.Host, l.cfg.Addr[primaryNode], l.cfg.Addr[fallbackNode])
	if doh {
		fmt.Fprintf(&b, `,"doh_path":"/%s"`, l.cfg.Token)
	}
	b.WriteString(`,"ca_pem":` + string(ca) + `}`)
	return base64.RawURLEncoding.EncodeToString([]byte(b.String()))
}

// randomHex is n random bytes as hex: the DoH token and the labels of fresh query names.
func randomHex(t testing.TB, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	const digits = "0123456789abcdef"
	out := make([]byte, 2*n)
	for i, v := range b {
		out[2*i], out[2*i+1] = digits[v>>4], digits[v&15]
	}
	return string(out)
}
