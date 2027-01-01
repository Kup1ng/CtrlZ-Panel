package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const (
	testSNI  = "abcdef.dns.lab.test"
	testPath = "/tokentokentokentokentoken1"
)

// node is a stand-in of a node: it answers like the policy of the lab's customer, truncates every UDP answer so that the
// question must come again over TCP, takes DoH at the Endpoint's path alone, and remembers what it was asked.
type node struct {
	ports ports
	ca    string

	mu    sync.Mutex
	asked map[string][]string // by name: the transports it came over
}

func answer(q *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(q)
	ip := "11.78.0.1"
	if strings.Contains(q.Question[0].Name, ".blk.") || strings.Contains(q.Question[0].Name, ".cat.") {
		ip = "0.0.0.0"
	}
	m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: net.ParseIP(ip)}}
	return m
}

func (n *node) saw(name, transport string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.asked[name] = append(n.asked[name], transport)
}

func (n *node) handler(transport string) dns.Handler {
	return dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		n.saw(q.Question[0].Name, transport)
		m := answer(q)
		if transport == "udp" {
			m = new(dns.Msg)
			m.SetReply(q)
			m.Truncated = true
		}
		_ = w.WriteMsg(m)
	})
}

// doh takes what RFC 8484 sends by POST, and only at the path of the Endpoint: any other path is no Endpoint of this node.
func (n *node) doh(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	q := new(dns.Msg)
	if r.Method != http.MethodPost || r.URL.Path != testPath || r.Header.Get("Content-Type") != "application/dns-message" ||
		err != nil || q.Unpack(body) != nil || len(q.Question) != 1 {
		http.NotFound(w, r)
		return
	}
	n.saw(q.Question[0].Name, "doh")
	wire, err := answer(q).Pack()
	if err != nil {
		http.Error(w, "pack", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(wire)
}

func serve(t *testing.T, s *dns.Server) {
	t.Helper()
	ready := make(chan struct{})
	s.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = s.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = s.Shutdown() })
}

func newNode(t *testing.T) *node {
	t.Helper()
	n := &node{asked: map[string][]string{}}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "adoptdns test"}, DNSNames: []string{testSNI},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	n.ca = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	// UDP and TCP on one port, as a node serves them.
	var pc net.PacketConn
	var tcp net.Listener
	for range 20 {
		if tcp, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if pc, err = net.ListenPacket("udp", tcp.Addr().String()); err == nil {
			break
		}
		_ = tcp.Close()
	}
	if pc == nil {
		t.Fatal("no port is free for both UDP and TCP")
	}
	n.ports.plain = tcp.Addr().(*net.TCPAddr).Port
	serve(t, &dns.Server{PacketConn: pc, Handler: n.handler("udp")})
	serve(t, &dns.Server{Listener: tcp, Handler: n.handler("tcp")})
	certify := func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		// The node identifies the Endpoint by the server name over DoT: a client that sends another one is not the customer.
		if h.ServerName != testSNI {
			return nil, net.ErrClosed
		}
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
	}
	dot, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{NextProtos: []string{"dot"}, GetCertificate: certify})
	if err != nil {
		t.Fatal(err)
	}
	n.ports.dot = dot.Addr().(*net.TCPAddr).Port
	serve(t, &dns.Server{Listener: dot, Net: "tcp-tls", Handler: n.handler("dot")})
	https := httptest.NewUnstartedServer(http.HandlerFunc(n.doh))
	https.EnableHTTP2 = true
	https.TLS = &tls.Config{GetCertificate: certify}
	https.StartTLS()
	t.Cleanup(https.Close)
	n.ports.doh = https.Listener.Addr().(*net.TCPAddr).Port
	return n
}

func testPlan(t *testing.T, n *node, path string, nodes []planNode) []byte {
	t.Helper()
	b, err := json.Marshal(plan{CA: n.ca, SNI: testSNI, Path: path, Suffix: "vmlab-faults.com", Source: "127.0.0.1", Nodes: nodes})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ask(t *testing.T, n *node, nodes []planNode) [][]string {
	t.Helper()
	return askPlan(t, n, testPlan(t, n, testPath, nodes))
}

func askPlan(t *testing.T, n *node, pl []byte) [][]string {
	t.Helper()
	var out, errs bytes.Buffer
	if code := run(context.Background(), []string{"--case", "clean", "--once"}, bytes.NewReader(pl), &out, &errs, n.ports); code != 0 {
		t.Fatalf("exit %d: %s", code, errs.String())
	}
	if said := out.String() + errs.String(); strings.Contains(said, testSNI) || strings.Contains(said, testPath[1:]) {
		t.Errorf("the server name or the DoH path is written out:\n%s", said)
	}
	var rows [][]string
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		rows = append(rows, strings.Split(l, "\t"))
	}
	lost(t, rows, errs.String())
	return rows
}

// lost holds that every failed row, and no other, has one row on standard error with the same name and a class that says something.
// Catches: a failure that is dropped again, which left run 3 of the lab with a lost answer and no reason.
func lost(t *testing.T, rows [][]string, said string) {
	t.Helper()
	why := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(said), "\n") {
		if r := strings.Split(l, "\t"); len(r) == 7 {
			why[r[4]] = r[5]
		}
	}
	n := 0
	for _, r := range rows {
		if r[5] != "FAIL" {
			continue
		}
		n++
		if c := why[r[4]]; c == "" || c == "other" {
			t.Errorf("%s failed and its class is %q", r[4], c)
		}
	}
	if len(why) != n {
		t.Errorf("%d failed rows and %d reasons:\n%s", n, len(why), said)
	}
}

// Every node is asked both kinds over all three protocols, the answer is read from the reply, a truncated UDP answer is asked
// again over TCP, DoT carries the server name, DoH posts to the Endpoint's path, and a node that answers nothing is a row and
// not an end. Catches: a protocol or a kind left out, a name used twice, a UDP answer with TC taken as the answer, a missing
// server name, a DoH question to another path or by another method, a source not bound, and a failure that is silent.
func TestAdoptDNSAsksEveryStream(t *testing.T) {
	n := newNode(t)
	rows := ask(t, n, []planNode{{Name: "node1", Addr: "127.0.0.1"}, {Name: "node2", Addr: "127.0.0.2"}})
	got := map[string]string{}
	names := map[string]bool{}
	for _, r := range rows {
		if len(r) != 7 {
			t.Fatalf("a row has %d fields: %q", len(r), r)
		}
		if at, err := strconv.ParseFloat(r[0], 64); err != nil || at < 1e9 {
			t.Errorf("a row holds no time: %q", r)
		}
		if names[r[4]] {
			t.Errorf("the name %s is asked twice", r[4])
		}
		names[r[4]] = true
		if !strings.HasSuffix(r[4], "-clean."+r[3]+".vmlab-faults.com") || strings.Count(r[4], ".") != 3 {
			t.Errorf("the name %q does not carry the case and the kind %q", r[4], r[3])
		}
		got[r[1]+" "+r[2]+" "+r[3]] = r[5] + " " + r[6]
	}
	for _, proto := range []string{"plain", "dot", "doh"} {
		for kind, want := range map[string]string{"blk": "NOERROR 0.0.0.0", "ok": "NOERROR 11.78.0.1"} {
			if v := got["node1 "+proto+" "+kind]; v != want {
				t.Errorf("node1 %s %s: %q, want %q", proto, kind, v, want)
			}
			if v := got["node2 "+proto+" "+kind]; v != "FAIL -" {
				t.Errorf("node2 %s %s, where nothing listens: %q, want a failed row", proto, kind, v)
			}
		}
	}
	if len(rows) != 12 {
		t.Errorf("%d rows, want 12", len(rows))
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.asked) != 6 {
		t.Errorf("the node was asked %d names, want one of each protocol and kind", len(n.asked))
	}
	// A name reads q<seq>-<node>-<proto>-<case>.<kind>.<suffix>.
	for name, over := range n.asked {
		want := ""
		for proto, transports := range map[string]string{"plain": "udp,tcp", "dot": "dot", "doh": "doh"} {
			if strings.Contains(name, "-"+proto+"-") {
				want = transports
			}
		}
		if got := strings.Join(over, ","); got != want {
			t.Errorf("%s came over %q, want %q", name, got, want)
		}
	}
}

// The stream goes on asking until it is ended, with a new name each time, and ends without cutting a question off. Catches: one
// question only, and a stop that writes the question in flight as a lost answer.
func TestAdoptDNSStreamsUntilItIsEnded(t *testing.T) {
	n := newNode(t)
	b := testPlan(t, n, testPath, []planNode{{Name: "node1", Addr: "127.0.0.1"}})
	var out, errs bytes.Buffer
	if code := run(context.Background(), []string{"--case", "clean", "--interval", "20ms", "--for", "300ms"}, bytes.NewReader(b), &out, &errs, n.ports); code != 0 {
		t.Fatalf("exit %d: %s", code, errs.String())
	}
	rows := strings.Split(strings.TrimSpace(out.String()), "\n")
	// Six streams of one node, three rows each at least.
	if len(rows) < 18 {
		t.Errorf("%d rows in 300 ms of 20 ms intervals:\n%s", len(rows), out.String())
	}
	if strings.Contains(out.String(), "FAIL") {
		t.Errorf("a question was cut off by the end:\n%s", out.String())
	}
}

// A plan without the server name, the CA, the DoH path or a source asks nothing: a prober that asked unidentified questions
// would report REFUSED for hours.
func TestAdoptDNSRefusesAHalfPlan(t *testing.T) {
	n := newNode(t)
	noPath := testPlan(t, n, "", []planNode{{Name: "node1", Addr: "127.0.0.1"}})
	for _, pl := range []string{
		`{`,
		`{"sni":"a","path":"/t","suffix":"b","source":"127.0.0.1"}`,
		`{"ca":"x","sni":"a","path":"/t","suffix":"b","source":"127.0.0.1","nodes":[{"name":"n","addr":"127.0.0.1"}]}`,
		string(noPath),
	} {
		var out, errs bytes.Buffer
		if code := run(context.Background(), []string{"--case", "c", "--once"}, strings.NewReader(pl), &out, &errs, n.ports); code != 2 || out.Len() != 0 {
			t.Errorf("%s: exit %d, %q", pl, code, out.String())
		}
	}
}

// A plan may ask a name the catalogue blocks over all three protocols, and the free address of a node over plain DNS with no
// identity: the free names carry a label of their own, so that they are no rows of the customer's analytics. Catches: the
// kind cat left out, a free stream that is not asked or is asked as the customer (from the claimed source), and a plan that
// says nothing about them asking them all the same.
func TestAdoptDNSAsksTheCatalogueAndTheFreeAddress(t *testing.T) {
	n := newNode(t)
	// The claimed source of the plan is one this machine does not have: a free question sent from it would fail.
	b, err := json.Marshal(plan{CA: n.ca, SNI: testSNI, Path: testPath, Suffix: "vmlab-faults.com", Source: "192.0.2.1", Catalog: true,
		Nodes: []planNode{{Name: "node1", Addr: "127.0.0.1", Free: "127.0.0.1"}}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range askPlan(t, n, b) {
		got[r[2]+" "+r[3]] = r[5] + " " + r[6]
		if want := "-clean." + map[bool]string{true: "free", false: r[3]}[r[2] == "free"] + ".vmlab-faults.com"; !strings.HasSuffix(r[4], want) {
			t.Errorf("the name %q of the stream %s %s does not end %q", r[4], r[2], r[3], want)
		}
	}
	for key, want := range map[string]string{"free ok": "NOERROR 11.78.0.1", "dot cat": "NOERROR 0.0.0.0", "doh cat": "NOERROR 0.0.0.0"} {
		if got[key] != want {
			t.Errorf("%s: %q, want %q", key, got[key], want)
		}
	}
	if _, asked := got["plain cat"]; !asked || len(got) != 10 {
		t.Errorf("%d streams were asked, want 10 with plain cat among them: %v", len(got), got)
	}
}

// A plan may name further kinds, which the scenario firstcat does: each is asked of each node over each protocol, under
// KIND.SUFFIX, beside blk and ok. Catches: the field not read, a kind asked over plain DNS alone, and a name that does not
// carry its kind, which the judge tells the questions apart by.
func TestAdoptDNSAsksTheFurtherKindsOfAPlan(t *testing.T) {
	n := newNode(t)
	b, err := json.Marshal(plan{CA: n.ca, SNI: testSNI, Path: testPath, Suffix: "vmlab-faults.com", Source: "127.0.0.1",
		Extra: []string{"svc", "gov", "red"}, Nodes: []planNode{{Name: "node1", Addr: "127.0.0.1"}}})
	if err != nil {
		t.Fatal(err)
	}
	rows := askPlan(t, n, b)
	asked := map[string]bool{}
	for _, r := range rows {
		asked[r[2]+" "+r[3]] = true
		if !strings.HasSuffix(r[4], "-clean."+r[3]+".vmlab-faults.com") {
			t.Errorf("the name %q does not carry the kind %q", r[4], r[3])
		}
	}
	for _, proto := range []string{"plain", "dot", "doh"} {
		for _, kind := range []string{"blk", "ok", "svc", "gov", "red"} {
			if !asked[proto+" "+kind] {
				t.Errorf("%s %s was not asked", proto, kind)
			}
		}
	}
	if len(rows) != 15 {
		t.Errorf("%d rows, want 15: %v", len(rows), rows)
	}
}

// A further kind is one label of small letters that no other stream has: two streams of one kind could not be told apart, and a
// tab or a dot would break the row or move the name. Catches: any of these taken.
func TestAdoptDNSRefusesABadFurtherKind(t *testing.T) {
	n := newNode(t)
	for _, extra := range [][]string{{""}, {"a.b"}, {"a\tb"}, {"SVC"}, {"blk"}, {"ok"}, {"cat"}, {"free"}, {"svc", "svc"}} {
		b, err := json.Marshal(plan{CA: n.ca, SNI: testSNI, Path: testPath, Suffix: "vmlab-faults.com", Source: "127.0.0.1",
			Extra: extra, Nodes: []planNode{{Name: "node1", Addr: "127.0.0.1"}}})
		if err != nil {
			t.Fatal(err)
		}
		var out, errs bytes.Buffer
		if code := run(context.Background(), []string{"--case", "c", "--once"}, bytes.NewReader(b), &out, &errs, n.ports); code != 2 || out.Len() != 0 {
			t.Errorf("%q: exit %d, %q", extra, code, out.String())
		}
	}
}
