package adminapi

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	pebbleca "github.com/letsencrypt/pebble/v2/ca"
	pebbledb "github.com/letsencrypt/pebble/v2/db"
	pebbleva "github.com/letsencrypt/pebble/v2/va"
	pebblewfe "github.com/letsencrypt/pebble/v2/wfe"
	"github.com/miekg/dns"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/zone"

	"github.com/Kup1ng/CtrlZ-Panel/internal/acme"
	"github.com/Kup1ng/CtrlZ-Panel/internal/acme/acmestore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubacme"
	"github.com/Kup1ng/CtrlZ-Panel/internal/intakeseal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The certificate of the panel, admin and claim page hosts, from the switch in the settings route to the files Caddy reads
// (p6-ops 5.11, D167 item 8). Every part on the way is the real one over one database: the admin API, the issuer over its
// adapter as ctrlz_worker, lego, the hub's relay as ctrlz_hub and `domain-apply` as ctrlz_domain_apply. The CA is Pebble in
// this process, and one DNS server of the test answers what the owner's registrar and the name server nodes would.

// HostCertsPass is the timer's run of `ctrlz domain-apply` (--certs-only, then --certs-commit), set by apply_hook_test.go for
// the reason HostApplyPass is.
var HostCertsPass func(ctx context.Context, src *store.Store, envFile, tlsDir string, webKey []byte, roots *x509.CertPool) error

// letsEncryptHost is the host of the compiled-in preset, which the issuer is not told to leave.
const letsEncryptHost = "acme-v02.api.letsencrypt.org"

// toTestCA sends what is meant for Let's Encrypt to the test CA of this process and nothing anywhere else. The Host header
// stays, so the CA writes its URLs, the account URL of the CAA record among them, as the real one would.
type toTestCA struct {
	next http.RoundTripper
	addr string
}

func (c toTestCA) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != letsEncryptHost {
		return nil, fmt.Errorf("the test reached for %s", r.URL.Host)
	}
	out := r.Clone(r.Context())
	out.URL.Host, out.Host = c.addr, letsEncryptHost
	if out.URL.Path == "/directory" {
		out.URL.Path = pebblewfe.DirectoryPath
	}
	return c.next.RoundTrip(out)
}

// testDNS holds what the registrar publishes (CAA, CNAME) and what a node's dns process serves (TXT). A TXT question for a
// name with a CNAME answers both, as a resolver that follows it does.
type testDNS struct {
	mu    sync.Mutex
	caa   map[string][]dns.CAA
	cname map[string]string
	txt   map[string][]string
}

func (d *testDNS) addCAA(host, tag, value string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	host = dns.CanonicalName(host)
	d.caa[host] = append(d.caa[host], dns.CAA{Tag: tag, Value: value})
}

func (d *testDNS) addCNAME(name, target string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cname[dns.CanonicalName(name)] = dns.Fqdn(target)
}

func (d *testDNS) addTXT(name, value string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	name = dns.CanonicalName(name)
	if !slices.Contains(d.txt[name], value) {
		d.txt[name] = append(d.txt[name], value)
	}
}

func (d *testDNS) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	d.mu.Lock()
	defer d.mu.Unlock()
	m := new(dns.Msg)
	m.SetReply(q)
	if len(q.Question) == 1 {
		asked, name := q.Question[0].Name, dns.CanonicalName(q.Question[0].Name)
		hdr := func(n string, t uint16) dns.RR_Header {
			return dns.RR_Header{Name: n, Rrtype: t, Class: dns.ClassINET, Ttl: 1}
		}
		switch q.Question[0].Qtype {
		case dns.TypeCAA:
			for _, r := range d.caa[name] {
				r.Hdr = hdr(asked, dns.TypeCAA)
				m.Answer = append(m.Answer, &r)
			}
		case dns.TypeCNAME:
			if t, ok := d.cname[name]; ok {
				m.Answer = append(m.Answer, &dns.CNAME{Hdr: hdr(asked, dns.TypeCNAME), Target: t})
			}
		case dns.TypeTXT:
			if t, ok := d.cname[name]; ok {
				m.Answer = append(m.Answer, &dns.CNAME{Hdr: hdr(asked, dns.TypeCNAME), Target: t})
				asked, name = t, dns.CanonicalName(t)
			}
			for _, v := range d.txt[name] {
				m.Answer = append(m.Answer, &dns.TXT{Hdr: hdr(asked, dns.TypeTXT), Txt: []string{v}})
			}
		}
	}
	_ = w.WriteMsg(m)
}

// serveTestDNS serves d over UDP and TCP on one port: the issuer asks over UDP, the test CA over TCP.
func serveTestDNS(t *testing.T, d *testDNS) string {
	t.Helper()
	var l net.Listener
	var p net.PacketConn
	for i := 0; i < 20 && p == nil; i++ {
		var err error
		if l, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if p, err = net.ListenPacket("udp", l.Addr().String()); err != nil {
			_ = l.Close()
			p = nil
		}
	}
	if p == nil {
		t.Fatal("no port is free for both UDP and TCP")
	}
	for _, srv := range []*dns.Server{{Listener: l, Handler: d}, {PacketConn: p, Handler: d}} {
		started := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(started) }
		go func() { _ = srv.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = srv.Shutdown() })
	}
	return l.Addr().String()
}

// webNode is one name server node as the hub sees it: it serves the value it is sent and acks. Its probe asks the DNS server.
type webNode struct {
	id    uuid.UUID
	relay *hubacme.Relay
	dns   *testDNS
	addr  string
}

func (n *webNode) take(m *hubv1.HubMessage) {
	if c := m.GetAcmeChallenge(); c != nil {
		n.dns.addTXT(c.GetFqdn(), c.GetValue())
		n.relay.Offer(n.id, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_AcmeAck{AcmeAck: &hubv1.AcmeAck{TokenId: c.GetTokenId()}}})
	}
}

func (n *webNode) Broadcast(m *hubv1.HubMessage) { n.take(m) }

func (n *webNode) Send(id uuid.UUID, m *hubv1.HubMessage) bool {
	if id != n.id {
		return false
	}
	n.take(m)
	return true
}

func (n *webNode) TXT(ctx context.Context, _ netip.Addr, _, name string) ([]string, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeTXT)
	in, _, err := (&dns.Client{Net: "tcp"}).ExchangeContext(ctx, q, n.addr)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, rr := range in.Answer {
		if txt, ok := rr.(*dns.TXT); ok {
			out = append(out, txt.Txt...)
		}
	}
	return out, nil
}

// intakePublic is the public half of an intake key of the rig: the one the issuer seals to.
func intakePublic(t *testing.T, private []byte) intakeseal.PublicKey {
	t.Helper()
	block, _ := pem.Decode(private)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(key.(*ecdh.PrivateKey).PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	pub, err := intakeseal.ParsePublicKey(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// caLog keeps what the test CA said, shown only when the test fails.
type caLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *caLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

var snippetPair = regexp.MustCompile(`(?m)^tls /data/ctrlz-tls/(\S+\.crt) /data/ctrlz-tls/(\S+\.key)$`)

// Mutations this catches, one step each: a settings route that opens a switch without the CAA set of every host of the
// certificate; an issuer that orders before the CNAME stands, or whose panel certificate leaves the claim host out; a sealed
// key `domain-apply` cannot open; a renewal that does not reach the files; a renewal that replaces the certificate the owner
// uploaded and chose; and a way back to automatic that leaves the upload in place.
func TestTheWebCertificatesFromTheSwitchToTheFilesOfCaddy(t *testing.T) {
	r := newIntakeRig(t)
	t.Setenv("PEBBLE_VA_NOSLEEP", "1")
	t.Setenv("PEBBLE_AUTHZREUSE", "0") // every order validates again, the renewals too
	t.Setenv("PEBBLE_WFE_NONCEREJECT", "0")
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	t.Cleanup(cancel)
	const zoneName, panelName, adminName, claimName = "dns.example.ir", "panel.example.ir", "admin.example.ir", "verify.example.ir"

	// The registrar, the nodes' DNS and the CA.
	records := &testDNS{caa: map[string][]dns.CAA{}, cname: map[string]string{}, txt: map[string][]string{}}
	resolver := serveTestDNS(t, records)
	said := &caLog{}
	t.Cleanup(func() {
		if t.Failed() {
			said.mu.Lock()
			defer said.mu.Unlock()
			t.Log(said.b.String())
		}
	})
	logger := log.New(said, "", 0)
	caStore := pebbledb.NewMemoryStore()
	authority := pebbleca.New(logger, caStore, "", "ecdsa", 0, 1, map[string]pebbleca.Profile{"classic": {Description: "test", ValidityPeriod: 90 * 24 * 3600}})
	front := pebblewfe.New(logger, caStore, pebbleva.New(logger, 5002, 5001, false, resolver, caStore), authority, nil, false, false, 1, 1)
	directory := httptest.NewTLSServer(front.Handler())
	t.Cleanup(directory.Close)
	management := httptest.NewServer(front.ManagementHandler())
	t.Cleanup(management.Close)
	// The admin, the issuer and the apply step trust the CA of the uploads and the CA that issues.
	roots := r.ca.pool.Clone()
	roots.AddCert(authority.GetRootCert(0).Cert)
	r.h = r.handler(t, func(d *Deps) {
		d.Intake = &Intake{Wildcard: intakePublic(t, r.wildcardPriv), Web: intakePublic(t, r.webPriv)}
		d.certRoots = roots
	})

	b, _ := r.admin(t)
	// The limiter runs on the rig's clock, so it has to move for the requests of one test.
	call := func() *browser { r.ck.add(5 * time.Second); return b }
	call().put("/settings/domain", map[string]any{"dns_zone": zoneName, "panel_host": panelName, "admin_host": adminName}).want(200, "")
	nodeID := uuid.New()
	r.env.Exec(t, `INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip) VALUES ($1, 1, 'n1', 'active', '192.0.2.1')`, nodeID)

	// The owner has applied the domain: the .env holds the three hosts, and no certificate covers them yet.
	applyRole := r.env.DB.Store(r.env.Ctx, t, store.RoleDomainApply)
	envFile, tlsDir := filepath.Join(t.TempDir(), ".env"), t.TempDir()
	if err := os.WriteFile(envFile, []byte("CTRLZ_ENV_FORMAT_3=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := HostApplyPass(ctx, applyRole, envFile, tlsDir, r.webPriv, roots); err != nil {
		t.Fatal(err)
	}
	timer := func() {
		t.Helper()
		if err := HostCertsPass(ctx, applyRole, envFile, tlsDir, r.webPriv, roots); err != nil {
			t.Fatal(err)
		}
	}

	// The worker and the hub.
	var skew atomic.Int64
	now := func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
	advance := func(d time.Duration) { skew.Add(int64(d)) }
	node := &webNode{id: nodeID, dns: records, addr: resolver}
	table := &zone.Table{Nodes: map[zone.NodeID]zone.Node{zone.NodeID(nodeID): {ID: zone.NodeID(nodeID), DNSIP: netip.MustParseAddr("192.0.2.1"), Slot: 1}}}
	relay := hubacme.New(hubacme.Config{
		Store: r.env.DB.Store(r.env.Ctx, t, store.RoleHub), Prober: node, Now: now, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Zones: func() []string { return []string{zoneName} }, Table: func() *zone.Table { return table },
	})
	node.relay = relay
	relay.SetSender(node)
	relayCtx, stopRelay := context.WithCancel(ctx)
	relayDone := make(chan struct{})
	go func() { relay.Run(relayCtx); close(relayDone) }()
	t.Cleanup(func() { stopRelay(); <-relayDone })

	accountKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	accountPKCS8, err := x509.MarshalPKCS8PrivateKey(accountKey)
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := acme.NewSealer(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: accountPKCS8}))
	if err != nil {
		t.Fatal(err)
	}
	connector, err := acme.NewLegoConnector(&http.Client{Transport: toTestCA{next: directory.Client().Transport, addr: strings.TrimPrefix(directory.URL, "https://")}, Timeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	adapter := &acmestore.PG{S: r.env.Worker(t), Now: now, Holder: "web-e2e"}
	issuer, err := acme.New(acme.Config{
		Store: adapter, Connector: connector, Sealer: sealer, CAA: &acme.DNSResolver{Servers: []string{resolver}},
		WildcardIntake: intakePublic(t, r.wildcardPriv), WebIntake: intakePublic(t, r.webPriv), Now: now, Poll: 100 * time.Millisecond, Roots: roots,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Each tick is two minutes after the last by the worker's clock, so planning runs in it; the records are asked every five.
	tick := func(n int) {
		t.Helper()
		for range n {
			advance(2 * time.Minute)
			if err := issuer.Tick(ctx); err != nil {
				t.Fatalf("tick: %v", err)
			}
		}
	}
	issued := func(kind certcheck.Kind) []acme.CertRow {
		t.Helper()
		rows, err := adapter.CertRows(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rows = slices.DeleteFunc(rows, func(c acme.CertRow) bool { return c.Kind != kind || c.Source != acme.SourceIssued })
		slices.SortFunc(rows, func(a, b acme.CertRow) int { return a.CreatedAt.Compare(b.CreatedAt) })
		return rows
	}
	webOrders := func() []acme.Order {
		t.Helper()
		all, err := adapter.RecentOrders(ctx, now().Add(-365*24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return slices.DeleteFunc(all, func(o acme.Order) bool { return o.Kind == certcheck.Wildcard })
	}
	until := func(what string, ok func() bool) {
		t.Helper()
		for range 15 {
			if ok() {
				return
			}
			tick(1)
		}
		t.Fatalf("%s: orders %+v", what, webOrders())
	}

	// The settings of the page: on, the terms accepted, the account registered.
	type view struct {
		Accounts []struct {
			Ca    string `json:"ca"`
			State string `json:"state"`
			Terms string `json:"terms_url"`
		} `json:"accounts"`
		Hosts []struct {
			Kind  string   `json:"kind"`
			Host  string   `json:"host"`
			CAA   []string `json:"caa"`
			CNAME *struct {
				Name   string `json:"name"`
				Target string `json:"target"`
			} `json:"cname"`
		} `json:"hosts"`
	}
	settings := func() view {
		t.Helper()
		var v view
		call().get("/settings/acme").want(200, "").json(&v)
		return v
	}
	letsEncrypt := func() (state, terms string) {
		t.Helper()
		for _, a := range settings().Accounts {
			if a.Ca == "letsencrypt" {
				return a.State, a.Terms
			}
		}
		t.Fatal("no letsencrypt account")
		return "", ""
	}
	switches := func(autoPanel, autoAdmin bool) *aresp {
		t.Helper()
		return call().put("/settings/acme", map[string]any{"enabled": true, "ca": "letsencrypt", "auto_panel": autoPanel, "auto_admin": autoAdmin})
	}
	switches(false, false).want(200, "")
	until("the terms are read", func() bool { _, terms := letsEncrypt(); return terms != "" })
	_, terms := letsEncrypt()
	call().post("/acme/accounts/letsencrypt:accept-terms", map[string]any{"terms_url": terms}).want(200, "")
	until("the account is ready", func() bool { state, _ := letsEncrypt(); return state == "ready" })

	// The switches stay refused until the worker saw the CAA set of every host of the certificate, which binds the host to
	// this account: the value the page shows is published as it stands.
	record := regexp.MustCompile(`^CAA 0 (\w+) "(.*)"$`)
	addCAA := func(kind string) {
		t.Helper()
		for _, h := range settings().Hosts {
			if h.Kind != kind {
				continue
			}
			if len(h.CAA) != 2 {
				t.Fatalf("the records of %s: %v", kind, h.CAA)
			}
			for _, line := range h.CAA {
				m := record.FindStringSubmatch(line)
				if m == nil {
					t.Fatalf("a record the test cannot publish: %q", line)
				}
				records.addCAA(h.Host, m[1], m[2])
			}
		}
	}
	switches(true, false).want(409, "caa_not_seen")
	addCAA("panel")
	tick(4)
	switches(true, false).want(409, "caa_not_seen") // the claim host is named by the same certificate
	addCAA("claim")
	tick(4)
	switches(true, false).want(200, "")
	switches(true, true).want(409, "caa_not_seen") // a stolen node must not get a certificate of the admin host (5.6)
	addCAA("admin")
	tick(4)
	switches(true, true).want(200, "")

	// Without the CNAMEs no CA is asked.
	tick(4)
	held := map[certcheck.Kind]bool{}
	for _, o := range webOrders() {
		if o.State == acme.OrderDone || o.ErrorCode != acme.CodeCNAMEMissing {
			t.Fatalf("an order before the CNAMEs: %+v", o)
		}
		held[o.Kind] = true
	}
	if !held[certcheck.Panel] || !held[certcheck.Admin] || len(issued(certcheck.Panel))+len(issued(certcheck.Admin)) != 0 {
		t.Fatalf("held %v", held)
	}
	for _, h := range settings().Hosts {
		if h.CNAME == nil {
			t.Fatalf("no CNAME is shown for %s although its CAA set was seen", h.Kind)
		}
		records.addCNAME(h.CNAME.Name, h.CNAME.Target)
	}
	until("the two certificates are issued", func() bool { return len(issued(certcheck.Panel)) == 1 && len(issued(certcheck.Admin)) == 1 })

	// served is what Caddy would serve for a host: the snippet names a pair, the pair loads, and the leaf passes for the host.
	served := func(host string) (crtFile string, content []byte) {
		t.Helper()
		snippet, err := os.ReadFile(filepath.Join(tlsDir, host+".caddy"))
		if err != nil {
			t.Fatalf("no snippet for %s: %v", host, err)
		}
		m := snippetPair.FindSubmatch(snippet)
		if m == nil {
			t.Fatalf("the snippet of %s: %q", host, snippet)
		}
		pair, err := tls.LoadX509KeyPair(filepath.Join(tlsDir, string(m[1])), filepath.Join(tlsDir, string(m[2])))
		if err != nil {
			t.Fatalf("the pair of %s does not load: %v", host, err)
		}
		inter := x509.NewCertPool()
		for _, der := range pair.Certificate[1:] {
			c, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			inter.AddCert(c)
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: inter}); err != nil {
			t.Fatalf("the certificate of %s: %v", host, err)
		}
		content, err = os.ReadFile(filepath.Join(tlsDir, string(m[1])))
		if err != nil {
			t.Fatal(err)
		}
		return string(m[1]), content
	}
	serves := func(step string, want map[string]string) {
		t.Helper()
		for host, row := range want {
			if file, _ := served(host); !strings.Contains(file, row) {
				t.Fatalf("%s: %s serves %s, want the row %s", step, host, file, row)
			}
		}
	}
	first, adminRow := issued(certcheck.Panel)[0].ID.String(), issued(certcheck.Admin)[0].ID.String()
	timer()
	serves("the first issue", map[string]string{panelName: first, claimName: first, adminName: adminRow})

	// A renewal: the CA says the window of the panel certificate has begun.
	renew := func(row acme.CertRow) {
		t.Helper()
		leaf, _ := pem.Decode([]byte(row.ChainPEM))
		body, err := json.Marshal(map[string]string{
			"Certificate": string(pem.EncodeToMemory(leaf)),
			"ARIResponse": `{"suggestedWindow":{"start":"2000-01-01T00:00:00Z","end":"2000-01-02T00:00:00Z"}}`,
		})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, management.URL+"/set-renewal-info/", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := management.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatal(errors.New("the renewal window was not set"))
		}
		rows := len(issued(certcheck.Panel))
		// Certificate times are whole seconds and the newer one has to end later: the CA is asked in a later second than every certificate so far.
		from := time.Now().Unix()
		testwait.Until(t, 10*time.Second, "a second after the last certificate", func() bool { return time.Now().Unix() > from })
		advance(25 * time.Hour) // the renewal information of a row is read once a day
		until("the panel certificate is renewed", func() bool { return len(issued(certcheck.Panel)) > rows })
	}
	renew(issued(certcheck.Panel)[0])
	second := issued(certcheck.Panel)[1].ID.String()
	timer()
	serves("the renewal", map[string]string{panelName: second, claimName: second, adminName: adminRow})

	// The owner uploads a certificate of the panel host alone, ending long before the issued one, and chooses it.
	chain, key := r.ca.leaf(t, 30*24*time.Hour, panelName)
	var uploaded struct {
		ID string `json:"id"`
	}
	call().post("/certificates", map[string]any{"kind": "panel", "chain_pem": chain, "key_pem": key, "serve": true}).want(201, "").json(&uploaded)
	timer()
	serves("the upload", map[string]string{panelName: uploaded.ID, claimName: second, adminName: adminRow})
	uploadName, uploadCrt := served(panelName)

	// The next renewal reaches the claim host and leaves the panel host on the owner's certificate.
	renew(issued(certcheck.Panel)[1])
	third := issued(certcheck.Panel)[2].ID.String()
	timer()
	serves("a renewal beside the upload", map[string]string{panelName: uploaded.ID, claimName: third, adminName: adminRow})
	if name, crt := served(panelName); name != uploadName || !bytes.Equal(crt, uploadCrt) {
		t.Fatalf("the renewal touched the uploaded certificate: %s", name)
	}
	var dv struct {
		Hosts []struct {
			Kind   string `json:"kind"`
			Served struct {
				Why string `json:"why"`
				ID  string `json:"certificate_id"`
			} `json:"served"`
		} `json:"web_hosts"`
	}
	call().get("/settings/domain").want(200, "").json(&dv)
	for _, h := range dv.Hosts {
		if h.Kind == "panel" && (h.Served.Why != "chosen" || h.Served.ID != uploaded.ID) {
			t.Fatalf("the page says the panel host serves %+v", h.Served)
		}
	}

	// Back to automatic.
	call().post("/certificates:automatic", map[string]any{"kind": "panel"}).want(200, "")
	timer()
	serves("automatic again", map[string]string{panelName: third, claimName: third, adminName: adminRow})
}
