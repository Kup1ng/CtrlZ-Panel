package acme_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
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
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The issue and the renewal of a node wildcard, end to end (T-346, T-347, p6-ops 5.10 item 9): the issuer over the real adapter as ctrlz_worker, real
// lego, the hub's real relay over the same database as ctrlz_hub, and the Pebble test CA run inside this process. Two things are doubles, and they are
// the two that are a node: it puts the value it is sent into its DNS and acks, and the hub's probe asks that DNS. Nothing leaves the machine.

// txtRecords is what the node's dns process serves; the CA's resolver and the hub's probe read it through a server each, so their queries are
// counted apart.
type txtRecords struct {
	mu sync.Mutex
	m  map[string][]string
}

func (r *txtRecords) add(name, value string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	name = dns.CanonicalName(name)
	if !slices.Contains(r.m[name], value) {
		r.m[name] = append(r.m[name], value)
	}
}

func (r *txtRecords) get(name string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.m[dns.CanonicalName(name)])
}

// serveDNS answers TXT queries over TCP from the records and counts them.
func serveDNS(t *testing.T, recs *txtRecords) (addr string, queries *atomic.Int64) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	queries = &atomic.Int64{}
	started := make(chan struct{})
	srv := &dns.Server{Listener: l, NotifyStartedFunc: func() { close(started) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		if len(q.Question) == 1 && q.Question[0].Qtype == dns.TypeTXT {
			queries.Add(1)
			for _, v := range recs.get(q.Question[0].Name) {
				m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 1}, Txt: []string{v}})
			}
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return l.Addr().String(), queries
}

// nodeDouble is one name server node as the hub sees it: it takes an AcmeChallenge, serves the value unless it is told not to, and acks.
type nodeDouble struct {
	id       uuid.UUID
	relay    *hubacme.Relay
	records  *txtRecords
	silent   atomic.Bool // acks and never serves: a node whose dns process is down
	received atomic.Int64
}

func (n *nodeDouble) take(m *hubv1.HubMessage) {
	c := m.GetAcmeChallenge()
	if c == nil {
		return
	}
	n.received.Add(1)
	if !n.silent.Load() {
		n.records.add(c.GetFqdn(), c.GetValue())
	}
	n.relay.Offer(n.id, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_AcmeAck{AcmeAck: &hubv1.AcmeAck{TokenId: c.GetTokenId()}}})
}

func (n *nodeDouble) Broadcast(m *hubv1.HubMessage) { n.take(m) }

func (n *nodeDouble) Send(id uuid.UUID, m *hubv1.HubMessage) bool {
	if id != n.id {
		return false
	}
	n.take(m)
	return true
}

// probeDouble asks the node's DNS in place of the DoT prober.
type probeDouble struct{ server string }

func (p probeDouble) TXT(ctx context.Context, _ netip.Addr, _, name string) ([]string, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeTXT)
	in, _, err := (&dns.Client{Net: "tcp"}).ExchangeContext(ctx, q, p.server)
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

// skewClock is the panel's clock of the test: the real one plus what the test added, so the once-a-minute and 120-second rules pass without waiting.
type skewClock struct{ skew atomic.Int64 }

func (c *skewClock) Now() time.Time          { return time.Now().Add(time.Duration(c.skew.Load())) }
func (c *skewClock) advance(d time.Duration) { c.skew.Add(int64(d)) }

// syncLog keeps what the test CA said, shown only when the test fails.
type syncLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func x25519PEM(t *testing.T) (private, public []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})
}

// Mutations this catches, one step each: an issuer that registers or orders before the owner accepted the terms; an adapter whose statements or
// grants do not carry an order to done; a sealed key that the hub's intake key cannot open or that is not the leaf's; a renewal that is not made
// from the CA's renewal window, or that replaces the old row instead of adding one the choice rule picks; a revocation marked done that the CA
// was never asked for; a validation asked of the CA while a name server does not serve the value.
func TestWildcardIsIssuedAndRenewedThroughTheHub(t *testing.T) {
	cluster := testpg.Need(t, cluster)
	t.Setenv("PEBBLE_VA_NOSLEEP", "1")
	t.Setenv("PEBBLE_AUTHZREUSE", "0") // every order validates again, the renewal too
	t.Setenv("PEBBLE_WFE_NONCEREJECT", "0")
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	t.Cleanup(cancel)
	db := cluster.NewDB(ctx, t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	const zoneName = "dns.example.ir"
	names := certcheck.ZoneNames(zoneName)

	// The CA.
	records := &txtRecords{m: map[string][]string{}}
	caResolver, validations := serveDNS(t, records)
	nodeDNS, _ := serveDNS(t, records)
	caLog := &syncLog{}
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(caLog.String())
		}
	})
	logger := log.New(caLog, "", 0)
	caStore := pebbledb.NewMemoryStore()
	authority := pebbleca.New(logger, caStore, "", "ecdsa", 0, 1, map[string]pebbleca.Profile{"classic": {Description: "test", ValidityPeriod: 90 * 24 * 3600}})
	validator := pebbleva.New(logger, 5002, 5001, false, caResolver, caStore)
	front := pebblewfe.New(logger, caStore, validator, authority, nil, false, false, 1, 1)
	directory := httptest.NewTLSServer(front.Handler())
	t.Cleanup(directory.Close)
	management := httptest.NewServer(front.ManagementHandler())
	t.Cleanup(management.Close)
	roots := x509.NewCertPool()
	roots.AddCert(authority.GetRootCert(0).Cert)

	// The panel: one zone, one name-server node, the owner's switch on.
	nodeID := uuid.New()
	exec(`INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip) VALUES ($1, 1, 'n1', 'active', '192.0.2.1')`, nodeID)
	exec(`UPDATE ctrlz.domain_settings SET dns_zone = $1`, zoneName)
	exec(`UPDATE ctrlz.acme_settings SET enabled = true`)

	clock := &skewClock{}
	node := &nodeDouble{id: nodeID, records: records}
	table := &zone.Table{Nodes: map[zone.NodeID]zone.Node{zone.NodeID(nodeID): {ID: zone.NodeID(nodeID), DNSIP: netip.MustParseAddr("192.0.2.1"), Slot: 1}}}
	relay := hubacme.New(hubacme.Config{
		Store: db.Store(ctx, t, store.RoleHub), Prober: probeDouble{server: nodeDNS}, Now: clock.Now, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Zones: func() []string { return []string{zoneName} }, Table: func() *zone.Table { return table },
	})
	node.relay = relay
	relay.SetSender(node)
	relayCtx, stopRelay := context.WithCancel(ctx)
	relayDone := make(chan struct{})
	go func() { relay.Run(relayCtx); close(relayDone) }()
	t.Cleanup(func() { stopRelay(); <-relayDone })

	accountPriv, _ := x25519PEM(t)
	sealer, err := acme.NewSealer(accountPriv)
	if err != nil {
		t.Fatal(err)
	}
	wildcardPriv, wildcardPub := x25519PEM(t)
	_, webPub := x25519PEM(t)
	wildcardKey, err := intakeseal.ParsePublicKey(wildcardPub)
	if err != nil {
		t.Fatal(err)
	}
	webKey, err := intakeseal.ParsePublicKey(webPub)
	if err != nil {
		t.Fatal(err)
	}
	connector, err := acme.NewLegoConnectorForTest(directory.Client(), directory.URL+pebblewfe.DirectoryPath)
	if err != nil {
		t.Fatal(err)
	}
	adapter := &acmestore.PG{S: db.Store(ctx, t, store.RoleWorker), Now: clock.Now, Holder: "e2e"}
	issuer, err := acme.New(acme.Config{
		Store: adapter, Connector: connector, Sealer: sealer, WildcardIntake: wildcardKey, WebIntake: webKey,
		Now: clock.Now, Poll: 100 * time.Millisecond, Roots: roots,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Each tick is two minutes after the last by the panel's clock, so the once-a-minute planning runs in it.
	tick := func() {
		t.Helper()
		clock.advance(2 * time.Minute)
		if err := issuer.Tick(ctx); err != nil {
			t.Fatalf("tick: %v", err)
		}
	}
	orders := func() []acme.Order {
		t.Helper()
		// Since a year back: the test moves the panel's clock days ahead of the database's, which stamps the rows.
		all, err := adapter.RecentOrders(ctx, clock.Now().Add(-365*24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return all
	}
	certs := func() []acme.CertRow {
		t.Helper()
		rows, err := adapter.CertRows(ctx)
		if err != nil {
			t.Fatal(err)
		}
		slices.SortFunc(rows, func(a, b acme.CertRow) int { return a.IssueSlot - b.IssueSlot })
		return rows
	}
	account := func() acme.Account {
		t.Helper()
		all, err := adapter.ListAccounts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(all, func(a acme.Account) bool { return a.CA == acme.LetsEncrypt })
		if i < 0 {
			t.Fatal("no letsencrypt account row")
		}
		return all[i]
	}

	// The row of the class `certificate` of the Updates page, which the issuer writes (5.10 item 7).
	classRow := func() (state, lastError string, okAt *time.Time, online bool, failures int) {
		t.Helper()
		if err := db.Scan(ctx, `SELECT state, COALESCE(last_error, ''), last_ok_at, online, failures FROM ctrlz.update_status WHERE class = 'certificate'`, nil,
			&state, &lastError, &okAt, &online, &failures); err != nil {
			t.Fatal(err)
		}
		return state, lastError, okAt, online, failures
	}

	// Nothing is registered or ordered until the owner accepts the terms the worker read.
	tick()
	tick()
	if state, code, okAt, online, _ := classRow(); state != "never" || code != "acme_terms_needed" || okAt != nil || online {
		t.Fatalf("the class row before the acceptance: state %s, code %q, last ok %v, online %v", state, code, okAt, online)
	}
	a := account()
	if a.State != acme.AccountTerms || a.TermsURL == "" || a.KidURL != "" {
		t.Fatalf("before the acceptance: state %s, terms %q, kid %q, code %q", a.State, a.TermsURL, a.KidURL, a.ErrorCode)
	}
	if got := orders(); len(got) != 0 || node.received.Load() != 0 {
		t.Fatalf("before the acceptance there are orders %v", got)
	}
	exec(`UPDATE ctrlz.acme_accounts SET accepted_terms_url = terms_url WHERE ca = 'letsencrypt'`)

	// Issue.
	tick()
	got := orders()
	if len(got) != 1 || got[0].State != acme.OrderDone || got[0].Purpose != acme.PurposeIssue {
		t.Fatalf("the first order: %+v (account %s %q)", got, account().State, account().ErrorCode)
	}
	rows := certs()
	if len(rows) != 1 || rows[0].Source != acme.SourceIssued || rows[0].State != "active" || rows[0].IssueSlot != 1 || rows[0].ACMECA != acme.LetsEncrypt || rows[0].Kind != certcheck.Wildcard {
		t.Fatalf("the certificate rows after the issue: %+v", rows)
	}
	first := rows[0]
	if node.received.Load() < 3 || validations.Load() == 0 {
		t.Errorf("the node was sent %d challenges and the CA asked its DNS %d times", node.received.Load(), validations.Load())
	}
	var sealed []byte
	if err := db.Scan(ctx, `SELECT wrapped_key_ct FROM ctrlz.certificates WHERE id = $1`, []any{first.ID}, &sealed); err != nil {
		t.Fatal(err)
	}
	keyPEM, err := intakeseal.Open(wildcardPriv, intakeseal.Wildcard, sealed)
	if err != nil {
		t.Fatalf("the stored key does not open with the wildcard intake key: %v", err)
	}
	public, _, err := certcheck.ParseKey(keyPEM)
	if err != nil {
		t.Fatalf("the stored key is no key: %v", err)
	}
	scope := certcheck.Scope{Zones: []string{zoneName}}
	res, err := certcheck.Check([]byte(first.ChainPEM), certcheck.Wildcard, scope, clock.Now(), certcheck.Options{Roots: roots, KeyPublic: public})
	if err != nil {
		t.Fatalf("the stored chain does not pass the upload rules with the stored key: %v", err)
	}
	for _, n := range names {
		if !slices.Contains(res.Names, n) {
			t.Errorf("the certificate does not name %s: %v", n, res.Names)
		}
	}

	// Renewal: the CA says the window has begun.
	renewNow := func(chainPEM string) {
		t.Helper()
		leaf, _ := pem.Decode([]byte(chainPEM))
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
			t.Fatalf("set the renewal window: %d", resp.StatusCode)
		}
	}
	renewNow(first.ChainPEM)
	clock.advance(25 * time.Hour) // the renewal information of a row is read once a day
	for i := 0; i < 4 && len(certs()) < 2; i++ {
		tick()
	}
	rows = certs()
	if len(rows) != 2 || rows[1].State != "active" || rows[1].IssueSlot != 2 || rows[0].State != "active" {
		t.Fatalf("the certificate rows after the renewal: %+v (orders %+v)", rows, orders())
	}
	if rows[0].ARIStart == nil || rows[0].ARIStart.Year() != 2000 {
		t.Errorf("the CA's renewal window was not stored on the first row: %v", rows[0].ARIStart)
	}
	renewed := rows[1]
	// Mutation: the row not judged after an order (it keeps the state from before the first issue), or last_ok_at not the newest row's.
	if state, code, okAt, online, failures := classRow(); state != "ok" || code != "" || !online || failures != 0 || okAt == nil || !okAt.Equal(renewed.CreatedAt) {
		t.Fatalf("the class row after the renewal: state %s, code %q, last ok %v (the row's %v), online %v, failures %d", state, code, okAt, renewed.CreatedAt, online, failures)
	}
	chosen, _, ok := certcheck.Choose([]certcheck.Row{
		{ID: first.ID, State: "active", ChainPEM: rows[0].ChainPEM}, {ID: renewed.ID, State: "active", ChainPEM: renewed.ChainPEM},
	}, certcheck.Wildcard, scope, clock.Now(), certcheck.Options{Roots: roots})
	if !ok || chosen.ID != renewed.ID {
		t.Errorf("the choice rule does not give the nodes the renewed row")
	}
	if i := slices.IndexFunc(orders(), func(o acme.Order) bool { return o.Purpose == acme.PurposeRenew && o.State == acme.OrderDone }); i < 0 {
		t.Errorf("no finished renew order: %+v", orders())
	}

	// The owner asks to revoke the replaced row: a newer one covers its names, so the CA is asked at once, and the CA's own store says it did.
	exec(`INSERT INTO ctrlz.certificate_revocations (certificate_id, reason) VALUES ($1, 'superseded')`, first.ID)
	tick()
	var done bool
	var code string
	if err := db.Scan(ctx, `SELECT done_at IS NOT NULL, COALESCE(error_code, '') FROM ctrlz.certificate_revocations WHERE certificate_id = $1`, []any{first.ID}, &done, &code); err != nil {
		t.Fatal(err)
	}
	firstLeaf, _ := pem.Decode([]byte(first.ChainPEM))
	if !done || code != "" || caStore.GetRevokedCertificateByDER(firstLeaf.Bytes) == nil {
		t.Errorf("the revocation: done %v, code %q, revoked at the CA %v", done, code, caStore.GetRevokedCertificateByDER(firstLeaf.Bytes) != nil)
	}
	if rows = certs(); rows[0].State != "revoked" || rows[1].State != "active" {
		t.Errorf("the rows after the revocation: %s, %s", rows[0].State, rows[1].State)
	}

	// A name server that acks and serves nothing: the order waits, and the CA is asked to validate nothing.
	node.silent.Store(true)
	renewNow(renewed.ChainPEM)
	clock.advance(25 * time.Hour)
	asked := validations.Load()
	// Present waits 120 s by the panel's clock. Once the hub has written whom a challenge waits for, the test moves the clock past it.
	watching, stopWatching := context.WithCancel(ctx)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		expired := 0
		// stopWatching ends the watch. The limit is only where a test that never gets that far gives up.
		if !testwait.Holds(5*time.Minute, 200*time.Millisecond, func() bool {
			var open int
			if err := db.Scan(watching, `SELECT count(*) FROM ctrlz.acme_challenges WHERE ready_at IS NULL AND cardinality(needed) > 0`, nil, &open); err != nil {
				return true // stopped, or the database is gone and the assertions below say so
			}
			if open > expired {
				expired++
				clock.advance(acme.NodeWait + 5*time.Second)
			}
			return watching.Err() != nil
		}) {
			t.Error("the watch of the open challenges was never stopped")
		}
	}()
	t.Cleanup(func() { stopWatching(); <-watched })
	waiting := func() (acme.Order, bool) {
		all := orders()
		i := slices.IndexFunc(all, func(o acme.Order) bool { return o.State == acme.OrderWaitingNode })
		if i < 0 {
			return acme.Order{}, false
		}
		return all[i], true
	}
	for i := 0; i < 4; i++ {
		if _, ok := waiting(); ok {
			break
		}
		tick()
	}
	stopWatching()
	o, ok := waiting()
	if !ok {
		t.Fatalf("no order waits for the silent node: %+v", orders())
	}
	if !slices.Equal(o.MissingNodes, []uuid.UUID{nodeID}) || o.ErrorCode != acme.CodeNodesNotReady {
		t.Errorf("the waiting order: missing %v, code %q", o.MissingNodes, o.ErrorCode)
	}
	if got := validations.Load(); got != asked {
		t.Errorf("the CA asked DNS %d more times for a name no node serves", got-asked)
	}
	if n := len(certs()); n != 2 {
		t.Errorf("%d certificate rows after a waiting order", n)
	}
	var alerts int
	if err := db.Scan(ctx, `SELECT count(*) FROM ctrlz.alerts WHERE kind = $1 AND params->>'key' = 'wildcard' AND resolved_at IS NULL`, []any{acme.AlertWaitingNode}, &alerts); err != nil {
		t.Fatal(err)
	}
	if alerts != 1 {
		t.Errorf("%d open acme_waiting_node alerts, want 1", alerts)
	}
}
