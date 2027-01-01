package acme

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/intakeseal"
)

var t0 = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

// clock is a settable time that tests move; the relay's deadline and every window of the issuer read it.
type clock struct{ off atomic.Int64 }

func (c *clock) now() time.Time          { return t0.Add(time.Duration(c.off.Load())) }
func (c *clock) advance(d time.Duration) { c.off.Add(int64(d)) }

// testCA is a root that signs the leaves the fake connector hands out.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t testing.TB) *testCA {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}, NotBefore: t0.Add(-1000 * 24 * time.Hour),
		NotAfter: t0.Add(3000 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	p := x509.NewCertPool()
	p.AddCert(c)
	return &testCA{cert: c, key: k, pool: p}
}

var serial atomic.Int64

// sign makes a chain (leaf then root) for names with the public key and the validity.
func (c *testCA) sign(t testing.TB, names []string, pub crypto.PublicKey, from, to time.Time) string {
	t.Helper()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial.Add(1) + 100), Subject: pkix.Name{CommonName: "leaf"}, DNSNames: names, NotBefore: from, NotAfter: to,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.cert, pub, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw}))
}

// fakeConnector stands for the CA. Obtain calls Present for each identifier like lego does, then signs the names it was given
// with the key it was given, so the checks of the issuer are what a wrong answer would meet.
type fakeConnector struct {
	t  testing.TB
	ca *testCA
	nw func() time.Time

	mu          sync.Mutex
	dir         map[CA]DirInfo
	dirErr      error
	registerErr error
	registered  []CA
	obtainErr   error
	revokeErr   error
	deactErr    error
	life        time.Duration
	// mutate changes what Obtain returns: names to sign instead, or a replacement key.
	signNames  []string
	signAltKey bool
	obtained   []ObtainRequest
	revoked    []string
	deactCalls int
	ariAt      *time.Time
	sessionErr error
	eabSeen    *EAB
	// dirAsks, registerAsks and sessions count what went to the CA.
	dirAsks, registerAsks, sessions int
	// obtainPanics makes every Obtain panic, as a parser would on an answer it cannot take, after the CA would have issued;
	// revokePanics does the same for a revocation.
	obtainPanics bool
	revokePanics bool
	// afterObtain runs when the CA has answered, before Obtain returns: a test cancels the pass there.
	afterObtain func()
}

func newFakeConnector(t testing.TB, ca *testCA, nw func() time.Time) *fakeConnector {
	return &fakeConnector{t: t, ca: ca, nw: nw, life: 90 * 24 * time.Hour, dir: map[CA]DirInfo{
		LetsEncrypt:        {TermsURL: "https://le.test/terms-v1"},
		LetsEncryptStaging: {TermsURL: "https://le-staging.test/terms-v1"},
		ZeroSSL:            {TermsURL: "https://zerossl.test/terms", EABRequired: true},
	}}
}

func (f *fakeConnector) Directory(_ context.Context, ca CA) (DirInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dirAsks++
	if f.dirErr != nil {
		return DirInfo{}, f.dirErr
	}
	return f.dir[ca], nil
}

func (f *fakeConnector) Register(_ context.Context, ca CA, _ crypto.Signer, eab *EAB) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.registerAsks++
	if f.registerErr != nil {
		return "", f.registerErr
	}
	f.registered = append(f.registered, ca)
	f.eabSeen = eab
	return "https://ca.test/acct/" + string(ca), nil
}

func (f *fakeConnector) Session(_ context.Context, ca CA, key crypto.Signer, kid string, relay Relay) (Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions++
	if f.sessionErr != nil {
		return nil, f.sessionErr
	}
	return &fakeSession{f: f, ca: ca, relay: relay}, nil
}

type fakeSession struct {
	f     *fakeConnector
	ca    CA
	relay Relay
}

func (s *fakeSession) Obtain(ctx context.Context, r ObtainRequest) (string, error) {
	s.f.mu.Lock()
	s.f.obtained = append(s.f.obtained, r)
	oe, names, alt, life, broken := s.f.obtainErr, s.f.signNames, s.f.signAltKey, s.f.life, s.f.obtainPanics
	s.f.mu.Unlock()
	if broken {
		panic("a chain the parser cannot take")
	}
	if oe != nil {
		return "", oe
	}
	seen := map[string]bool{}
	for _, n := range r.Names {
		base := strings.TrimPrefix(n, "*.")
		if seen[base+n] {
			continue
		}
		seen[base+n] = true
		if err := s.relay.Present(ctx, base, "tok", "keyauth-"+n); err != nil {
			return "", err
		}
	}
	if names == nil {
		names = r.Names
	}
	var pub crypto.PublicKey = r.Key.Public()
	if alt {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		pub = &k.PublicKey
	}
	now := s.f.nw()
	chain := s.f.ca.sign(s.f.t, names, pub, now.Add(-time.Hour), now.Add(life))
	s.f.mu.Lock()
	after := s.f.afterObtain
	s.f.mu.Unlock()
	if after != nil {
		after()
	}
	return chain, nil
}

func (s *fakeSession) Revoke(_ context.Context, chain string, _ RevokeReason) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if s.f.revokePanics {
		panic("an answer to a revocation the parser cannot take")
	}
	if s.f.revokeErr != nil {
		return s.f.revokeErr
	}
	s.f.revoked = append(s.f.revoked, chain)
	return nil
}

func (s *fakeSession) RenewalStart(context.Context, string) (time.Time, bool, error) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if s.f.ariAt == nil {
		return time.Time{}, false, nil
	}
	return *s.f.ariAt, true, nil
}

func (s *fakeSession) Deactivate(context.Context) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	s.f.deactCalls++
	return s.f.deactErr
}

// fakeCAA answers CAA and CNAME questions from two maps.
type fakeCAA struct {
	mu   sync.Mutex
	sets map[string][]CAARecord
	// cnames maps the challenge name asked to its target.
	cnames map[string]string
	err    error
	// asks counts the CAA queries.
	asks int
	// onAsk, when set, hears the host of every lookup.
	onAsk func(string)
	// panics makes every lookup panic.
	panics bool
}

func (f *fakeCAA) LookupCNAME(_ context.Context, name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.panics {
		panic("an answer the parser cannot take")
	}
	if f.err != nil {
		return "", f.err
	}
	return f.cnames[name], nil
}

func (f *fakeCAA) LookupCAA(_ context.Context, host string) ([]CAARecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asks++
	if f.onAsk != nil {
		f.onAsk(host)
	}
	if f.panics {
		panic("an answer the parser cannot take")
	}
	if f.err != nil {
		return nil, f.err
	}
	return f.sets[host], nil
}

// harness is everything a test of the issuer needs.
type harness struct {
	t       *testing.T
	clk     *clock
	store   *memStore
	conn    *fakeConnector
	caa     *fakeCAA
	ca      *testCA
	sealer  *Sealer
	wildPrv []byte
	webPrv  []byte
	iss     *Issuer
}

func x25519Pair(t testing.TB) (privPEM, pubPEM []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	pub, _ := x509.MarshalPKIXPublicKey(k.PublicKey())
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, clk: &clock{}, ca: newTestCA(t), caa: &fakeCAA{sets: map[string][]CAARecord{}, cnames: map[string]string{}}}
	h.store = newMemStore(h.clk.now)
	h.conn = newFakeConnector(t, h.ca, h.clk.now)
	acmePriv, _ := x25519Pair(t)
	var err error
	if h.sealer, err = NewSealer(acmePriv); err != nil {
		t.Fatal(err)
	}
	wp, wpub := x25519Pair(t)
	bp, bpub := x25519Pair(t)
	h.wildPrv, h.webPrv = wp, bp
	wk, err := intakeseal.ParsePublicKey(wpub)
	if err != nil {
		t.Fatal(err)
	}
	bk, err := intakeseal.ParsePublicKey(bpub)
	if err != nil {
		t.Fatal(err)
	}
	h.store.domains = Domains{LiveZones: []string{"dns.example.ir"}, CurrentZone: "dns.example.ir", PanelHost: "panel.example.ir", AdminHost: "admin.example.ir"}
	h.iss, err = New(Config{Store: h.store, Connector: h.conn, Sealer: h.sealer, WildcardIntake: wk, WebIntake: bk, CAA: h.caa, Now: h.clk.now, Poll: time.Millisecond, Roots: h.ca.pool})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// panelNames are the names of the panel certificate, written out so that a change of certcheck.HostNames shows here.
func panelNames() []string { return []string{"panel.example.ir", "verify.example.ir"} }

// setPanelCAA gives both hosts of the panel certificate the same answer.
func (h *harness) setPanelCAA(set []CAARecord) {
	for _, host := range panelNames() {
		h.caa.sets[host] = set
	}
}

// tick runs one pass with the fake hub playing in the background: it marks challenges ready unless stop is set.
func (h *harness) tick() error { return h.tickWith(true) }

func (h *harness) tickWith(hubUp bool) error {
	return h.withHub(hubUp, h.iss.Tick)
}

// process runs only the order step.
func (h *harness) process(hubUp bool) error {
	return h.withHub(hubUp, func(ctx context.Context) error {
		st, err := h.store.Settings(ctx)
		if err != nil {
			return err
		}
		return h.iss.processOrder(ctx, st)
	})
}

func (h *harness) withHub(hubUp bool, fn func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done := make(chan struct{})
	if hubUp {
		go func() {
			for {
				select {
				case <-done:
					return
				default:
				}
				h.store.mu.Lock()
				var ids []uuid.UUID
				for _, o := range h.store.orders {
					ids = append(ids, o.ID)
				}
				h.store.mu.Unlock()
				for _, id := range ids {
					h.store.ready(id)
				}
				time.Sleep(time.Millisecond) // the pause between two looks of a loop whose condition is `done`
			}
		}()
	}
	err := fn(ctx)
	close(done)
	return err
}

// readyAccount puts an account in the ready state, with a real sealed key, as if registered.
func (h *harness) readyAccount(ca CA) {
	h.t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(k)
	ct, err := h.sealer.Seal(der)
	if err != nil {
		h.t.Fatal(err)
	}
	a := *h.store.accounts[ca]
	a.KeyCT, a.KidURL, a.State, a.TermsURL, a.AcceptedTermsURL = ct, "https://ca.test/acct/"+string(ca), AccountReady, "https://x/terms", "https://x/terms"
	h.store.accounts[ca] = &a
}

func (h *harness) enable() {
	h.store.settings.Enabled = true
	h.readyAccount(LetsEncrypt)
	h.readyAccount(LetsEncryptStaging)
}

// records puts both records of 5.6 at each host: the CAA set of the letsencrypt account and the CNAME into the zone.
func (h *harness) records(hosts ...string) {
	kid := h.store.accounts[LetsEncrypt].KidURL
	for _, host := range hosts {
		h.caa.sets[host] = []CAARecord{{Tag: "issue", Value: "letsencrypt.org; validationmethods=dns-01; accounturi=" + kid}, {Tag: "issuewild", Value: ";"}}
		h.caa.cnames["_acme-challenge."+host] = "_acme-challenge.dns.example.ir."
	}
}

// adminSet are the names of the admin order for the harness's hosts; the panel's are panelNames.
var adminSet = certcheck.HostNames(certcheck.Admin, "admin.example.ir")

// queue creates an order and returns it.
func (h *harness) queue(kind certcheck.Kind, p Purpose, names []string) uuid.UUID {
	id, err := h.store.CreateOrder(context.Background(), NewOrder{Kind: kind, Purpose: p, Names: names})
	if err != nil {
		h.t.Fatal(err)
	}
	return id
}

func (h *harness) orderState(id uuid.UUID) Order {
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	return *h.store.order(id)
}

var zoneSet = certcheck.ZoneNames("dns.example.ir")

func errIs(err error, target error) bool { return errors.Is(err, target) }

var t0ctx = context.Background()

var errDeadline = context.DeadlineExceeded

// runClock moves the clock forward by step on every look of a loop until the returned function is called, so a wait that
// polls the clock (the relay's 120 s) ends in milliseconds without the test sleeping for a fixed time.
func (h *harness) runClock(step time.Duration) (stop func()) {
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			h.clk.advance(step)
			time.Sleep(5 * time.Millisecond) // the pause between two looks of a loop whose condition is `done`
		}
	}()
	return func() { close(done) }
}
