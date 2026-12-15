//go:build ctrlz_lab

package acme

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/intakeseal"
)

// The issuer against Pebble (p6-ops 11.4, "Certificates, against Pebble on Actions"). It runs only in a lab build, with the
// environment of the lab job, and is skipped anywhere else:
//
//	CTRLZ_LAB_ACME_DIRECTORY  https://pebble:14000/dir
//	CTRLZ_PEBBLE_MGMT         https://pebble:15000
//	CTRLZ_PEBBLE_CHALLTEST    http://challtestsrv:8055   (the management API of pebble-challtestsrv)
//	CTRLZ_PEBBLE_MINICA       the file of Pebble's own TLS root (test/certs/pebble.minica.pem)
//
// Pebble must run with `-dnsserver challtestsrv:8053` and PEBBLE_VA_NOSLEEP=1, so that its validation asks the TXT records
// this test publishes. The test is the fake `ready` of the hub: it publishes each challenge value to challtestsrv, which
// stands for every NS node answering, and then marks the challenge ready, as the hub would after its probe saw the value.
//
// Pebble hands out a new issuing root at each start, so the test fetches it from the management port and writes it, with the
// minica root, to the file that a lab build's certcheck and fetch read (CTRLZ_LAB_ROOTS_FILE).

type pebbleEnv struct {
	dir, mgmt, chall, minica string
}

func pebbleFromEnv(t *testing.T) pebbleEnv {
	t.Helper()
	e := pebbleEnv{os.Getenv("CTRLZ_LAB_ACME_DIRECTORY"), os.Getenv("CTRLZ_PEBBLE_MGMT"), os.Getenv("CTRLZ_PEBBLE_CHALLTEST"), os.Getenv("CTRLZ_PEBBLE_MINICA")}
	if e.dir == "" || e.mgmt == "" || e.chall == "" || e.minica == "" {
		t.Skip("no Pebble in this environment (CTRLZ_LAB_ACME_DIRECTORY, CTRLZ_PEBBLE_MGMT, CTRLZ_PEBBLE_CHALLTEST, CTRLZ_PEBBLE_MINICA)")
	}
	return e
}

// roots fetches Pebble's issuing root and returns the PEM file that holds it and the minica root.
func (e pebbleEnv) roots(t *testing.T) string {
	t.Helper()
	minica, err := os.ReadFile(e.minica)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(minica)
	hc := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	resp, err := hc.Get(e.mgmt + "/roots/0")
	if err != nil {
		t.Fatalf("Pebble's root: %v", err)
	}
	defer resp.Body.Close()
	root, _ := io.ReadAll(resp.Body)
	path := filepath.Join(t.TempDir(), "lab-roots.pem")
	if err := os.WriteFile(path, append(append(minica, '\n'), root...), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func (e pebbleEnv) setTXT(t *testing.T, fqdn, value string) {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"host": fqdn + ".", "value": value})
	resp, err := http.Post(e.chall+"/set-txt", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Errorf("challtestsrv: %v", err)
		return
	}
	resp.Body.Close()
}

// pebbleHarness is the harness of the unit tests with the real connector in place of the fake one and the real clock.
func pebbleHarness(t *testing.T, e pebbleEnv) *harness {
	t.Helper()
	t.Setenv("CTRLZ_LAB_ROOTS_FILE", e.roots(t))
	h := newHarness(t)
	h.clk = &clock{}
	fc, err := fetch.New(fetch.Config{Class: fetch.ClassACME})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := NewLegoConnector(fc.HTTPClient())
	if err != nil {
		t.Fatal(err)
	}
	real := func() time.Time { return time.Now() }
	h.store = newMemStore(real)
	h.store.domains = Domains{LiveZones: []string{"dns.example.test"}, CurrentZone: "dns.example.test", PanelHost: "panel.example.test", AdminHost: "admin.example.test"}
	wp, wpub := x25519Pair(t)
	bp, bpub := x25519Pair(t)
	h.wildPrv, h.webPrv = wp, bp
	wk, _ := intakeseal.ParsePublicKey(wpub)
	bk, _ := intakeseal.ParsePublicKey(bpub)
	h.iss, err = New(Config{Store: h.store, Connector: conn, Sealer: h.sealer, WildcardIntake: wk, WebIntake: bk, Now: real, Poll: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// fakeHub publishes each new challenge to challtestsrv and marks it ready, until ctx ends.
func (h *harness) fakeHub(ctx context.Context, e pebbleEnv, t *testing.T) {
	done := map[uuid.UUID]bool{}
	go func() {
		for ctx.Err() == nil {
			h.store.mu.Lock()
			var todo []*Challenge
			for id, c := range h.store.challenge {
				if !done[id] {
					todo = append(todo, c)
				}
			}
			h.store.mu.Unlock()
			for _, c := range todo {
				e.setTXT(t, c.FQDN, c.Value)
				done[c.ID] = true
				h.store.ready(c.OrderID)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
}

func TestPebbleIssueRenewTestAndRevoke(t *testing.T) {
	e := pebbleFromEnv(t)
	h := pebbleHarness(t, e)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	h.fakeHub(ctx, e, t)
	zone := []string{"dns.example.test", "*.dns.example.test", "*.verify.dns.example.test"}

	// The account: terms are read, the admin's acceptance is the stored URL, and the account is registered.
	h.store.settings = Settings{Enabled: true, CA: LetsEncrypt}
	if err := h.iss.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	for _, ca := range []CA{LetsEncrypt, LetsEncryptStaging} {
		a := h.store.accounts[ca]
		if a.State != AccountTerms || a.TermsURL == "" {
			t.Fatalf("%s: %+v", ca, a)
		}
		a.AcceptedTermsURL = a.TermsURL
	}
	if err := h.iss.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	for _, ca := range []CA{LetsEncrypt, LetsEncryptStaging} {
		if a := h.store.accounts[ca]; a.State != AccountReady || a.KidURL == "" {
			t.Fatalf("%s did not register: %+v", ca, a)
		}
	}

	// A test order ends before the insert and leaves no row.
	tid, _ := h.store.CreateOrder(ctx, NewOrder{Kind: certcheck.Wildcard, Purpose: PurposeTest, Names: zone})
	if err := h.process(false); err != nil {
		t.Fatal(err)
	}
	if o := h.orderState(tid); o.State != OrderDone || o.CA != LetsEncryptStaging {
		t.Fatalf("test order: %+v", o)
	}
	if rows, _ := h.store.CertRows(ctx); len(rows) != 0 {
		t.Fatal("a test order left a row")
	}

	// The real order, which the planner makes itself.
	if err := h.iss.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var first *CertRow
	for i := 0; i < 5 && first == nil; i++ {
		if err := h.iss.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		for _, r := range h.store.certs {
			first = r
		}
	}
	if first == nil {
		t.Fatalf("no certificate: orders %+v", h.store.orders[len(h.store.orders)-1])
	}
	if _, err := certcheck.Check([]byte(first.ChainPEM), certcheck.Wildcard, certcheck.Scope{Zones: []string{"dns.example.test"}}, time.Now(), certcheck.Options{}); err != nil {
		t.Fatalf("Pebble's certificate does not pass the check: %v", err)
	}
	keyPEM, err := intakeseal.Open(h.wildPrv, intakeseal.Wildcard, h.store.sealed[first.ID])
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := certcheck.ParseKey(keyPEM)
	if _, err := certcheck.Check([]byte(first.ChainPEM), certcheck.Wildcard, certcheck.Scope{Zones: []string{"dns.example.test"}}, time.Now(), certcheck.Options{KeyPublic: pub}); err != nil {
		t.Fatalf("the sealed key is not the certificate's: %v", err)
	}

	// A renewal replaces it (ReplacesCertID goes along), and the first row can then be revoked at the CA.
	rid, err := h.store.CreateOrder(ctx, NewOrder{Kind: certcheck.Wildcard, Purpose: PurposeRenew, Names: zone})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.process(false); err != nil {
		t.Fatal(err)
	}
	if o := h.orderState(rid); o.State != OrderDone {
		t.Fatalf("renewal: %+v", o)
	}
	h.store.revs[first.ID] = &Revocation{CertID: first.ID, Reason: ReasonSuperseded, CreatedAt: time.Now(), NextTryAt: time.Now()}
	if err := h.revStep(); err != nil {
		t.Fatal(err)
	}
	if first.State != "revoked" || h.store.revs[first.ID].DoneAt == nil {
		t.Fatalf("Pebble did not revoke: %+v (%s)", h.store.revs[first.ID], first.State)
	}

}
