package acme_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/acme"
	"github.com/Kup1ng/CtrlZ-Panel/internal/acme/acmestore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// What only the adapter over Postgres decides: the lease of one issuer, where the names to certify come from, and that nothing but the closed values of
// 6.6 becomes an alert.

func adapterDB(t *testing.T) (context.Context, *testpg.DB, *store.Store) {
	t.Helper()
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	db := c.NewDB(ctx, t)
	return ctx, db, db.Store(ctx, t, store.RoleWorker)
}

// Mutations: a lease two holders get (two workers would order the same names); a renewer that never renews, so the lease runs out under a pass; a lost
// channel that stays open when another holder has the row; a release that leaves the lease held, or that frees another holder's.
func TestAdapterLeaseHasOneHolder(t *testing.T) {
	ctx, db, st := adapterDB(t)
	first := &acmestore.PG{S: st, Holder: "first", RenewEvery: 50 * time.Millisecond}
	second := &acmestore.PG{S: st, Holder: "second"}

	count := func(where string) (n int) {
		t.Helper()
		if err := db.Scan(ctx, `SELECT count(*) FROM ctrlz.leases WHERE name = 'acme' AND `+where, nil, &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	release, lost, ok, err := first.Acquire(ctx)
	if err != nil || !ok {
		t.Fatalf("the first holder: %v %v", ok, err)
	}
	if _, _, ok, err := second.Acquire(ctx); err != nil || ok {
		t.Fatalf("a second holder while the lease is held: %v %v", ok, err)
	}
	if count(`holder = 'first' AND expires_at > now() + interval '4 minutes'`) != 1 {
		t.Fatal("the lease is not held for its five minutes")
	}
	if err := db.Exec(ctx, `UPDATE ctrlz.leases SET expires_at = now() + interval '30 seconds' WHERE name = 'acme'`); err != nil {
		t.Fatal(err)
	}
	if !testwait.Holds(10*time.Second, 50*time.Millisecond, func() bool { return count(`expires_at > now() + interval '4 minutes'`) == 1 }) {
		t.Fatal("the held lease is not renewed")
	}
	select {
	case <-lost:
		t.Fatal("lost closed while the lease is held")
	default:
	}
	if err := db.Exec(ctx, `UPDATE ctrlz.leases SET holder = 'taken', expires_at = now() + interval '1 hour' WHERE name = 'acme'`); err != nil {
		t.Fatal(err)
	}
	if !testwait.Holds(10*time.Second, 50*time.Millisecond, func() bool {
		select {
		case <-lost:
			return true
		default:
			return false
		}
	}) {
		t.Fatal("another holder has the row and lost is still open")
	}
	release()
	if count(`holder = 'taken' AND expires_at > now()`) != 1 {
		t.Fatal("the release of a lost lease touched the new holder's")
	}

	if err := db.Exec(ctx, `UPDATE ctrlz.leases SET expires_at = now() WHERE name = 'acme'`); err != nil {
		t.Fatal(err)
	}
	release, _, ok, err = second.Acquire(ctx)
	if err != nil || !ok {
		t.Fatalf("a lapsed lease was not taken: %v %v", ok, err)
	}
	release()
	release, _, ok, err = first.Acquire(ctx)
	if err != nil || !ok {
		t.Fatalf("a released lease was not free at once: %v %v", ok, err)
	}
	release()
	if _, _, ok, err := (&acmestore.PG{S: st}).Acquire(ctx); err == nil || ok {
		t.Error("a holder with no name took the lease")
	}
}

// Mutations: the previous zone kept after its transition or dropped during it; a host other than the one the admin's card shows (the requested one, else
// the applied one, else the configured one).
func TestAdapterDomainsAreThoseOfTheCards(t *testing.T) {
	ctx, db, st := adapterDB(t)
	s := &acmestore.PG{S: st, Holder: "domains", PanelHost: "panel.env.example.ir", AdminHost: "admin.env.example.ir"}
	exec := func(sql string) {
		t.Helper()
		if err := db.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	read := func() acme.Domains {
		t.Helper()
		d, err := s.Domains(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := read(); len(d.LiveZones) != 0 || d.CurrentZone != "" || d.PanelHost != "panel.env.example.ir" || d.AdminHost != "admin.env.example.ir" {
		t.Errorf("a fresh install: %+v", d)
	}
	exec(`UPDATE ctrlz.domain_settings SET dns_zone = 'dns.new.ir', prev_dns_zone = 'dns.old.ir', transition_until = now() + interval '1 day',
		applied_admin_host = 'admin.applied.ir', applied_at = now()`)
	d := read()
	if !slices.Equal(d.LiveZones, []string{"dns.new.ir", "dns.old.ir"}) || d.CurrentZone != "dns.new.ir" || d.PanelHost != "panel.env.example.ir" || d.AdminHost != "admin.applied.ir" {
		t.Errorf("during a transition: %+v", d)
	}
	exec(`UPDATE ctrlz.domain_settings SET transition_until = now() - interval '1 minute', panel_host = 'panel.asked.ir', admin_host = 'admin.asked.ir'`)
	d = read()
	if !slices.Equal(d.LiveZones, []string{"dns.new.ir"}) || d.PanelHost != "panel.asked.ir" || d.AdminHost != "admin.asked.ir" {
		t.Errorf("after the transition: %+v", d)
	}
}

// Mutations: an adapter that writes any text it is handed into alerts, which the admin's page shows and the logs may quote.
func TestAdapterRaisesOnlyClosedValues(t *testing.T) {
	ctx, db, st := adapterDB(t)
	s := &acmestore.PG{S: st, Holder: "alerts"}
	for name, c := range map[string]struct {
		severity, kind, key string
		params              map[string]string
	}{
		"severity":   {"info", acme.AlertExpiring, "wildcard", nil},
		"kind":       {"warning", "node_offline", "wildcard", nil},
		"key":        {"warning", acme.AlertExpiring, "someone@example.ir", nil},
		"param":      {"warning", acme.AlertExpiring, "wildcard", map[string]string{"detail": "free text"}},
		"code":       {"warning", acme.AlertExpiring, "wildcard", map[string]string{"code": "free text"}},
		"version id": {"warning", acme.AlertExpiring, "wildcard", map[string]string{"version": "free text"}},
	} {
		if err := s.Raise(ctx, c.severity, c.kind, c.key, c.params); err == nil {
			t.Errorf("a %s that is on no list was raised", name)
		}
	}
	var n int
	if err := db.Scan(ctx, `SELECT count(*) FROM ctrlz.alerts WHERE kind IN ('cert_expiring', 'node_offline')`, nil, &n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d alerts were written", n)
	}
}

// refuseAll fails every request and counts it: the test below runs with the switch off, so nothing may ask a CA anything.
type refuseAll struct{ asked atomic.Int64 }

func (r *refuseAll) RoundTrip(*http.Request) (*http.Response, error) {
	r.asked.Add(1)
	return nil, errors.New("no CA in this test")
}

// uploadedChain is a self-made root and a leaf for the three names of a zone, with the given validity.
func uploadedChain(t *testing.T, zoneName string, from, to time.Time) (chainPEM string, roots *x509.CertPool) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}, NotBefore: from.Add(-24 * time.Hour),
		NotAfter: to.Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: zoneName}, DNSNames: certcheck.ZoneNames(zoneName), NotBefore: from, NotAfter: to,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	roots = x509.NewCertPool()
	roots.AddCert(rootCert)
	chainPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))
	return chainPEM, roots
}

// The failure of T-360 over real SQL: an uploaded wildcard nears its end and someone has to be told, with automatic issuing off. Mutations: an
// adapter or a grant that loses the alert; an alert that names another row; one that closes when the certificate ends with nothing in its place;
// one that outlives the row the owner retired; a pass that asks a CA while the switch is off.
func TestAdapterWarnsAboutAnUploadedWildcardThatEnds(t *testing.T) {
	ctx, db, st := adapterDB(t)
	const zoneName = "dns.example.ir"
	if err := db.Exec(ctx, `UPDATE ctrlz.domain_settings SET dns_zone = $1`, zoneName); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	chain, roots := uploadedChain(t, zoneName, now.Add(-80*24*time.Hour), now.Add(10*24*time.Hour))
	admin := db.Store(ctx, t, store.RoleAdmin)
	var row uuid.UUID
	if err := admin.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
		row, err = g.CertInsertUploaded("wildcard", chain, []byte{1}, now.Add(-80*24*time.Hour), now.Add(10*24*time.Hour), certcheck.ZoneNames(zoneName))
		return err
	}); err != nil {
		t.Fatal(err)
	}

	accountPriv, _ := x25519PEM(t)
	sealer, err := acme.NewSealer(accountPriv)
	if err != nil {
		t.Fatal(err)
	}
	ca := &refuseAll{}
	connector, err := acme.NewLegoConnector(&http.Client{Transport: ca})
	if err != nil {
		t.Fatal(err)
	}
	clock := &skewClock{}
	issuer, err := acme.New(acme.Config{Store: &acmestore.PG{S: st, Now: clock.Now, Holder: "alerts"}, Connector: connector, Sealer: sealer, Now: clock.Now, Roots: roots})
	if err != nil {
		t.Fatal(err)
	}
	tick := func() {
		t.Helper()
		if err := issuer.Tick(ctx); err != nil {
			t.Fatalf("tick: %v", err)
		}
	}
	open := func() (n int) {
		t.Helper()
		if err := db.Scan(ctx, `SELECT count(*) FROM ctrlz.alerts WHERE kind = $1 AND severity = 'critical' AND params->>'key' = 'wildcard'
AND params->>'version' = $2 AND resolved_at IS NULL`, []any{acme.AlertCritical, row.String()}, &n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	tick()
	if open() != 1 {
		t.Fatal("ten days of a ninety-day certificate are left and no cert_critical alert is open")
	}
	clock.advance(11 * 24 * time.Hour) // the certificate has ended and nothing replaced it
	tick()
	if open() != 1 {
		t.Fatal("the alert closed when the certificate ended")
	}
	if err := admin.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, err := g.CertRetire(row)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	clock.advance(2 * time.Minute)
	tick()
	if open() != 0 {
		t.Fatal("the alert of a retired row is still open")
	}
	if n := ca.asked.Load(); n != 0 {
		t.Errorf("a CA was asked %d times with automatic issuing off", n)
	}
}
