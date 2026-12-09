package hubctl_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/intakeseal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// pairOfLeaves makes two leaves for one zone under one root, the first living `a` and the second `b` from an hour ago, each with its key sealed to the
// hub's intake key: the two rows Choose has to tell apart.
func pairOfLeaves(t *testing.T, zone string, now time.Time, a, b time.Duration) (f wildFixture, first, second store.HubWildcardRow) {
	t.Helper()
	f = uploadedWildcard(t, zone, now) // its root and intake key serve both rows; its own row is replaced below
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pair root"}, NotBefore: now.Add(-24 * time.Hour),
		NotAfter: now.Add(10 * 365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rootDER)
	f.roots = x509.NewCertPool()
	f.roots.AddCert(root)
	mk := func(life time.Duration, serial int64) store.HubWildcardRow {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: zone}, DNSNames: []string{zone, "*." + zone, "*.verify." + zone},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(life), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tpl, root, &k.PublicKey, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		return store.HubWildcardRow{ID: uuid.New(), ChainPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), SealedKey: f.seal(t, k, intakeseal.Wildcard)}
	}
	return f, mk(a, 10), mk(b, 11)
}

// Choose takes the row that ends last, whatever its source, and a revoked row only when no other is: the flag from certificate_revocations
// reaches it (p6-ops 5.5). The row that ends first is chosen once the longer one is revoked, and the revoked one is still served when it is alone.
func TestARevokedWildcardIsChosenOnlyWhenNoOtherIs(t *testing.T) {
	clk := &clock{t: time.Now()}
	f, short, long := pairOfLeaves(t, "dns.example.test", clk.now(), 30*24*time.Hour, 80*24*time.Hour)
	rows := &wildRows{rows: []store.HubWildcardRow{short, long}}
	u := hubctl.NewUploadedWildcards(rows, f.hubKey, clk.now).WithRoots(f.roots)
	chain, _, _, found, err := u.Covering(context.Background(), "dns.example.test")
	if err != nil || !found || string(chain) != long.ChainPEM {
		t.Fatalf("with no revocation the longer row is chosen: found %v err %v", found, err)
	}

	long.Revoked = true
	rows.mu.Lock()
	rows.rows = []store.HubWildcardRow{short, long}
	rows.mu.Unlock()
	clk.add(6 * time.Second)
	chain, _, _, found, err = u.Covering(context.Background(), "dns.example.test")
	if err != nil || !found || string(chain) != short.ChainPEM {
		t.Fatalf("a revoked row lost to the one that ends sooner: found %v err %v", found, err)
	}

	rows.mu.Lock()
	rows.rows = []store.HubWildcardRow{long}
	rows.mu.Unlock()
	clk.add(6 * time.Second)
	chain, _, _, found, err = u.Covering(context.Background(), "dns.example.test")
	if err != nil || !found || string(chain) != long.ChainPEM {
		t.Fatalf("the revoked row alone is still served: found %v err %v", found, err)
	}
}

func refusedAlerts(a *alertLog) (n int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, k := range a.kind {
		if k == store.HubAlertCertRowRefused {
			n++
		}
	}
	return n
}

// An active row whose chain is not public, or no chain at all, raises cert_row_refused once for the run, critical, naming the certificate and the
// reason and nothing of the chain; a row that has ended or belongs to another zone is the normal shape of a zone that moved and raises none.
func TestAnActiveRowThatIsNoPublicChainRaisesCertRowRefusedOnce(t *testing.T) {
	clk := &clock{t: time.Now()}
	f := uploadedWildcard(t, "dns.example.test", clk.now())
	foreign := uploadedWildcard(t, "dns.example.test", clk.now()) // a chain of another root: not public for f's roots
	garbage := store.HubWildcardRow{ID: uuid.New(), ChainPEM: "not a pem", SealedKey: f.row.SealedKey}
	otherZone := uploadedWildcard(t, "dns.elsewhere.test", clk.now())
	al := &alertLog{}
	rows := &wildRows{rows: []store.HubWildcardRow{f.row, foreign.row, garbage, otherZone.row}}
	u := hubctl.NewUploadedWildcards(rows, f.hubKey, clk.now).WithRoots(f.roots).WithAlerts(al)

	for range 3 {
		if _, _, _, found, err := u.Covering(context.Background(), "dns.example.test"); err != nil || !found {
			t.Fatalf("the good row is served: found %v err %v", found, err)
		}
		clk.add(6 * time.Second) // past the memo: the rows are read and judged again
	}
	// foreign and otherZone are both outside f's roots, but otherZone names another zone, which Check refuses first, so only foreign and garbage count.
	if n := refusedAlerts(al); n != 2 {
		t.Fatalf("%d cert_row_refused alerts, want 2 (one for each refused row, once for the run): %v %v", n, al.kind, al.rows)
	}
	reasons := map[string]string{}
	for i, k := range al.kind {
		if k != store.HubAlertCertRowRefused {
			continue
		}
		if al.sev[i] != "critical" {
			t.Errorf("severity %q", al.sev[i])
		}
		p := al.rows[i]
		if p["key"] != p["certificate_id"] || len(p) != 3 {
			t.Errorf("params %v: want the certificate id as key and the reason, nothing else", p)
		}
		reasons[p["certificate_id"]] = p["reason"]
	}
	if reasons[foreign.row.ID.String()] != "not_public" || reasons[garbage.ID.String()] != "not_a_chain" || len(reasons) != 2 {
		t.Fatalf("reasons %v", reasons)
	}
}

// A chain that has only ended is no refusal: the zone falls back to the private CA by Choose, and no alert asks an admin to look.
func TestAnEndedRowRaisesNoCertRowRefused(t *testing.T) {
	clk := &clock{t: time.Now()}
	f := uploadedWildcard(t, "dns.example.test", clk.now())
	al := &alertLog{}
	rows := &wildRows{rows: []store.HubWildcardRow{f.row}}
	late := func() time.Time { return clk.now().Add(61 * 24 * time.Hour) }
	u := hubctl.NewUploadedWildcards(rows, f.hubKey, late).WithRoots(f.roots).WithAlerts(al)
	if _, _, _, found, err := u.Covering(context.Background(), "dns.example.test"); err != nil || found {
		t.Fatalf("found %v err %v", found, err)
	}
	if n := refusedAlerts(al); n != 0 {
		t.Fatalf("%d alerts for an ended chain", n)
	}
}

// The bound of 5.5: a table of bad rows costs eight alerts a day. The rest are not forgotten: they are raised the next day.
func TestCertRowRefusedIsBoundedToEightADay(t *testing.T) {
	clk := &clock{t: time.Now()}
	f := uploadedWildcard(t, "dns.example.test", clk.now())
	var bad []store.HubWildcardRow
	for range 11 {
		bad = append(bad, store.HubWildcardRow{ID: uuid.New(), ChainPEM: "x", SealedKey: f.row.SealedKey})
	}
	al := &alertLog{}
	rows := &wildRows{rows: append([]store.HubWildcardRow{f.row}, bad...)}
	u := hubctl.NewUploadedWildcards(rows, f.hubKey, clk.now).WithRoots(f.roots).WithAlerts(al)
	for range 3 {
		if _, _, _, _, err := u.Covering(context.Background(), "dns.example.test"); err != nil {
			t.Fatal(err)
		}
		clk.add(6 * time.Second)
	}
	if n := refusedAlerts(al); n != 8 {
		t.Fatalf("%d alerts in one day, want 8", n)
	}
	clk.add(24 * time.Hour)
	if _, _, _, _, err := u.Covering(context.Background(), "dns.example.test"); err != nil {
		t.Fatal(err)
	}
	if n := refusedAlerts(al); n != 11 {
		t.Fatalf("%d alerts after the next day, want 11 (each row once)", n)
	}
}
