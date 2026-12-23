package hubtrust_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubpki"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtrust"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// T-345: what the hub does to the zone CA at the end of the transition window of a domain change. The hub reissues it over
// the live zones (EnsureZone): during the window the CA permits both zones, and from transition_until on only the new one, so
// a leaf of the old zone stops verifying under the CA that the installed copies are replaced with, while the new zone's leaf
// goes on verifying. The old zone sorts before the new one. The CA sorts its own names, so the wire order of NodeConfig.Zones is pinned by the
// hubctl test (TestNodeConfigZonesAcrossTheTransitionWindow), not by this one.

const (
	windowOldZone = "dns.example.ir"
	windowNewZone = "dns.zulu.ir"
)

// windowRows is the zone CA table and domain_settings of a hub, in memory.
type windowRows struct {
	mu      sync.Mutex
	zones   store.HubZones
	rows    []store.HubCertRow
	retired map[uuid.UUID]bool
	jobs    []string
}

func (w *windowRows) HubActiveCA(_ context.Context, _ string) (store.HubCertRow, bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for i := len(w.rows) - 1; i >= 0; i-- {
		if !w.retired[w.rows[i].ID] {
			return w.rows[i], true, nil
		}
	}
	return store.HubCertRow{}, false, nil
}

func (w *windowRows) HubReplaceCA(_ context.Context, _ string, old uuid.UUID, chain string, nb, na time.Time, names []string, queue bool, reinstall string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.retired[old] = true
	w.rows = append(w.rows, store.HubCertRow{ID: uuid.New(), ChainPEM: chain, NotBefore: nb, NotAfter: na, Names: names})
	if queue {
		w.jobs = append(w.jobs, reinstall)
	}
	return nil
}

func (w *windowRows) HubLiveZones(context.Context) (store.HubZones, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.zones, nil
}

func (w *windowRows) HubAlert(context.Context, string, store.HubAlertKind, map[string]string) error {
	return nil
}

func (w *windowRows) HubAlertResolve(context.Context, store.HubAlertKind, string) (int, error) {
	return 0, nil
}

// verifies says whether leaf chains to ca for a name, at now, as a client that installed ca would judge it.
func verifies(ca *x509.Certificate, leafDER []byte, name string, now time.Time) error {
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: name, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

func TestZoneCAAtTheEndOfTheTransitionWindow(t *testing.T) {
	ctx := context.Background()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	rows := &windowRows{retired: map[uuid.UUID]bool{}}
	cas := &hubtrust.CAs{ZoneKey: key, Rows: rows, Alerts: rows, Now: func() time.Time { return now }}
	ensure := func() {
		t.Helper()
		if err := cas.EnsureZone(ctx); err != nil {
			t.Fatal(err)
		}
	}
	active := func() *x509.Certificate {
		t.Helper()
		row, ok, _ := rows.HubActiveCA(ctx, store.CertKindZoneCA)
		blk, _ := pem.Decode([]byte(row.ChainPEM))
		if !ok || blk == nil {
			t.Fatal("no active zone CA row")
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	leaf := func(zone string) hubpki.ZoneLeaf {
		t.Helper()
		l, err := cas.Zone().IssueLeaf(zone, now)
		if err != nil {
			t.Fatalf("a leaf for %s: %v", zone, err)
		}
		return l
	}

	// Before the change: the old zone alone.
	rows.zones = store.HubZones{DNSZone: windowOldZone}
	ensure()
	if got := cas.Zone().Zones(); !slices.Equal(got, []string{windowOldZone}) {
		t.Fatalf("before the change: %v", got)
	}

	// The change: the new zone, the old one as the previous, a window of one day.
	changeAt := now
	until := changeAt.Add(24 * time.Hour)
	rows.zones = store.HubZones{DNSZone: windowNewZone, PrevDNSZone: windowOldZone, TransitionUntil: until}
	ensure()
	window := active()
	if got := cas.Zone().Zones(); !slices.Equal(got, []string{windowOldZone, windowNewZone}) {
		t.Fatalf("in the window the CA permits both zones, sorted: %v", got)
	}
	oldLeaf, newLeaf := leaf(windowOldZone), leaf(windowNewZone)
	for _, c := range []struct {
		zone string
		leaf []byte
	}{{windowOldZone, oldLeaf.DER}, {windowNewZone, newLeaf.DER}} {
		for _, host := range []string{c.zone, "ns1." + c.zone, "rid.verify." + c.zone} {
			if err := verifies(window, c.leaf, host, now); err != nil {
				t.Errorf("in the window, the leaf of %s does not verify for %s: %v", c.zone, host, err)
			}
		}
	}
	if got := rows.rows[len(rows.rows)-1].Names; !slices.Equal(got, []string{windowOldZone, windowNewZone}) {
		t.Fatalf("the row written for the window names both zones: %v", got)
	}
	jobsInWindow := len(rows.jobs)

	// Still inside the window, a second before its end: nothing is reissued.
	now = until.Add(-time.Second)
	ensure()
	if got := cas.Zone().Zones(); len(got) != 2 || len(rows.rows) != 2 {
		t.Fatalf("a second before the end: zones %v, %d CA rows (the window CA stays)", got, len(rows.rows))
	}

	// The end of the window: no row of domain_settings changes, only the clock. The CA is reissued over the new zone alone.
	now = until
	ensure()
	after := active()
	if got := cas.Zone().Zones(); !slices.Equal(got, []string{windowNewZone}) {
		t.Fatalf("at the end of the window the CA permits only the new zone: %v", got)
	}
	if len(rows.rows) != 3 || len(rows.jobs) != jobsInWindow+1 || rows.jobs[len(rows.jobs)-1] != "same_key" {
		t.Fatalf("the reissue is one new row and one notice with the same key: %d rows, jobs %v", len(rows.rows), rows.jobs)
	}
	if got := rows.rows[len(rows.rows)-1].Names; !slices.Equal(got, []string{windowNewZone}) {
		t.Fatalf("the row written at the end of the window names the new zone alone: %v", got)
	}
	if after.Subject.CommonName != window.Subject.CommonName {
		t.Fatalf("the same key keeps the subject, so an installed copy still names the CA: %q then %q", window.Subject.CommonName, after.Subject.CommonName)
	}
	if slices.Contains(after.PermittedDNSDomains, windowOldZone) || slices.Contains(after.PermittedDNSDomains, "."+windowOldZone) {
		t.Fatalf("the reissued CA still permits the old zone: %v", after.PermittedDNSDomains)
	}

	// A leaf of the old zone no longer verifies under the reissued CA, for any of its names, though the signature is the CA key's.
	for _, host := range []string{windowOldZone, "ns1." + windowOldZone, "rid.verify." + windowOldZone} {
		err := verifies(after, oldLeaf.DER, host, now)
		if err == nil {
			t.Errorf("a leaf of the old zone still verifies for %s under the reissued CA", host)
			continue
		}
		// The refusal is the name constraint, not an expiry or a key change: the same leaf, clock and key usage verify under the window CA.
		var ci x509.CertificateInvalidError
		if !errors.As(err, &ci) || ci.Reason != x509.CANotAuthorizedForThisName {
			t.Errorf("the old leaf for %s is refused for the wrong reason: %v", host, err)
		}
	}
	// The hub issues no leaf for it either.
	if _, err := cas.Zone().IssueLeaf(windowOldZone, now); err == nil {
		t.Error("the reissued CA issued a leaf for the old zone")
	}
	// The new zone's leaf, made in the window, keeps verifying, and so does one made after it.
	fresh := leaf(windowNewZone)
	for _, l := range [][]byte{newLeaf.DER, fresh.DER} {
		for _, host := range []string{windowNewZone, "ns1." + windowNewZone, "rid.verify." + windowNewZone} {
			if err := verifies(after, l, host, now); err != nil {
				t.Errorf("a leaf of the new zone does not verify for %s under the reissued CA: %v", host, err)
			}
		}
	}
	// A client that has not yet replaced its copy holds the window CA, which still verifies the old leaf: the end of the window
	// ends the hub's service of the old zone, it does not reach into installed copies.
	if err := verifies(window, oldLeaf.DER, "ns1."+windowOldZone, now); err != nil {
		t.Errorf("the window CA no longer verifies the old leaf: %v", err)
	}
}
