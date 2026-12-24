package catalogtest_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// Tx.ZoneCA (p6-ops 9.9) as the tenant role reads it: its grant and its policy are part of what is tested, so it runs through the tenant store
// and not the superuser.

// selfSigned is a certificate for a row; only its bytes matter here.
func selfSigned(t *testing.T, cn string) ([]byte, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// TestTenantReadsTheActiveZoneCA: both tenants read the same public row, the newest active zone_ca one and no other kind of certificate row.
// Catches: the kind or state filter dropped (a node CA or a retired root handed to a person), the order reversed, or a broken row read as a root.
func TestTenantReadsTheActiveZoneCA(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	h.exec(`DELETE FROM ctrlz.certificates WHERE kind IN ('zone_ca', 'node_ca')`)
	row := func(kind, state, chain string, names []string, created time.Time) {
		h.exec(`INSERT INTO ctrlz.certificates (kind, chain_pem, wrapped_key_ct, not_before, not_after, state, names, source, created_at)
  VALUES ($1, $2, '\x01', $5, $6, $3, $4::text[], 'issued', $7)`, kind, chain, state, names, created.Add(-time.Hour), created.Add(24*time.Hour), created)
	}
	read := func(tenant uuid.UUID) (ca store.ZoneCARoot, ok bool, err error) {
		err = h.tenantStore().WithTenant(h.ctx, tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) error {
			var readErr error
			ca, ok, readErr = tx.ZoneCA()
			return readErr
		})
		return ca, ok, err
	}
	for _, tenant := range []uuid.UUID{h.A.Tenant, h.B.Tenant} {
		if _, ok, err := read(tenant); ok || err != nil {
			t.Fatalf("no zone CA yet: ok=%v err=%v", ok, err)
		}
	}

	oldDER, oldPEM := selfSigned(t, "old zone CA")
	der, chain := selfSigned(t, "zone CA")
	_, other := selfSigned(t, "not a zone CA")
	zones := []string{"dns.example.test", "dns.old.example.test"}
	row("zone_ca", "active", oldPEM, zones[:1], at)
	row("zone_ca", "active", chain, zones, at.Add(time.Minute))
	// Newer than the row that must win, and each one not to be read: a retired root and the node CA.
	row("zone_ca", "retired", other, zones, at.Add(time.Hour))
	row("node_ca", "active", other, []string{}, at.Add(time.Hour))
	for name, tenant := range map[string]uuid.UUID{"A": h.A.Tenant, "B": h.B.Tenant} {
		ca, ok, err := read(tenant)
		if err != nil || !ok || !slices.Equal(ca.RootDER, der) || slices.Equal(ca.RootDER, oldDER) || !slices.Equal(ca.Zones, zones) {
			t.Errorf("tenant %s read ok=%v err=%v zones=%v, want the newest active zone CA", name, ok, err, ca.Zones)
		}
	}

	row("zone_ca", "active", "x", zones, at.Add(2*time.Hour))
	if _, ok, err := read(h.A.Tenant); ok || !errors.Is(err, store.ErrAppleTrustRow) {
		t.Errorf("a row that is no certificate: ok=%v err=%v", ok, err)
	}
}
