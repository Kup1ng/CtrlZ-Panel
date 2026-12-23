package store_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/domainapply"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// VL-r1-2: DomainApplyLoad runs as ctrlz_domain_apply against the migrated schema, because what the apply step sees is decided by the
// statement, the role's policy and its column grants (0186), and the fake source of the domainapply tests bypasses all three.
// Mutations: `source = 'uploaded'` back in qDomainApplyCerts loses the issued wildcard; dropping `state = 'active'` or the sealed-key
// test from the policy domain_apply_read shows the role a retired or a keyless row; keeping the grant on wrapped_key_ct, or copying
// every kind into web_key_ct, lets it read a key it cannot open.
func TestDomainApplyLoadReadsTheActiveSealedRowsOfAnySourceAndNoKeyItCannotOpen(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	db := c.NewDB(ctx, t)
	apply := db.Store(ctx, t, store.RoleDomainApply)

	// The chain text names the row, so the answer says which rows came back.
	for _, r := range []struct {
		pem, kind, state, source string
		key                      []byte
		slot                     any
	}{
		{"wildcard-uploaded", "wildcard", "active", "uploaded", []byte{1}, nil},
		{"wildcard-issued", "wildcard", "active", "issued", []byte{1}, 1},
		{"wildcard-retired", "wildcard", "retired", "issued", []byte{1}, 2},
		{"wildcard-keyless", "wildcard", "active", "uploaded", nil, nil},
		{"panel-uploaded", "panel", "active", "uploaded", []byte{2}, nil},
		{"panel-issued", "panel", "active", "issued", []byte{3}, 1},
		{"panel-retired", "panel", "retired", "uploaded", []byte{2}, nil},
	} {
		if err := db.Exec(ctx, `INSERT INTO ctrlz.certificates (kind, chain_pem, wrapped_key_ct, not_before, not_after, state, source, names, issue_slot)
			VALUES ($1, $2, $3, now() - interval '1 day', now() + interval '60 days', $4, $5, '{}', $6)`, r.kind, r.pem, r.key, r.state, r.source, r.slot); err != nil {
			t.Fatal(err)
		}
	}
	_, certs, err := apply.DomainApplyLoad(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wantKeys := map[string][]byte{"wildcard-uploaded": nil, "wildcard-issued": nil, "panel-uploaded": {2}, "panel-issued": {3}}
	if len(certs) != len(wantKeys) {
		t.Errorf("the apply step read %d rows, want %d", len(certs), len(wantKeys))
	}
	for _, c := range certs {
		key, ok := wantKeys[c.ChainPEM]
		if !ok {
			t.Errorf("the apply step read %s", c.ChainPEM)
		} else if !bytes.Equal(c.SealedKey, key) {
			t.Errorf("%s: the sealed key is %d bytes, want %d", c.ChainPEM, len(c.SealedKey), len(key))
		}
	}

	// The same boundary without the statement: whatever a compromised one-shot asks for.
	conn, err := db.Conn(ctx, string(store.RoleDomainApply))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	var visible string
	if err := conn.QueryRow(ctx, `SELECT string_agg(chain_pem, ',' ORDER BY chain_pem) FROM ctrlz.certificates`).Scan(&visible); err != nil {
		t.Fatal(err)
	}
	if want := "panel-issued,panel-uploaded,wildcard-issued,wildcard-uploaded"; visible != want {
		t.Errorf("the role sees %s, want %s", visible, want)
	}
	var wildcardKeys int
	if err := conn.QueryRow(ctx, `SELECT count(web_key_ct) FROM ctrlz.certificates WHERE kind = 'wildcard'`).Scan(&wildcardKeys); err != nil || wildcardKeys != 0 {
		t.Errorf("the role reads %d wildcard keys (%v)", wildcardKeys, err)
	}
	var pe *pgconn.PgError
	if _, err := conn.Exec(ctx, `SELECT wrapped_key_ct FROM ctrlz.certificates`); !errors.As(err, &pe) || pe.Code != "42501" {
		t.Errorf("reading wrapped_key_ct: %v, want permission denied", err)
	}
}

// CERTS-KEYS-3: the apply step is told which rows are in revocation, done or not, by the statement itself and as the role that
// runs it (p6-ops 5.5). The revoked rows end later than the other, which is the case Choose decides by the flag alone. Mutations:
// no EXISTS in qDomainApplyCerts, or a `done_at IS NULL` added to it (which the role may not even read).
func TestDomainApplyLoadMarksTheRowsInRevocation(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	db := c.NewDB(ctx, t)
	apply := db.Store(ctx, t, store.RoleDomainApply)
	for _, r := range []struct {
		pem  string
		days int
	}{{"open", 90}, {"done", 80}, {"clean", 30}} {
		if err := db.Exec(ctx, `INSERT INTO ctrlz.certificates (kind, chain_pem, wrapped_key_ct, not_before, not_after, state, source, names)
			VALUES ('panel', $1, '\x01', now() - interval '1 day', now() + make_interval(days => $2), 'active', 'uploaded', '{}')`, r.pem, r.days); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Exec(ctx, `INSERT INTO ctrlz.certificate_revocations (certificate_id, reason, done_at)
		SELECT id, 'key_compromise', CASE WHEN chain_pem = 'done' THEN now() END FROM ctrlz.certificates WHERE chain_pem IN ('open', 'done')`); err != nil {
		t.Fatal(err)
	}
	_, certs, err := apply.DomainApplyLoad(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, c := range certs {
		got[c.ChainPEM] = c.Revoked
	}
	if len(got) != 3 || !got["open"] || !got["done"] || got["clean"] {
		t.Errorf("revoked flags %v, want open and done true, clean false", got)
	}
}

// VERIFY-ISSUED: a wildcard the worker issued reaches CTRLZ_VERIFY_ORIGIN as an uploaded one does (p4-nodes 10.3). The row is written
// by the worker's own method, read by the role of the one-shot and judged by the whole of Apply and Commit, so no step is a fake.
// Mutation: `source = 'uploaded'` back in qDomainApplyCerts writes an empty origin after the first issuance.
func TestAnIssuedWildcardReachesTheVerifyOrigin(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	db := c.NewDB(ctx, t)
	apply := db.Store(ctx, t, store.RoleDomainApply)
	worker := db.Store(ctx, t, store.RoleWorker)
	if err := db.Exec(ctx, `UPDATE ctrlz.domain_settings SET dns_zone = 'dns.example.ir', panel_host = 'panel.example.ir', admin_host = 'admin.example.ir'`); err != nil {
		t.Fatal(err)
	}
	roots, chain, leaf := testZoneChain(t, "dns.example.ir")
	var id uuid.UUID
	if err := worker.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
		id, err = g.CertIssuedInsert(store.IssuedInsert{Kind: "wildcard", ChainPEM: chain, SealedKey: []byte{1}, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, Names: leaf.DNSNames, ACMECA: "letsencrypt_staging"})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	envFile := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(envFile, []byte("CTRLZ_ENV_FORMAT_3=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsDir := t.TempDir()
	var out bytes.Buffer
	run := func() domainapply.Inputs {
		out.Reset()
		return domainapply.Inputs{Source: apply, EnvFile: envFile, TLSDir: tlsDir, Now: time.Now().UTC(), Roots: roots, Out: &out, Log: io.Discard}
	}
	if err := domainapply.Apply(ctx, run()); err != nil {
		t.Fatal(err)
	}
	if want := "CTRLZ_VERIFY_ORIGIN=https://*.verify.dns.example.ir\n"; !strings.Contains(out.String(), want) {
		t.Fatalf("the .env has no %q:\n%s", want, out.String())
	}
	if err := os.WriteFile(envFile, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := domainapply.Commit(ctx, run()); err != nil {
		t.Fatal(err)
	}
	// The value is recorded for the admin to compare with, through the column grant of 0187.
	if d, _, err := apply.DomainApplyLoad(ctx); err != nil || d.AppliedVerifyOrigin != "https://*.verify.dns.example.ir" {
		t.Fatalf("recorded origin %q (%v)", d.AppliedVerifyOrigin, err)
	}

	// The row leaves the active state and the origin goes with it: the cover is the row, not the zone.
	if err := worker.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, err := g.CertSetState(id, "retired")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := domainapply.Apply(ctx, run()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "CTRLZ_VERIFY_ORIGIN=\n") {
		t.Fatalf("a retired wildcard still gives an origin:\n%s", out.String())
	}
	if err := os.WriteFile(envFile, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := domainapply.Commit(ctx, run()); err != nil {
		t.Fatal(err)
	}
	if d, _, err := apply.DomainApplyLoad(ctx); err != nil || d.AppliedVerifyOrigin != "" {
		t.Fatalf("an empty origin left %q recorded (%v)", d.AppliedVerifyOrigin, err)
	}
}

// testZoneChain is a leaf for the three names of a zone under a root of the test's own, with that root as the pool to trust.
func testZoneChain(t *testing.T, zone string) (*x509.CertPool, string, *x509.Certificate) {
	t.Helper()
	now := time.Now()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}, NotBefore: now.Add(-48 * time.Hour),
		NotAfter: now.Add(1000 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: certcheck.ZoneNames(zone),
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(60 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, root, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return pool, certcheck.EncodeChain([]*x509.Certificate{leaf}), leaf
}

// p6-ops 5.6: `domain-apply --certs-commit` moves the two certificate columns and nothing else, and only while the requested
// columns are still those the plan was made from. The fake source of the domainapply tests cannot tell a statement that also
// moves applied_at or a host from one that does not, nor one that overwrites a domain change that landed in between.
func TestDomainApplyCommitCertsMovesOnlyTheCertificateColumns(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	db := c.NewDB(ctx, t)
	apply := db.Store(ctx, t, store.RoleDomainApply)

	super, err := db.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(context.Background()) })
	var panelID, adminID, otherID uuid.UUID
	for kind, dst := range map[string]*uuid.UUID{"panel": &panelID, "admin": &adminID, "wildcard": &otherID} {
		if err := super.QueryRow(ctx, `INSERT INTO ctrlz.certificates (kind, chain_pem, wrapped_key_ct, not_before, not_after, state, source, names)
			VALUES ($1, 'x', '\x01', now() - interval '1 day', now() + interval '60 days', 'active', 'uploaded', '{}') RETURNING id`, kind).Scan(dst); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Exec(ctx, `UPDATE ctrlz.domain_settings SET dns_zone = 'dns.example.ir', panel_host = 'panel.example.ir', admin_host = 'admin.example.ir',
		applied_panel_host = 'panel.example.ir', applied_admin_host = 'admin.example.ir', applied_at = now() - interval '3 days',
		applied_verify_origin = 'https://*.verify.dns.example.ir'`); err != nil {
		t.Fatal(err)
	}
	seen, _, err := apply.DomainApplyLoad(ctx)
	if err != nil {
		t.Fatal(err)
	}
	before := seen.AppliedAt

	if err := apply.DomainApplyCommitCerts(ctx, store.DomainApplyCertsCommitIn{Seen: seen, PanelCert: &panelID, AdminCert: &adminID, ClaimCert: &adminID}); err != nil {
		t.Fatal(err)
	}
	after, _, err := apply.DomainApplyLoad(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after.AppliedPanelCertID == nil || *after.AppliedPanelCertID != panelID || after.AppliedAdminCertID == nil || *after.AppliedAdminCertID != adminID {
		t.Fatalf("applied ids: %v %v", after.AppliedPanelCertID, after.AppliedAdminCertID)
	}
	// Any id serves here: the column has no kind of its own, and one unlike the panel's shows the two are not mixed up.
	if after.AppliedClaimCertID == nil || *after.AppliedClaimCertID != adminID {
		t.Fatalf("applied claim id: %v", after.AppliedClaimCertID)
	}
	if after.AppliedPanelHost != "panel.example.ir" || after.AppliedAdminHost != "admin.example.ir" || before == nil || after.AppliedAt == nil || !after.AppliedAt.Equal(*before) ||
		after.AppliedVerifyOrigin != "https://*.verify.dns.example.ir" {
		t.Fatalf("a hosts column, the origin or applied_at moved with the certificates: %+v (applied_at was %v)", after, before)
	}

	// A host with no certificate is recorded as NULL.
	if err := apply.DomainApplyCommitCerts(ctx, store.DomainApplyCertsCommitIn{Seen: after, PanelCert: &panelID}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := apply.DomainApplyLoad(ctx); got.AppliedAdminCertID != nil || got.AppliedPanelCertID == nil {
		t.Fatalf("ids after a host dropped to the private CA: %v %v", got.AppliedPanelCertID, got.AppliedAdminCertID)
	}

	// A domain change that landed after the plan was made is not overwritten: nothing matches, and the answer says so.
	if err := db.Exec(ctx, `UPDATE ctrlz.domain_settings SET panel_host = 'moved.example.ir'`); err != nil {
		t.Fatal(err)
	}
	err = apply.DomainApplyCommitCerts(ctx, store.DomainApplyCertsCommitIn{Seen: after, PanelCert: &otherID, AdminCert: &adminID})
	if !errors.Is(err, store.ErrDomainChanged) {
		t.Fatalf("a commit over a moved domain: %v, want ErrDomainChanged", err)
	}
	if got, _, _ := apply.DomainApplyLoad(ctx); got.AppliedPanelCertID == nil || *got.AppliedPanelCertID != panelID {
		t.Fatal("the refused commit still moved a column")
	}
}
