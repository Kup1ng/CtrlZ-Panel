package adminapi

import (
	"context"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/intakeseal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// HostApplyPass is one whole run of `ctrlz domain-apply`, set by apply_hook_test.go. It is a variable because domainapply imports
// app, which imports this package, so only the external test package can import it.
var HostApplyPass func(ctx context.Context, src *store.Store, envFile, tlsDir string, webKey []byte, roots *x509.CertPool) error

// hostApply returns the host step as scripts/domain-apply.sh runs it, as ctrlz_domain_apply on the rows of this rig.
// apply_pending is a comparison between what the admin computes and what this step recorded, so a test that writes the applied
// columns by hand proves neither side.
func (r *intakeRig) hostApply(t *testing.T) func() {
	t.Helper()
	return r.hostApplyOn(t, "CTRLZ_ENV_FORMAT_3=1\n")
}

// hostApplyOn is hostApply over a compose file of variables the caller writes, for a server whose hosts came from
// `ctrlz install`.
func (r *intakeRig) hostApplyOn(t *testing.T, composeVars string) func() {
	t.Helper()
	src := r.env.DB.Store(r.env.Ctx, t, store.RoleDomainApply)
	envFile, tlsDir := filepath.Join(t.TempDir(), ".env"), t.TempDir()
	if err := os.WriteFile(envFile, []byte(composeVars), 0o600); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := HostApplyPass(r.env.Ctx, src, envFile, tlsDir, r.webPriv, r.ca.pool); err != nil {
			t.Fatal(err)
		}
	}
}

// issueRow writes a certificate as the worker does: the method of the store, as ctrlz_worker. A panel or admin key is sealed to
// the web intake key, so the apply step can open it.
func (r *intakeRig) issueRow(t *testing.T, kind string, life time.Duration, names ...string) uuid.UUID {
	t.Helper()
	chain, keyPEM := r.ca.leaf(t, life, names...)
	parsed, err := certcheck.ParseChain([]byte(chain))
	if err != nil {
		t.Fatal(err)
	}
	sealed := []byte{1} // a wildcard's key is never opened here
	if kind != "wildcard" {
		block, _ := pem.Decode(r.webPriv)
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
		if sealed, err = intakeseal.Seal(pub, intakeseal.Web, []byte(keyPEM)); err != nil {
			t.Fatal(err)
		}
	}
	var id uuid.UUID
	if err := r.env.Worker(t).WithGlobal(r.env.Ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
		leaf := parsed[0]
		id, err = g.CertIssuedInsert(store.IssuedInsert{Kind: kind, ChainPEM: chain, SealedKey: sealed, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter,
			Names: leaf.DNSNames, ACMECA: "letsencrypt_staging"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

// CERTS-KEYS-3: a panel certificate reported as stolen is not chosen while another covers the host, by the apply step and by the
// admin alike (p6-ops 5.5). Each step ends with both asked, because a flag only one side reads leaves apply_pending up for good.
// Mutations: chosenCert without the revocations keeps apply_pending down after the revoke; qDomainApplyCerts without them installs
// the revoked row again, which the recorded id shows and which leaves apply_pending up.
func TestARevokedPanelCertificateIsReplacedByBothSides(t *testing.T) {
	r := newIntakeRig(t)
	b, _ := r.admin(t)
	b.put("/settings/domain", map[string]any{"dns_zone": "dns.example.ir", "panel_host": "panel.example.ir", "admin_host": "admin.example.ir"}).want(200, "")
	apply := r.hostApply(t)
	const day = 24 * time.Hour
	expect := func(want bool, step string) {
		t.Helper()
		var v struct {
			ApplyPending bool `json:"apply_pending"`
		}
		b.get("/settings/domain").want(200, "").json(&v)
		if v.ApplyPending != want {
			t.Fatalf("%s: apply_pending is %v, want %v", step, v.ApplyPending, want)
		}
	}
	served := func(want string, step string) {
		t.Helper()
		if n := r.count(t, `SELECT count(*) FROM ctrlz.domain_settings WHERE applied_panel_cert_id = $1`, want); n != 1 {
			t.Fatalf("%s: the apply step did not install %s", step, want)
		}
	}
	upload := func(life time.Duration) string {
		t.Helper()
		chain, key := r.ca.leaf(t, life, "panel.example.ir")
		var c certCreated
		b.post("/certificates", certBody("panel", chain, key)).want(201, "").json(&c)
		return c.ID
	}
	revoke := func(id, reason string) {
		t.Helper()
		b.post("/certificates/"+id+":revoke", map[string]any{"reason": reason}).want(202, "")
	}

	long := r.issueRow(t, "panel", 90*day, "panel.example.ir").String()
	apply()
	served(long, "the issued row")
	short := upload(30 * day)
	expect(false, "a shorter row beside the served one")
	revoke(long, "superseded")
	expect(true, "the served row is in revocation")
	apply()
	served(short, "after the revocation")
	expect(false, "after the apply that left the revoked row")

	// With every row of the two hosts in revocation the longest one is the last resort, on both sides.
	revoke(short, "key_compromise")
	expect(true, "the last resort is the longer row")
	apply()
	served(long, "every row in revocation")
	expect(false, "both sides agree on the last resort")

	// The stolen-key order: the revocation first, then a replacement that ends sooner than the stolen row.
	replacement := upload(20 * day)
	expect(true, "a replacement for a stolen key")
	apply()
	served(replacement, "the replacement")
	expect(false, "after the apply of the replacement")
}

// The claim host is served on a row of the panel kind too, and it can be another row than the panel host's (certcheck.ClaimHost):
// an upload covers the panel host always, and verify.<domain> only when it names it. Mutations: domainView without the claim
// entry keeps apply_pending down at both uploads that name verify.; a commit that records no claim id keeps it up after the run.
func TestApplyPendingFollowsTheClaimHostCertificate(t *testing.T) {
	r := newIntakeRig(t)
	b, _ := r.admin(t)
	b.put("/settings/domain", map[string]any{"dns_zone": "dns.example.ir", "panel_host": "panel.example.ir", "admin_host": "admin.example.ir"}).want(200, "")
	apply := r.hostApply(t)
	const day = 24 * time.Hour
	expect := func(want bool, step string) {
		t.Helper()
		var v struct {
			ApplyPending bool `json:"apply_pending"`
		}
		b.get("/settings/domain").want(200, "").json(&v)
		if v.ApplyPending != want {
			t.Fatalf("%s: apply_pending is %v, want %v", step, v.ApplyPending, want)
		}
	}
	served := func(panel, claim, step string) {
		t.Helper()
		if n := r.count(t, `SELECT count(*) FROM ctrlz.domain_settings WHERE applied_panel_cert_id = $1 AND applied_claim_cert_id = $2`, panel, claim); n != 1 {
			t.Fatalf("%s: the apply step did not install %s for the panel and %s for the claim host", step, panel, claim)
		}
	}
	upload := func(life time.Duration, names ...string) string {
		t.Helper()
		chain, key := r.ca.leaf(t, life, names...)
		var c certCreated
		b.post("/certificates", certBody("panel", chain, key)).want(201, "").json(&c)
		return c.ID
	}

	long := upload(90*day, "panel.example.ir")
	apply()
	expect(false, "one row for the panel host alone")
	both := upload(60*day, "panel.example.ir", "verify.example.ir")
	expect(true, "a row that names the claim host, shorter than the panel host's")
	apply()
	served(long, both, "the first claim row")
	expect(false, "after the apply of the claim row")

	// The stolen key: every panel row goes into revocation, and the replacement of the panel host is applied first.
	b.post("/certificates/"+both+":revoke", map[string]any{"reason": "key_compromise"}).want(202, "")
	panelOnly := upload(50*day, "panel.example.ir")
	apply()
	served(panelOnly, both, "the claim host has no other row yet")
	expect(false, "the last resort of the claim host is what both sides pick")
	replacement := upload(20*day, "panel.example.ir", "verify.example.ir")
	expect(true, "a replacement that only the claim host takes")
	apply()
	served(panelOnly, replacement, "the replacement of the claim host")
	expect(false, "after the apply of the replacement")
}
