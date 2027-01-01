package adminapi

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/intakeseal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The `admin` kind through the upload route and the host step (T-344). The wildcard and panel kinds have TestUploadCertificate; admin is
// the one kind whose scope is another host than the panel's, and nothing else passes it through POST /certificates.
//
// Mutations: scopeFor (or hostForChoice) answering the panel host for kind admin refuses the good upload and takes the panel-only leaf;
// an admin key sealed to the wildcard intake does not open with web_intake_key; an apply step that reads the panel's rows or pin for the
// admin host writes no admin snippet; a retired row that stays chosen keeps the snippet after the second run.
func TestAnAdminCertificateIsUploadedForTheAdminHostAndAppliedToItsSnippet(t *testing.T) {
	r := newIntakeRig(t)
	b, _ := r.admin(t)
	b.put("/settings/domain", map[string]any{"dns_zone": "dns.example.ir", "panel_host": "panel.example.ir", "admin_host": "admin.example.ir"}).want(200, "")
	const day = 24 * time.Hour

	// Refused: a leaf that names only the panel host. It comes first, so that it can never be the row the apply step picks.
	panelChain, panelKey := r.ca.leaf(t, 60*day, "panel.example.ir")
	b.post("/certificates", certBody("admin", panelChain, panelKey)).want(422, "cert_invalid")
	if n := r.count(t, `SELECT count(*) FROM ctrlz.certificates WHERE source = 'uploaded'`); n != 0 {
		t.Fatalf("a refused upload stored %d rows", n)
	}

	chain, key := r.ca.leaf(t, 60*day, "admin.example.ir")
	var c certCreated
	b.post("/certificates", certBody("admin", chain, key)).want(201, "").json(&c)
	if len(c.Names) != 1 || c.Names[0] != "admin.example.ir" {
		t.Fatalf("created %+v", c)
	}
	var kind string
	var sealed []byte
	r.env.Scan(t, `SELECT kind, wrapped_key_ct FROM ctrlz.certificates WHERE id = $1`, []any{c.ID}, &kind, &sealed)
	if kind != "admin" {
		t.Fatalf("stored as %s", kind)
	}
	if got, err := intakeseal.Open(r.webPriv, intakeseal.Web, sealed); err != nil || !strings.Contains(string(got), "BEGIN PRIVATE KEY") {
		t.Fatalf("the web intake key does not open an admin key: %v", err)
	}
	if _, err := intakeseal.Open(r.wildcardPriv, intakeseal.Wildcard, sealed); err == nil {
		t.Fatal("the wildcard intake key opened an admin key")
	}

	src := r.env.DB.Store(r.env.Ctx, t, store.RoleDomainApply)
	envFile, tlsDir := filepath.Join(t.TempDir(), ".env"), t.TempDir()
	if err := os.WriteFile(envFile, []byte("CTRLZ_ENV_FORMAT_3=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	apply := func() {
		t.Helper()
		if err := HostApplyPass(r.env.Ctx, src, envFile, tlsDir, r.webPriv, r.ca.pool); err != nil {
			t.Fatal(err)
		}
	}
	apply()
	snippet := filepath.Join(tlsDir, "admin.example.ir.caddy")
	got, err := os.ReadFile(snippet)
	if err != nil {
		t.Fatalf("no snippet for the admin host: %v", err)
	}
	if want := "tls /data/ctrlz-tls/admin." + c.ID + ".crt /data/ctrlz-tls/admin." + c.ID + ".key\n"; !strings.Contains(string(got), want) {
		t.Fatalf("the admin snippet does not name the uploaded pair:\n%s", got)
	}
	// The panel host has no certificate here, so nothing of the admin's may serve it.
	if _, err := os.Stat(filepath.Join(tlsDir, "panel.example.ir.caddy")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the panel host got a snippet from an admin certificate: %v", err)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.domain_settings WHERE applied_admin_cert_id = $1 AND applied_panel_cert_id IS NULL`, c.ID); n != 1 {
		t.Fatal("the apply step did not record the admin certificate as the one in force")
	}

	// Retired: the next run takes the admin host back to the private CA.
	b.post("/certificates/"+c.ID+":retire", nil).want(204, "")
	apply()
	if _, err := os.Stat(snippet); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the snippet of a retired admin certificate is still there: %v", err)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.domain_settings WHERE applied_admin_cert_id IS NULL`); n != 1 {
		t.Fatal("the retired certificate is still recorded as the one in force")
	}
}
