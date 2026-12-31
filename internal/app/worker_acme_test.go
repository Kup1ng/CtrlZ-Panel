package app_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// refusingProxy is an egress proxy that opens no tunnel: it records what it was asked for and answers 403, so nothing the worker
// wants to reach outside the test is ever reached.
type refusingProxy struct {
	mu    sync.Mutex
	asked []string
}

func (p *refusingProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.asked = append(p.asked, r.Method+" "+r.Host)
	p.mu.Unlock()
	w.WriteHeader(http.StatusForbidden)
}

func (p *refusingProxy) requests() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.asked)
}

// x25519Files writes a fresh X25519 key pair as the two PEM files gen-secrets.sh makes and returns their paths.
func x25519Files(t *testing.T, name string) (private, public string) {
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
	private = writeSecret(t, name, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})))
	public = writeSecret(t, name+"_pub", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})))
	return private, public
}

// acmeVars is what the Compose worker sets for the issuer, with keys of the test's own.
func acmeVars(t *testing.T) map[string]string {
	t.Helper()
	acmeKey, _ := x25519Files(t, "acme_key")
	_, wildcardPub := x25519Files(t, "wildcard_intake")
	_, webPub := x25519Files(t, "web_intake")
	return map[string]string{"CTRLZ_ACME_KEY_FILE": acmeKey, "CTRLZ_WILDCARD_INTAKE_PUB_FILE": wildcardPub, "CTRLZ_WEB_INTAKE_PUB_FILE": webPub}
}

// The worker starts the certificate issuer (T-360, p6-ops 5.10 item 9): the role's own entry point, the adapter over Postgres as
// ctrlz_worker, lease `acme`, and the ACME class client behind the egress proxy. With the owner's switch off no CA is asked
// anything; turned on, the first directory read leaves through the proxy, which refuses it.
//
// Mutations: startWorker without newACME, or without the loop in its map (no lease, the order left in presenting stays there);
// an issuer built on a client that ignores egress_proxy (the proxy sees nothing); a directory read that does not wait for the
// switch (the proxy sees a CONNECT while it is off); a release that does not return the lease (it is still held after stop); an
// issuer that does not write the class row (it stays at the seeded `never`).
func TestWorkerStartsTheCertificateIssuer(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)

	proxy := &refusingProxy{}
	srv := httptest.NewServer(proxy)
	t.Cleanup(srv.Close)

	// An order an earlier holder of the lease left in flight: the first pass puts it back in the queue (ResetStuck), so it is
	// the trace a pass leaves while the switch is off.
	if err := d.Exec(ctx, `INSERT INTO ctrlz.acme_orders (kind, purpose, names, state)
		VALUES ('wildcard', 'issue', ARRAY['*.dns.example.ir', 'dns.example.ir'], 'presenting')`); err != nil {
		t.Fatal(err)
	}

	vars := dbEnv(t, d, "ctrlz_worker")
	vars["CTRLZ_KEK_DIR"] = keyDir(t, keyring.DomainSMSCred, keyring.DomainOTPDelivery)
	vars["CTRLZ_EGRESS_PROXY_FILE"] = writeSecret(t, "egress_proxy", srv.URL+"\n")
	for k, v := range acmeVars(t) {
		vars[k] = v
	}
	_, stop, log := start(t, app.RoleWorker, vars)

	count := func(query string) (n int) {
		t.Helper()
		if err := d.Scan(ctx, query, nil, &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if !testwait.Holds(30*time.Second, 200*time.Millisecond, func() bool {
		return count(`SELECT count(*) FROM ctrlz.acme_orders WHERE state = 'queued' AND next_try_at IS NOT NULL`) == 1
	}) {
		t.Fatalf("no pass of the issuer ran: the order was not requeued and held behind the closed gate\n%s", log.String())
	}
	if count(`SELECT count(*) FROM ctrlz.leases WHERE name = 'acme' AND expires_at > now()`) != 1 {
		t.Error("the issuer runs without lease acme")
	}
	if got := proxy.requests(); len(got) != 0 {
		t.Errorf("with the switch off the worker asked for %v", got)
	}
	// The row of the class `certificate` of the Updates page is the issuer's to write (5.10 item 7); the engine skips the class.
	if !testwait.Holds(30*time.Second, 200*time.Millisecond, func() bool {
		return count(`SELECT count(*) FROM ctrlz.update_status WHERE class = 'certificate' AND state = 'off' AND NOT online AND last_ok_at IS NULL`) == 1
	}) {
		t.Fatalf("the certificate row does not say off\n%s", log.String())
	}

	if err := d.Exec(ctx, `UPDATE ctrlz.acme_settings SET enabled = true`); err != nil {
		t.Fatal(err)
	}
	if !testwait.Holds(45*time.Second, 200*time.Millisecond, func() bool {
		return count(`SELECT count(*) FROM ctrlz.acme_accounts WHERE ca = 'letsencrypt' AND state = 'new' AND error_code = 'acme_unreachable'`) == 1
	}) {
		t.Fatalf("the account was not marked unreachable\nproxy saw %v\n%s", proxy.requests(), log.String())
	}
	if !testwait.Holds(30*time.Second, 200*time.Millisecond, func() bool {
		return count(`SELECT count(*) FROM ctrlz.update_status WHERE class = 'certificate' AND state = 'failing'
			AND last_error = 'acme_unreachable' AND last_try_at IS NOT NULL AND last_ok_at IS NULL`) == 1
	}) {
		t.Fatalf("the certificate row does not say failing with acme_unreachable\n%s", log.String())
	}
	asked := proxy.requests()
	if !slices.Contains(asked, "CONNECT acme-v02.api.letsencrypt.org:443") {
		t.Errorf("the directory of the chosen CA did not leave through the egress proxy: %v", asked)
	}
	for _, r := range asked {
		if !strings.HasPrefix(r, "CONNECT ") || !strings.HasSuffix(r, ".api.letsencrypt.org:443") {
			t.Errorf("the worker asked the proxy for %q", r)
		}
	}

	if err := stop(); err != nil {
		t.Errorf("stop: %v", err)
	}
	if count(`SELECT count(*) FROM ctrlz.leases WHERE name = 'acme' AND expires_at > now()`) != 0 {
		t.Error("the lease was not released at the stop")
	}
}

// The issuer's variables belong to the worker, and a half configuration stops the process (p6-ops 5.10 item 4). Mutations: the
// private half of acme_key accepted by another role; a worker that starts with acme_key and no intake keys, or with a file
// that is no key, and so looks healthy while it can never issue.
func TestCertificateIssuerConfiguration(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("pw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	load := func(role app.Role, vars map[string]string) (app.Config, error) {
		m := map[string]string{"CTRLZ_DB_HOST": "db", "CTRLZ_DB_PASSWORD_FILE": pw}
		for k, v := range vars {
			m[k] = v
		}
		return app.LoadConfig(role, env(m))
	}
	full := acmeVars(t)
	cfg, err := load(app.RoleWorker, full)
	if err != nil {
		t.Fatalf("the worker with its three files: %v", err)
	}
	if issuer, err := app.NewACMEForTest(cfg); err != nil || !issuer {
		t.Fatalf("the worker with its three files: issuer %v, err %v", issuer, err)
	}
	for _, role := range []app.Role{app.RoleAPI, app.RoleAdmin, app.RoleHub} {
		if _, err := load(role, map[string]string{"CTRLZ_ACME_KEY_FILE": full["CTRLZ_ACME_KEY_FILE"]}); err == nil {
			t.Errorf("the %s accepted the private half of acme_key", role)
		}
	}
	for _, role := range []app.Role{app.RoleAPI, app.RoleHub} {
		if _, err := load(role, map[string]string{
			"CTRLZ_WILDCARD_INTAKE_PUB_FILE": full["CTRLZ_WILDCARD_INTAKE_PUB_FILE"], "CTRLZ_WEB_INTAKE_PUB_FILE": full["CTRLZ_WEB_INTAKE_PUB_FILE"],
		}); err == nil {
			t.Errorf("the %s accepted the intake public keys", role)
		}
	}
	none, err := load(app.RoleWorker, nil)
	if err != nil {
		t.Fatal(err)
	}
	if issuer, err := app.NewACMEForTest(none); err != nil || issuer {
		t.Errorf("a worker with no acme_key: issuer %v, err %v; want none and no error", issuer, err)
	}

	noIntake, err := load(app.RoleWorker, map[string]string{"CTRLZ_ACME_KEY_FILE": full["CTRLZ_ACME_KEY_FILE"]})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.NewACMEForTest(noIntake); err == nil {
		t.Error("acme_key without the intake keys started a worker")
	}
	_, public := x25519Files(t, "other")
	for name, file := range map[string]string{"a public key": public, "text": writeSecret(t, "junk", "not a key\n"), "no file": filepath.Join(dir, "absent")} {
		bad := cfg
		bad.ACMEKeyFile = file
		if _, err := app.NewACMEForTest(bad); err == nil {
			t.Errorf("acme_key that is %s started a worker", name)
		}
	}
}
