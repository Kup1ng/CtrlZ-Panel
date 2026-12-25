package lint_test

import (
	"slices"
	"testing"
)

// The worker is the one service that runs the update engine (internal/updates), and internal/app starts it only when its directories are
// set (newUpdates). The mounts and the secrets were in the file without the variables, so a deployed worker started with no engine: no
// inbox import, scheduler, alert or retention, and nothing failed. This holds the variables to the mounts and the secrets they name
// (O3b-r1-10).
func TestComposeWorkerCarriesTheVariablesOfTheUpdateEngine(t *testing.T) {
	w, ok := loadCompose(t).Services["worker"]
	if !ok {
		t.Fatal("no worker service")
	}
	for name, want := range map[string]string{
		"CTRLZ_BUNDLES_DIR": "/srv/ctrlz/bundles",
		"CTRLZ_INBOX_DIR":   "/srv/ctrlz/inbox",
		"CTRLZ_CATALOG_DIR": "/srv/ctrlz/catalog",
		"CTRLZ_GEOIP_DIR":   "/srv/ctrlz/geoip",
		"CTRLZ_TRUST_DIR":   "/etc/ctrlz/trust",
	} {
		if got := w.Environment[name]; got != want {
			t.Errorf("worker %s is %q, want %q (the path the worker mounts)", name, got, want)
		}
	}
	for name, secret := range map[string]string{"CTRLZ_CATALOG_KEY_FILE": "catalog_key", "CTRLZ_EGRESS_PROXY_FILE": "egress_proxy"} {
		if got := w.Environment[name]; got != "/run/secrets/"+secret {
			t.Errorf("worker %s is %q, want /run/secrets/%s", name, got, secret)
		}
		if !slices.Contains(w.Secrets, secret) {
			t.Errorf("worker %s names a secret the worker does not mount: %s", name, secret)
		}
	}
}

// The worker runs the certificate issuer only when it is given acme_key, and the issuer needs the two intake public keys (newACME). The three secrets were
// mounted before anything read them, so a file without the variables deploys a worker that issues nothing and says so in one line of its log. This holds the
// variables to the secrets. The two host names are held too: without them the issuer would order the panel and admin certificates for the development names
// while domain_settings names none. Mutations: a variable dropped from the worker, or one that names a secret the worker does not mount.
func TestComposeWorkerCarriesTheVariablesOfTheCertificateIssuer(t *testing.T) {
	services := loadCompose(t).Services
	w, ok := services["worker"]
	if !ok {
		t.Fatal("no worker service")
	}
	for name, secret := range map[string]string{
		"CTRLZ_ACME_KEY_FILE": "acme_key", "CTRLZ_WILDCARD_INTAKE_PUB_FILE": "wildcard_intake_pub", "CTRLZ_WEB_INTAKE_PUB_FILE": "web_intake_pub",
	} {
		if got := w.Environment[name]; got != "/run/secrets/"+secret {
			t.Errorf("worker %s is %q, want /run/secrets/%s", name, got, secret)
		}
		if !slices.Contains(w.Secrets, secret) {
			t.Errorf("worker %s names a secret the worker does not mount: %s", name, secret)
		}
	}
	for _, name := range []string{"CTRLZ_PANEL_HOST", "CTRLZ_ADMIN_HOST"} {
		if got, want := w.Environment[name], services["admin"].Environment[name]; got == "" || got != want {
			t.Errorf("worker %s is %q, want the value the admin serves, %q", name, got, want)
		}
	}
}
