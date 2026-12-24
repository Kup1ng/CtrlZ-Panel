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
