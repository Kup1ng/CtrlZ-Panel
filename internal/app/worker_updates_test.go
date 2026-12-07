package app_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
)

// The update engine of the worker is configured by three directories that come together, and by two optional files (p6-ops 3.3).
func TestWorkerUpdateEngineConfiguration(t *testing.T) {
	dir := t.TempDir()
	load := func(m map[string]string) app.Config {
		m["CTRLZ_DB_HOST"] = "db"
		pw := filepath.Join(dir, "pw")
		if err := os.WriteFile(pw, []byte("pw\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		m["CTRLZ_DB_PASSWORD_FILE"] = pw
		cfg, err := app.LoadConfig(app.RoleWorker, env(m))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	three := func() map[string]string {
		return map[string]string{"CTRLZ_BUNDLES_DIR": dir, "CTRLZ_INBOX_DIR": dir, "CTRLZ_TRUST_DIR": dir}
	}

	if e, err := app.NewUpdatesForTest(load(map[string]string{}), nil, nil); e != nil || err != nil {
		t.Fatalf("no directory: engine %v, error %v; a dev or test worker must start without one", e, err)
	}
	for _, drop := range []string{"CTRLZ_BUNDLES_DIR", "CTRLZ_INBOX_DIR", "CTRLZ_TRUST_DIR"} {
		m := three()
		delete(m, drop)
		if e, err := app.NewUpdatesForTest(load(m), nil, nil); e != nil || err == nil || !strings.Contains(err.Error(), "together") {
			t.Fatalf("without %s: engine %v, error %v, want a refusal that names the rule", drop, e, err)
		}
	}
	if e, err := app.NewUpdatesForTest(load(three()), nil, nil); e == nil || err != nil {
		t.Fatalf("the three directories: engine %v, error %v", e, err)
	}
	m := three()
	m["CTRLZ_RELEASE_MIRROR"] = "https://mirror.example/releases"
	if e, err := app.NewUpdatesForTest(load(m), nil, nil); e == nil || err != nil {
		t.Fatalf("a good mirror: engine %v, error %v", e, err)
	}
	for _, bad := range []string{"http://mirror.example", "https://user:pw@mirror.example", "https://mirror.example:8443", "https://1.2.3.4"} {
		m := three()
		m["CTRLZ_RELEASE_MIRROR"] = bad
		e, err := app.NewUpdatesForTest(load(m), nil, nil)
		if e != nil || err == nil {
			t.Fatalf("mirror %q: engine %v, error %v, want a refusal", bad, e, err)
		}
		if strings.Contains(err.Error(), "pw") || strings.Contains(err.Error(), "1.2.3.4") {
			t.Fatalf("the refusal repeats the value: %v", err)
		}
	}
	m = three()
	m["CTRLZ_EGRESS_PROXY_FILE"] = filepath.Join(dir, "missing")
	if e, err := app.NewUpdatesForTest(load(m), nil, nil); e != nil || err == nil {
		t.Fatalf("an unreadable proxy file: engine %v, error %v", e, err)
	}
	// An empty egress_proxy is the default of a host with no proxy.
	empty := filepath.Join(dir, "egress_proxy")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	m = three()
	m["CTRLZ_EGRESS_PROXY_FILE"] = empty
	if e, err := app.NewUpdatesForTest(load(m), nil, nil); e == nil || err != nil {
		t.Fatalf("an empty proxy file: engine %v, error %v", e, err)
	}
}

// The inbox is shared by two roles (the admin writes it, the worker reads it); the public half of acme_key belongs to the admin alone
// (p6-ops 3.3, 10.1). The worker's compose service sets the first, so refusing it there stops the worker in a restart loop.
func TestOpsFilesBelongToTheirRoles(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("pw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	load := func(role app.Role, key string) error {
		_, err := app.LoadConfig(role, env(map[string]string{"CTRLZ_DB_HOST": "db", "CTRLZ_DB_PASSWORD_FILE": pw, key: dir}))
		return err
	}
	if err := load(app.RoleWorker, "CTRLZ_INBOX_DIR"); err != nil {
		t.Fatalf("worker with the inbox: %v", err)
	}
	if err := load(app.RoleWorker, "CTRLZ_ACME_KEY_PUB_FILE"); err == nil {
		t.Fatal("the worker accepted the public half of acme_key")
	}
	if err := load(app.RoleAPI, "CTRLZ_INBOX_DIR"); err == nil {
		t.Fatal("the api accepted the inbox")
	}
}
