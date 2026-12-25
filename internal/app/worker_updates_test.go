package app_test

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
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

// With CTRLZ_CATALOG_DIR the worker takes the catalogue importers (p6-catalog 6) and makes the tree they write; without it the filters and services classes
// stage their files and say no_importer, as before.
func TestWorkerRegistersTheCatalogImportersOnlyWithItsDirectory(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("pw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	load := func(extra map[string]string) app.Config {
		m := map[string]string{"CTRLZ_DB_HOST": "db", "CTRLZ_DB_PASSWORD_FILE": pw, "CTRLZ_BUNDLES_DIR": dir, "CTRLZ_INBOX_DIR": dir, "CTRLZ_TRUST_DIR": dir}
		for k, v := range extra {
			m[k] = v
		}
		cfg, err := app.LoadConfig(app.RoleWorker, env(m))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	tree := filepath.Join(t.TempDir(), "catalog")
	if _, err := app.NewUpdatesForTest(load(nil), nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tree); err == nil {
		t.Fatalf("the tree exists before anyone asked for it")
	}
	if e, err := app.NewUpdatesForTest(load(map[string]string{"CTRLZ_CATALOG_DIR": tree}), nil, nil); e == nil || err != nil {
		t.Fatalf("with the directory: engine %v, error %v", e, err)
	}
	for _, sub := range []string{"raw", "tables"} {
		if st, err := os.Stat(filepath.Join(tree, sub)); err != nil || !st.IsDir() {
			t.Errorf("%s was not made under the catalogue directory: %v", sub, err)
		}
	}
}

// The worker puts the catalogue fetch functions and client on the engine only through fetcher.Register, which gives nothing for an offline registry
// (p6-catalog 13.2 item 6) and nothing for a class with no announced source (p6-ops 6.7 rule 1). The offline case is built here by marking an
// announcing registry offline, so it runs in every job and not only in the one that builds the lab tag: a wireCatalog that goes back to setting
// the fetchers inline would fetch fixture.ctrlz.invalid on schedule and record a failed class on a healthy lab (LABCAT-r3-3, LABCAT-r4-1). The
// announcing case is the control: the same call must register both classes and the client, so the other two assertions are not empty tests. The
// shipped case is the one a panel runs: a fetch function there for an unannounced class would report success with nothing fetched.
func TestWorkerRegistersCatalogFetchesOnlyForAnOnlineRegistry(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("pw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := map[string]string{"CTRLZ_DB_HOST": "db", "CTRLZ_DB_PASSWORD_FILE": pw, "CTRLZ_BUNDLES_DIR": dir, "CTRLZ_INBOX_DIR": dir, "CTRLZ_TRUST_DIR": dir,
		"CTRLZ_CATALOG_DIR": filepath.Join(dir, "catalog")}
	cfg, err := app.LoadConfig(app.RoleWorker, env(m))
	if err != nil {
		t.Fatal(err)
	}
	shipped := func() *source.Registry {
		reg, err := source.LoadEmbedded()
		if err != nil {
			t.Fatal(err)
		}
		return reg
	}

	offline := onlineCatalogRegistry(t)
	offline.MarkOffline()
	classes, client, err := app.WireCatalogForTest(cfg, offline)
	if err != nil {
		t.Fatal(err)
	}
	if len(classes) != 0 || client {
		t.Fatalf("an offline registry got fetch functions %v (client %v): the engine would try its sources on schedule", classes, client)
	}

	classes, client, err = app.WireCatalogForTest(cfg, onlineCatalogRegistry(t))
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(classes, func(i, j int) bool { return classes[i] < classes[j] })
	if len(classes) != 2 || classes[0] != updates.ClassFilters || classes[1] != updates.ClassServices || !client {
		t.Fatalf("an announcing registry got fetch functions %v (client %v), want filters and services and the client", classes, client)
	}

	// The shipped file, and the registry the build itself loads (nil): the lab overlay in a lab build, the shipped file otherwise. Both get
	// exactly the classes the rule names, which is none while no source is announced.
	build, err := source.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name       string
		reg, wired *source.Registry
	}{{"shipped", shipped(), shipped()}, {"build", build, nil}} {
		classes, _, err = app.WireCatalogForTest(cfg, c.wired)
		if err != nil {
			t.Fatal(err)
		}
		var want []updates.Class
		if fetcher.Fetches(c.reg, source.ClassFilters) {
			want = append(want, updates.ClassFilters)
		}
		if fetcher.Fetches(c.reg, source.ClassServices) {
			want = append(want, updates.ClassServices)
		}
		sort.Slice(classes, func(i, j int) bool { return classes[i] < classes[j] })
		if !slices.Equal(classes, want) {
			t.Fatalf("%s registry: fetch functions %v, want %v", c.name, classes, want)
		}
	}
}
