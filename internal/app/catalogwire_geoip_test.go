package app_test

import (
	"os"
	"path/filepath"
	"testing"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// The worker's catalogue wiring joins two rules that were written apart: LABCAT's (a lab registry registers no fetch function, so the engine never
// tries a host that does not resolve) and GEOW's (the geoip class has an importer whenever its directory is set, and a fetch function only for a
// registry that is online and announces the source). This test holds them together on the one function the worker calls, wireCatalogOn: an offline
// registry that does announce the geoip source must still get no geoip fetch function (it would record a failed class on a healthy lab), and an online
// one must keep the geoip importer and fetch it. If the online argument of wireGeoIP is hard-coded true again, the first half fails; if the geoip
// registration is dropped from wireCatalogOn, the second half does.
func TestCatalogWiringKeepsGeoIPOnlineOnlyAndAlwaysImported(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("pw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := map[string]string{"CTRLZ_DB_HOST": "db", "CTRLZ_DB_PASSWORD_FILE": pw, "CTRLZ_BUNDLES_DIR": dir, "CTRLZ_INBOX_DIR": dir, "CTRLZ_TRUST_DIR": dir,
		"CTRLZ_CATALOG_DIR": filepath.Join(dir, "catalog"), "CTRLZ_GEOIP_DIR": t.TempDir()}
	cfg, err := app.LoadConfig(app.RoleWorker, env(m))
	if err != nil {
		t.Fatal(err)
	}
	hasGeoImporter := func(c updates.Config) bool {
		for _, imp := range c.Importers {
			if imp.Kind() == signv1.Kind_KIND_GEOIP {
				return true
			}
		}
		return false
	}

	lab := geoRegistry(t)
	lab.MarkOffline()
	got, err := app.WireCatalogConfigForTest(cfg, lab)
	if err != nil {
		t.Fatal(err)
	}
	if _, fetchesGeo := got.Fetchers[updates.ClassGeoIP]; fetchesGeo {
		t.Error("an offline (lab) registry got a geoip fetch function: the engine would try a host that never resolves and record a failed class")
	}
	if len(got.Fetchers) != 0 || got.Catalog != nil {
		t.Errorf("an offline registry got fetch functions %v (client %v)", got.Fetchers, got.Catalog != nil)
	}
	if !hasGeoImporter(got) {
		t.Error("an offline registry lost the geoip importer: a bundle of the class would be staged and never imported")
	}

	got, err = app.WireCatalogConfigForTest(cfg, geoRegistry(t))
	if err != nil {
		t.Fatal(err)
	}
	if !hasGeoImporter(got) {
		t.Error("an online registry lost the geoip importer")
	}
	if _, fetchesGeo := got.Fetchers[updates.ClassGeoIP]; !fetchesGeo {
		t.Error("an online registry that announces the geoip source got no geoip fetch function")
	}
	// Only geoip is announced in this registry, so the other two classes have nothing to ask (p6-ops 6.7 rule 1).
	if len(got.Fetchers) != 1 {
		t.Errorf("fetch functions %v, want geoip alone", got.Fetchers)
	}
	if got.Catalog == nil {
		t.Error("an online registry got no catalogue fetch client")
	}
}
