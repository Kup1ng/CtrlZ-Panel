package app_test

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
)

// The admin reads the GeoIP files for the lookup box and the file sizes of the GeoIP tab (p6-catalog 10.3.1 item 4), so CTRLZ_GEOIP_DIR is its
// variable as well as the api's. The worker has the same variable for the opposite reason: it writes the files (p6-catalog 10.1).
func TestTheAdminReadsTheGeoIPDirectory(t *testing.T) {
	env := map[string]string{"CTRLZ_ENV": "test", "CTRLZ_GEOIP_DIR": "/srv/ctrlz/geoip"}
	for role, want := range map[app.Role]string{app.RoleAdmin: "/srv/ctrlz/geoip", app.RoleWorker: "/srv/ctrlz/geoip", app.RoleHub: ""} {
		cfg, err := app.LoadConfig(role, func(k string) string { return env[k] })
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		if cfg.GeoIPDir != want {
			t.Errorf("%s read %q, want %q", role, cfg.GeoIPDir, want)
		}
	}
}
