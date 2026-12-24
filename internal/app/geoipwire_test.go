package app_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/geoipimport"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// The geoip class is registered by the worker (p6-catalog 10.2.1 item 9, closed by this wiring): with its directory the engine has an
// importer for the kind, a fetch function for the class, a re-signing check and a step for the importer's housekeeping; without it the
// class is left as it was, staging what it is given. If the registration is dropped this test fails, and so does the worker-level test
// of geoipwire_e2e_test.go.
func TestWorkerRegistersTheGeoIPClassWithItsDirectory(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("pw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	load := func(extra map[string]string) app.Config {
		m := map[string]string{"CTRLZ_DB_HOST": "db", "CTRLZ_DB_PASSWORD_FILE": pw, "CTRLZ_BUNDLES_DIR": dir, "CTRLZ_INBOX_DIR": dir, "CTRLZ_TRUST_DIR": dir,
			"CTRLZ_CATALOG_DIR": filepath.Join(t.TempDir(), "catalog")}
		for k, v := range extra {
			m[k] = v
		}
		cfg, err := app.LoadConfig(app.RoleWorker, env(m))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	registered := func(ucfg updates.Config) (importer, fetcher, resign bool) {
		for _, imp := range ucfg.Importers {
			if imp.Kind() == signv1.Kind_KIND_GEOIP {
				importer = true
			}
		}
		_, fetcher = ucfg.Fetchers[updates.ClassGeoIP]
		_, resign = ucfg.Resign[signv1.Kind_KIND_GEOIP]
		return
	}

	var without updates.Config
	if geo, err := app.WireCatalogGeoipForTest(&without, load(nil)); err != nil || geo {
		t.Fatalf("with no GeoIP directory: geoip %v, error %v", geo, err)
	}
	if i, f, r := registered(without); i || f || r {
		t.Fatalf("with no GeoIP directory the class has an importer %v, a fetch function %v, a re-signing check %v", i, f, r)
	}
	if len(without.Steppers) != 1 {
		t.Fatalf("%d steppers without the GeoIP directory, want the catalogue's alone", len(without.Steppers))
	}

	geoDir := t.TempDir()
	var with updates.Config
	if geo, err := app.WireCatalogGeoipForTest(&with, load(map[string]string{"CTRLZ_GEOIP_DIR": geoDir})); err != nil || !geo {
		t.Fatalf("with the GeoIP directory: geoip %v, error %v", geo, err)
	}
	// The class is registered for bundles whatever the registry says, and has a fetch function only once the shipped registry announces
	// DB-IP (D100): before that it must not run weekly and report a success with nothing fetched. The two states are each held, with
	// registries of their own, by the test below.
	shipped, err := source.Load()
	if err != nil {
		t.Fatal(err)
	}
	dbip, ok := shipped.Get("dbip")
	if !ok {
		t.Fatal("the registry has no dbip source")
	}
	if i, f, r := registered(with); !i || f != (!shipped.Offline() && dbip.Fetchable()) || !r {
		t.Fatalf("the geoip class has an importer %v, a fetch function %v, a re-signing check %v; want an importer and a check, and a fetch function only for an announced source", i, f, r)
	}
	if len(with.Steppers) != 2 {
		t.Fatalf("%d steppers, want the catalogue's and the geoip importer's housekeeping", len(with.Steppers))
	}
	// The engine takes the set as it is: a fetch function with no importer, or a second importer of a kind, would be refused here.
	if e, err := app.NewUpdatesForTest(load(map[string]string{"CTRLZ_GEOIP_DIR": geoDir}), nil, nil); e == nil || err != nil {
		t.Fatalf("the worker with both directories: engine %v, error %v", e, err)
	}
}

// stateless is a fetch state that knows no source, enough to build a fetcher whose function is only looked at.
type stateless struct{}

func (stateless) Source(context.Context, string) (fetcher.SourceState, error) {
	return fetcher.SourceState{}, nil
}

// The fetch function of the class is registered for a source the registry announces and online allows, and for no other (D100, and the lab
// overlay of 13.2 that never fetches). The importer, the re-signing check and the housekeeping step are registered in every case.
func TestGeoIPFetchFunctionFollowsTheRegistryAndTheOnlineSwitch(t *testing.T) {
	announced := geoRegistry(t)
	unannounced, err := source.Parse([]byte(strings.Replace(geoRegistryText(), `    announced: "2026-12-01"`+"\n", "", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := unannounced.Get("dbip"); s.Fetchable() {
		t.Fatal("the registry of the test still announces the source")
	}
	for name, c := range map[string]struct {
		reg    *source.Registry
		online bool
		fetch  bool
	}{
		"announced and online":     {announced, true, true},
		"announced and not online": {announced, false, false},
		"not announced":            {unannounced, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			f, err := fetcher.New(fetcher.Config{Registry: c.reg, State: stateless{}, Now: time.Now})
			if err != nil {
				t.Fatal(err)
			}
			var ucfg updates.Config
			if _, err := app.WireGeoIPForTest(&ucfg, nil, t.TempDir(), c.reg, geoipimport.PG{}, f, c.online, nil); err != nil {
				t.Fatal(err)
			}
			if _, got := ucfg.Fetchers[updates.ClassGeoIP]; got != c.fetch {
				t.Errorf("fetch function registered %v, want %v", got, c.fetch)
			}
			if len(ucfg.Importers) != 1 || ucfg.Importers[0].Kind() != signv1.Kind_KIND_GEOIP || ucfg.Resign[signv1.Kind_KIND_GEOIP] == nil || len(ucfg.Steppers) != 1 {
				t.Errorf("importers %d, re-signing check %v, steppers %d: the class lost its other registrations", len(ucfg.Importers), ucfg.Resign[signv1.Kind_KIND_GEOIP] != nil, len(ucfg.Steppers))
			}
		})
	}
}

// Housekeeping runs on the first beat and then once an hour (p6-catalog 10.1), and an attempt that fails waits the hour too: the engine's beat is
// 15 s, so a step that ignored its last run would sweep rows and files about 240 times an hour.
func TestMaintainStepRunsAtStartAndOnceAnHour(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	runs := 0
	var fail error
	s := app.NewMaintainStepForTest(func(context.Context) error { runs++; return fail }, func() time.Time { return now }, app.GeoipMaintainEveryForTest)
	step := func(want int, what string) {
		t.Helper()
		_ = s.Step(context.Background())
		if runs != want {
			t.Fatalf("%s: %d runs, want %d", what, runs, want)
		}
	}
	step(1, "the first beat")
	now = now.Add(15 * time.Second)
	step(1, "the next beat")
	now = now.Add(59*time.Minute - 15*time.Second)
	step(1, "59 minutes after the start")
	now = now.Add(time.Minute)
	fail = errors.New("disk full")
	step(2, "an hour after the start")
	if err := s.Step(context.Background()); err != nil || runs != 2 {
		t.Fatalf("a beat after a failed attempt: error %v, %d runs, want it to wait", err, runs)
	}
	now = now.Add(time.Hour)
	step(3, "an hour after a failed attempt")
}

// A GeoIP directory the worker cannot use stops the worker at start, as the catalogue's does, and does not leave a class that fails on every beat.
func TestGeoIPDirectoryIsCheckedAtStart(t *testing.T) {
	reg := geoRegistry(t)
	f, err := fetcher.New(fetcher.Config{Registry: reg, State: stateless{}, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	var ok updates.Config
	if _, err := app.WireGeoIPForTest(&ok, nil, t.TempDir(), reg, geoipimport.PG{}, f, true, nil); err != nil {
		t.Fatalf("a usable directory: %v", err)
	}
	var bad updates.Config
	if _, err := app.WireGeoIPForTest(&bad, nil, filepath.Join(t.TempDir(), "missing"), reg, geoipimport.PG{}, f, true, nil); err == nil {
		t.Fatal("a directory that does not exist was accepted")
	}
	if len(bad.Importers) != 0 || len(bad.Steppers) != 0 {
		t.Error("the class was registered although the directory is unusable")
	}
}
