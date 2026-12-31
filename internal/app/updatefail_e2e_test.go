package app_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/importer"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalogfx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// The failure tests of the update classes over the real wiring (T-348, T-361): a real engine over a real worker store, the real catalogue
// importer or the real geoip importer, and a fetch function or a file that fails. What they hold is the promise of p6-ops 6.6 and 11.4: a failed
// update keeps the version in force, the class row says why, and the alert is raised once and closed by a success. The fake database of
// internal/updates cannot say whether the SQL that carries it (update_status, alerts, bundle_uploads, catalog_versions) does the same.

// fetchScript is the online half of a class that the test steers: every try fails as unreachable, or finishes with an empty directory (a source
// that answered with nothing the importer can read), or is a good fetch.
type fetchScript struct {
	mu   sync.Mutex
	mode string
}

func (s *fetchScript) set(mode string) {
	s.mu.Lock()
	s.mode = mode
	s.mu.Unlock()
}

// Fetch is updates.FetchFunc.
func (s *fetchScript) Fetch(_ context.Context, _ fetch.Getter, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mode == "unreachable" {
		return &fetch.Error{Code: fetch.CodeUnreachable}
	}
	return nil
}

// stubImporter answers the same thing to every import: the part of a class that these tests do not examine.
type stubImporter struct {
	kind updates.Kind
	res  updates.Result
}

func (s *stubImporter) Kind() updates.Kind { return s.kind }
func (s *stubImporter) Import(context.Context, fs.FS, *updates.Manifest, updates.Origin) (updates.Result, error) {
	return s.res, nil
}
func (s *stubImporter) Rollback(context.Context) (updates.Result, error) {
	return updates.Failed(updates.CodeImportFailed), nil
}

// updateWorker is an engine with only the classes the test names: the importers and the fetch functions it is given, a catalogue fetch client that
// is never asked (a scripted fetch function ignores it), and nothing of the geoip wiring.
func updateWorker(t *testing.T, h geoHost, st *store.Store, fetchers map[updates.Class]updates.FetchFunc, imps ...updates.Importer) *updates.Engine {
	t.Helper()
	return updateWorkerAt(t, h, st, nil, fetchers, imps...)
}

// updateWorkerAt is updateWorker with the engine's own clock (updates.Config.Now; nil reads the machine's), for a test that moves the time of the
// class rows and the 24-hour arm of update_failed.
func updateWorkerAt(t *testing.T, h geoHost, st *store.Store, now appclock.Func, fetchers map[updates.Class]updates.FetchFunc, imps ...updates.Importer) *updates.Engine {
	t.Helper()
	e, err := updates.New(updates.Config{
		DB: updates.PG{S: st}, Log: slog.New(slog.DiscardHandler), Holder: "w1", Now: now,
		BundlesDir: h.bundles, InboxDir: h.inbox, TrustDir: h.trust, CatalogKeyFile: h.key,
		Catalog: &geoGetter{bodies: map[string][]byte{}}, Fetchers: fetchers, Importers: imps,
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// dueNow makes the classes due at the next beat, as the e2e of the geoip class does: the backoff after a failure is the engine's own and is not
// what these tests examine.
func dueNow(t *testing.T, ctx context.Context, d *testpg.DB, classes ...string) {
	t.Helper()
	if err := d.Exec(ctx, `UPDATE ctrlz.update_status SET next_try_at = now() - interval '1 minute' WHERE class = ANY ($1::text[])`, classes); err != nil {
		t.Fatalf("make the classes due: %v", err)
	}
}

// openAlerts reads ctrlz.alerts for the update_failed alerts of one class key: how many are open, how many are resolved, and the code that the
// open one names.
func updateFailedAlerts(t *testing.T, ctx context.Context, d *testpg.DB, key string) (open, resolved int64, code string) {
	t.Helper()
	err := d.Scan(ctx, `SELECT count(*) FILTER (WHERE resolved_at IS NULL), count(*) FILTER (WHERE resolved_at IS NOT NULL),
		coalesce(max(params ->> 'code') FILTER (WHERE resolved_at IS NULL), '')
		FROM ctrlz.alerts WHERE kind = 'update_failed' AND params ->> 'key' = $1`, []any{key}, &open, &resolved, &code)
	if err != nil {
		t.Fatalf("read the alerts: %v", err)
	}
	return open, resolved, code
}

// T-348 (c), p6-catalog 6.1 and p6-ops 6.6: the filters and services classes over the real catalogue importer and the real store. A catalogue
// version is current and another is previous (two loads of the lab fixture, not a release of this importer); the class's fetch fails as
// unreachable, and then ends with an empty directory. Each time the class row says failing with the code, and catalog_versions is the same two
// rows in the same states: no version is made, and none leaves its place.
//
// What the empty directory reaches is the importer's first guard only: ReadManifest finds no sources.json and the importer answers
// failed(bad_file) before acceptDir, maybeBuild or any staging. The refusal that comes from the content of a directory that passes that guard,
// after a version of the importer's own release, is TestADirectoryThatPassesTheManifestButNotTheContentFailsAndKeepsTheVersion in
// internal/catalog/importer (in memory: here the registry holds no filters source and no base, so a release or a hold on base_missing would
// say nothing about a refusal).
//
// Mutations that fail it: a fetch error that is recorded as a success; a failed try that does not write the class row; the engine staging or
// activating a catalog version for a directory the importer refused at its first guard; the importer answering anything but failed(bad_file) for
// a directory with no manifest.
func TestFailedFiltersAndServicesUpdatesKeepTheCurrentCatalogVersion(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	h := newGeoHost(t)
	reg := geoRegistry(t)

	// A current and a previous version: the fixture of the lab, loaded twice, the way `ctrlz catalog load-fixture` makes one.
	arts, err := compiler.NewDirArtifacts(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile("../../shared/vectors/fixtures/base.json")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := catalogfx.Load(ctx, st, arts, fixture); err != nil {
			t.Fatalf("load the fixture %d: %v", i+1, err)
		}
	}
	versions := func() string {
		t.Helper()
		var s string
		if err := d.Scan(ctx, `SELECT coalesce(string_agg(version::text || ':' || state, ',' ORDER BY version), '') FROM ctrlz.catalog_versions`, nil, &s); err != nil {
			t.Fatalf("read catalog_versions: %v", err)
		}
		return s
	}
	before := versions()
	if parts := strings.Split(before, ","); len(parts) != 2 || !strings.HasSuffix(parts[0], ":previous") || !strings.HasSuffix(parts[1], ":current") {
		t.Fatalf("catalog_versions = %q, want one previous and one current", before)
	}

	log := slog.New(slog.DiscardHandler)
	disk, err := importer.OpenDisk(filepath.Join(t.TempDir(), "catalog"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = disk.Close() })
	cat, err := importer.New(importer.Config{DB: importer.PG{S: st}, Reg: reg, Disk: disk, Holder: uuid.NewString(), Log: log})
	if err != nil {
		t.Fatal(err)
	}
	script := &fetchScript{mode: "unreachable"}
	// The importers are the real ones; the catalogue's own stepper is left out because it is the hourly step and the admin's requests, which
	// are not what a failed update touches.
	e := updateWorker(t, h, st, map[updates.Class]updates.FetchFunc{updates.ClassFilters: script.Fetch, updates.ClassServices: script.Fetch},
		cat.Importer(source.ClassFilters), cat.Importer(source.ClassServices))

	check := func(step, code string, failures int) {
		t.Helper()
		for _, class := range []string{"filters", "services"} {
			row := classRow(t, ctx, st, class)
			if row.Failures != failures || row.LastError != code || row.State != "failing" || row.LastTryAt == nil {
				t.Fatalf("%s: class %s row %+v, want %d failures with %s", step, class, row, failures, code)
			}
		}
		if got := versions(); got != before {
			t.Fatalf("%s: catalog_versions = %q, was %q", step, got, before)
		}
	}

	if err := e.Tick(ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}
	check("the fetch is unreachable", "unreachable", 1)

	script.set("empty")
	dueNow(t, ctx, d, "filters", "services")
	if err := e.Tick(ctx); err != nil {
		t.Fatalf("second tick: %v", err)
	}
	check("the directory is refused", "bad_file", 2)
}

// T-348 (d), p6-ops 6.6: update_failed over the real SQL. After the geoip class has an active month, refused months in a row fail the class; the
// third raises exactly one alert that names the class key and the code, two more failures add none, and a good month ends the streak and
// resolves the alert (resolved_at is set, no second row). Mutations that fail it: a streak that counts from the wrong number, an alert raised
// each beat (a second open row), a success that leaves the alert open, a code left out of the params.
func TestGeoIPFailuresRaiseOneUpdateFailedAlertAndAGoodMonthResolvesIt(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	h := newGeoHost(t)
	reg := geoRegistry(t)
	g := &geoGetter{bodies: map[string][]byte{geoLicenceURL: geoLicence}}
	g.serve(geoSet(t, appclock.Now().Add(-72*time.Hour), false))
	e := geoWorker(t, h, st, reg, g)
	if err := e.Tick(ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}
	if v, _, ok, err := e.ActiveBundle(ctx, signv1.Kind_KIND_GEOIP); err != nil || !ok || v == 0 {
		t.Fatalf("the first month is not active: version %d ok %v error %v", v, ok, err)
	}
	if open, resolved, _ := updateFailedAlerts(t, ctx, d, "geoip"); open != 0 || resolved != 0 {
		t.Fatalf("alerts before any failure: %d open, %d resolved", open, resolved)
	}
	// T-361 (D3): what a refused month must leave alone, read before the first failure and compared after each one. Mutations: a failed round that
	// deactivates or replaces the active bundle (version or directory differ), flips an active geoip row (rows differ), or moves the class row's
	// active_version (it differs).
	activeV, activeDir, _, _ := e.ActiveBundle(ctx, signv1.Kind_KIND_GEOIP)
	activeRows := activeGeoRows(t, ctx, st)
	activeClass := classRow(t, ctx, st, "geoip").ActiveVersion
	if len(activeRows) != 3 || activeClass == nil {
		t.Fatalf("setup: %d active geoip rows and class active_version %v, want 3 and a version", len(activeRows), activeClass)
	}
	keepsActive := func(step string) {
		t.Helper()
		if v, dir, ok, err := e.ActiveBundle(ctx, signv1.Kind_KIND_GEOIP); err != nil || !ok || v != activeV || dir != activeDir {
			t.Fatalf("%s: the active bundle is %d in %q (ok %v, error %v), want %d in %q", step, v, dir, ok, err, activeV, activeDir)
		}
		if got := activeGeoRows(t, ctx, st); !reflect.DeepEqual(got, activeRows) {
			t.Fatalf("%s: the active geoip rows are %v, were %v", step, got, activeRows)
		}
		if got := classRow(t, ctx, st, "geoip").ActiveVersion; got == nil || *got != *activeClass {
			t.Fatalf("%s: the class row's active version is %v, was %d", step, got, *activeClass)
		}
	}

	// A refused month needs a body of its own each time, because a refused body is not judged again (6.3): another build epoch is another body.
	fail := func(round int) {
		t.Helper()
		g.serve(geoSet(t, appclock.Now().Add(-time.Duration(30-round)*time.Hour), true))
		for _, q := range []string{
			`UPDATE ctrlz.catalog_sources SET last_success_at = now() - interval '40 days' WHERE id = 'dbip'`,
			`UPDATE ctrlz.update_status SET next_try_at = now() - interval '1 minute' WHERE class = 'geoip'`,
		} {
			if err := d.Exec(ctx, q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		asked := g.requests()
		if err := e.Tick(ctx); err != nil {
			t.Fatalf("tick of failure %d: %v", round, err)
		}
		if g.requests() == asked {
			t.Fatalf("failure %d: the pass fetched nothing", round)
		}
		if row := classRow(t, ctx, st, "geoip"); row.Failures != round || row.LastError != "bad_file" {
			t.Fatalf("failure %d: class row %+v, want %d failures with bad_file", round, row, round)
		}
		keepsActive("failure " + strconv.Itoa(round))
	}
	for round := 1; round <= 5; round++ {
		fail(round)
		open, resolved, code := updateFailedAlerts(t, ctx, d, "geoip")
		switch {
		case round < 3 && (open != 0 || resolved != 0):
			t.Fatalf("failure %d: %d alerts, want none before the third", round, open)
		case round >= 3 && (open != 1 || resolved != 0 || code != "bad_file"):
			t.Fatalf("failure %d: %d open, %d resolved, code %q, want exactly one open alert naming bad_file", round, open, resolved, code)
		}
	}

	// A good month: the streak ends and the alert is resolved, not deleted and not left open.
	g.serve(geoSet(t, appclock.Now().Add(-12*time.Hour), false))
	for _, q := range []string{
		`UPDATE ctrlz.catalog_sources SET last_success_at = now() - interval '40 days' WHERE id = 'dbip'`,
		`UPDATE ctrlz.update_status SET next_try_at = now() - interval '1 minute' WHERE class = 'geoip'`,
	} {
		if err := d.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := e.Tick(ctx); err != nil {
		t.Fatalf("tick of the good month: %v", err)
	}
	if row := classRow(t, ctx, st, "geoip"); row.Failures != 0 || row.LastError != "" || row.State != "ok" {
		t.Fatalf("after a good month class row %+v, want ok with no failure", row)
	}
	if open, resolved, _ := updateFailedAlerts(t, ctx, d, "geoip"); open != 0 || resolved != 1 {
		t.Fatalf("after a good month: %d open, %d resolved, want none open and the one resolved", open, resolved)
	}
}

// T-348 (d) for the filters class: the same alert over the real SQL, from a fetch function that fails as unreachable. The importer is a stub
// that answers unchanged to a good fetch, because the alert is the engine's and the store's, and a good filters import needs a base that the
// catalogue's own tests build. Mutations as for the geoip test above.
func TestFiltersFailuresRaiseOneUpdateFailedAlertAndAGoodFetchResolvesIt(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	h := newGeoHost(t)
	script := &fetchScript{mode: "unreachable"}
	e := updateWorker(t, h, st, map[updates.Class]updates.FetchFunc{updates.ClassFilters: script.Fetch},
		&stubImporter{kind: signv1.Kind_KIND_FILTERS, res: updates.Unchanged()})

	for round := 1; round <= 5; round++ {
		dueNow(t, ctx, d, "filters")
		if err := e.Tick(ctx); err != nil {
			t.Fatalf("tick of failure %d: %v", round, err)
		}
		if row := classRow(t, ctx, st, "filters"); row.Failures != round || row.LastError != "unreachable" {
			t.Fatalf("failure %d: class row %+v, want %d failures with unreachable", round, row, round)
		}
		open, resolved, code := updateFailedAlerts(t, ctx, d, "filters")
		switch {
		case round < 3 && (open != 0 || resolved != 0):
			t.Fatalf("failure %d: %d alerts, want none before the third", round, open)
		case round >= 3 && (open != 1 || resolved != 0 || code != "unreachable"):
			t.Fatalf("failure %d: %d open, %d resolved, code %q, want exactly one open alert naming unreachable", round, open, resolved, code)
		}
	}
	script.set("ok")
	dueNow(t, ctx, d, "filters")
	if err := e.Tick(ctx); err != nil {
		t.Fatalf("tick of the good fetch: %v", err)
	}
	if row := classRow(t, ctx, st, "filters"); row.Failures != 0 || row.LastError != "" || row.State != "ok" {
		t.Fatalf("after a good fetch class row %+v, want ok with no failure", row)
	}
	if open, resolved, _ := updateFailedAlerts(t, ctx, d, "filters"); open != 0 || resolved != 1 {
		t.Fatalf("after a good fetch: %d open, %d resolved, want none open and the one resolved", open, resolved)
	}
}

// bundleSource has no earlier run: the build machine asks every source in full.
type bundleSource struct{}

func (bundleSource) Source(context.Context, string) (fetcher.SourceState, error) {
	return fetcher.SourceState{}, nil
}

// geoBundle is what the build machine makes for the geoip class: the directory the fetch function writes from the three DB-IP files, packed with a
// manifest of every file in it and signed by catalog_offline alone (the bundle role is not needed: the catalog role has one key of two in the
// grant, and `signer` is judged from catalog-keys.json). The version is the number of a moment `ahead` of now, so each bundle of a test is above
// the one before and none is more than a day in the future (CheckManifestFresh).
func geoBundle(t *testing.T, h geoHost, reg *source.Registry, city, asn, country []byte, ahead time.Duration) (archive []byte, version uint64) {
	t.Helper()
	return geoBundleSigned(t, h, reg, city, asn, country, ahead, func(env *signv1.Envelope) {
		pub := h.offline.Public().(ed25519.PublicKey)
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: manifest.KeyID(pub), Sig: ed25519.Sign(h.offline, manifest.SigningInput(env.PayloadType, env.Payload))})
	})
}

// geoBundleSigned is geoBundle with the signing left to the caller: sign puts the signatures on the envelope (none, a stray key's, a granted key's id
// with bytes that do not verify), so a test can make the file a forger would send and know that everything else in it is a good bundle.
func geoBundleSigned(t *testing.T, h geoHost, reg *source.Registry, city, asn, country []byte, ahead time.Duration, sign func(*signv1.Envelope)) (archive []byte, version uint64) {
	t.Helper()
	return geoBundleAged(t, h, reg, city, asn, country, ahead, 0, sign)
}

// geoBundleAged is geoBundleSigned for a manifest made `age` ago: created_at is that far back and the 90 days of its life count from there, so an
// age past 90 days is a bundle that expired. The version stays that of `ahead`, so an expired file is not also a replay, and a replay (an `ahead` below
// the active version) is not also expired.
func geoBundleAged(t *testing.T, h geoHost, reg *source.Registry, city, asn, country []byte, ahead, age time.Duration, sign func(*signv1.Envelope)) (archive []byte, version uint64) {
	t.Helper()
	ctx := context.Background()
	g := &geoGetter{bodies: map[string][]byte{geoLicenceURL: geoLicence}}
	g.serve(city, asn, country)
	f, err := fetcher.New(fetcher.Config{Registry: reg, State: bundleSource{}, Now: appclock.Now})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "bundle")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := f.Func(source.ClassGeoIP)(ctx, g, dir); err != nil {
		t.Fatalf("the build machine's fetch: %v", err)
	}
	files := map[string][]byte{}
	err = filepath.WalkDir(dir, func(p string, de fs.DirEntry, err error) error {
		if err != nil || de.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		files[filepath.ToSlash(rel)] = b
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return packBundle(t, signv1.Kind_KIND_GEOIP, files, ahead, age, sign)
}

// activeGeoRows reads the three active rows of geoip_versions as kind to hash.
func activeGeoRows(t *testing.T, ctx context.Context, st *store.Store) map[string]string {
	t.Helper()
	var rows []store.GeoipVersion
	if err := st.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) { rows, err = g.GeoipVersionsActive(); return }); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range rows {
		out[r.Kind] = hex.EncodeToString(r.SHA256)
	}
	return out
}

func geoBundleRows(t *testing.T, ctx context.Context, st *store.Store) []store.Bundle {
	t.Helper()
	var rows []store.Bundle
	if err := st.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) { rows, err = g.BundlesOfKind("geoip", 100); return }); err != nil {
		t.Fatal(err)
	}
	return rows
}

// T-348 (e), p6-ops 6.2 and 6.4: an offline bundle over the real wiring. A file signed with catalog_offline lies in the inbox with an upload row
// `received`: the active geoip version moves to it, the file's own row has origin `upload`, the upload row is `taken`, and a second month does the
// same. A third file that the importer refuses for its content (a known address in the wrong country) ends the upload row `failed` with its
// code and leaves the active version, the three active rows, active.json and the published files as they were; the class row records the
// failure and still names the version in force. Mutations that fail it: an upload row that is not answered, an origin that is not `upload`, a
// refusal that activates or deactivates anything, a class row that does not count the failure, a file left in the inbox.
func TestAnOfflineGeoIPBundleMovesTheActiveVersionAndARefusedOneLeavesItAlone(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	h := newGeoHost(t)
	reg := geoRegistry(t)
	// No fetch function: only the inbox moves the class.
	e := geoWorkerOn(t, h, st, reg, &geoGetter{bodies: map[string][]byte{}}, false)

	admin := uuid.New()
	if err := d.Exec(ctx, `INSERT INTO ctrlz.admin_users (id, username, password_hash) VALUES ($1, 'bundle-admin', 'x')`, admin.String()); err != nil {
		t.Fatalf("the admin of the uploads: %v", err)
	}
	// upload puts one signed file in the inbox with its row, as the page's :finish and the engine's rename leave them, and lets one beat take it.
	upload := func(file []byte) uuid.UUID {
		t.Helper()
		sum := sha256.Sum256(file)
		var id uuid.UUID
		if err := d.Scan(ctx, `INSERT INTO ctrlz.bundle_uploads (admin_id, size_bytes, sha256, state) VALUES ($1, $2, $3, 'received') RETURNING id`,
			[]any{admin.String(), int64(len(file)), sum[:]}, &id); err != nil {
			t.Fatalf("the upload row: %v", err)
		}
		name := hex.EncodeToString(sum[:]) + ".ctrlz"
		if err := os.WriteFile(filepath.Join(h.inbox, name), file, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := e.Tick(ctx); err != nil {
			t.Fatalf("tick: %v", err)
		}
		if _, err := os.Stat(filepath.Join(h.inbox, name)); err == nil {
			t.Fatal("the file stays in the inbox after its beat")
		}
		return id
	}
	uploadRow := func(id uuid.UUID) (state, code string) {
		t.Helper()
		if err := d.Scan(ctx, `SELECT state, coalesce(error_code, '') FROM ctrlz.bundle_uploads WHERE id = $1`, []any{id}, &state, &code); err != nil {
			t.Fatal(err)
		}
		return state, code
	}

	// Month one, then month two: the active version moves each time, and each file's row says it came by upload.
	var lastVersion uint64
	var lastRows map[string]string
	for i, c := range []struct {
		epoch time.Duration
		ahead time.Duration
	}{{-72 * time.Hour, 0}, {-24 * time.Hour, 6 * time.Hour}} {
		city, asn, country := geoSet(t, appclock.Now().Add(c.epoch), false)
		file, fileVersion := geoBundle(t, h, reg, city, asn, country, c.ahead)
		id := upload(file)
		if state, code := uploadRow(id); state != "taken" || code != "" {
			t.Fatalf("bundle %d: upload row %s with %q, want taken", i+1, state, code)
		}
		version, dir, ok, err := e.ActiveBundle(ctx, signv1.Kind_KIND_GEOIP)
		if err != nil || !ok || version <= lastVersion {
			t.Fatalf("bundle %d: active version %d (was %d) ok %v error %v: the file did not move it", i+1, version, lastVersion, ok, err)
		}
		rows := activeGeoRows(t, ctx, st)
		if len(rows) != 3 || (lastRows != nil && rows["country"] == lastRows["country"]) {
			t.Fatalf("bundle %d: active rows %v, were %v", i+1, rows, lastRows)
		}
		if got := geoHex(mustRead(t, filepath.Join(dir, "country.mmdb"))); got != rows["country"] {
			t.Fatalf("bundle %d: the published country file is %s, the active row's is %s", i+1, got, rows["country"])
		}
		var own *store.Bundle
		for _, b := range geoBundleRows(t, ctx, st) {
			if b.Version == int64(fileVersion) {
				own = &b
			}
		}
		if own == nil || own.Origin != "upload" || own.State == "failed" {
			t.Fatalf("bundle %d: the file's row is %+v, want origin upload and not failed", i+1, own)
		}
		cls := classRow(t, ctx, st, "geoip")
		if cls.Failures != 0 || cls.LastError != "" || cls.ActiveVersion == nil || uint64(*cls.ActiveVersion) != version {
			t.Fatalf("bundle %d: class row %+v, want the published version %d and no failure", i+1, cls, version)
		}
		lastVersion, lastRows = version, rows
	}

	// Month three has a known address in the wrong country: the importer refuses what the engine let through.
	version, dir, _, _ := e.ActiveBundle(ctx, signv1.Kind_KIND_GEOIP)
	activeJSON := mustRead(t, filepath.Join(h.geoip, "active.json"))
	published := map[string]string{}
	for _, n := range []string{"country.mmdb", "asn.mmdb", manifest.ArchiveManifestName} {
		published[n] = string(mustRead(t, filepath.Join(dir, n)))
	}
	rowsBefore := geoBundleRows(t, ctx, st)
	city, asn, country := geoSet(t, appclock.Now().Add(-12*time.Hour), true)
	file, badVersion := geoBundle(t, h, reg, city, asn, country, 12*time.Hour)
	id := upload(file)
	if state, code := uploadRow(id); state != "failed" || code != "bad_file" {
		t.Fatalf("refused bundle: upload row %s with %q, want failed with bad_file", state, code)
	}
	if v, d2, ok, err := e.ActiveBundle(ctx, signv1.Kind_KIND_GEOIP); err != nil || !ok || v != version || d2 != dir {
		t.Fatalf("refused bundle: active version %d dir %q ok %v error %v, want %d %q", v, d2, ok, err, version, dir)
	}
	if got := activeGeoRows(t, ctx, st); got["country"] != lastRows["country"] || got["city"] != lastRows["city"] || got["asn"] != lastRows["asn"] || len(got) != 3 {
		t.Fatalf("refused bundle: active rows %v, were %v", got, lastRows)
	}
	if !bytes.Equal(mustRead(t, filepath.Join(h.geoip, "active.json")), activeJSON) {
		t.Error("refused bundle: active.json changed")
	}
	for n, was := range published {
		if string(mustRead(t, filepath.Join(dir, n))) != was {
			t.Errorf("refused bundle: the published file %s changed", n)
		}
	}
	// Every row that existed is as it was; the refused file has a row of its own and it says failed.
	byID := map[uuid.UUID]store.Bundle{}
	for _, b := range geoBundleRows(t, ctx, st) {
		byID[b.ID] = b
	}
	for _, was := range rowsBefore {
		if now, ok := byID[was.ID]; !ok || now.State != was.State || now.Version != was.Version {
			t.Errorf("refused bundle: row %d is %+v, was %+v", was.Version, now, was)
		}
		delete(byID, was.ID)
	}
	if len(byID) != 1 {
		t.Errorf("refused bundle: %d new rows, want the one of the refused file", len(byID))
	}
	for _, b := range byID {
		if b.Version != int64(badVersion) || b.State != "failed" || b.ErrorCode != "bad_file" {
			t.Errorf("refused bundle: the new row is %+v, want version %d failed with bad_file", b, badVersion)
		}
	}
	cls := classRow(t, ctx, st, "geoip")
	if cls.Failures != 1 || cls.LastError != "bad_file" || cls.ActiveVersion == nil || uint64(*cls.ActiveVersion) != version {
		t.Fatalf("refused bundle: class row %+v, want one failure with bad_file and the version %d still in force", cls, version)
	}
}
