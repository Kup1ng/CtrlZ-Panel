package app_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// The gaps of T-348 that the two-lens check of P6G3 found over the real SQL (lane P6G4): an offline services bundle with a source that is not the base,
// the stale state and its critical alert, the backoff after each failure, and the 24-hour arm of update_failed. They reuse the rigs of
// catalogbundle_e2e_test.go, updatefail_e2e_test.go and updatesurvive_e2e_test.go.

// movableClock is the clock of an engine whose time a test moves: the class rows, the backoff and the 24-hour arm are all judged by it.
type movableClock struct {
	mu  sync.Mutex
	off time.Duration
}

func (c *movableClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.off)
}

func (c *movableClock) advance(d time.Duration) {
	c.mu.Lock()
	c.off += d
	c.mu.Unlock()
}

// The three URLs the fetcher asks for bootmortis (sources.yaml), whose bodies the build machine's getter serves.
const (
	bootmortisLicenceURL  = "https://raw.githubusercontent.com/bootmortis/iran-hosted-domains/main/LICENSE"
	bootmortisListURL     = "https://github.com/bootmortis/iran-hosted-domains/releases/latest/download/domains.txt"
	bootmortisChecksumURL = bootmortisListURL + ".sha256"
)

// servicesBundleFiles is what the build machine's fetch writes for the services class when bootmortis answers with the list and its published checksum,
// made by the real fetcher so the layout is the one the importer reads (filtersBundleFiles does the same for the filters class).
func servicesBundleFiles(t *testing.T, reg *source.Registry, names []string) map[string][]byte {
	t.Helper()
	body := []byte(strings.Join(names, "\n") + "\n")
	sum := sha256.Sum256(body)
	g := &geoGetter{bodies: map[string][]byte{
		bootmortisLicenceURL:  []byte(catalogTestLicence),
		bootmortisListURL:     body,
		bootmortisChecksumURL: []byte(hex.EncodeToString(sum[:]) + "  domains.txt\n"),
	}}
	f, err := fetcher.New(fetcher.Config{Registry: reg, State: bundleSource{}, Now: appclock.Now})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "bundle")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := f.Func(source.ClassServices)(context.Background(), g, dir); err != nil {
		t.Fatalf("the build machine's services fetch: %v", err)
	}
	files := map[string][]byte{}
	err = filepathWalkFiles(dir, files)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["sources.json"]; !ok || len(files) < 3 {
		t.Fatalf("the fetch wrote %d files: bootmortis was not fetched", len(files))
	}
	return files
}

func filepathWalkFiles(dir string, files map[string][]byte) error {
	return filepath.WalkDir(dir, func(p string, de os.DirEntry, err error) error {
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
}

// alertRows reads the alerts of one kind and key: how many are open, how many are resolved, and, of the open one, its severity and the version its
// params name.
func alertRows(t *testing.T, ctx context.Context, d *testpg.DB, kind, key string) (open, resolved int64, severity, version string) {
	t.Helper()
	err := d.Scan(ctx, `SELECT count(*) FILTER (WHERE resolved_at IS NULL), count(*) FILTER (WHERE resolved_at IS NOT NULL),
		coalesce(max(severity::text) FILTER (WHERE resolved_at IS NULL), ''), coalesce(max(params ->> 'version') FILTER (WHERE resolved_at IS NULL), '')
		FROM ctrlz.alerts WHERE kind = $1 AND params ->> 'key' = $2`, []any{kind, key}, &open, &resolved, &severity, &version)
	if err != nil {
		t.Fatalf("read the %s alerts: %v", kind, err)
	}
	return open, resolved, severity, version
}

// T-348 (C1), p6-ops 6.2 and 6.4 and p6-catalog 6.1, an offline services bundle that carries a source other than the base, over the real SQL: bootmortis
// in range with its licence, its domains.txt of 1,200 names (the registry's floor is 1,000) and its published .sha256, as the build machine's fetcher
// writes them. The importer of the rig (Lab, so the floors of the build are off) accepts the source, builds and releases. After the beat:
//   - the upload row is `taken` with no code, and the file's bundles row has origin `upload`, signer `offline` and state `active`;
//   - the class row is ok with no failure and names the catalogue version that the release made (not the file's own version number);
//   - catalog_versions holds the new version as current and the one before as previous;
//   - bootmortis has one accepted revision of origin `bundle` (the source went through the importer, not only a base).
//
// Mutations that fail it: the file's row left `staged` (state is not active); a class row that names the file's own version number instead of the
// release's (active_version differs from requireCurrent's); no release after the accepted source (no new version, or the old one still current); a source
// that is held or refused and not accepted (no accepted revision, or an upload row `failed`).
func TestAnOfflineServicesBundleWithANonBaseSourceMovesTheCatalogue(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	w := newCatalogBundleWorld(t, ctx, d, st)

	e := updateWorker(t, w.h, st, nil, w.rig.cat.Importer(source.ClassFilters), w.rig.cat.Importer(source.ClassServices))

	names := make([]string, 1200)
	for i := range names {
		names[i] = fmt.Sprintf("imp%04d.example", i)
	}
	files := servicesBundleFiles(t, w.reg, names)
	file, fileVersion := packBundle(t, signv1.Kind_KIND_SERVICES, files, 0, 0, offlineSigner(w.h))
	state, code := w.upload(e, file)
	if state != "taken" || code != "" {
		t.Fatalf("the services bundle: upload row %s with %q, want taken: %s", state, code, w.rig.explain())
	}
	released := w.rig.requireCurrent("the offline services bundle", w.current)
	wantVersions := strconv.FormatInt(w.current, 10) + ":previous," + strconv.FormatInt(released, 10) + ":current"
	if got := catalogVersions(t, ctx, d); got != wantVersions {
		t.Fatalf("catalog_versions = %q, want %q", got, wantVersions)
	}
	own := w.bundleOf("services", fileVersion)
	if own.Origin != "upload" || own.Signer != "offline" || own.State != "active" || own.ErrorCode != "" || own.ActivatedAt == nil {
		t.Fatalf("the file's row is %+v, want origin upload, signer offline and state active", own)
	}
	cls := classRow(t, ctx, st, "services")
	if cls.Failures != 0 || cls.LastError != "" || cls.State != "ok" || cls.ActiveVersion == nil || *cls.ActiveVersion != released {
		t.Fatalf("class row %+v, want ok with the released catalogue version %d active (the file's own version is %d)", cls, released, fileVersion)
	}
	var accepted int64
	if err := d.Scan(ctx, `SELECT count(*) FROM ctrlz.catalog_revisions WHERE source_id = 'bootmortis' AND state = 'accepted' AND origin = 'bundle'`, nil, &accepted); err != nil || accepted != 1 {
		t.Fatalf("bootmortis has %d accepted revisions of origin bundle (%v), want 1: %s", accepted, err, w.rig.explain())
	}
}

// T-348 (C2), p6-ops 6.6 over the real SQL: the stale state and its alert. A geoip month is active; the class row's last_ok_at is put past the
// matrix's age (60 days) and the engine, whose clock moves eleven minutes so that the timer of the alerts step runs, judges it at its next beat:
//   - the class state is `stale` and exactly one critical update_stale alert is open, keyed on the class and naming the active version;
//   - with a failure on the row as well (one failure, state written back as `failing`) the beat makes it `stale` again, not `failing`, and the one
//     alert stays one (no second row);
//   - a fresh good month ends it: the state is `ok`, no failure, and the alert is resolved (resolved_at set) and not deleted.
//
// Mutations that fail it: a stale class that stays `ok` or becomes `failing` (the order of stateOf); the alert missing, raised at another severity, with
// another key or without the active version; a second row for a second beat; a good month that leaves the alert open or deletes it.
func TestAStaleGeoIPClassRaisesOneCriticalAlertAndAGoodMonthResolvesIt(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	clk := &movableClock{}
	a := newGeoActiveAt(t, ctx, d, st, clk.Now)
	active := classRow(t, ctx, st, "geoip").ActiveVersion
	if active == nil {
		t.Fatal("the class row names no active version")
	}
	if open, resolved, _, _ := alertRows(t, ctx, d, "update_stale", "geoip"); open != 0 || resolved != 0 {
		t.Fatalf("a stale alert before the class is old: %d open, %d resolved", open, resolved)
	}

	beat := func(step string) {
		t.Helper()
		clk.advance(11 * time.Minute) // past alertEvery, so the alerts step judges the rows
		if err := a.e.Tick(ctx); err != nil {
			t.Fatalf("%s: tick: %v", step, err)
		}
	}
	// The edge from below (T-348 a): 59 days is inside the matrix's 60, so the beat leaves the class `ok` and raises no alert, open or resolved.
	// Mutation: StaleAfter of geoip lowered under 59 days (state stale and an open critical alert here).
	if err := d.Exec(ctx, `UPDATE ctrlz.update_status SET last_ok_at = now() - interval '59 days' WHERE class = 'geoip'`); err != nil {
		t.Fatal(err)
	}
	beat("59 days")
	if row := classRow(t, ctx, st, "geoip"); row.State != "ok" {
		t.Fatalf("59 days after the last success the class state is %q, want ok (the matrix says stale after 60 days): %+v", row.State, row)
	}
	if open, resolved, _, _ := alertRows(t, ctx, d, "update_stale", "geoip"); open != 0 || resolved != 0 {
		t.Fatalf("59 days after the last success: %d open, %d resolved update_stale alerts, want none", open, resolved)
	}
	// Mutation: StaleAfter of geoip raised over 61 days (the step below finds the state still ok).
	if err := d.Exec(ctx, `UPDATE ctrlz.update_status SET last_ok_at = now() - interval '61 days' WHERE class = 'geoip'`); err != nil {
		t.Fatal(err)
	}
	beat("stale")
	if row := classRow(t, ctx, st, "geoip"); row.State != "stale" {
		t.Fatalf("after the age passed the class state is %q, want stale: %+v", row.State, row)
	}
	wantAlert := func(step string) {
		t.Helper()
		open, resolved, severity, version := alertRows(t, ctx, d, "update_stale", "geoip")
		if open != 1 || resolved != 0 || severity != "critical" || version != strconv.FormatInt(*active, 10) {
			t.Fatalf("%s: %d open, %d resolved, severity %q, version %q, want one open critical alert for geoip at version %d", step, open, resolved, severity, version, *active)
		}
	}
	wantAlert("stale")

	// A failure on the row too: stale is the word, and the one alert stays one.
	if err := d.Exec(ctx, `UPDATE ctrlz.update_status SET failures = 1, last_error = 'bad_file', state = 'failing' WHERE class = 'geoip'`); err != nil {
		t.Fatal(err)
	}
	beat("stale and failing")
	if row := classRow(t, ctx, st, "geoip"); row.State != "stale" || row.Failures != 1 {
		t.Fatalf("a stale class with a failure is %+v, want state stale (not failing) with its failure kept", row)
	}
	wantAlert("stale and failing")
	if open, _, _, _ := alertRows(t, ctx, d, "update_failed", "geoip"); open != 0 {
		t.Fatalf("one failure raised %d update_failed alerts", open)
	}

	// A fresh good month.
	a.g.serve(geoSet(t, appclock.Now().Add(-12*time.Hour), false))
	for _, q := range []string{
		`UPDATE ctrlz.catalog_sources SET last_success_at = now() - interval '40 days' WHERE id = 'dbip'`,
		`UPDATE ctrlz.update_status SET next_try_at = now() - interval '1 minute' WHERE class = 'geoip'`,
	} {
		if err := d.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	asked := a.g.requests()
	beat("a good month")
	if a.g.requests() == asked {
		t.Fatal("the beat fetched nothing: the good month was not tried")
	}
	if row := classRow(t, ctx, st, "geoip"); row.State != "ok" || row.Failures != 0 || row.LastError != "" {
		t.Fatalf("after a good month the class row is %+v, want ok with no failure", row)
	}
	if open, resolved, _, _ := alertRows(t, ctx, d, "update_stale", "geoip"); open != 0 || resolved != 1 {
		t.Fatalf("after a good month: %d open, %d resolved update_stale alerts, want none open and the one resolved", open, resolved)
	}
}

// T-348 (C3), p6-ops 6.6 over the real SQL: the backoff after each failed scheduled try of a class. The filters class fails as unreachable on every try. After
// the n-th failure the gap between last_try_at and next_try_at is 15 minutes, 1 hour, 6 hours and then the class's own interval (a day); both times are
// written from the engine's clock in one statement, so the gap is exact to the database's precision. Two beats in a row without forcing the class due count
// the failure once, and leave next_try_at where it was.
//
// Mutations that fail it: a backoff table that is changed or ignored (the gap differs; with no backoff a second beat counts a second failure); a failure
// that does not move next_try_at; a gap taken from the wrong failure count.
func TestTheBackoffAfterEachFailedTryIsTheOneOfThePlan(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	h := newGeoHost(t)
	script := &fetchScript{mode: "unreachable"}
	e := updateWorker(t, h, st, map[updates.Class]updates.FetchFunc{updates.ClassFilters: script.Fetch},
		&stubImporter{kind: signv1.Kind_KIND_FILTERS, res: updates.Unchanged()})

	want := []time.Duration{15 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour}
	for i, gap := range want {
		dueNow(t, ctx, d, "filters") // the backoff itself is what is read below, not waited for
		if err := e.Tick(ctx); err != nil {
			t.Fatalf("tick of failure %d: %v", i+1, err)
		}
		row := classRow(t, ctx, st, "filters")
		if row.Failures != i+1 || row.LastTryAt == nil || row.NextTryAt == nil {
			t.Fatalf("failure %d: class row %+v", i+1, row)
		}
		got := row.NextTryAt.Sub(*row.LastTryAt)
		if got < gap-time.Second || got > gap+time.Second {
			t.Fatalf("after failure %d the next try is %v after the last, want %v", i+1, got, gap)
		}
		if i == 0 {
			// A second beat at once: the class is not due, so it is not tried and not counted.
			if err := e.Tick(ctx); err != nil {
				t.Fatalf("second tick: %v", err)
			}
			again := classRow(t, ctx, st, "filters")
			if again.Failures != 1 || again.NextTryAt == nil || !again.NextTryAt.Equal(*row.NextTryAt) {
				t.Fatalf("a second beat in a row: class row %+v, want one failure and the same next try as %+v", again, row)
			}
		}
	}
}

// T-348 (C4), p6-ops 6.6: the second arm of update_failed over the real SQL. Two failures, a day and an hour apart on the engine's clock, raise the alert
// although there are fewer than three; one failure does not. The engine's clock is moved 25 hours between the two tries.
//
// Mutations that fail it: the 24-hour arm removed (no alert after the second failure); the arm taken from the last try and not from the start of the streak
// (the same: the streak's start would be reset by the second failure); an arm that fires at the first failure.
func TestTwoFailuresADayApartRaiseUpdateFailedOverRealSQL(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	h := newGeoHost(t)
	clk := &movableClock{}
	script := &fetchScript{mode: "unreachable"}
	e := updateWorkerAt(t, h, st, clk.Now, map[updates.Class]updates.FetchFunc{updates.ClassFilters: script.Fetch},
		&stubImporter{kind: signv1.Kind_KIND_FILTERS, res: updates.Unchanged()})

	dueNow(t, ctx, d, "filters")
	if err := e.Tick(ctx); err != nil {
		t.Fatalf("first tick: %v", err)
	}
	if row := classRow(t, ctx, st, "filters"); row.Failures != 1 {
		t.Fatalf("first failure: class row %+v", row)
	}
	if open, resolved, _ := updateFailedAlerts(t, ctx, d, "filters"); open != 0 || resolved != 0 {
		t.Fatalf("one failure raised %d open and %d resolved alerts", open, resolved)
	}
	clk.advance(25 * time.Hour)
	dueNow(t, ctx, d, "filters")
	if err := e.Tick(ctx); err != nil {
		t.Fatalf("second tick: %v", err)
	}
	row := classRow(t, ctx, st, "filters")
	if row.Failures != 2 || row.LastError != "unreachable" {
		t.Fatalf("second failure: class row %+v, want 2 failures with unreachable", row)
	}
	if open, resolved, code := updateFailedAlerts(t, ctx, d, "filters"); open != 1 || resolved != 0 || code != "unreachable" {
		t.Fatalf("two failures 25 hours apart: %d open, %d resolved, code %q, want exactly one open alert naming unreachable", open, resolved, code)
	}
}
