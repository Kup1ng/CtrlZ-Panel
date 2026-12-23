package app_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/importer"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// The catalogue release over the real store (T-157, T-348): the importer of the worker, a seeded Postgres and a release made from a base directory.
// Nothing here is a fake of the database, so what the release writes to catalog_protected_domains and catalog_versions is what a node and the admin
// page would read.
//
// The release needs a base that the registry and the seeded history accept: the services below reuse the slugs and wire ids of the seed where the
// seed has them (google, youtube, digikala), because the gate S1 refuses a base that gives a seeded slug another id, and the one new slug takes an id
// no seed uses. The floors of the build (S11) are off because the importer is made with Lab, as in the importer's own tests; the importer of the
// worker wiring has no Lab and is the one that must not build anything in the failure test.

// catalogTestLicence is the licence text whose digest the test registry announces; no source is ever fetched with it here.
const catalogTestLicence = "MIT licence"

// onlineCatalogRegistry is the shipped registry with one source of each fetched catalogue class announced, so that the fetch function of the class
// asks for it (the shipped file announces none; Fetchable). It is not marked offline, so the worker wiring registers the fetch functions.
func onlineCatalogRegistry(t *testing.T) *source.Registry {
	t.Helper()
	b, err := os.ReadFile("../catalog/source/sources.yaml")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(catalogTestLicence))
	patched := b
	for _, s := range []struct{ id, class string }{{"nocoin", "filters"}, {"bootmortis", "services"}} {
		old := "  - id: " + s.id + "\n    class: " + s.class + "\n"
		if !bytes.Contains(patched, []byte(old)) {
			t.Fatalf("the registry has no %s entry in the expected shape", s.id)
		}
		patched = bytes.Replace(patched, []byte(old), []byte(old+"    announced: \"2026-11-01\"\n    licence_sha256: "+hex.EncodeToString(sum[:])+"\n"), 1)
	}
	reg, err := source.Parse(patched)
	if err != nil {
		t.Fatal(err)
	}
	if reg.Offline() {
		t.Fatal("the registry of the test is offline")
	}
	return reg
}

// catalogTestService is one service of services.json. The checked date is a few days before the database's own clock, because the base's gate
// reads a liveness answer older than 90 days as no answer, and the release reads the database clock (a fixed date here would go stale).
func catalogTestService(slug string, wire int, category string, iranian bool, domains ...string) string {
	date := appclock.Now().UTC().AddDate(0, 0, -5).Format("2006-01-02")
	var ds []string
	for _, d := range domains {
		ds = append(ds, fmt.Sprintf(`{"pattern":%q,"kind":"domain","source":"own","license":"MIT","checked":{"state":"alive","date":%q}}`, d, date))
	}
	return fmt.Sprintf(`{"slug":%q,"wire_id":%d,"category":%q,"name_en":%q,"name_fa":"x","source":"own","license":"MIT","iranian":%v,"geosite":[],"single_reviewed":true,"domains":[%s]}`,
		slug, wire, category, slug, iranian, strings.Join(ds, ","))
}

// catalogTestBase is the smallest base the gate accepts (the importer's own baseMap), with the protected list the test chooses and any further
// services it needs.
func catalogTestBase(protected string, extra ...string) fstest.MapFS {
	svcs := append([]string{
		catalogTestService("google", 122, "tools", false, "google.com"),
		catalogTestService("gmail", 60002, "tools", false, "gmail.com"),
		catalogTestService("youtube", 158, "video", false, "youtube.com"),
		catalogTestService("digikala", 84, "shop", true, "digikala.com", "digikala.ir"),
	}, extra...)
	f := fstest.MapFS{}
	put := func(n, s string) { f[n] = &fstest.MapFile{Data: []byte(s)} }
	put(base.FileServices, "["+strings.Join(svcs, ",")+"]")
	put(base.FileNoRedirect, "domain example-bank.com filtered-in-iran\nhost api.example-pay.com\n")
	put(base.FileNoRedirectDeny, "sanctions.example\n")
	put(base.FileProtected, protected)
	put(base.FileSentinels, "sentinels:\n  - host: google.com\n    services: [google]\n  - host: whatsapp.net\n    services: []\n")
	put(base.FileDenylist, "cdn.example\n")
	put(base.FileParents, "google.com\n")
	put(base.FileRewrites, `[{"kind":"safe_search","name":"www.google.com","target":"forcesafesearch.google.com"},{"kind":"youtube","name":"www.youtube.com","target":"restrict.youtube.com"}]`)
	put(base.FileCommon, "apple.com\n")
	put(base.FileGovernment, "gov.example\n")
	put(base.FileClickbait, "clickbait.example\n")
	put(base.FileDrugs, "drugs.example\n")
	return f
}

// catalogRig is the importer of a worker over the real store, with the floors off and a panel clock that the test moves: the hourly step runs
// at most once an hour of that clock, and the release of a changed input is made by it.
type catalogRig struct {
	t     *testing.T
	ctx   context.Context
	d     *testpg.DB
	cat   *importer.Catalog
	start time.Time
	off   time.Duration
}

func newCatalogRig(t *testing.T, ctx context.Context, d *testpg.DB, st *store.Store, reg *source.Registry, catDir string, baseFS fstest.MapFS) *catalogRig {
	t.Helper()
	disk, err := importer.OpenDisk(catDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = disk.Close() })
	r := &catalogRig{t: t, ctx: ctx, d: d, start: appclock.Now()}
	r.cat, err = importer.New(importer.Config{DB: importer.PG{S: st}, Reg: reg, Disk: disk, BaseDir: baseFS, Lab: true, Holder: uuid.NewString(),
		Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return r.start.Add(r.off) }})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// step is one beat of the importer's stepper, two hours of panel clock after the last: the requests of the admin are answered, and the hourly step
// builds when the inputs differ from the current version's.
func (r *catalogRig) step() {
	r.t.Helper()
	r.off += 2 * time.Hour
	if err := r.cat.Stepper().Step(r.ctx); err != nil {
		r.t.Fatalf("catalogue step: %v", err)
	}
}

// offerBase gives the importer a base the way a services bundle does (its base/ directory beside an empty manifest). A base other than the accepted
// one is held for a person (8.1).
func (r *catalogRig) offerBase(baseFS fstest.MapFS) {
	r.t.Helper()
	dir := fstest.MapFS{"sources.json": &fstest.MapFile{Data: []byte(`{"version":1,"class":"services","sources":[]}`)}}
	for n, f := range baseFS {
		dir["base/"+n] = f
	}
	if _, err := r.cat.Importer(source.ClassServices).Import(r.ctx, dir, nil, updates.OriginUpload); err != nil {
		r.t.Fatalf("offer a base: %v", err)
	}
}

// versions lists the catalogue versions as number:state, oldest first.
func (r *catalogRig) versions() string {
	r.t.Helper()
	return catalogVersions(r.t, r.ctx, r.d)
}

func catalogVersions(t *testing.T, ctx context.Context, d *testpg.DB) string {
	t.Helper()
	var s string
	if err := d.Scan(ctx, `SELECT coalesce(string_agg(version::text || ':' || state, ',' ORDER BY version), '') FROM ctrlz.catalog_versions`, nil, &s); err != nil {
		t.Fatalf("read catalog_versions: %v", err)
	}
	return s
}

// newestVersion is the highest version number, 0 when there is none.
func newestVersion(t *testing.T, ctx context.Context, d *testpg.DB) int64 {
	t.Helper()
	var v int64
	if err := d.Scan(ctx, `SELECT coalesce(max(version), 0) FROM ctrlz.catalog_versions`, nil, &v); err != nil {
		t.Fatalf("read the newest catalog version: %v", err)
	}
	return v
}

// explain says where a release stands, for the message of a test that expected one and did not get it: the states of the base's revisions and the
// reports of the versions that failed.
func (r *catalogRig) explain() string {
	var revs, vers string
	if err := r.d.Scan(r.ctx, `SELECT coalesce(string_agg(state || ' ' || coalesce(reasons::text, ''), '; '), '') FROM ctrlz.catalog_revisions WHERE source_id = 'base'`, nil, &revs); err != nil {
		revs = "unreadable: " + err.Error()
	}
	if err := r.d.Scan(r.ctx, `SELECT coalesce(string_agg(version::text || ' ' || state || ' ' || coalesce((SELECT string_agg(l->>'ID' || ' total ' || (l->>'Total') || ' ' || coalesce(l->>'Samples', ''), '; ') FROM jsonb_array_elements(report->'lines') l WHERE l->>'Required' = 'true' AND (l->>'Total')::int > 0), 'no required line failed'), E'\n'), '') FROM ctrlz.catalog_versions`, nil, &vers); err != nil {
		vers = "unreadable: " + err.Error()
	}
	return fmt.Sprintf("base revisions: [%s]; versions: [%s]", revs, vers)
}

// protectedRows reads the test's own rows of catalog_protected_domains as pattern=origin, in pattern order. The seeded database holds other rows
// of the table that the release owns too, and they are not what these tests are about.
func protectedRows(t *testing.T, ctx context.Context, d *testpg.DB) string {
	t.Helper()
	var s string
	if err := d.Scan(ctx, `SELECT coalesce(string_agg(pattern || '=' || origin, ',' ORDER BY pattern), '') FROM ctrlz.catalog_protected_domains WHERE pattern ~ '^p[0-9][.]example$'`, nil, &s); err != nil {
		t.Fatalf("read catalog_protected_domains: %v", err)
	}
	return s
}

// dropSeedPatternConflicts makes the seeded catalogue acceptable to the build of a small test base. Two things in the seed stand in the way, and
// the shipped base decides both in a real run; the test only needs a seed that the build accepts, so that it reaches the part under test.
//   - The seed gives bbc.co.uk and bbc.com to both bbc-news and bbc-iplayer. A release keeps every base service that the test's base does not list
//     (keptServices), so the gate S3 (no pattern has two owners, required) refused the build. Each pattern keeps its first slug.
//   - The seed holds about fifty never-proxied rows, and the build reads the stored rows as the current version's (PreviousRows). S11 (required) then
//     asks the new list to keep 95% of them, and the test base lists three. The first build of a real database meets this as a person's decision
//     (Waived); a test that releases without a person's accept starts from an empty stored list instead.
func dropSeedPatternConflicts(t *testing.T, ctx context.Context, d *testpg.DB) {
	t.Helper()
	if err := d.Exec(ctx, `DELETE FROM ctrlz.catalog_service_domain x USING (
		SELECT pattern, min(slug) AS keep FROM ctrlz.catalog_service_domain GROUP BY pattern HAVING count(*) > 1) k
		WHERE x.pattern = k.pattern AND x.slug <> k.keep`); err != nil {
		t.Fatalf("make the seeded patterns single-owner: %v", err)
	}
	if err := d.Exec(ctx, `DELETE FROM ctrlz.catalog_no_redirect_domain`); err != nil {
		t.Fatalf("empty the seeded never-proxied list: %v", err)
	}
}

// requireCurrent fails with the report unless a version newer than previous was released and is the current one. A release that the build refused
// leaves a failed version with a higher number, so the number alone would read as a release.
func (r *catalogRig) requireCurrent(step string, previous int64) int64 {
	r.t.Helper()
	v := newestVersion(r.t, r.ctx, r.d)
	if v <= previous {
		r.t.Fatalf("%s: no catalogue version was released (newest %d, was %d): %s", step, v, previous, r.explain())
	}
	var state string
	if err := r.d.Scan(r.ctx, `SELECT state FROM ctrlz.catalog_versions WHERE version = $1`, []any{v}, &state); err != nil {
		r.t.Fatalf("%s: read the state of version %d: %v", step, v, err)
	}
	if state != "current" {
		r.t.Fatalf("%s: version %d is %q, want current: %s", step, v, state, r.explain())
	}
	return v
}

// T-157 (a), p6-catalog 6.3: the release of the importer over the real store fills catalog_protected_domains from the base's protected.txt (origin
// base) and the admin's protected adds (origin admin), read back with the store's own CatalogProtectedAll for the diff, and trims it by difference.
//   - First release: base p1 and p2, admin adds p3 and p1; the rows are p1 admin (a name both hold takes the admin's origin), p2 base, p3 admin.
//   - A base without p2 (offered as a bundle does, held, accepted by a person's request): p2's row is gone, the admin's two stay.
//   - The admin's add of p1 removed: p1 is the base's again, and p3 stays.
//
// Each step must have made a new catalogue version, or the rows read back would be those of the step before.
//
// Mutations that fail it: desiredList that ignores the admin's adds or marks every row base; diffList that does not return the removals (p2 stays);
// the release that drops the CatalogProtectedRemove call; CatalogProtectedAll that does not return the origin (p1 would be rewritten as base on the
// first release, and the admin's rows would be taken for base rows and removed with the base's); a release that keeps the admin's origin on a name the
// admin no longer holds (p1 stays admin in the third step).
func TestCatalogReleaseKeepsTheProtectedRowsOverRealSQL(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	reg := onlineCatalogRegistry(t)
	dropSeedPatternConflicts(t, ctx, d)

	admin := uuid.New()
	if err := d.Exec(ctx, `INSERT INTO ctrlz.admin_users (id, username, password_hash) VALUES ($1, 'protected-admin', 'x')`, admin.String()); err != nil {
		t.Fatalf("the admin: %v", err)
	}
	if err := d.Exec(ctx, `INSERT INTO ctrlz.catalog_overrides (target, key, op, value, created_by) VALUES
		('protected', 'p3.example', 'add', 'null'::jsonb, $1), ('protected', 'p1.example', 'add', 'null'::jsonb, $1)`, admin.String()); err != nil {
		t.Fatalf("the admin's protected adds: %v", err)
	}
	rig := newCatalogRig(t, ctx, d, st, reg, filepath.Join(t.TempDir(), "catalog"), catalogTestBase("p1.example\np2.example\n"))

	release := func(step, want string, previous int64) int64 {
		t.Helper()
		v := rig.requireCurrent(step, previous)
		if got := protectedRows(t, ctx, d); got != want {
			t.Fatalf("%s: catalog_protected_domains has %q, want %q", step, got, want)
		}
		return v
	}

	rig.step()
	v := release("first release", "p1.example=admin,p2.example=base,p3.example=admin", 0)

	// The base without p2. It differs from the accepted one, so it is held, and a person's accept is a request that the stepper answers.
	rig.offerBase(catalogTestBase("p1.example\n"))
	var held uuid.UUID
	if err := d.Scan(ctx, `SELECT id FROM ctrlz.catalog_revisions WHERE source_id = 'base' AND state = 'held'`, nil, &held); err != nil {
		t.Fatalf("the second base is not held for a person: %v: %s", err, rig.explain())
	}
	params := fmt.Sprintf(`{"revision":%q}`, held.String())
	sum := sha256.Sum256([]byte(params))
	if err := d.Exec(ctx, `INSERT INTO ctrlz.catalog_requests (kind, params, params_sha256, requested_by) VALUES ('accept', $1::jsonb, $2, $3)`, params, sum[:], admin.String()); err != nil {
		t.Fatalf("the accept request: %v", err)
	}
	rig.step()
	var state, code string
	if err := d.Scan(ctx, `SELECT state, coalesce(error, '') FROM ctrlz.catalog_requests WHERE kind = 'accept'`, nil, &state, &code); err != nil || state != "done" {
		t.Fatalf("the accept request is %q with %q (%v): %s", state, code, err, rig.explain())
	}
	v = release("a base without p2", "p1.example=admin,p3.example=admin", v)

	// The admin takes the add of p1 back: the name is the base's again, and the other add stays.
	if err := d.Exec(ctx, `DELETE FROM ctrlz.catalog_overrides WHERE target = 'protected' AND key = 'p1.example'`); err != nil {
		t.Fatalf("remove the add of p1: %v", err)
	}
	rig.step()
	release("the add of p1 removed", "p1.example=base,p3.example=admin", v)
}

// unreachableGetter answers every request of the catalogue fetch client as an unreachable host and counts the requests, until goodNow is called:
// from then on it is a host that serves the licence text and answers 304 to a request that carries a validator (and is unreachable to one that does
// not, so a source whose validator the fetcher did not send fails loudly instead of passing).
type unreachableGetter struct {
	mu    sync.Mutex
	asked int
	good  bool
}

// goodNow turns the host into the one that answers 304 to a validator.
func (g *unreachableGetter) goodNow() { g.mu.Lock(); g.good = true; g.mu.Unlock() }

func (g *unreachableGetter) Get(_ context.Context, req fetch.Request, dst io.Writer) (fetch.Response, error) {
	g.mu.Lock()
	g.asked++
	good := g.good
	g.mu.Unlock()
	switch {
	case !good:
	case strings.HasSuffix(req.URL, "/LICENSE"):
		if _, err := io.WriteString(dst, catalogTestLicence); err != nil {
			return fetch.Response{}, err
		}
		return fetch.Response{Status: 200}, nil
	case req.ETag != "":
		return fetch.Response{Status: 304, NotModified: true, ETag: req.ETag}, nil
	}
	return fetch.Response{}, &fetch.Error{Code: fetch.CodeUnreachable}
}

func (g *unreachableGetter) requests() int { g.mu.Lock(); defer g.mu.Unlock(); return g.asked }

// T-348 (c), p6-catalog 6.1 and p6-ops 6.6, over the worker's own wiring: the engine is made from what wireCatalogOn puts on the configuration
// (its importers and its fetch functions, the fetch client replaced by one that cannot reach any host). A release of the importer is current
// first, so that a refused fetch meets inputs that equal the current version's: the only thing then left to move is the class row. The catalogue
// fetch then fails as unreachable for both classes, twice, and each time the class rows say failing with the code and the failure count, and
// catalog_versions is the same rows in the same states.
//
// The wiring is held statically too: the importers of the configuration are one filters and one services importer and no other, and the fetch
// functions are those two classes' and the client. The test of the same name in updatefail_e2e_test.go builds the engine by hand and cannot say
// whether the worker hands the engine these.
//
// Mutations that fail it: wireCatalogOn that registers no importer or no fetch function for a class (the class row would not exist, or the engine
// would refuse the configuration); a fetch error recorded as a success; a failed try that does not write the class row or counts it twice; a failed
// fetch that stages, builds or releases a catalogue version; a filters importer registered twice.
func TestFailedCatalogFetchOverTheWorkerWiringKeepsTheCurrentVersion(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	h := newGeoHost(t)
	reg := onlineCatalogRegistry(t)
	dropSeedPatternConflicts(t, ctx, d)
	catDir := filepath.Join(t.TempDir(), "catalog")

	// A current version of the importer's own release.
	rig := newCatalogRig(t, ctx, d, st, reg, catDir, catalogTestBase("p1.example\np2.example\n"))
	rig.step()
	before := rig.versions()
	if parts := strings.Split(before, ","); len(parts) != 1 || !strings.HasSuffix(parts[0], ":current") {
		t.Fatalf("catalog_versions = %q, want one current version: %s", before, rig.explain())
	}

	// What the worker puts on the engine's configuration.
	ucfg, err := app.WireCatalogOnForTest(reg, catDir, st)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[signv1.Kind]int{}
	for _, imp := range ucfg.Importers {
		kinds[imp.Kind()]++
	}
	if len(ucfg.Importers) != 2 || kinds[signv1.Kind_KIND_FILTERS] != 1 || kinds[signv1.Kind_KIND_SERVICES] != 1 {
		t.Fatalf("the wiring registered importers %v, want exactly one filters and one services importer", kinds)
	}
	if _, ok := ucfg.Fetchers[updates.ClassFilters]; !ok || len(ucfg.Fetchers) != 2 {
		t.Fatalf("the wiring registered fetch functions %v, want those of filters and services", ucfg.Fetchers)
	}
	if _, ok := ucfg.Fetchers[updates.ClassServices]; !ok || ucfg.Catalog == nil {
		t.Fatalf("the wiring registered fetch functions %v and client %v, want services too and the client", ucfg.Fetchers, ucfg.Catalog)
	}
	if len(ucfg.Steppers) != 1 {
		t.Fatalf("the wiring registered %d steppers, want the catalogue's one", len(ucfg.Steppers))
	}

	get := &unreachableGetter{}
	ucfg.DB, ucfg.Log, ucfg.Holder = updates.PG{S: st}, slog.New(slog.DiscardHandler), "w1"
	ucfg.BundlesDir, ucfg.InboxDir, ucfg.TrustDir, ucfg.CatalogKeyFile = h.bundles, h.inbox, h.trust, h.key
	ucfg.Catalog = get
	e, err := updates.New(ucfg)
	if err != nil {
		t.Fatal(err)
	}

	check := func(step string, failures int) {
		t.Helper()
		for _, class := range []string{"filters", "services"} {
			row := classRow(t, ctx, st, class)
			if row.Failures != failures || row.LastError != "unreachable" || row.State != "failing" || row.LastTryAt == nil {
				t.Fatalf("%s: class %s row %+v, want %d failures with unreachable", step, class, row, failures)
			}
		}
		if got := catalogVersions(t, ctx, d); got != before {
			t.Fatalf("%s: catalog_versions = %q, was %q", step, got, before)
		}
	}
	if err := e.Tick(ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}
	if get.requests() == 0 {
		t.Fatal("the fetch functions never asked the client: no source was selected, so the class rows below would say nothing")
	}
	check("the first failed fetch", 1)

	dueNow(t, ctx, d, "filters", "services")
	if err := e.Tick(ctx); err != nil {
		t.Fatalf("second tick: %v", err)
	}
	check("the second failed fetch", 2)

	// T-348 (c), p6-ops 6.6: two failures raise nothing, the third raises one update_failed alert per class that names the code, a fourth adds none,
	// and a good fetch ends the streak and resolves the alerts (they stay as resolved rows).
	classes := []string{"filters", "services"}
	alerts := func(step string, open, resolved int64, code string) {
		t.Helper()
		for _, class := range classes {
			if o, r, c := updateFailedAlerts(t, ctx, d, class); o != open || r != resolved || c != code {
				t.Fatalf("%s: class %s has %d open and %d resolved update_failed alerts with code %q, want %d, %d and %q", step, class, o, r, c, open, resolved, code)
			}
		}
	}
	alerts("after two failures", 0, 0, "")
	dueNow(t, ctx, d, classes...)
	if err := e.Tick(ctx); err != nil {
		t.Fatalf("third tick: %v", err)
	}
	check("the third failed fetch", 3)
	alerts("after three failures", 1, 0, "unreachable")
	dueNow(t, ctx, d, classes...)
	if err := e.Tick(ctx); err != nil {
		t.Fatalf("fourth tick: %v", err)
	}
	check("the fourth failed fetch", 4)
	alerts("after four failures", 1, 0, "unreachable")

	// A good fetch over the same wiring. Each source answers 304 to the validator of its last body, which is the one fetch that ends well and builds
	// nothing: a body that the importer accepted would also make a build, and that build is the release test's business, not the alert's. The validator
	// and a revision that carries the licence text are put where the importer's own acceptance would have left them (a rejected revision, so the inputs
	// of the version in force are not touched), because the fetcher sends the validator only for a source whose newest revision has the licence text
	// it just fetched.
	for _, id := range []string{"nocoin", "bootmortis"} {
		if err := d.Exec(ctx, `UPDATE ctrlz.catalog_sources SET etag = '"ctrlz-test"' WHERE id = $1`, id); err != nil {
			t.Fatalf("the validator of %s: %v", id, err)
		}
		if err := d.Exec(ctx, `INSERT INTO ctrlz.catalog_revisions (source_id, sha256, origin, state, licence_text)
			VALUES ($1, sha256(convert_to($1, 'UTF8')), 'online', 'rejected', $2)`, id, catalogTestLicence); err != nil {
			t.Fatalf("a revision of %s: %v", id, err)
		}
	}
	get.goodNow()
	for i := 0; i < 3; i++ {
		dueNow(t, ctx, d, classes...)
		if err := e.Tick(ctx); err != nil {
			t.Fatalf("tick of the good fetch: %v", err)
		}
		if classRow(t, ctx, st, "filters").Failures == 0 && classRow(t, ctx, st, "services").Failures == 0 {
			break
		}
	}
	for _, class := range classes {
		if row := classRow(t, ctx, st, class); row.Failures != 0 || row.LastError != "" || row.State != "ok" {
			t.Fatalf("after a good fetch class %s row %+v, want ok with no failure", class, row)
		}
	}
	alerts("after a good fetch", 0, 1, "")
	if got := catalogVersions(t, ctx, d); got != before {
		t.Fatalf("after a good fetch catalog_versions = %q, was %q", got, before)
	}
}
