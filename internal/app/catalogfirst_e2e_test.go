package app_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/encoding/protojson"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/importer"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/offline"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// firstCatalogueBase is catalogTestBase brought up to the floors of S11, which the worker's wiring applies, with the seeded never-proxied
// rows in it, of which a release must keep 95 percent. `without` names seeded rows that stay out of its no-redirect.txt.
func firstCatalogueBase(t *testing.T, without ...string) fstest.MapFS {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "migrations", "seed", "catalog_no_redirect_domain.json"))
	if err != nil {
		t.Fatal(err)
	}
	var seed struct {
		Rows [][]string `json:"rows"` // pattern, scope
	}
	if err := json.Unmarshal(raw, &seed); err != nil || len(seed.Rows) == 0 {
		t.Fatalf("the seeded never-proxied rows: %d, %v", len(seed.Rows), err)
	}
	var nr, prot, deny strings.Builder
	for i := range check.FloorNoRedirect + 50 {
		fmt.Fprintf(&nr, "domain nr%06d.example.org\n", i)
	}
	left := 0
	for _, r := range seed.Rows {
		if slices.Contains(without, r[0]) {
			left++
			continue
		}
		fmt.Fprintf(&nr, "%s %s\n", r[1], r[0])
	}
	if left != len(without) {
		t.Fatalf("%d of the rows to leave out are seeded rows: %v", left, without)
	}
	for i := range check.FloorProtected + 20 {
		fmt.Fprintf(&prot, "pr%03d.example.net\n", i)
	}
	for i := range check.FloorDenylist + 10 {
		fmt.Fprintf(&deny, "cdn%02d.example.net\n", i)
	}
	f := catalogTestBase(prot.String())
	f[base.FileNoRedirect] = &fstest.MapFile{Data: []byte(nr.String())}
	f[base.FileDenylist] = &fstest.MapFile{Data: []byte(deny.String())}
	return f
}

// packedBaseAlone is the build machine's work on a base: the directory of `catalog fetch --base-only`, the bundle of `build dir`, the
// signature of catalog_offline and the file of `pack`. The bundle's version is above `highest`, the last one the panel was offered.
func packedBaseAlone(t *testing.T, ctx context.Context, h geoHost, reg *source.Registry, baseFS fstest.MapFS, highest uint64) (file []byte, version uint64) {
	t.Helper()
	in := filepath.Join(t.TempDir(), "in")
	if _, err := (offline.Fetch{
		Check: offline.Check{Class: source.ClassServices, Registry: reg, Now: appclock.Now, BaseOnly: true}, Out: in, Base: baseFS,
	}).Run(ctx); err != nil {
		t.Fatalf("the directory of the base alone: %v", err)
	}
	inputs, err := release.CollectDir(in)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "services")
	now := appclock.Now().Unix()
	version = release.NextVersion(now, highest)
	if _, err := release.BuildDir(dir, release.Params{
		Kind: signv1.Kind_KIND_SERVICES, Version: version, MinVersion: version, CreatedAt: now,
		ExpiresAt: release.ExpiryFor(signv1.Kind_KIND_SERVICES, now),
	}, inputs); err != nil {
		t.Fatalf("build dir: %v", err)
	}
	raw, err := os.ReadFile(release.UnsignedPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	envelope := &signv1.Envelope{}
	if err := protojson.Unmarshal(raw, envelope); err != nil {
		t.Fatal(err)
	}
	offlineSigner(h)(envelope)
	signed, err := protojson.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, release.ManifestFile), signed, 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "services.ctrlz")
	if _, err := release.Pack(release.PackOptions{Dir: dir, RootPath: filepath.Join(h.trust, "root.json"), Out: out, Now: now, Highest: highest}); err != nil {
		t.Fatalf("pack: %v", err)
	}
	file, err = os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return file, version
}

// firstCatalogueEngine is the update engine of the worker's own wiring over st (the shipped registry, the floors on) with nothing but the
// inbox to move a class, as on a panel whose registry announces no source.
func firstCatalogueEngine(t *testing.T, h geoHost, reg *source.Registry, st *store.Store) *updates.Engine {
	t.Helper()
	ucfg, err := app.WireCatalogOnForTest(reg, filepath.Join(t.TempDir(), "catalog"), st)
	if err != nil {
		t.Fatal(err)
	}
	ucfg.Fetchers = nil
	ucfg.Catalog = &geoGetter{bodies: map[string][]byte{}}
	ucfg.DB, ucfg.Log, ucfg.Holder = updates.PG{S: st}, slog.New(slog.DiscardHandler), "w1"
	ucfg.BundlesDir, ucfg.InboxDir, ucfg.TrustDir, ucfg.CatalogKeyFile = h.bundles, h.inbox, h.trust, h.key
	e, err := updates.New(ucfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// inboxAndBeat leaves file in the inbox as `ctrlz bundle import` does, a file named by its hash with no upload row, and runs one beat of e.
func inboxAndBeat(t *testing.T, ctx context.Context, h geoHost, e *updates.Engine, file []byte) {
	t.Helper()
	sum := sha256.Sum256(file)
	if err := os.WriteFile(filepath.Join(h.inbox, hex.EncodeToString(sum[:])+".ctrlz"), file, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := e.Tick(ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}
}

// servicesBundles reads the rows of the class services by version, one for each file the panel was given.
func servicesBundles(t *testing.T, ctx context.Context, st *store.Store) map[uint64]store.Bundle {
	t.Helper()
	var rows []store.Bundle
	if err := st.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) { rows, err = g.BundlesOfKind("services", 10); return }); err != nil {
		t.Fatal(err)
	}
	out := map[uint64]store.Bundle{}
	for _, b := range rows {
		out[uint64(b.Version)] = b
	}
	return out
}

// The first catalogue of a live panel (D100, docs/runbooks/first-catalogue.md): a seeded database with no catalogue version, the worker's
// own wiring (the shipped registry, the floors on) and a bundle of the base alone, put in the inbox as `ctrlz bundle import` leaves it, a
// file with no upload row. After one beat the file's row is active with origin cli and signer offline, one version is current and the class
// names it, and no source but the base and its own cuts has a revision.
//
// Mutations that fail it: a services bundle with no source refused or not released; a first base held for a person; a build that the floors
// or the seeded rows refuse; a release the real schema or its grants refuse.
func TestABaseAloneBundleMakesTheFirstCatalogueThroughTheWorker(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	h := newGeoHost(t)
	reg, err := source.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	if got := catalogVersions(t, ctx, d); got != "" {
		t.Fatalf("the seeded database has catalogue versions already: %q", got)
	}

	e := firstCatalogueEngine(t, h, reg, st)
	file, version := packedBaseAlone(t, ctx, h, reg, firstCatalogueBase(t), 0)
	inboxAndBeat(t, ctx, h, e, file)

	rows := servicesBundles(t, ctx, st)
	if own := rows[version]; len(rows) != 1 || own.State != "active" || own.Origin != "cli" || own.Signer != "offline" || own.ErrorCode != "" {
		t.Fatalf("the bundle rows are %+v, want one, active, from the cli and signed offline", rows)
	}
	released := newestVersion(t, ctx, d)
	if got, want := catalogVersions(t, ctx, d), fmt.Sprintf("%d:current", released); got != want {
		t.Fatalf("catalog_versions = %q, want one current version", got)
	}
	cls := classRow(t, ctx, st, "services")
	if cls.Failures != 0 || cls.LastError != "" || cls.State != "ok" || cls.ActiveVersion == nil || *cls.ActiveVersion != released {
		t.Fatalf("class row %+v, want ok with version %d active", cls, released)
	}
	var others, neverProxied int64
	if err := d.Scan(ctx, `SELECT count(*) FROM ctrlz.catalog_revisions WHERE source_id <> 'base' AND source_id NOT LIKE 'own/%'`, nil, &others); err != nil {
		t.Fatal(err)
	}
	if err := d.Scan(ctx, `SELECT count(*) FROM ctrlz.catalog_no_redirect_domain`, nil, &neverProxied); err != nil {
		t.Fatal(err)
	}
	if others != 0 || neverProxied < check.FloorNoRedirect {
		t.Fatalf("%d revisions of another source and %d never-proxied rows, want none and at least %d", others, neverProxied, check.FloorNoRedirect)
	}
}

// The night's other way to go wrong (docs/runbooks/first-catalogue.md, section 4, step 5): the first base passes its own check and is
// accepted, and the build then fails a required line, on a panel that has no version yet. The scenario `firstcat` cannot hold this one
// (p6-ops 11.6.1): such a base stays accepted, so the night's own would be held. base.Judge leaves out the part of S11 that compares with
// the current list and the build applies it, so a base that loses three of the seed's fifty never-proxied rows (47 kept, the floor is
// 95 percent) is such a base. The three have to be domains of a service this base lists without them: every seeded row is also a domain of
// a seeded Iranian service, and the build keeps the domains of a service that a base drops (8.6). digikala is listed, with two of its own.
//
// What the runbook promises and this holds: the file's row `failed` with import_failed, one version `failed` on S11 alone,
// catalog_build_failed open, no current version and so no catalogue for the compiler to send to a node; then a corrected base is held for
// a person, and the accept releases a version, which the compiler reads, and closes the alert.
//
// Mutations that fail it: a failed first build that releases anyway, or leaves a version staged or current; a refused build that raises no
// alert; the corrected base taken without a person, or built while it is held; an accept that finds no current version to compare with and
// answers an error or builds nothing; an alert that stays open after the release.
func TestAFirstBaseThatFailsItsBuildLeavesNoCatalogueAndACorrectedOneIsAcceptedByAPerson(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	// The compiler is what turns a version into what a node is sent, so what its read finds is all the nodes can get.
	compilerDB := compiler.NewDB(d.Store(ctx, t, store.RoleCompiler))
	h := newGeoHost(t)
	reg, err := source.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	admin := uuid.New()
	if err := d.Exec(ctx, `INSERT INTO ctrlz.admin_users (id, username, password_hash) VALUES ($1, 'first-catalogue-admin', 'x')`, admin.String()); err != nil {
		t.Fatalf("the admin who accepts: %v", err)
	}
	e := firstCatalogueEngine(t, h, reg, st)

	revisions := func(state string) int64 {
		t.Helper()
		var n int64
		if err := d.Scan(ctx, `SELECT count(*) FROM ctrlz.catalog_revisions WHERE source_id = 'base' AND state = $1`, []any{state}, &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	buildAlerts := func() (open, resolved int64) {
		t.Helper()
		if err := d.Scan(ctx, `SELECT count(*) FILTER (WHERE resolved_at IS NULL), count(*) FILTER (WHERE resolved_at IS NOT NULL)
			FROM ctrlz.alerts WHERE kind = $1`, []any{importer.AlertBuildFailed}, &open, &resolved); err != nil {
			t.Fatal(err)
		}
		return open, resolved
	}
	nothingForNodes := func(step string) {
		t.Helper()
		cur, found, err := compilerDB.Catalog(ctx)
		if err != nil {
			t.Fatalf("%s: the compiler's read: %v", step, err)
		}
		if found {
			t.Fatalf("%s: the compiler reads version %d to send to the nodes, want none", step, cur.Version)
		}
	}

	// The base that loses the rows.
	lost := []string{"digi-kala.com", "digikalabusiness.com", "digikalajet.com"}
	bad, badVersion := packedBaseAlone(t, ctx, h, reg, firstCatalogueBase(t, lost...), 0)
	inboxAndBeat(t, ctx, h, e, bad)
	if row := servicesBundles(t, ctx, st)[badVersion]; row.State != "failed" || row.ErrorCode != "import_failed" {
		t.Fatalf("the file's row is %+v, want failed with import_failed", row)
	}
	if revisions("accepted") != 1 || revisions("held") != 0 {
		t.Fatalf("base revisions: %d accepted and %d held, want the first base accepted by itself", revisions("accepted"), revisions("held"))
	}
	failed := newestVersion(t, ctx, d)
	onlyTheFailed := fmt.Sprintf("%d:failed", failed)
	if got := catalogVersions(t, ctx, d); got != onlyTheFailed {
		t.Fatalf("catalog_versions = %q, want one failed version", got)
	}
	var lines string
	if err := d.Scan(ctx, `SELECT coalesce(string_agg(l->>'ID', ',' ORDER BY l->>'ID'), '') FROM ctrlz.catalog_versions v,
		jsonb_array_elements(v.report->'lines') l WHERE l->>'Required' = 'true' AND (l->>'Total')::int > 0`, nil, &lines); err != nil {
		t.Fatal(err)
	}
	if lines != "S11" {
		t.Fatalf("the build failed the required lines %q, want S11 alone", lines)
	}
	if open, resolved := buildAlerts(); open != 1 || resolved != 0 {
		t.Fatalf("catalog_build_failed: %d open and %d resolved, want one open", open, resolved)
	}
	if cls := classRow(t, ctx, st, "services"); cls.Failures != 1 || cls.LastError != "import_failed" || cls.ActiveVersion != nil {
		t.Fatalf("class row %+v, want one failure with import_failed and no active version", cls)
	}
	nothingForNodes("after the failed build")

	// The corrected base waits for a person, because a base was accepted, although that one never made a version.
	good, goodVersion := packedBaseAlone(t, ctx, h, reg, firstCatalogueBase(t), badVersion)
	inboxAndBeat(t, ctx, h, e, good)
	if row := servicesBundles(t, ctx, st)[goodVersion]; row.State != "staged" || row.ErrorCode != "" {
		t.Fatalf("the corrected file's row is %+v, want staged", row)
	}
	if revisions("accepted") != 1 || revisions("held") != 1 {
		t.Fatalf("base revisions: %d accepted and %d held, want the corrected one held", revisions("accepted"), revisions("held"))
	}
	if got := catalogVersions(t, ctx, d); got != onlyTheFailed {
		t.Fatalf("catalog_versions = %q while the base is held, want %q", got, onlyTheFailed)
	}
	if open, _ := buildAlerts(); open != 1 {
		t.Fatalf("catalog_build_failed: %d open while the base is held, want 1", open)
	}
	nothingForNodes("while the corrected base is held")

	// The accept is a request of the admin that the next beat answers.
	var held uuid.UUID
	if err := d.Scan(ctx, `SELECT id FROM ctrlz.catalog_revisions WHERE source_id = 'base' AND state = 'held'`, nil, &held); err != nil {
		t.Fatal(err)
	}
	params := fmt.Sprintf(`{"revision":%q}`, held.String())
	paramsHash := sha256.Sum256([]byte(params))
	if err := d.Exec(ctx, `INSERT INTO ctrlz.catalog_requests (kind, params, params_sha256, requested_by) VALUES ('accept', $1::jsonb, $2, $3)`,
		params, paramsHash[:], admin.String()); err != nil {
		t.Fatalf("the accept request: %v", err)
	}
	if err := e.Tick(ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}
	var state, code string
	if err := d.Scan(ctx, `SELECT state, coalesce(error, '') FROM ctrlz.catalog_requests WHERE kind = 'accept'`, nil, &state, &code); err != nil || state != "done" {
		t.Fatalf("the accept request is %q with %q (%v)", state, code, err)
	}
	released := newestVersion(t, ctx, d)
	if got, want := catalogVersions(t, ctx, d), fmt.Sprintf("%s,%d:current", onlyTheFailed, released); got != want {
		t.Fatalf("catalog_versions = %q, want %q", got, want)
	}
	if open, resolved := buildAlerts(); open != 0 || resolved != 1 {
		t.Fatalf("catalog_build_failed: %d open and %d resolved after the release, want it resolved", open, resolved)
	}
	// The control of nothingForNodes: the same read finds a version once there is one.
	if cur, found, err := compilerDB.Catalog(ctx); err != nil || !found || cur.Version != uint64(released) {
		t.Fatalf("the compiler reads version %d, found %v (%v), want %d", cur.Version, found, err, released)
	}
}
