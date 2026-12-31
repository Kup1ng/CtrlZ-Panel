package app_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/importer"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// The volume rules of p6-catalog 6.3, the refusals of 11.4 and the protected list of 9.2 over the real store (T-157, T-348, T-361). Each test here
// closes a gap that the in-memory tests of internal/catalog/importer and internal/updates leave: they prove the rule on a fake database, and these
// prove that the rows, the alerts and the released tables are what the real SQL makes of them.

// hostsList is the body of a list of hosts-file lines `0.0.0.0 <prefix><i>.example` for i in [from, to).
func hostsList(prefix string, from, to int) string {
	var b strings.Builder
	for i := from; i < to; i++ {
		fmt.Fprintf(&b, "0.0.0.0 %s%d.example\n", prefix, i)
	}
	return b.String()
}

// panelSigner signs with catalog_key, the panel's own online key, which signs geoip and the DNS root only (p6-catalog 13).
func panelSigner(t *testing.T, h geoHost) func(*signv1.Envelope) {
	t.Helper()
	pem, err := os.ReadFile(h.key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := trust.ParsePrivate(pem)
	if err != nil {
		t.Fatal(err)
	}
	return func(envelope *signv1.Envelope) {
		pub := priv.Public().(ed25519.PublicKey)
		envelope.Signatures = append(envelope.Signatures, &signv1.Signature{KeyId: manifest.KeyID(pub), Sig: ed25519.Sign(priv, manifest.SigningInput(envelope.PayloadType, envelope.Payload))})
	}
}

// modeEntries is the number of entries the table of crypto/standard holds in a version, read from the table row and from the version's report.
func modeEntries(t *testing.T, ctx context.Context, d *testpg.DB, version int64) (table, before, after int64) {
	t.Helper()
	if err := d.Scan(ctx, `SELECT entries FROM ctrlz.catalog_filter_table WHERE version = $1 AND filter_id = 'crypto' AND mode = 'standard'`, []any{version}, &table); err != nil {
		t.Fatalf("the table of crypto/standard in version %d: %v", version, err)
	}
	if err := d.Scan(ctx, `SELECT coalesce((report -> 'modes' -> 'crypto/standard' ->> 'before')::bigint, -1), coalesce((report -> 'modes' -> 'crypto/standard' ->> 'after')::bigint, -1)
		FROM ctrlz.catalog_versions WHERE version = $1`, []any{version}, &before, &after); err != nil {
		t.Fatalf("the report of version %d: %v", version, err)
	}
	return table, before, after
}

// T-157 (6.3 and 17.4, filters), over real SQL: a source that was accepted and then changes by more than 30% is held, not accepted, and the run goes on
// with the accepted revision.
//   - A 100-name nocoin bundle is accepted and released; the released version's table of crypto/standard holds the 100 names (the table row and the
//     report agree), which shows that the real revision-and-disk adapter feeds the build and not an empty set.
//   - A 131-name bundle (31 added, 31% of 100 and over 20) is held for `churn` and `size`: one accepted and one held revision of nocoin, the held one with
//     its counts and a sample of exactly the 31 new names and none removed; one open catalog_change_held alert for the source; catalog_versions, the
//     accepted revision and the class row's active version as they were, and no failure counted (a held revision is a decision for a person, not an error).
//
// Mutations that fail it: a held revision that is not inserted or whose reasons are not both stored; no sample, or one with the old names; no alert,
// or a second one; a hold that releases a version or demotes the accepted revision; a hold recorded as a failure of the class; an adapter that feeds
// the build no files (the table of the first release would be empty).
func TestAChangedFiltersListIsHeldOverRealSQLAndTheReleaseKeepsServing(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	w := newCatalogBundleWorld(t, ctx, d, st)
	e := updateWorker(t, w.h, st, nil, w.rig.cat.Importer(source.ClassFilters), w.rig.cat.Importer(source.ClassServices))

	first, _ := packBundle(t, signv1.Kind_KIND_FILTERS, filtersBundleFiles(t, w.reg, hostsList("a", 0, 100)), 0, 0, offlineSigner(w.h))
	if state, code := w.upload(e, first); state != "taken" || code != "" {
		t.Fatalf("the 100-name bundle: upload row %s with %q: %s", state, code, w.rig.explain())
	}
	released := w.rig.requireCurrent("the 100-name bundle", w.current)
	if table, before, after := modeEntries(t, ctx, d, released); table != 100 || before != 100 || after != 100 {
		t.Fatalf("the released crypto/standard holds %d entries in its table, %d before and %d after the drops in its report, want 100 each", table, before, after)
	}

	var acceptedBefore string
	if err := d.Scan(ctx, `SELECT id::text FROM ctrlz.catalog_revisions WHERE source_id = 'nocoin' AND state = 'accepted'`, nil, &acceptedBefore); err != nil {
		t.Fatalf("the accepted revision of nocoin: %v", err)
	}
	versionsBefore := catalogVersions(t, ctx, d)
	classBefore := classRow(t, ctx, st, "filters")
	alertsBefore := w.alerts()

	second, _ := packBundle(t, signv1.Kind_KIND_FILTERS, filtersBundleFiles(t, w.reg, hostsList("a", 0, 131)), time.Hour, 0, offlineSigner(w.h))
	if state, code := w.upload(e, second); state != "taken" || code != "" {
		t.Fatalf("the 131-name bundle: upload row %s with %q: %s", state, code, w.rig.explain())
	}
	count := func(state string) int64 {
		t.Helper()
		var n int64
		if err := d.Scan(ctx, `SELECT count(*) FROM ctrlz.catalog_revisions WHERE source_id = 'nocoin' AND state = $1`, []any{state}, &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count("accepted") != 1 || count("held") != 1 {
		t.Fatalf("revisions of nocoin: %d accepted and %d held, want 1 and 1", count("accepted"), count("held"))
	}
	var acceptedNow, reasons, sampleText string
	var entriesHeld, entriesAccepted int64
	if err := d.Scan(ctx, `SELECT id::text, (counts ->> 'entries')::bigint FROM ctrlz.catalog_revisions WHERE source_id = 'nocoin' AND state = 'accepted'`, nil, &acceptedNow, &entriesAccepted); err != nil {
		t.Fatal(err)
	}
	if err := d.Scan(ctx, `SELECT array_to_string(ARRAY(SELECT unnest(reasons) ORDER BY 1), ','), coalesce(sample::text, ''), (counts ->> 'entries')::bigint
		FROM ctrlz.catalog_revisions WHERE source_id = 'nocoin' AND state = 'held'`, nil, &reasons, &sampleText, &entriesHeld); err != nil {
		t.Fatal(err)
	}
	if acceptedNow != acceptedBefore || entriesAccepted != 100 {
		t.Errorf("the accepted revision is %s with %d entries, want %s with 100", acceptedNow, entriesAccepted, acceptedBefore)
	}
	if reasons != "churn,size" || entriesHeld != 131 {
		t.Errorf("the held revision has reasons %q and %d entries, want churn,size and 131", reasons, entriesHeld)
	}
	var smp struct {
		Added   []string `json:"added"`
		Removed []string `json:"removed"`
	}
	if err := json.Unmarshal([]byte(sampleText), &smp); err != nil {
		t.Fatalf("the sample does not read: %v: %s", err, sampleText)
	}
	if len(smp.Added) != 31 || len(smp.Removed) != 0 {
		t.Fatalf("the sample has %d added and %d removed names, want 31 and 0", len(smp.Added), len(smp.Removed))
	}
	for _, n := range smp.Added {
		var idx int
		if _, err := fmt.Sscanf(n, "a%d.example", &idx); err != nil || idx < 100 || idx > 130 {
			t.Errorf("the sample names %q, which is not one of the 31 new names", n)
		}
	}

	var open, openOfSource int64
	if err := d.Scan(ctx, `SELECT count(*), count(*) FILTER (WHERE params ->> 'subject' = $1) FROM ctrlz.alerts WHERE kind = 'catalog_change_held' AND resolved_at IS NULL`,
		[]any{importer.AlertID("nocoin").String()}, &open, &openOfSource); err != nil {
		t.Fatal(err)
	}
	if open != 1 || openOfSource != 1 {
		t.Fatalf("%d open catalog_change_held alerts, %d of them for nocoin, want 1 and 1", open, openOfSource)
	}
	if got := w.alerts(); got != alertsBefore+1 {
		t.Errorf("%d alerts in all, want %d (the one hold)", got, alertsBefore+1)
	}
	if got := catalogVersions(t, ctx, d); got != versionsBefore {
		t.Errorf("catalog_versions = %q after a hold, was %q", got, versionsBefore)
	}
	if table, _, _ := modeEntries(t, ctx, d, released); table != 100 {
		t.Errorf("the table of the version in force changed to %d entries", table)
	}
	cls := classRow(t, ctx, st, "filters")
	if cls.Failures != 0 || cls.State == "failing" || !sameVersion(cls.ActiveVersion, classBefore.ActiveVersion) {
		t.Errorf("class row %+v after a hold, want no failure and the active version of %+v", cls, classBefore)
	}
}

// T-348 (11.4, filters and services over real SQL): a file that verifies but carries the panel's own key is refused `signature` once its class is
// known, for both classes, and counts against its class; a replay (a version below the one held) and an expired manifest are refused `not_fresh`;
// the third failure of the filters class raises one update_failed alert, a warning that names the version in force, the class and the code; the
// services class, with its one failure, raises none. Through all of it the active row of filters, its class version, catalog_versions and the other
// class are as they were, and no refused file leaves a bundles row (the signature is judged before the commit).
//
// Mutations that fail it: a panel-signed filters or services file accepted, or refused anonymously (no class row moves); a refusal that writes a
// bundles row; a replay or an expired file reaching the importer; an alert before the third failure or a second one for the same class; a refusal of
// one class counted on the other; the version in the alert not the one in force.
func TestRefusedCatalogueFilesOverRealSQLCountAgainstTheirClassAndAlertOnce(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	w := newCatalogBundleWorld(t, ctx, d, st)
	e := updateWorker(t, w.h, st, nil, w.rig.cat.Importer(source.ClassFilters), w.rig.cat.Importer(source.ClassServices))

	good, v1 := packBundle(t, signv1.Kind_KIND_FILTERS, filtersBundleFiles(t, w.reg, hostsList("a", 0, 3)), 0, 0, offlineSigner(w.h))
	if state, code := w.upload(e, good); state != "taken" || code != "" {
		t.Fatalf("the good bundle: upload row %s with %q: %s", state, code, w.rig.explain())
	}
	released := w.rig.requireCurrent("the good bundle", w.current)
	active := w.bundleOf("filters", v1)
	versionsBefore := catalogVersions(t, ctx, d)
	alertsBefore := w.alerts()
	servicesBefore := classRow(t, ctx, st, "services")

	rowsOf := func(kind string, version uint64) int64 {
		t.Helper()
		var n int64
		if err := d.Scan(ctx, `SELECT count(*) FROM ctrlz.bundles WHERE kind = $1 AND version = $2`, []any{kind, int64(version)}, &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	refuse := func(step, kind string, signKind signv1.Kind, files map[string][]byte, ahead, age time.Duration, sign func(*signv1.Envelope), want string) {
		t.Helper()
		file, version := packBundle(t, signKind, files, ahead, age, sign)
		if state, code := w.upload(e, file); state != "failed" || code != want {
			t.Fatalf("%s: upload row %q with %q, want failed with %s", step, state, code, want)
		}
		if n := rowsOf(kind, version); n != 0 {
			t.Fatalf("%s: the refused file left %d bundles rows", step, n)
		}
		if again := w.bundleOf("filters", v1); again.State != "active" || again.ActivatedAt == nil || !again.ActivatedAt.Equal(*active.ActivatedAt) {
			t.Fatalf("%s: the active filters row is %+v, was %+v", step, again, active)
		}
		if got := catalogVersions(t, ctx, d); got != versionsBefore {
			t.Fatalf("%s: catalog_versions = %q, was %q", step, got, versionsBefore)
		}
	}
	class := func(step, name string, failures int, code string) {
		t.Helper()
		row := classRow(t, ctx, st, name)
		if row.Failures != failures || row.LastError != code || row.State != "failing" {
			t.Fatalf("%s: class %s row %+v, want %d failures with %s", step, name, row, failures, code)
		}
	}
	alerts := func(step, name string, want int64) {
		t.Helper()
		if open, _, _ := updateFailedAlerts(t, ctx, d, name); open != want {
			t.Fatalf("%s: %d open update_failed alerts for %s, want %d", step, open, name, want)
		}
	}

	panel := panelSigner(t, w.h)
	refuse("a filters file signed by the panel's key", "filters", signv1.Kind_KIND_FILTERS, filtersBundleFiles(t, w.reg, hostsList("b", 0, 3)), time.Hour, 0, panel, "signature")
	class("a filters file signed by the panel's key", "filters", 1, "signature")
	if cls := classRow(t, ctx, st, "filters"); cls.ActiveVersion == nil || *cls.ActiveVersion != released {
		t.Fatalf("the class's active version is %v after a refusal, want the release %d", cls.ActiveVersion, released)
	}

	refuse("a services file signed by the panel's key", "services", signv1.Kind_KIND_SERVICES, map[string][]byte{"sources.json": []byte(`{"version":1,"class":"services","sources":[]}`)}, time.Hour, 0, panel, "signature")
	class("a services file signed by the panel's key", "services", 1, "signature")
	if cls := classRow(t, ctx, st, "services"); !sameVersion(cls.ActiveVersion, servicesBefore.ActiveVersion) {
		t.Fatalf("the services class's active version moved: %v, was %v", cls.ActiveVersion, servicesBefore.ActiveVersion)
	}
	alerts("after two refusals", "filters", 0)
	alerts("after two refusals", "services", 0)

	// A version below the one held (a replay), and a manifest whose 90 days are over, both signed as the build machine signs.
	refuse("a replayed filters file", "filters", signv1.Kind_KIND_FILTERS, filtersBundleFiles(t, w.reg, hostsList("c", 0, 3)), -2*time.Hour, 0, offlineSigner(w.h), "not_fresh")
	class("a replayed filters file", "filters", 2, "not_fresh")
	alerts("after the replay", "filters", 0)
	refuse("an expired filters file", "filters", signv1.Kind_KIND_FILTERS, filtersBundleFiles(t, w.reg, hostsList("d", 0, 3)), time.Hour, 100*24*time.Hour, offlineSigner(w.h), "not_fresh")
	class("an expired filters file", "filters", 3, "not_fresh")
	alerts("after the third failure", "filters", 1)
	alerts("after the third failure", "services", 0)
	if got := w.alerts(); got != alertsBefore+1 {
		t.Errorf("%d alerts in all, want %d (the one update_failed of filters)", got, alertsBefore+1)
	}
	class("the services class after the filters failures", "services", 1, "signature")

	var severity, alertClass, alertVersion, alertCode string
	if err := d.Scan(ctx, `SELECT severity, coalesce(params ->> 'class', ''), coalesce(params ->> 'version', ''), coalesce(params ->> 'code', '')
		FROM ctrlz.alerts WHERE kind = 'update_failed' AND params ->> 'key' = 'filters' AND resolved_at IS NULL`, nil, &severity, &alertClass, &alertVersion, &alertCode); err != nil {
		t.Fatal(err)
	}
	if want := strconv.FormatInt(released, 10); severity != "warning" || alertClass != "filters" || alertVersion != want || alertCode != "not_fresh" {
		t.Fatalf("the alert is %q for class %q at version %q with code %q, want a warning for filters at the version in force %s with not_fresh", severity, alertClass, alertVersion, alertCode, want)
	}
}

// T-348 (6.2 item 5, the wiring) and p6-catalog 6.1: an offline filters bundle through the engine that the worker's own wiring builds, whose importer has
// no lab flag, so the build that follows an accepted list meets the floors of S11 (a list of 100,000 never-proxied rows, which no test base meets).
// The list passes 6.3 and is accepted; the release is refused by the build. What the code then does, and what this test pins:
//   - the upload row ends `failed` with import_failed, and so does the file's own bundles row (it stays, with its code);
//   - the class row counts one failure with import_failed and no active version moves;
//   - catalog_versions keeps its one current version, and the refused build is a `failed` row beside it, not a second current one and not a staged one;
//   - the accepted revision of nocoin stays accepted: a failed build waits for nobody (6.3), and the next build over the same inputs is the engine's.
//
// Mutations that fail it: a refused build recorded as a success (the class row is ok); a failed version that stays `staged` or becomes current; a
// release that goes round the floors; a refusal that un-accepts the revision; a file row left active; a build refused by another gate than S11.
//
// The failed version's report must carry a required S11 line with a total above zero, which ties the refusal to the floor and not to another gate.
// The accepted-and-released filters case is not reachable over this engine, because the floors refuse any test-sized list; it runs on the rig
// importers (Lab true) in TestAnOfflineFiltersBundleOverRealSQL... instead.
func TestAnOfflineFiltersBundleOverTheWorkerWiringIsRefusedByTheFloorOfS11(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	w := newCatalogBundleWorld(t, ctx, d, st)

	ucfg, err := app.WireCatalogOnForTest(w.reg, w.catDir, st)
	if err != nil {
		t.Fatal(err)
	}
	ucfg.Fetchers = nil
	ucfg.Catalog = &geoGetter{bodies: map[string][]byte{}}
	ucfg.DB, ucfg.Log, ucfg.Holder = updates.PG{S: st}, slog.New(slog.DiscardHandler), "w1"
	ucfg.BundlesDir, ucfg.InboxDir, ucfg.TrustDir, ucfg.CatalogKeyFile = w.h.bundles, w.h.inbox, w.h.trust, w.h.key
	e, err := updates.New(ucfg)
	if err != nil {
		t.Fatal(err)
	}
	classBefore := classRow(t, ctx, st, "filters")

	file, version := packBundle(t, signv1.Kind_KIND_FILTERS, filtersBundleFiles(t, w.reg, hostsList("a", 0, 3)), 0, 0, offlineSigner(w.h))
	state, code := w.upload(e, file)
	if state != "failed" || code != "import_failed" {
		t.Fatalf("upload row %q with %q, want failed with import_failed (the floor of S11 refuses the build): %s", state, code, w.rig.explain())
	}
	if row := w.bundleOf("filters", version); row.State != "failed" || row.ErrorCode != "import_failed" || row.Origin != "upload" {
		t.Fatalf("the file's row is %+v, want failed with import_failed", row)
	}
	cls := classRow(t, ctx, st, "filters")
	if cls.Failures != 1 || cls.LastError != "import_failed" || cls.State != "failing" || !sameVersion(cls.ActiveVersion, classBefore.ActiveVersion) {
		t.Fatalf("class row %+v, want one failure with import_failed and the active version of %+v", cls, classBefore)
	}
	var current, other int64
	if err := d.Scan(ctx, `SELECT count(*) FILTER (WHERE state = 'current' AND version = $1), count(*) FILTER (WHERE state NOT IN ('current', 'failed'))
		FROM ctrlz.catalog_versions`, []any{w.current}, &current, &other); err != nil {
		t.Fatal(err)
	}
	if current != 1 || other != 0 {
		t.Fatalf("catalog_versions = %q, want the release %d still current and every other row failed", catalogVersions(t, ctx, d), w.current)
	}
	// Any refused build leaves the same rows, so the outcome above does not say which gate refused it. The failed version's report does: the
	// required line of S11 must carry a total above zero, as catalogRig.explain reads it.
	var s11 int64
	if err := d.Scan(ctx, `SELECT count(*) FROM ctrlz.catalog_versions v, jsonb_array_elements(v.report->'lines') l
		WHERE v.state = 'failed' AND l->>'ID' = 'S11' AND l->>'Required' = 'true' AND (l->>'Total')::int > 0`, nil, &s11); err != nil {
		t.Fatal(err)
	}
	if s11 != 1 {
		t.Fatalf("%d failed versions carry a required S11 line with a total above zero, want 1 (the floor refused the build, not another gate): %s", s11, w.rig.explain())
	}
	var accepted int64
	if err := d.Scan(ctx, `SELECT count(*) FROM ctrlz.catalog_revisions WHERE source_id = 'nocoin' AND state = 'accepted'`, nil, &accepted); err != nil || accepted != 1 {
		t.Fatalf("the accepted nocoin revisions: %d (%v), want 1", accepted, err)
	}
	// T-361 (p6-catalog 6.6): the refused build raises catalog_build_failed, critical, key `build`, once, and the release in force stays the current one.
	// Mutation: failStaged without raiseBuildFailed (no row), a second row on every beat (count 2), a warning severity, a key other than build.
	var open int64
	var severity string
	if err := d.Scan(ctx, `SELECT count(*), coalesce(max(severity::text), '') FROM ctrlz.alerts WHERE kind = 'catalog_build_failed' AND params ->> 'key' = 'build' AND resolved_at IS NULL`,
		nil, &open, &severity); err != nil {
		t.Fatal(err)
	}
	if open != 1 || severity != "critical" {
		t.Fatalf("%d open catalog_build_failed alerts of severity %q after a refused build, want 1 critical", open, severity)
	}
}

// T-157 (9.2), over real SQL: the admin can remove a base name from the protected list (override `protected`, op `remove`). The base protects p1 and p2;
// the admin removes p2 and adds p3. After the release catalog_protected_domains holds p1 (base) and p3 (admin) and not p2, and the table of
// crypto/standard, built from a nocoin list that carries p1, p2, a name under p2, an ordinary name and p3, keeps p2, the name under it and the ordinary
// name (3 of 5; with the remove ignored p2 and its child would be dropped as well, leaving 1).
//
// Mutations: the loader of overrides ignoring `remove` (p2 stays in the rows and the table has 1 entry); the release not acting on ProtectedRemove (p2
// stays in the rows).
func TestAnAdminRemoveOfABaseProtectedNameOverRealSQL(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	reg := onlineCatalogRegistry(t)
	dropSeedPatternConflicts(t, ctx, d)
	admin := newAdminOf(t, ctx, d, "protected-remove-admin")
	if err := d.Exec(ctx, `INSERT INTO ctrlz.catalog_overrides (target, key, op, value, created_by) VALUES
		('protected', 'p2.example', 'remove', 'null'::jsonb, $1), ('protected', 'p3.example', 'add', 'null'::jsonb, $1)`, admin); err != nil {
		t.Fatalf("the admin's protected changes: %v", err)
	}
	rig := newCatalogRig(t, ctx, d, st, reg, t.TempDir(), catalogTestBase("p1.example\np2.example\n"))
	rig.step()
	v := rig.requireCurrent("the base release", 0)
	if got, want := protectedRows(t, ctx, d), "p1.example=base,p3.example=admin"; got != want {
		t.Fatalf("catalog_protected_domains has %q, want %q", got, want)
	}

	dir := fstest.MapFS{}
	for n, b := range filtersBundleFiles(t, reg, "0.0.0.0 p1.example\n0.0.0.0 p2.example\n0.0.0.0 under.p2.example\n0.0.0.0 ordinary.example\n0.0.0.0 p3.example\n") {
		dir[n] = &fstest.MapFile{Data: b}
	}
	if _, err := rig.cat.Importer(source.ClassFilters).Import(ctx, dir, nil, updates.OriginUpload); err != nil {
		t.Fatalf("import the list: %v", err)
	}
	v = rig.requireCurrent("the list with protected names", v)
	if table, before, after := modeEntries(t, ctx, d, v); table != 3 || before != 5 || after != 3 {
		t.Fatalf("crypto/standard holds %d entries (report: %d before, %d after the drops), want 3 of 5 (p1 and p3 protected, p2 and its child kept)", table, before, after)
	}
	if got, want := protectedRows(t, ctx, d), "p1.example=base,p3.example=admin"; got != want {
		t.Fatalf("after the second release catalog_protected_domains has %q, want %q", got, want)
	}
}

// newAdminOf inserts an admin row for the foreign keys of overrides and uploads, and returns its id.
func newAdminOf(t *testing.T, ctx context.Context, d *testpg.DB, name string) string {
	t.Helper()
	id := uuid.NewString()
	if err := d.Exec(ctx, `INSERT INTO ctrlz.admin_users (id, username, password_hash) VALUES ($1, $2, 'x')`, id, name); err != nil {
		t.Fatalf("the admin %s: %v", name, err)
	}
	return id
}
