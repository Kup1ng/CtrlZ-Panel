package app_test

import (
	"context"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/importer"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// The alerts of p6-catalog 6.6 that follow rows, over the real store (T-361): the rows of catalog_sources and catalog_filter and the rows of ctrlz.alerts
// are what the admin page reads, so a fake database proves the rule and these prove the SQL (the compare-and-set of the state, the alert close function
// and its kinds).

// openAlertsOf counts the open alerts of a kind that name a source or a filter by its registry id, and the resolved ones.
func openAlertsOf(t *testing.T, ctx context.Context, d *testpg.DB, kind, id string) (open, resolved int64) {
	t.Helper()
	if err := d.Scan(ctx, `SELECT count(*) FILTER (WHERE resolved_at IS NULL), count(*) FILTER (WHERE resolved_at IS NOT NULL)
		FROM ctrlz.alerts WHERE kind = $1 AND params ->> 'subject' = $2`, []any{kind, importer.AlertID(id).String()}, &open, &resolved); err != nil {
		t.Fatalf("read the %s alerts of %s: %v", kind, id, err)
	}
	return open, resolved
}

func importNocoin(t *testing.T, ctx context.Context, rig *catalogRig, reg *source.Registry, list string) {
	t.Helper()
	dir := fstest.MapFS{}
	for n, b := range filtersBundleFiles(t, reg, list) {
		dir[n] = &fstest.MapFile{Data: b}
	}
	if _, err := rig.cat.Importer(source.ClassFilters).Import(ctx, dir, nil, updates.OriginUpload); err != nil {
		t.Fatalf("import the list: %v", err)
	}
}

func sourceRow(t *testing.T, ctx context.Context, d *testpg.DB, id string) (state, checkedAt string) {
	t.Helper()
	if err := d.Scan(ctx, `SELECT state, coalesce(last_checked_at::text, '') FROM ctrlz.catalog_sources WHERE id = $1`, []any{id}, &state, &checkedAt); err != nil {
		t.Fatalf("the row of source %s: %v", id, err)
	}
	return state, checkedAt
}

// T-361 gap 1 and 3 over real SQL. A source whose accepted revision is older than its max_age (nocoin: 365 days) gets the state `stale` in the same
// transaction as the warning catalog_source_stale, without touching last_checked_at; a failing source keeps `failing` under the same alert; a fresh
// accepted revision brings the state back to `ok` and resolves the alert. The filter crypto, with no accepted source, is `unavailable` with its alert after
// the base-only release, and `available` with the alert resolved once nocoin is accepted.
//
// Mutations that fail it: no state written (the row stays ok beside the alert); a sync that moves a failing source to stale (the compare-and-set of the
// statement itself is TestCatalogSourceStateMoveIsGuardedAndACheckKeepsStale's); the move written through CatalogSourceChecked (last_checked_at changes);
// the state never put back (the last step: since a check that ends ok keeps a stale row stale, only the sync's move writes ok); the alert of a stale
// source raised for a source with no accepted revision; the release that never writes `unavailable`; an alert close function that does not know catalog_filter_unavailable or
// catalog_source_stale (the alert stays open).
func TestAStaleSourceAndAnUnavailableFilterOverRealSQL(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	reg := onlineCatalogRegistry(t)
	dropSeedPatternConflicts(t, ctx, d)
	rig := newCatalogRig(t, ctx, d, st, reg, filepath.Join(t.TempDir(), "catalog"), catalogTestBase("p1.example\n"))

	rig.step()
	v := rig.requireCurrent("the base release", 0)
	var filterState string
	if err := d.Scan(ctx, `SELECT state FROM ctrlz.catalog_filter WHERE id = 'crypto'`, nil, &filterState); err != nil {
		t.Fatal(err)
	}
	if open, _ := openAlertsOf(t, ctx, d, importer.AlertFilterUnavailable, "crypto"); filterState != "unavailable" || open != 1 {
		t.Fatalf("crypto with no accepted source is %q with %d open alerts, want unavailable with 1", filterState, open)
	}

	importNocoin(t, ctx, rig, reg, hostsList("a", 0, 100))
	v = rig.requireCurrent("the list of nocoin", v)
	if err := d.Scan(ctx, `SELECT state FROM ctrlz.catalog_filter WHERE id = 'crypto'`, nil, &filterState); err != nil {
		t.Fatal(err)
	}
	if open, resolved := openAlertsOf(t, ctx, d, importer.AlertFilterUnavailable, "crypto"); filterState != "available" || open != 0 || resolved != 1 {
		t.Fatalf("crypto with nocoin accepted is %q with %d open and %d resolved alerts, want available with 0 and 1", filterState, open, resolved)
	}
	if state, _ := sourceRow(t, ctx, d, "nocoin"); state != "ok" {
		t.Fatalf("a fresh source is %q, want ok", state)
	}
	if open, _ := openAlertsOf(t, ctx, d, importer.AlertSourceStale, "nocoin"); open != 0 {
		t.Fatalf("a fresh source has %d open stale alerts", open)
	}

	// The accepted revision is a year and a day old for the database clock (the age is read from it, not from the rig's).
	if err := d.Exec(ctx, `UPDATE ctrlz.catalog_revisions SET fetched_at = now() - interval '366 days', upstream_time = NULL WHERE source_id = 'nocoin' AND state = 'accepted'`); err != nil {
		t.Fatal(err)
	}
	_, checkedBefore := sourceRow(t, ctx, d, "nocoin")
	rig.step()
	state, checkedAfter := sourceRow(t, ctx, d, "nocoin")
	if open, _ := openAlertsOf(t, ctx, d, importer.AlertSourceStale, "nocoin"); state != "stale" || open != 1 {
		t.Fatalf("a source past its max_age is %q with %d open alerts, want stale with 1", state, open)
	}
	if checkedAfter != checkedBefore {
		t.Errorf("the stale state moved last_checked_at from %s to %s", checkedBefore, checkedAfter)
	}
	if state, _ := sourceRow(t, ctx, d, "bootmortis"); state != "ok" {
		t.Errorf("a source with no accepted revision is %q", state)
	}
	var staleAlerts int64
	if err := d.Scan(ctx, `SELECT count(*) FROM ctrlz.alerts WHERE kind = 'catalog_source_stale' AND resolved_at IS NULL`, nil, &staleAlerts); err != nil || staleAlerts != 1 {
		t.Fatalf("%d open catalog_source_stale alerts in all (%v), want the one of nocoin", staleAlerts, err)
	}

	// A failed check wins over stale: the row keeps `failing`, the alert stays, and a later ok check is marked stale again by the sync.
	if err := d.Exec(ctx, `UPDATE ctrlz.catalog_sources SET state = 'failing', failures = 2 WHERE id = 'nocoin'`); err != nil {
		t.Fatal(err)
	}
	rig.step()
	if state, _ := sourceRow(t, ctx, d, "nocoin"); state != "failing" {
		t.Fatalf("a failing and stale source is %q, want failing", state)
	}
	if open, _ := openAlertsOf(t, ctx, d, importer.AlertSourceStale, "nocoin"); open != 1 {
		t.Fatalf("the stale alert of a failing source: %d open, want 1", open)
	}
	if err := d.Exec(ctx, `UPDATE ctrlz.catalog_sources SET state = 'ok', failures = 0 WHERE id = 'nocoin'`); err != nil {
		t.Fatal(err)
	}
	rig.step()
	if state, _ := sourceRow(t, ctx, d, "nocoin"); state != "stale" {
		t.Fatalf("a recovered source that is still old is %q, want stale", state)
	}

	// A fresh accepted revision (5% more names) ends both.
	importNocoin(t, ctx, rig, reg, hostsList("a", 0, 105))
	rig.requireCurrent("the fresh list", v)
	state, _ = sourceRow(t, ctx, d, "nocoin")
	if open, resolved := openAlertsOf(t, ctx, d, importer.AlertSourceStale, "nocoin"); state != "ok" || open != 0 || resolved < 1 {
		t.Fatalf("after a fresh revision the source is %q with %d open and %d resolved alerts, want ok with 0 and at least 1", state, open, resolved)
	}

	// F5 of the P6G5 review: a later release resolves catalog_build_failed through the real close function, and a sentinel drop opens and closes
	// catalog_sentinel (6.6). The build alert is raised here by the store's own call, since the floors are off in this rig and no build fails; what
	// the step proves is that worker_alert_close knows the kind and the key `build` and that afterRelease calls it.
	params, err := closed.NewParams(struct {
		Version int64 `json:"version"`
	}{})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, err := g.AlertOnce("critical", importer.AlertBuildFailed, closed.NewKey(buildScope("build")), params)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	buildAlerts := func() (open, resolved int64) {
		t.Helper()
		if err := d.Scan(ctx, `SELECT count(*) FILTER (WHERE resolved_at IS NULL), count(*) FILTER (WHERE resolved_at IS NOT NULL)
			FROM ctrlz.alerts WHERE kind = 'catalog_build_failed' AND params ->> 'key' = 'build'`, nil, &open, &resolved); err != nil {
			t.Fatal(err)
		}
		return open, resolved
	}
	if open, _ := buildAlerts(); open != 1 {
		t.Fatalf("setup: %d open catalog_build_failed alerts, want the one raised", open)
	}
	// Mutations: afterRelease that does not close the alert (open stays 1); a close function that does not know the kind (the call fails and the release
	// is not undone, but the alert stays); a sync that never raises catalog_sentinel (no row) or carries the count 1 for any report.
	importNocoin(t, ctx, rig, reg, hostsList("a", 0, 108)+"0.0.0.0 google.com\n")
	v = rig.requireCurrent("the list with a sentinel host", v)
	if open, resolved := buildAlerts(); open != 0 || resolved != 1 {
		t.Fatalf("after a later release catalog_build_failed has %d open and %d resolved, want 0 and 1", open, resolved)
	}
	var sentinelOpen int64
	var sentinelSeverity string
	var sentinelCount int64
	if err := d.Scan(ctx, `SELECT count(*), coalesce(max(severity::text), ''), coalesce(max((params ->> 'count')::int), 0) FROM ctrlz.alerts
		WHERE kind = 'catalog_sentinel' AND params ->> 'subject' = $1 AND resolved_at IS NULL`, []any{importer.AlertID("crypto").String()},
		&sentinelOpen, &sentinelSeverity, &sentinelCount); err != nil {
		t.Fatal(err)
	}
	if sentinelOpen != 1 || sentinelSeverity != "warning" || sentinelCount < 1 {
		t.Fatalf("a sentinel drop: %d open alerts of severity %q with count %d, want 1 warning with a count of at least 1", sentinelOpen, sentinelSeverity, sentinelCount)
	}
	importNocoin(t, ctx, rig, reg, hostsList("a", 0, 108))
	rig.requireCurrent("the list without it", v)
	if open, resolved := openAlertsOf(t, ctx, d, importer.AlertSentinel, "crypto"); open != 0 || resolved != 1 {
		t.Fatalf("after a report with no sentinel line catalog_sentinel has %d open and %d resolved, want 0 and 1", open, resolved)
	}
}

// buildScope is the closed key part `build` of the alerts of one build, as the importer's own scope type spells it.
type buildScope string

func (s buildScope) String() string { return string(s) }
func (buildScope) Valid() bool      { return true }
