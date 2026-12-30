package app_test

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// A run that fetched nothing (p6-ops 6.7), over real Postgres with the registry, the fetcher, the importers and the engine put together by
// the worker's own wiring (wireCatalogOn). The engine's rules alone are held in internal/updates/emptyrun_test.go.

const day = 24 * time.Hour

// emptyHost is a panel host with a worker whose clock the test moves.
type emptyHost struct {
	t    *testing.T
	ctx  context.Context
	d    *testpg.DB
	st   *store.Store
	h    geoHost
	dir  string
	skew atomic.Int64
	// getter stands where the fetch client is: nothing leaves the machine, and it counts what would have.
	getter *geoGetter
}

func newEmptyHost(t *testing.T) *emptyHost {
	t.Helper()
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	d := c.NewDB(ctx, t)
	return &emptyHost{t: t, ctx: ctx, d: d, st: d.Store(ctx, t, store.RoleWorker), h: newGeoHost(t), dir: filepath.Join(t.TempDir(), "catalog"),
		getter: &geoGetter{bodies: map[string][]byte{}}}
}

// start is a worker process: the wiring of the registry and an engine over it.
func (e *emptyHost) start(reg *source.Registry) *updates.Engine {
	e.t.Helper()
	cfg, err := app.WireCatalogOnForTest(reg, e.dir, e.st)
	if err != nil {
		e.t.Fatal(err)
	}
	cfg.DB, cfg.Log, cfg.Holder = updates.PG{S: e.st}, slog.New(slog.DiscardHandler), "w1"
	cfg.Now = func() time.Time { return appclock.Now().Add(time.Duration(e.skew.Load())) }
	cfg.BundlesDir, cfg.InboxDir, cfg.TrustDir, cfg.CatalogKeyFile = e.h.bundles, e.h.inbox, e.h.trust, e.h.key
	if cfg.Catalog != nil {
		cfg.Catalog = e.getter
	}
	eng, err := updates.New(cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	return eng
}

func (e *emptyHost) tick(eng *updates.Engine) {
	e.t.Helper()
	if err := eng.Tick(e.ctx); err != nil {
		e.t.Fatalf("tick: %v", err)
	}
}

func (e *emptyHost) exec(q string, args ...any) {
	e.t.Helper()
	if err := e.d.Exec(e.ctx, q, args...); err != nil {
		e.t.Fatalf("%s: %v", q, err)
	}
}

// activeBundle puts an active bundle of the filters class in the store and its directory in the tree.
func (e *emptyHost) activeBundle(at time.Time) {
	e.t.Helper()
	err := e.st.WithGlobal(e.ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		sum := bytes.Repeat([]byte{1}, 32)
		id, err := g.BundleStage(store.BundleStage{Kind: updates.KindName(signv1.Kind_KIND_FILTERS), Version: 4, SHA256: sum, ManifestSHA256: sum,
			StoreRef: "filters/4", SizeBytes: 1})
		if err != nil {
			return err
		}
		_, err = g.BundleSetState(id, "active", &at, "")
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(e.h.bundles, "filters", "4"), 0o755); err != nil {
		e.t.Fatal(err)
	}
}

func (e *emptyHost) row(class string) store.UpdateClass {
	e.t.Helper()
	return classRow(e.t, e.ctx, e.st, class)
}

func (e *emptyHost) staleAlert(class string) (open int64, code string) {
	e.t.Helper()
	if err := e.d.Scan(e.ctx, `SELECT count(*), coalesce(max(params ->> 'code'), '') FROM ctrlz.alerts
		WHERE kind = 'update_stale' AND params ->> 'key' = $1 AND resolved_at IS NULL`, []any{class}, &open, &code); err != nil {
		e.t.Fatal(err)
	}
	return open, code
}

// near says two stored times are the same moment; the database keeps microseconds.
func near(a *time.Time, b time.Time) bool { return a != nil && a.Sub(b).Abs() < time.Millisecond }

// The panel as it shipped: no source is announced, every scheduled run of filters and services fetched nothing and was recorded as a
// success, and update_stale could never fire. The start that takes the two classes offline puts the date of the active bundle in the
// place of the false one, once, and from then on the class ages.
//
// Mutations: a fetch function registered for an unannounced class (online stays true, the date moves with each run); no repair; the
// repair run at every start; no update_stale at 8 days.
func TestAnUnannouncedCatalogClassAgesFromItsLastBundle(t *testing.T) {
	e := newEmptyHost(t)
	reg, err := source.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range reg.Sources() {
		if s.Announced != "" {
			t.Skipf("%s is announced: the registry has moved past the state this test pins", s.ID)
		}
	}
	activated := appclock.Now().Add(-3 * day).Truncate(time.Microsecond)
	e.activeBundle(activated)
	e.exec(`UPDATE ctrlz.update_status SET online = true, state = 'ok', last_ok_at = now() - interval '1 hour', last_try_at = now() - interval '1 hour'
		WHERE class IN ('filters', 'services')`)

	eng := e.start(reg)
	e.tick(eng)
	if r := e.row("filters"); r.Online || r.State != "ok" || !near(r.LastOKAt, activated) {
		t.Fatalf("filters %+v, want offline with the active bundle's date %v", r, activated)
	}
	if r := e.row("services"); r.Online || r.State != "never" || r.LastOKAt != nil {
		t.Fatalf("services %+v with no bundle, want never with no date", r)
	}

	e.skew.Store(int64(8 * day))
	e.tick(eng)
	if r := e.row("filters"); r.State != "stale" || !near(r.LastOKAt, activated) {
		t.Fatalf("filters %+v eight days on, want stale with its date unmoved", r)
	}
	if open, _ := e.staleAlert("filters"); open != 1 {
		t.Fatalf("%d open update_stale alerts for filters, want one", open)
	}

	// A second start repairs nothing: a date written since (a bundle import) stays.
	e.exec(`UPDATE ctrlz.update_status SET last_ok_at = now() WHERE class = 'filters'`)
	want := e.row("filters").LastOKAt
	e.tick(e.start(reg))
	if r := e.row("filters"); !near(r.LastOKAt, *want) {
		t.Fatalf("a second start moved the date to %v, was %v", r.LastOKAt, want)
	}
}

// An announced source the admin switched off: the run is no success and no failure, the row says why, and the class ages.
//
// Mutations: the empty directory imported (the date moves, the state stays ok); counted as a failure; the switch not read.
func TestACatalogClassWithEverySourceOffSaysSoAndAges(t *testing.T) {
	e := newEmptyHost(t)
	e.exec(`INSERT INTO ctrlz.catalog_sources (id, class, enabled) VALUES ('nocoin', 'filters', false)`)
	e.exec(`UPDATE ctrlz.update_status SET state = 'ok', last_ok_at = now() - interval '1 hour' WHERE class = 'filters'`)
	was := *e.row("filters").LastOKAt
	eng := e.start(onlineCatalogRegistry(t))
	e.tick(eng)
	r := e.row("filters")
	if !r.Online || r.LastError != "no_source" || r.Failures != 0 || r.State != "ok" || !near(r.LastOKAt, was) || r.LastTryAt == nil || r.NextTryAt == nil {
		t.Fatalf("filters %+v, want no_source with a try, no failure and the date %v unmoved", r, was)
	}
	e.skew.Store(int64(8 * day))
	e.tick(eng)
	r = e.row("filters")
	if r.State != "stale" || r.LastError != "no_source" || r.Failures != 0 || !near(r.LastOKAt, was) {
		t.Fatalf("filters %+v eight days on, want stale with no_source", r)
	}
	if open, code := e.staleAlert("filters"); open != 1 || code != "no_source" {
		t.Fatalf("%d open update_stale alerts with code %q, want one that names no_source", open, code)
	}
}

// An announced source that is on and was fetched a moment ago: only the times of the try move.
//
// Mutations: recorded as a success (the date moves to now); no_source for a source that is merely young.
func TestACatalogClassWithNothingDueMovesOnlyItsTry(t *testing.T) {
	e := newEmptyHost(t)
	e.exec(`INSERT INTO ctrlz.catalog_sources (id, class, last_success_at) VALUES ('nocoin', 'filters', now())`)
	e.exec(`UPDATE ctrlz.update_status SET state = 'ok', last_ok_at = now() - interval '2 days' WHERE class = 'filters'`)
	was := *e.row("filters").LastOKAt
	e.tick(e.start(onlineCatalogRegistry(t)))
	r := e.row("filters")
	if r.LastError != "" || r.Failures != 0 || r.State != "ok" || !near(r.LastOKAt, was) || r.LastTryAt == nil || r.NextTryAt == nil {
		t.Fatalf("filters %+v, want a try with no success and no code, the date %v unmoved", r, was)
	}
}
