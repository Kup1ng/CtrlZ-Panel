package app

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/api"
	"github.com/Kup1ng/CtrlZ-Panel/internal/cachex"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The names of the filters and services a statistics list and a log row show for `filter:12` and `service:7` (p5-analytics 8.2). The
// reader asks for a name with no context and no tenant ("the catalog in memory, never a query"), so the api keeps a snapshot of the
// two catalog tables in a cachex.Loader (rule cache-loader): one load at a time on a context of its own, a failed load not retried for
// catalogRetryAfter, and a stale snapshot served while one load revalidates it, so a Postgres that is slow or down never makes a
// statistics request wait for a name after the first one, and a page with twenty widgets starts one load, not twenty (C12-r2-3, -5).
// The load is one read-only transaction on one pooled connection and the loader runs at most one of them, so it cannot crowd out the
// connections that login and the other routes need. A reader with no snapshot yet has no label, which the page shows as the bare number.
const (
	catalogNamesTTL = 10 * time.Minute
	// catalogRetryAfter is the pause after a failed load: an outage costs one query in half a minute, not one per request.
	catalogRetryAfter = 30 * time.Second
	// catalogColdWait is the longest the very first request waits for the first snapshot. Later requests never wait.
	catalogColdWait = time.Second
)

// catalogLoad reads the two name tables: the English name by wire id. English is the one name the catalog has for every row; the
// page's own language is not known to the reader.
type catalogLoad func(ctx context.Context, tenant uuid.UUID) (filters map[uint16]string, services map[uint32]string, err error)

type catalogSnapshot struct {
	filters  map[uint16]string
	services map[uint32]string
}

type catalogNames struct {
	load   catalogLoad
	loader *cachex.Loader[*catalogSnapshot]
	// cur is the newest snapshot a load produced. FilterName reads it, so a name never touches a lock or a context; a load stores
	// here when it succeeds.
	cur atomic.Pointer[catalogSnapshot]
	// tenant is the tenant of the latest request. The tables are global, but every read still goes through store.WithTenant, and the
	// loader's load has no request of its own, so it borrows the tenant of the request that asked for the renewal.
	tenant atomic.Pointer[uuid.UUID]
}

func newCatalogNames(st *store.Store, now func() time.Time, log *slog.Logger) *catalogNames {
	return newCatalogNamesFrom(storeCatalogLoad(st), now, log)
}

func newCatalogNamesFrom(load catalogLoad, now func() time.Time, log *slog.Logger) *catalogNames {
	c := &catalogNames{load: load}
	c.loader = cachex.New(cachex.Config[*catalogSnapshot]{
		Load: func(ctx context.Context) (*catalogSnapshot, error) {
			t := c.tenant.Load()
			if t == nil {
				return nil, errors.New("catalog names: no tenant to read under")
			}
			filters, services, err := c.load(ctx, *t)
			if err != nil {
				return nil, err
			}
			snap := &catalogSnapshot{filters: filters, services: services}
			c.cur.Store(snap)
			return snap, nil
		},
		TTL: catalogNamesTTL, RetryAfter: catalogRetryAfter, Now: now, Name: cachex.NameCatalogNames, Log: log,
	})
	return c
}

func storeCatalogLoad(st *store.Store) catalogLoad {
	return func(ctx context.Context, tenant uuid.UUID) (map[uint16]string, map[uint32]string, error) {
		filters, services := map[uint16]string{}, map[uint32]string{}
		err := st.WithTenant(ctx, tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) error {
			fs, err := tx.CatalogFilterList()
			if err != nil {
				return err
			}
			for _, f := range fs {
				if f.WireID > 0 && f.WireID <= 0xffff {
					filters[uint16(f.WireID)] = f.NameEN
				}
			}
			ss, err := tx.CatalogServiceList()
			if err != nil {
				return err
			}
			for _, s := range ss {
				if s.WireID > 0 && s.WireID <= 0xffffffff {
					services[uint32(s.WireID)] = s.NameEN
				}
			}
			return nil
		})
		return filters, services, err
	}
}

// FilterName implements analytics.Catalog.
func (c *catalogNames) FilterName(id uint16) (string, bool) {
	snap := c.cur.Load()
	if snap == nil {
		return "", false
	}
	n, ok := snap.filters[id]
	return n, ok && n != ""
}

// ServiceName implements analytics.Catalog.
func (c *catalogNames) ServiceName(id uint32) (string, bool) {
	snap := c.cur.Load()
	if snap == nil {
		return "", false
	}
	n, ok := snap.services[id]
	return n, ok && n != ""
}

// renew asks the loader for the snapshot, which starts a load when it is missing or stale. Only a request that finds no snapshot at
// all waits, and for catalogColdWait at most; the answer is ignored, because names are read from cur.
func (c *catalogNames) renew(ctx context.Context, tenant uuid.UUID) {
	c.tenant.Store(&tenant)
	ctx, cancel := context.WithTimeout(ctx, catalogColdWait)
	defer cancel()
	if _, err := c.loader.Get(ctx); errors.Is(err, cachex.ErrStale) {
		// Every reload since the last good snapshot has failed for too long: say no name rather than an old one.
		c.cur.Store(nil)
	}
}

// namedPort renews the names before the first step of every statistics request, which is its LoadAccess.
type namedPort struct {
	api.AnalyticsPort
	cat *catalogNames
}

func (p namedPort) LoadAccess(ctx context.Context, tenant uuid.UUID) (analytics.Access, error) {
	p.cat.renew(ctx, tenant)
	return p.AnalyticsPort.LoadAccess(ctx, tenant)
}
