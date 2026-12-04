package app

import (
	"context"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/api"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The names of the filters and services a statistics list and a log row show for `filter:12` and `service:7` (p5-analytics 8.2). The
// reader asks for a name with no context and no tenant ("the catalog in memory, never a query"), so the api keeps a snapshot of the
// two catalog tables and renews it when it is older than catalogNamesTTL. The renewal happens on the first request after the
// snapshot went stale, in the transaction of that request's own tenant (the tables are global, but every read still goes through
// store.WithTenant); a failure keeps the old snapshot, and a reader with none yet has no label, which the page shows as the bare
// number, so a Postgres that is slow never makes statistics wait for a name.
const catalogNamesTTL = 10 * time.Minute

// catalogLoad reads the two name tables: the English name by wire id. English is the one name the catalog has for every row; the
// page's own language is not known to the reader.
type catalogLoad func(ctx context.Context, tenant uuid.UUID) (filters map[uint16]string, services map[uint32]string, err error)

type catalogNames struct {
	load catalogLoad
	now  func() time.Time

	mu       sync.RWMutex
	filters  map[uint16]string
	services map[uint32]string
	loaded   time.Time
}

func newCatalogNames(st *store.Store, now func() time.Time) *catalogNames {
	return &catalogNames{load: storeCatalogLoad(st), now: now}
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
	c.mu.RLock()
	defer c.mu.RUnlock()
	n, ok := c.filters[id]
	return n, ok && n != ""
}

// ServiceName implements analytics.Catalog.
func (c *catalogNames) ServiceName(id uint32) (string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	n, ok := c.services[id]
	return n, ok && n != ""
}

// renew loads the snapshot when it is missing or stale. Two requests that find it stale may both load; the later one wins and both
// read the same global rows, so nothing is lost and no lock is held across the database call.
func (c *catalogNames) renew(ctx context.Context, tenant uuid.UUID) {
	c.mu.RLock()
	fresh := !c.loaded.IsZero() && c.now().Sub(c.loaded) < catalogNamesTTL
	c.mu.RUnlock()
	if fresh {
		return
	}
	filters, services, err := c.load(ctx, tenant)
	if err != nil {
		return
	}
	c.mu.Lock()
	c.filters, c.services, c.loaded = filters, services, c.now()
	c.mu.Unlock()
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
