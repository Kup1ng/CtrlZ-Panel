package hubingest

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// What the writer judges a row by (5.4): which tenant owns an Endpoint, what state and retention the tenant has, the floors that
// Clear Analytics and a lowered retention set, and which nodes may still be read. They are read together from Postgres every 30 s on
// the ingest pool's one connection, and once more on a miss at most every 5 s, so a new Endpoint's first rows do not wait for the tick
// and a flood of unknown ids cannot turn into a flood of reads.
const (
	MapsEvery = 30 * time.Second
	MissEvery = 5 * time.Second
)

// TenantInfo is the part of a tenant row that judging needs.
type TenantInfo struct {
	Status          string // active, suspended, deleting
	RawRetentionDay int
	AggMonths       int
	// LogRowsPerDay is the effective ceiling of the account's log rows from one node in one UTC day, as LogRowCost counts them, and for
	// rows past the split budget by the stored names where that is more (5.6). Zero keeps no log rows.
	LogRowsPerDay uint32
}

// Floor is one row of analytics_read_floors: nothing before ClearedAt is to be stored. A zero Endpoint is the tenant-wide floor.
type Floor struct {
	Tenant, Endpoint uuid.UUID
	Scope            string // raw or all
	ClearedAt        time.Time
}

// Maps is one consistent read of the tables above.
type Maps struct {
	At        time.Time
	Endpoints map[uuid.UUID]uuid.UUID // Endpoint to tenant
	Tenants   map[uuid.UUID]TenantInfo
	Nodes     map[uuid.UUID]string // node to status
	floors    map[floorKey]time.Time
}

type floorKey struct {
	tenant, endpoint uuid.UUID
	raw              bool
}

// NewMaps builds a Maps from the rows a store read.
func NewMaps(at time.Time, endpoints map[uuid.UUID]uuid.UUID, tenants map[uuid.UUID]TenantInfo, nodes map[uuid.UUID]string, floors []Floor) *Maps {
	m := &Maps{At: at, Endpoints: endpoints, Tenants: tenants, Nodes: nodes, floors: make(map[floorKey]time.Time, len(floors))}
	for _, f := range floors {
		k := floorKey{f.Tenant, f.Endpoint, f.Scope == "raw"}
		if old, ok := m.floors[k]; !ok || f.ClearedAt.After(old) {
			m.floors[k] = f.ClearedAt
		}
	}
	return m
}

// Floor is the latest time before which nothing of the Endpoint is stored. Raw rows are held back by a floor of either scope, and the
// counters by a floor of scope all only: a decrease of the raw retention hides raw rows and leaves the counters of the same days.
func (m *Maps) Floor(tenant, endpoint uuid.UUID, raw bool) time.Time {
	var out time.Time
	for _, k := range [...]floorKey{{tenant, uuid.Nil, false}, {tenant, endpoint, false}, {tenant, uuid.Nil, true}, {tenant, endpoint, true}} {
		if k.raw && !raw {
			continue
		}
		if t, ok := m.floors[k]; ok && t.After(out) {
			out = t
		}
	}
	return out
}

// Source reads the maps. *store.Store does, through HubIngestMaps.
type Source interface {
	ReadMaps(ctx context.Context) (*Maps, error)
}

// Holder keeps the current maps and refreshes them.
type Holder struct {
	src Source
	now func() time.Time

	cur atomic.Pointer[Maps]
	// mu guards prev and lastMiss and orders what is published; it is never held across the read. lastMiss is when a miss last caused one.
	mu       sync.Mutex
	lastMiss stamp
	prev     *Maps // the read before cur, for the rule of two reads in a row (Gone)
}

// NewHolder makes a holder with no maps.
func NewHolder(src Source, now func() time.Time) *Holder {
	return &Holder{src: src, now: now}
}

// Current is the maps in use; nil before the first read.
func (h *Holder) Current() *Maps { return h.cur.Load() }

// Refresh reads the maps now.
func (h *Holder) Refresh(ctx context.Context) error {
	m, err := h.src.ReadMaps(ctx) // outside the mutex: no lock is held across the database
	if err != nil {
		return err
	}
	h.publish(m)
	return nil
}

// publish makes m the current maps. Two reads can be in flight (the tick and a miss), so a read that began before the current one is
// dropped and a newer one is never replaced by an older one.
func (h *Holder) publish(m *Maps) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if cur := h.cur.Load(); cur != nil && m.At.Before(cur.At) {
		return
	}
	h.prev = h.cur.Load()
	h.cur.Store(m)
}

// RefreshOnMiss refreshes when the last refresh caused by a miss was at least MissEvery ago, and says whether it read.
func (h *Holder) RefreshOnMiss(ctx context.Context) bool {
	h.mu.Lock()
	now := h.now()
	if !h.lastMiss.t.IsZero() && now.Sub(h.lastMiss.t) < MissEvery {
		h.mu.Unlock()
		return false
	}
	h.lastMiss.t = now
	h.mu.Unlock()
	return h.Refresh(ctx) == nil
}

// Gone is the nodes whose WAL is not to be read any more: revoked now, or absent from two reads in a row (5.3). The second rule gives
// a node that was removed after its drain time to finish, and a read that missed a row by a race never ends a WAL.
func (h *Holder) Gone(known []uuid.UUID) []uuid.UUID {
	m := h.cur.Load()
	if m == nil {
		return nil
	}
	h.mu.Lock()
	prev := h.prev
	h.mu.Unlock()
	var out []uuid.UUID
	for _, n := range known {
		st, ok := m.Nodes[n]
		switch {
		case ok && st == "revoked":
			out = append(out, n)
		case !ok && prev != nil:
			if _, was := prev.Nodes[n]; !was {
				out = append(out, n)
			}
		}
	}
	return out
}

// Run refreshes every MapsEvery until ctx ends.
func (h *Holder) Run(ctx context.Context, onErr func(error)) {
	t := time.NewTicker(MapsEvery)
	defer t.Stop()
	for {
		if err := h.Refresh(ctx); err != nil && onErr != nil {
			onErr(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
