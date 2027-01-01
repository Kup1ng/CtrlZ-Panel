package hubingest

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	wa "github.com/Kup1ng/CtrlZ-Panel/internal/worker/analytics"
)

// The night of 11.6 ("1,000 purges"): the real janitor against the real server over the loaded tables. Its Postgres side is held by
// memory here, since what takes the time of a night is the server's deletes and mask rewrites; the Postgres statements of the
// janitor run against a real Postgres in internal/worker/analytics/tracetest.

// nightStore holds the open purges of the run. A method a night does not call is nil and would panic.
type nightStore struct {
	wa.Store
	now    time.Time
	open   []store.PurgeRow
	mu     sync.Mutex
	masked []store.PurgeRow
	alerts atomic.Int64
}

func (s *nightStore) OpenPurges(context.Context, int) ([]store.PurgeRow, error) {
	return append([]store.PurgeRow(nil), s.open...), nil
}
func (s *nightStore) JudgedFrom(context.Context) ([]store.IngestJudged, error) {
	return []store.IngestJudged{{Stream: "logs", JudgedFrom: s.now}, {Stream: "counters", JudgedFrom: s.now}}, nil
}
func (s *nightStore) Access(context.Context, uuid.UUID) (store.PurgeAccess, bool, error) {
	return store.PurgeAccess{}, true, nil
}
func (s *nightStore) Applied(context.Context, uuid.UUID, uuid.UUID, time.Time, time.Time) error {
	return nil
}
func (s *nightStore) Mask(_ context.Context, tenant, id uuid.UUID, at, _ time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.masked = append(s.masked, store.PurgeRow{Tenant: tenant, ID: id, MaskedAt: at})
	return true, nil
}
func (s *nightStore) MaskedPurges(context.Context, int) ([]store.PurgeRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]store.PurgeRow(nil), s.masked...), nil
}
func (s *nightStore) DuePurges(context.Context, time.Time, int) ([]store.PurgeRow, error) {
	return nil, nil
}
func (s *nightStore) Settle(context.Context, time.Time, time.Time) error { return nil }
func (s *nightStore) StalePurges(context.Context, time.Time, int) ([]store.PurgeRow, error) {
	return nil, nil
}
func (s *nightStore) Done(context.Context, uuid.UUID, uuid.UUID, time.Time) error { return nil }
func (s *nightStore) DeleteDone(context.Context, time.Time) (int, error)          { return 0, nil }
func (s *nightStore) Alert(context.Context, wa.AlertKind, uuid.UUID) error {
	s.alerts.Add(1)
	return nil
}

// nightCH counts the statements of the night by their kind.
type nightCH struct {
	wa.CH
	deletes, masks atomic.Int64
}

func (c *nightCH) Exec(ctx context.Context, q string, args ...any) error {
	if strings.HasPrefix(q, "DELETE") {
		c.deletes.Add(1)
	} else {
		c.masks.Add(1)
	}
	return c.CH.Exec(ctx, q, args...)
}

// nightOfPurges clears the older two thirds of the history for Endpoints of every account, half of them with every table and half the
// raw log only, runs one night and logs how long it took.
//
// Mutations: a DELETE that misses a table of the scope or takes rows of the other scope's tables; one that reaches another Endpoint
// or rows after the bound; a night that leaves purges unmasked.
func (e *readEnv) nightOfPurges(t *testing.T, lab *chLab) {
	t.Helper()
	now := time.Now().UTC()
	before := now.AddDate(0, 0, -10)
	st := &nightStore{now: now}
	var all, rawOnly, kept []string
	for k := range e.shape.endpoints {
		for i, tn := range e.tenants {
			switch ep := tn.eps[k]; {
			case len(st.open) >= e.shape.purges:
				kept = append(kept, ep.String())
			default:
				scope := store.FloorScopeAll
				if (i+k)%2 == 1 {
					scope = store.FloorScopeRaw
					rawOnly = append(rawOnly, ep.String())
				} else {
					all = append(all, ep.String())
				}
				st.open = append(st.open, store.PurgeRow{Tenant: tn.id, ID: uuid.New(), Endpoint: ep, Scope: scope,
					Reason: store.PurgeReasonClear, BeforeTS: before, RaisedAt: now.Add(-time.Hour)})
			}
		}
	}
	conn, err := wa.Connect(lab.addr, "ctrlz_janitor", lab.pw["janitor"], nil)
	if err != nil {
		t.Fatal(err)
	}
	ch := &nightCH{CH: conn}
	poll, limit := 200*time.Millisecond, 10*time.Minute
	if e.shape.full {
		// The janitor's own poll of a mutation: the night is as long as it would be.
		poll, limit = 0, 20*time.Minute
	}
	j, err := wa.New(wa.Config{Store: st, CH: ch, Log: slog.New(slog.NewJSONHandler(io.Discard, nil)), Poll: poll})
	if err != nil {
		t.Fatal(err)
	}
	// Rows of the kept history that must outlive the night, by table.
	left := func(table analytics.Table, eps []string, older bool) uint64 {
		op := "<"
		if !older {
			op = ">="
		}
		return e.reference("SELECT count() FROM ctrlz."+string(table)+" WHERE has(?, toString(endpoint_id)) AND "+analytics.TimeColumn(table)+
			" "+op+" "+analytics.TimeBound(table, "?"), eps, u32Time(analytics.Floor(table, before)))
	}
	keptBefore := map[analytics.Table]uint64{}
	for _, table := range analytics.Tables(store.FloorScopeAll) {
		if table != analytics.TableRaw && len(rawOnly) > 0 {
			keptBefore[table] = left(table, rawOnly, true)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	from := time.Now()
	err = j.Night(ctx)
	took := time.Since(from)
	if err != nil {
		t.Errorf("the night: %v", err)
	}
	t.Logf("LOAD janitor purges=%d with_every_table=%d deletes=%d mask_rewrites=%d masked=%d alerts=%d seconds=%.1f", len(st.open), len(all),
		ch.deletes.Load(), ch.masks.Load(), len(st.masked), st.alerts.Load(), took.Seconds())
	if len(st.masked) != len(st.open) || len(st.open) != e.shape.purges {
		t.Errorf("%d of %d purges were masked, want %d", len(st.masked), len(st.open), e.shape.purges)
	}
	for _, table := range analytics.Tables(store.FloorScopeAll) {
		cleared := all
		if table == analytics.TableRaw {
			cleared = append(append([]string(nil), all...), rawOnly...)
		}
		if n := left(table, cleared, true); n != 0 {
			t.Errorf("%s holds %d cleared rows after the night", table, n)
		}
		if table != analytics.TableRaw {
			// A raw-only clear leaves the counters and rollups (7.1).
			if n := left(table, rawOnly, true); n != keptBefore[table] {
				t.Errorf("%s: a raw-only clear changed the older rows from %d to %d", table, keptBefore[table], n)
			}
		}
	}
	if left(analytics.TableRaw, all, false) == 0 {
		t.Error("the night removed rows after the bound")
	}
	if len(kept) > 0 && left(analytics.TableRaw, kept, true) == 0 {
		t.Error("the night removed rows of an Endpoint with no purge")
	}
}
