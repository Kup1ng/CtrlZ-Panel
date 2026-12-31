package analytics

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// ClientKey names one client of one Endpoint by the hash of its label, which is what a log row carries (R16).
type ClientKey struct {
	EndpointID uuid.UUID
	Hash       uuid.UUID // the 16 bytes of the ClientHash
}

// ClientRef is what a clients row says to the reader.
type ClientRef struct {
	ID         uuid.UUID
	EndpointID uuid.UUID
	Hash       uuid.UUID
	Label      string
	Alias      string
}

// Names are the names of the ids of one answer, resolved in Postgres under row level security. An id that is not in a map is
// not the tenant's or is gone, and the answer shows it as deleted (8.2).
type Names struct {
	Endpoints map[uuid.UUID]string
	Profiles  map[uuid.UUID]string
	Rules     map[uuid.UUID]string
	Clients   map[ClientKey]ClientRef
}

// NameQuery is what to resolve: at most 1,000 of each kind.
type NameQuery struct {
	Endpoints []uuid.UUID
	Profiles  []uuid.UUID
	Rules     []uuid.UUID
	Clients   []ClientKey
}

// maxNames is the number of keys of one kind one statement resolves (6.2).
const maxNames = 1000

// Directory is the reader's way to Postgres. Every method is one transaction of the tenant (`store.WithTenant`) that is closed
// before it returns, so the reader never holds a connection while it waits for ClickHouse. The tenant argument is the
// Scope's; it is never taken from a request.
type Directory interface {
	Access(ctx context.Context, tenant uuid.UUID) (Access, error)
	// ClientsByID reads the clients rows of the ids; an id that is not the tenant's is absent.
	ClientsByID(ctx context.Context, tenant uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]ClientRef, error)
	Names(ctx context.Context, tenant uuid.UUID, q NameQuery) (Names, error)
}

// StoreDirectory is the Directory over the store.
type StoreDirectory struct{ Store *store.Store }

// Access implements Directory.
func (d StoreDirectory) Access(ctx context.Context, tenant uuid.UUID) (Access, error) {
	var row store.AnalyticsAccessRow
	err := d.Store.WithTenant(ctx, tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) error {
		var err error
		row, err = tx.AnalyticsAccess()
		return err
	})
	if err != nil {
		return Access{}, mapStoreErr(err)
	}
	a := Access{
		RawDays: row.RawDays, AggMonths: row.AggMonths, HomeCountries: row.HomeCountries,
		Endpoints: map[uuid.UUID]FloorTimes{}, Levels: row.EndpointLevels, Gaps: row.Gaps, OwnGaps: row.OwnGaps, IngestState: row.IngestState, IngestSilent: row.IngestSilent,
		NewestTS: row.NewestTS, MaxRealtime: row.MaxRealtime, LogRowsPerDay: row.LogRowsPerDay,
	}
	for _, c := range row.LogCuts {
		a.LogCuts = append(a.LogCuts, LogCut{Day: c.Day, Reason: c.Reason})
	}
	for _, f := range row.Floors {
		ft := a.Tenant
		if f.EndpointID != uuid.Nil {
			ft = a.Endpoints[f.EndpointID]
		}
		if f.Scope == "raw" {
			ft.Raw = laterOf(ft.Raw, f.ClearedAt)
		} else {
			ft.All = laterOf(ft.All, f.ClearedAt)
		}
		if f.EndpointID != uuid.Nil {
			a.Endpoints[f.EndpointID] = ft
		} else {
			a.Tenant = ft
		}
	}
	return a, nil
}

// ClientsByID implements Directory.
func (d StoreDirectory) ClientsByID(ctx context.Context, tenant uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]ClientRef, error) {
	out := map[uuid.UUID]ClientRef{}
	if len(ids) == 0 {
		return out, nil
	}
	err := d.Store.WithTenant(ctx, tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) error {
		for _, id := range ids {
			ep, hash, label, ok, err := tx.AnalyticsClientByID(id)
			if err != nil {
				return err
			}
			if ok {
				out[id] = ClientRef{ID: id, EndpointID: ep, Hash: hash, Label: label}
			}
		}
		return nil
	})
	if err != nil {
		return nil, mapStoreErr(err)
	}
	return out, nil
}

// Names implements Directory.
func (d StoreDirectory) Names(ctx context.Context, tenant uuid.UUID, q NameQuery) (Names, error) {
	out := Names{Clients: map[ClientKey]ClientRef{}}
	err := d.Store.WithTenant(ctx, tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) error {
		var err error
		if out.Endpoints, err = tx.AnalyticsEndpointNames(q.Endpoints); err != nil {
			return err
		}
		if out.Profiles, err = tx.AnalyticsProfileNames(q.Profiles); err != nil {
			return err
		}
		if out.Rules, err = tx.AnalyticsRuleLabels(q.Rules); err != nil {
			return err
		}
		keys := make([]store.ClientKey, len(q.Clients))
		for i, k := range q.Clients {
			keys[i] = store.ClientKey{EndpointID: k.EndpointID, Hash: k.Hash}
		}
		found, err := tx.AnalyticsClientsByHash(keys)
		if err != nil {
			return err
		}
		for k, n := range found {
			ck := ClientKey{EndpointID: k.EndpointID, Hash: k.Hash}
			out.Clients[ck] = ClientRef{ID: n.ID, EndpointID: k.EndpointID, Hash: ck.Hash, Label: n.Label, Alias: n.Alias}
		}
		return nil
	})
	if err != nil {
		return Names{}, mapStoreErr(err)
	}
	return out, nil
}

// mapStoreErr keeps a client that left as itself and turns every other store failure into ErrUnavailable, which the page
// shows as maintenance; the store's own errors carry no detail to lose (store.sanitize).
func mapStoreErr(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return ErrUnavailable
}
