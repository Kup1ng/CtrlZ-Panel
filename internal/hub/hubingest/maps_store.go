package hubingest

import (
	"context"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// MapsStore is the store's read of the maps.
type MapsStore interface {
	HubIngestMaps(ctx context.Context) (store.HubIngestMapsRows, error)
}

// StoreSource reads the maps through the store, on the ingest pool.
func StoreSource(s MapsStore, now func() time.Time) Source { return storeSource{s, now} }

type storeSource struct {
	s   MapsStore
	now func() time.Time
}

func (a storeSource) ReadMaps(ctx context.Context) (*Maps, error) {
	// The time is taken before the read: maps_at then names a moment the snapshot is not older than, which is the safe side for the purge that
	// waits for a piece judged after a clear (a clear that commits during the read is after maps_at, so the piece is not taken for one that saw it).
	at := a.now()
	r, err := a.s.HubIngestMaps(ctx)
	if err != nil {
		return nil, err
	}
	return convertMaps(at, r), nil
}
