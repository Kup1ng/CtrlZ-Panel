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
	r, err := a.s.HubIngestMaps(ctx)
	if err != nil {
		return nil, err
	}
	return convertMaps(a.now(), r), nil
}
