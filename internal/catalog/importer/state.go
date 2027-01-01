package importer

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// fetchState is fetcher.State over the store: the admin's switch, the time of the last success, the validator of the last body and the hash of the newest
// revision's licence text, read once for each source at the start of a run (6.2).
type fetchState struct{ c *Catalog }

func (s fetchState) Source(ctx context.Context, id string) (fetcher.SourceState, error) {
	var row store.CatalogSource
	var found bool
	var revs []store.CatalogRevision
	if err := s.c.do(ctx, func(tx Tx) (err error) {
		if row, found, err = tx.CatalogSourceGet(id); err != nil || !found {
			return err
		}
		revs, err = tx.CatalogRevisionsOf(id, 1)
		return err
	}); err != nil {
		return fetcher.SourceState{}, err
	}
	var out fetcher.SourceState
	if !found {
		return out, nil // a source the worker has not seen yet is on and was never fetched
	}
	out.Off = !row.Enabled
	if row.LastSuccessAt != nil {
		out.LastSuccess = *row.LastSuccessAt
	} else {
		out.LastSuccess = time.Time{}
	}
	if row.ETag != nil {
		out.ETag = *row.ETag
	}
	if len(revs) > 0 && revs[0].LicenceText != nil {
		h := sha256.Sum256([]byte(*revs[0].LicenceText))
		out.LicenceSHA256 = h[:]
	}
	return out, nil
}
