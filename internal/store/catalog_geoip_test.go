package store_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// P1 (p6-catalog 10.1): the rows of a revision are listed by it and deleted one by one, an active row is never deleted, and only the worker
// may delete. Container test: it runs on GitHub (D69).
func TestGeoipRowsOfARevisionAreListedAndDeletedUnlessActive(t *testing.T) {
	ctx, db := p6Setup(t)
	worker := db.Store(ctx, t, store.RoleWorker)
	admin := db.Store(ctx, t, store.RoleAdmin)
	var rev, other uuid.UUID
	var ids [3]uuid.UUID
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if err := g.CatalogSourceEnsure("dbip", "geoip"); err != nil {
			return err
		}
		var err error
		if rev, err = g.CatalogRevisionInsert(store.CatalogRevisionNew{SourceID: "dbip", SHA256: digest("rev-1"), Origin: "online", State: "accepted"}); err != nil {
			return err
		}
		if other, err = g.CatalogRevisionInsert(store.CatalogRevisionNew{SourceID: "dbip", SHA256: digest("rev-2"), Origin: "online", State: "previous"}); err != nil {
			return err
		}
		for i, k := range []string{"city", "country", "asn"} {
			if ids[i], err = g.GeoipVersionAdd(k, "2026-12", digest("f"+k), rev, nil); err != nil {
				return err
			}
		}
		_, err = g.GeoipVersionAdd("asn", "2026-11", digest("old"), other, nil)
		return err
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		rows, err := g.GeoipVersionsOfRevision(rev)
		if err != nil || len(rows) != 3 || rows[0].Kind != "asn" || rows[1].Kind != "city" || rows[2].Kind != "country" {
			t.Fatalf("rows of the revision: %+v %v", rows, err)
		}
		for _, r := range rows {
			if r.RevisionID != rev || r.Active {
				t.Errorf("row %+v", r)
			}
		}
		if all, err := g.GeoipVersionList(); err != nil || len(all) != 4 {
			t.Errorf("all rows: %d %v", len(all), err)
		}
		if ok, err := g.GeoipVersionActivate(ids[1], "country"); err != nil || !ok {
			t.Fatalf("activate: %v %v", ok, err)
		}
		// The active row stays, an inactive one goes, and a second delete of it finds nothing.
		if ok, err := g.GeoipVersionDelete(ids[1]); err != nil || ok {
			t.Errorf("the active row was deleted: %v %v", ok, err)
		}
		if ok, err := g.GeoipVersionDelete(ids[0]); err != nil || !ok {
			t.Errorf("an inactive row was not deleted: %v %v", ok, err)
		}
		if ok, err := g.GeoipVersionDelete(ids[0]); err != nil || ok {
			t.Errorf("a row was deleted twice: %v %v", ok, err)
		}
		return nil
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if rows, _ := g.GeoipVersionsOfRevision(rev); len(rows) != 2 {
			t.Errorf("rows left: %d", len(rows))
		}
		if rows, _ := g.GeoipVersionsOfRevision(other); len(rows) != 1 {
			t.Errorf("the other revision's row was touched: %d", len(rows))
		}
		return nil
	})
	if err := admin.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, err := g.GeoipVersionDelete(ids[2])
		return err
	}); !errors.Is(err, store.ErrPermission) {
		t.Errorf("the admin deleted a geoip row: %v", err)
	}
}
