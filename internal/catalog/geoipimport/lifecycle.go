package geoipimport

import (
	"context"
	"encoding/hex"
	"errors"
	"os"

	"github.com/google/uuid"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/geoip"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// What a person does with a revision of this source, and the undo of OPS's `:rollback` (10.1). The request machinery of the catalogue
// (the admin's accept and reject, 15.1) is another package's; it calls Accept and Reject for a revision of the source `dbip`, which this
// package alone knows how to release, because a revision of this source is three files and not a table of names.

var (
	// ErrNotFound is returned for a revision that is not a revision of this source.
	ErrNotFound = errors.New("geoipimport: no such revision of the geoip source")
	// ErrNotHeld is returned for a revision that is not waiting for a person.
	ErrNotHeld = errors.New("geoipimport: the revision is not held")
)

// heldRevision reads a held revision of this source with its three rows.
func (im *Importer) heldRevision(ctx context.Context, id uuid.UUID) (snap snapshot, rows map[geoip.Kind]row, err error) {
	if snap, err = im.load(ctx); err != nil {
		return snap, nil, err
	}
	err = im.db.Do(ctx, func(tx Tx) error {
		rows = nil
		rev, ok, err := tx.CatalogRevisionGet(id)
		if err != nil {
			return err
		}
		if !ok || rev.SourceID != SourceID {
			return ErrNotFound
		}
		if rev.State != "held" {
			return ErrNotHeld
		}
		list, err := tx.GeoipVersionsOfRevision(id)
		if err != nil {
			return err
		}
		rows = setOf(toRows(list))
		return nil
	})
	return snap, rows, err
}

// filesOpen says the three files of a set of rows are in the directory and are what a reader opens for their kinds.
func (im *Importer) filesOpen(set map[geoip.Kind]row) bool {
	if set == nil {
		return false
	}
	for _, k := range kinds() {
		m, err := geoip.OpenActive(im.dir, geoip.FileName(k, hexOf(set[k])), k)
		if err != nil {
			return false
		}
		_ = m.Close()
	}
	return true
}

// Accept releases a held revision on the word of the admin `by`. The files must still be there: a held revision's files are kept with its
// rows, and a sweep that lost them leaves Failed(files_missing) and the revision held, so the admin can reject it and wait for the next month.
func (im *Importer) Accept(ctx context.Context, id, by uuid.UUID) (updates.Result, error) {
	snap, rows, err := im.heldRevision(ctx, id)
	if err != nil {
		return updates.Result{}, err
	}
	if !im.filesOpen(rows) {
		return updates.Failed(updates.CodeFilesMissing), nil
	}
	err = im.db.Do(ctx, func(tx Tx) error {
		if err := replaceHeld(tx, snap.revs, id); err != nil {
			return err
		}
		if err := rotate(tx, snap.revs, id); err != nil {
			return err
		}
		if _, err := tx.CatalogRevisionSetState(id, "accepted", nil, by); err != nil {
			return err
		}
		if err := activate(tx, rows); err != nil {
			return err
		}
		if err := tx.CatalogPublicSourceSet(SourceID, rows[geoip.KindCity].version); err != nil {
			return err
		}
		return tx.CatalogSourceChecked(SourceID, "ok", 0, nil, nil, false, nil)
	})
	if err != nil {
		return updates.Result{}, err
	}
	im.log.Info("geoip revision accepted", logattr.ID("revision", id))
	v, _, err := im.syncPublished(ctx, &updates.Manifest{}, true)
	if err != nil {
		return im.publishResult(err)
	}
	return updates.Activated(v), nil
}

// Reject drops a held revision with its files' rows (6.3). The content is not offered again until the admin reopens it.
func (im *Importer) Reject(ctx context.Context, id, by uuid.UUID) error {
	if _, _, err := im.heldRevision(ctx, id); err != nil {
		return err
	}
	return im.db.Do(ctx, func(tx Tx) error {
		if _, err := tx.CatalogRevisionSetState(id, "rejected", nil, by); err != nil {
			return err
		}
		if err := deleteRows(tx, id); err != nil {
			return err
		}
		return tx.CatalogSourceChecked(SourceID, "ok", 0, nil, nil, false, nil)
	})
}

// Rollback is 10.1: one transaction makes the rows of the newest `previous` revision active, that revision `accepted` and the newer one
// `rejected` (so the bad month is not offered again and the next one is), and deletes the newer one's rows. Then active.json is written and
// the older files are signed again under a new version, which the nodes take because it is newer (an empty manifest, so no panel clock
// enters the version). Without a previous revision and its files nothing is touched and the answer is Failed(files_missing): the
// request vocabulary of OPS 6.6 has no `nothing_to_restore`, and a rollback with nothing to go back to is a set of files that is missing.
func (im *Importer) Rollback(ctx context.Context) (updates.Result, error) {
	snap, err := im.load(ctx)
	if err != nil {
		return updates.Result{}, err
	}
	acc := snap.byState("accepted")
	if acc == nil {
		return updates.Failed(updates.CodeFilesMissing), nil
	}
	// rotate deletes the rows of the older `previous` revisions but leaves their state, and the order is by fetched_at (a bundle's own date),
	// so the newest one by date may be a revision with no rows left. The one to go back to is the newest that still holds its three rows.
	var prev *store.CatalogRevision
	var prevRows map[geoip.Kind]row
	err = im.db.Snapshot(ctx, func(tx Tx) error {
		prev, prevRows = nil, nil
		for i := range snap.revs {
			if snap.revs[i].State != "previous" {
				continue
			}
			list, err := tx.GeoipVersionsOfRevision(snap.revs[i].ID)
			if err != nil {
				return err
			}
			if set := setOf(toRows(list)); set != nil {
				prev, prevRows = &snap.revs[i], set
				return nil
			}
		}
		return nil
	})
	if err != nil {
		return updates.Result{}, err
	}
	if prev == nil || !im.filesOpen(prevRows) {
		return updates.Failed(updates.CodeFilesMissing), nil
	}
	err = im.db.Do(ctx, func(tx Tx) error {
		if _, err := tx.CatalogRevisionSetState(acc.ID, "rejected", nil, uuid.Nil); err != nil {
			return err
		}
		if _, err := tx.CatalogRevisionSetState(prev.ID, "accepted", nil, uuid.Nil); err != nil {
			return err
		}
		if err := activate(tx, prevRows); err != nil {
			return err
		}
		if err := deleteRows(tx, acc.ID); err != nil {
			return err
		}
		if err := tx.CatalogPublicSourceSet(SourceID, prevRows[geoip.KindCity].version); err != nil {
			return err
		}
		return tx.CatalogSourceChecked(SourceID, "ok", 0, nil, nil, false, nil)
	})
	if err != nil {
		return updates.Result{}, err
	}
	im.log.Info("geoip rolled back", logattr.ID("revision", prev.ID))
	v, _, err := im.syncPublished(ctx, &updates.Manifest{}, true)
	if err != nil {
		return im.publishResult(err)
	}
	return updates.Activated(v), nil
}

// ResignCheck is the check of p6-ops 6.2 item 9 that lets the worker sign the active geoip files again: the directory of the active bundle
// must hold exactly the files of the active rows, by hash. A bundle that does not (the rows moved on, or the files were changed) is
// not signed again under a new date.
func (im *Importer) ResignCheck(ctx context.Context, kind updates.Kind, dir string) error {
	if kind != signv1.Kind_KIND_GEOIP {
		return errors.New("geoipimport: not the geoip kind")
	}
	var rows []row
	if err := im.db.Do(ctx, func(tx Tx) error {
		act, err := tx.GeoipVersionsActive()
		rows = toRows(act)
		return err
	}); err != nil {
		return err
	}
	set := setOf(rows)
	if set == nil || !bundleMatches(dir, set) {
		return errors.New("geoipimport: the bundle is not the active rows")
	}
	return nil
}

// Maintain is the hourly step, and the first step at start (3.3, 10.1). The active.json and the engine's bundle are brought in step with the
// rows while they differ; the rows of revisions that no longer hold a place are deleted; and the files that no row names are removed once
// they are an hour old. It repairs what a crash between two steps of an import left, and does nothing on a healthy system.
func (im *Importer) Maintain(ctx context.Context) error {
	_, _, err := im.MaintainPublished(ctx)
	return err
}

// Waits says whether a month is held for a person now. The worker asks before it takes a held note off the class row of the engine: the
// publish of an accepted month can be repaired while the next one already waits.
func (im *Importer) Waits(ctx context.Context) (bool, error) {
	snap, err := im.load(ctx)
	if err != nil {
		return false, err
	}
	return snap.byState("held") != nil, nil
}

// MaintainPublished is Maintain that also says whether it published a bundle and which version. The worker needs it because the repair of a
// publish an admin's accept could not finish happens here and nowhere else, and the class row of the engine (which that failure marked) can
// only be cleared by someone who knows the repair worked (GEOW-r4-1).
func (im *Importer) MaintainPublished(ctx context.Context) (version uint64, published bool, err error) {
	var errs []error
	version, published, err = im.syncPublished(ctx, &updates.Manifest{}, false)
	if err != nil {
		errs = append(errs, err)
	}
	if err := im.sweepRows(ctx); err != nil {
		errs = append(errs, err)
	}
	if err := im.sweepFiles(ctx); err != nil {
		errs = append(errs, err)
	}
	return version, published, errors.Join(errs...)
}

// sweepRows keeps the rows of the accepted, the held and the newest previous revision that still holds its rows, and every active row, and
// deletes the others: a row of a rejected revision, of an older previous one, or of none.
func (im *Importer) sweepRows(ctx context.Context) error {
	// A snapshot, because the revisions and the rows are two reads: under read committed an import that committed between them leaves a
	// revision with rows in `all` and no entry in `revs`, and the loop below would delete the rows of a revision it never saw.
	return im.db.Snapshot(ctx, func(tx Tx) error {
		revs, err := tx.CatalogRevisionsOf(SourceID, revisionsKept)
		if err != nil {
			return err
		}
		all, err := tx.GeoipVersionList()
		if err != nil {
			return err
		}
		byRev := map[uuid.UUID][]store.GeoipVersion{}
		for _, v := range all {
			byRev[v.RevisionID] = append(byRev[v.RevisionID], v)
		}
		keep := map[uuid.UUID]bool{}
		previous := false
		for _, r := range revs { // newest first
			switch r.State {
			case "accepted", "held":
				keep[r.ID] = true
			case "previous":
				// The same rule as Rollback: the first previous revision that holds a full set, not the first one met. rotate leaves the
				// state of older previous revisions with no rows, and the listing is by a bundle's own date, so a rowless one can list
				// ahead of the one a rollback would go back to.
				if !previous && setOf(toRows(byRev[r.ID])) != nil {
					keep[r.ID], previous = true, true
				}
			}
		}
		for _, v := range all {
			if v.Active || keep[v.RevisionID] {
				continue
			}
			if _, err := tx.GeoipVersionDelete(v.ID); err != nil {
				return err
			}
		}
		return nil
	})
}

// sweepFiles removes the files of the directory that no row names, when they are older than the grace. A name that is not one the importer
// makes is left alone.
func (im *Importer) sweepFiles(ctx context.Context) error {
	var rows []row
	if err := im.db.Do(ctx, func(tx Tx) error {
		all, err := tx.GeoipVersionList()
		rows = toRows(all)
		return err
	}); err != nil {
		return err
	}
	root, err := os.OpenRoot(im.dir)
	if err != nil {
		return wrapf("the geoip directory cannot be opened", err)
	}
	defer root.Close()
	entries, err := listDir(root)
	if err != nil {
		return wrapf("the geoip directory cannot be read", err)
	}
	keep := named(rows)
	now := im.now()
	var errs []error
	for _, e := range entries {
		if keep[e.name] || !sweepable(e.name) || now.Sub(e.mod) < graceKeep {
			continue
		}
		if err := root.RemoveAll(e.name); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func hexOf(r row) string {
	return hex.EncodeToString(r.sha)
}
