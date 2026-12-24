package updates

import (
	"context"
	"path/filepath"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// ActiveBundle says which version of a kind the engine holds as active and where its files are. It is the engine's half of the seam that
// CAT's geoip importer reads (p6-catalog 10.1: "at start and hourly while they differ from the active rows"): the importer compares the
// files of this directory with its own rows, so it needs the engine's word on what the nodes are told, and never reads the bundle rows
// itself. ok is false when the kind has no active version yet.
//
// The directory is joined from the engine's own bundles directory and the version, the way resign does it, and not taken from the row's
// store_ref, so a row that names another place cannot lead a reader out of the tree.
func (e *Engine) ActiveBundle(ctx context.Context, kind Kind) (version uint64, dir string, ok bool, err error) {
	var active *store.Bundle
	err = e.db.Do(ctx, func(tx Tx) error {
		// The whole kind, as resignKind reads it: refused uploads leave failed rows with higher versions above the active one.
		rows, err := tx.BundlesOfKind(KindName(kind), listLimit)
		active = nil
		for i := range rows {
			if rows[i].State == "active" {
				b := rows[i]
				active = &b
				break
			}
		}
		return err
	})
	if err != nil || active == nil || active.Version <= 0 {
		return 0, "", false, err
	}
	v := uint64(active.Version)
	return v, filepath.Join(e.cfg.BundlesDir, filepath.FromSlash(versionDir(kind, v))), true, nil
}
