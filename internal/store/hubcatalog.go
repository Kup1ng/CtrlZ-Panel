package store

import "context"

// What the hub reads of the catalogue to serve its files and to judge a node's lag (p6-catalog 11.2). The read is one read-only transaction on the
// control pool, and it names no tenant: the catalogue is global.

// HubCatalogFile is one file the hub may serve: the hash that names it on the volume, the size its row says (the hub refuses a file whose fstat size
// differs, 3.3), and the version it belongs to.
type HubCatalogFile struct {
	Hash    []byte
	Size    int64
	Version int64
}

// HubCatalogServed is what the hub serves now: the released version (0 when no version is current) and the files of every version a node may still
// ask for.
type HubCatalogServed struct {
	Released int64
	Files    []HubCatalogFile
}

// Only the version number and state are read from catalog_versions: the row also holds a build report of up to 256 KiB, which a read every few seconds
// has no use for.
const qHubCatalogVersions = `SELECT version, state FROM ctrlz.catalog_versions WHERE state IN ('current', 'previous', 'retired') ORDER BY version DESC LIMIT $1`

// hubCatalogVersionsKept bounds the versions read. The states allow at most one current, one previous and the retired ones whose files the hourly step
// has not yet purged (24 h after retired_at, 6.5); the newest are the ones a node asks for.
const hubCatalogVersionsKept = 8

// HubCatalogServed lists the files of the versions `current`, `previous` and `retired`. A `staged` version is not released, and a `failed` one is the
// one a compensation took out of use: neither is served. A retired version stays until its rows are purged, so a node that was told of it before the
// release can still finish its fetch (6.5).
func (s *Store) HubCatalogServed(ctx context.Context) (out HubCatalogServed, err error) {
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true, Isolation: RepeatableRead}, func(g GlobalTx) error {
		rows, err := g.tx.Query(g.ctx, qHubCatalogVersions, int32(hubCatalogVersionsKept))
		if err != nil {
			return sanitize(err)
		}
		var versions []int64
		for rows.Next() {
			var v int64
			var state string
			if err := rows.Scan(&v, &state); err != nil {
				rows.Close()
				return sanitize(err)
			}
			if state == "current" {
				out.Released = v
			}
			versions = append(versions, v)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return sanitize(err)
		}
		for _, v := range versions {
			tables, err := g.CatalogTablesOf(v)
			if err != nil {
				return err
			}
			for _, t := range tables {
				out.Files = append(out.Files, HubCatalogFile{Hash: t.Hash, Size: t.Size, Version: v})
			}
			files, err := g.CatalogFilesOf(v)
			if err != nil {
				return err
			}
			for _, f := range files {
				out.Files = append(out.Files, HubCatalogFile{Hash: f.Hash, Size: f.Size, Version: v})
			}
		}
		return nil
	})
	return out, err
}
