package store

// The statement of `ctrlz catalog load-fixture` that is its own (P4 6.3). The fixture becomes a catalog version through the importer's own
// methods (CatalogVersionStage, CatalogFilterTableAdd, CatalogFileAdd, CatalogRewriteAdd, CatalogVersionBuilt and CatalogRelease, which takes the
// release lock), so that the loader and the worker cannot disagree on how a version is made current. What stays here is the one lookup the importer
// does not need: the fixture names a filter and a mode by wire id, and the rows are keyed by the seed's ids. Lab and development only.

const qFixtureFilterModeOf = `SELECT f.id, m.mode FROM ctrlz.catalog_filter f JOIN ctrlz.catalog_filter_mode m ON m.filter_id = f.id WHERE f.wire_id = $1 AND m.wire_id = $2`

// FixtureFilterMode names the filter and the mode of a pair of wire ids; found is false for a pair the seed does not have.
func (g GlobalTx) FixtureFilterMode(filterWire, modeWire int) (filter, mode string, found bool, err error) {
	found, err = notFound(g.tx.QueryRow(g.ctx, qFixtureFilterModeOf, int32(filterWire), int32(modeWire)).Scan(&filter, &mode))
	return filter, mode, found, err
}
