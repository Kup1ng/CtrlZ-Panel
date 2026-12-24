package importer

import (
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/build"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Counts is the JSON of catalog_revisions.counts as the worker writes it. It is exported for one reader, the admin API, whose test marshals it and
// reads it back through the admin's own decoder: the two sides each passed alone against a key the other did not use (INT19-r1-3).
type Counts = counts

// ReadOverrides is what the next build makes of the override rows, for the contract test of the admin routes (INT19-r1-1, r1-2): the test writes
// rows through the routes and reads them here, so a key or a value the routes write and the build cannot read fails there and not in production.
// known maps a slug to the wire id already recorded for it. It returns the build's inputs and the issues the build report would carry.
func ReadOverrides(rows []store.CatalogOverride, known map[string]uint32) (build.Overrides, []string) {
	o := readOverrides(rows, known)
	return o.build, o.issues
}
