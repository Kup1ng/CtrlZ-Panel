package app

import (
	"log/slog"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/geoipimport"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// WireGeoIPForTest exposes wireGeoIP and gives back the function that hands the importer its engine, which updates.New made after it.
func WireGeoIPForTest(ucfg *updates.Config, dir string, reg *source.Registry, db geoipimport.DB, f *fetcher.Fetcher, online bool, log *slog.Logger) (func(*updates.Engine), error) {
	seam, err := wireGeoIP(ucfg, dir, reg, db, f, online, log)
	if err != nil {
		return nil, err
	}
	return seam.set, nil
}

// WireCatalogForTest exposes wireCatalog on a configuration with no database, so a test can see what the worker registers for a set of
// directories. It says whether the geoip class was given its engine link.
func WireCatalogForTest(ucfg *updates.Config, cfg Config) (geoip bool, err error) {
	_, seam, err := wireCatalog(ucfg, cfg, nil, nil, nil, "")
	return seam != nil, err
}
