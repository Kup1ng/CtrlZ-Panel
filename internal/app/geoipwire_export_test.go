package app

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/geoipimport"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/importer"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// WireGeoIPForTest exposes wireGeoIP and gives back the function that hands the importer its engine, which updates.New made after it.
func WireGeoIPForTest(ucfg *updates.Config, cat *importer.Catalog, dir string, reg *source.Registry, db geoipimport.DB, f *fetcher.Fetcher, online bool, log *slog.Logger) (func(*updates.Engine), error) {
	seam, err := wireGeoIP(ucfg, cat, dir, reg, db, f, online, log)
	if err != nil {
		return nil, err
	}
	return seam.set, nil
}

// WireCatalogGeoipForTest exposes wireCatalog on a configuration with no database, so a test can see what the worker registers for a set of
// directories. It says whether the geoip class was given its engine link.
func WireCatalogGeoipForTest(ucfg *updates.Config, cfg Config) (geoip bool, err error) {
	_, seam, err := wireCatalog(ucfg, cfg, nil, nil, nil, secret.String{})
	return seam != nil, err
}

// NewMaintainStepForTest exposes the hourly pacing of the geoip importer's housekeeping with an injected clock.
func NewMaintainStepForTest(run func(context.Context) error, now func() time.Time, every time.Duration) updates.Stepper {
	return &maintainStep{run: run, now: now, every: every}
}

// GeoipMaintainEveryForTest is the period the worker wires.
const GeoipMaintainEveryForTest = geoipMaintainEvery

// GeoipLifecycleForTest is the importer side of the decider a test fakes.
type GeoipLifecycleForTest interface {
	Kind() updates.Kind
	Accept(ctx context.Context, id, by uuid.UUID) (updates.Result, error)
	Reject(ctx context.Context, id, by uuid.UUID) error
}

// ClassSettlerForTest is the engine side of the decider a test fakes.
type ClassSettlerForTest interface {
	SettleDecided(ctx context.Context, kind updates.Kind, version uint64, failed updates.Code) error
}

// NewGeoipDeciderForTest builds the decider over fakes, so its branches run without a container.
func NewGeoipDeciderForTest(gi GeoipLifecycleForTest, settle ClassSettlerForTest) importer.GeoipDecider {
	return geoipDecider{gi: gi, settle: settle}
}

// GeoipMaintainerForTest and RepairSettlerForTest are the two sides of the hourly step a test fakes.
type GeoipMaintainerForTest interface {
	Kind() updates.Kind
	MaintainPublished(ctx context.Context) (version uint64, published bool, err error)
	Waits(ctx context.Context) (bool, error)
}

type RepairSettlerForTest interface {
	SettleRepaired(ctx context.Context, kind updates.Kind, version uint64, waits bool) error
}

// MaintainAndSettleForTest builds the hourly run over fakes.
func MaintainAndSettleForTest(gi GeoipMaintainerForTest, settle RepairSettlerForTest) func(context.Context) error {
	return maintainAndSettle(gi, settle)
}
