// Package importer is the worker side of the catalogue (p6-catalog 6): it accepts the sources a fetch or a bundle brought, builds a version from the
// accepted revisions, releases it, undoes a bad one, answers the admin's requests, raises the alerts of 6.6 and does the hourly housekeeping.
//
// It uses what the other packages of the catalogue built and no second copy of any of it: the fetch functions and their directory format
// (internal/catalog/fetcher), the parsers and the accept helpers (parse, check), the build (build) and the store methods of M1 and of
// store/catalog_content.go. The one part that only the importer can write is the order of things: what runs in which transaction, so that the lock
// order of lockrank holds, a crash at any step leaves rows the next start can read, and a source that fails never stops the others.
//
// Seams left for other packages: the compiler (C1) reads `current` and `previous` and takes the release lock itself; the hub (N2) reads the tables
// through the rows; the admin routes (A1) queue `catalog_requests` and write `catalog_overrides` in the shapes of overrides.go; the GeoIP importer (P1)
// is a separate importer of the third class and is not here.
package importer

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// BuilderVersion changes when the build or the importer gives other bytes for the same inputs, so that a new release of the panel builds the current
// content again (6.1: the inputs hold "digests of the overrides, the registry and the builder"). A bump is a deliberate act of the change that needs it.
const BuilderVersion = "s2-1"

// Config is what a Catalog is made from.
type Config struct {
	DB   DB
	Reg  *source.Registry
	Disk *Disk
	// BaseDir is the directory of the base files (`catalog-data/base` of the workspace, mounted on the panel host). Under D100 the first release is made
	// from it: it is read when no accepted base exists, and it is never published. Nil means there is none.
	BaseDir fs.FS
	// Lab turns the floors of S11 off (a lab build).
	Lab bool
	// BuildLimit ends a build that has run this long; zero means the 15 minutes of T-158. It is a setting so that a test can run the path of a build
	// over its limit without a build of a quarter of an hour. The worker leaves it zero.
	BuildLimit time.Duration
	// Resolver answers the domain checks of 8.5; nil turns them off.
	Resolver Resolver
	// Holder names this process in the lease `catalog_checks`.
	Holder string
	// Log gets one line when the domain checks fail, with the class of the error and nothing else. Nil logs nothing.
	Log *slog.Logger
	// Now is the panel clock, for the pacing of the hourly step only; every age a decision uses is the database clock.
	Now func() time.Time
}

// Catalog is the importer of the three data classes of the catalogue's worker: one per process, used under the lease `updates` and, for its own
// requests and hourly step, under the same lease (see Step).
//
// There is no mutex. Import, Rollback and Step are called by the update engine's one pass (Engine.Tick, on one goroutine, under the lease), one after
// the other, and they hold the lease across the work, so nothing runs two of them at once. A mutex held across them would hold it across I/O, which the
// cache-loader rule (internal/lint lockio) forbids, and would only repeat what the engine already guarantees. The one other goroutine, RunChecks, touches
// nothing of the importer's state but atomic fields.
type Catalog struct {
	cfg Config
	// geoip decides the held revisions of the geoip class (SetGeoipDecider); nil until the worker has a geoip importer. It is set before the engine
	// runs and read only on the engine's goroutine.
	geoip GeoipDecider
	// lastHourly and lastChecks are Unix nanoseconds, zero for never: not a time.Time beside the mutex, which is the shape of a hand-written cache.
	// lastHourly is when the hourly step last began (panel clock): a process restart runs it at once, which is what 3.3 wants of "at start".
	lastHourly atomic.Int64
	// lastChecks is when the daily domain checks last began (panel clock); ensured and baseTried are set once the registry rows and the base directory have
	// been looked at in this process.
	lastChecks atomic.Int64
	ensured    atomic.Bool
	baseTried  atomic.Bool
	// baseRetryAt is when ensureBase may look at the base directory again after a failed try (Unix nanoseconds, zero for at once).
	baseRetryAt atomic.Int64
	// nudge asks RunChecks for a run now (a check_domains request); one pending ask is enough. checksRunning is set while a run holds the lease in this
	// process, so a request sees that one is under way.
	nudge         chan checkAsk
	checksRunning atomic.Bool
}

// New checks the configuration. Without a database, registry or disk the importer would fail on its first use, so it fails here.
func New(cfg Config) (*Catalog, error) {
	if cfg.DB == nil || cfg.Reg == nil || cfg.Disk == nil {
		return nil, errors.New("importer: database, registry and disk are required")
	}
	if cfg.Now == nil {
		cfg.Now = appclock.Now
	}
	if cfg.BuildLimit <= 0 {
		cfg.BuildLimit = buildLimit
	}
	return &Catalog{cfg: cfg, nudge: make(chan checkAsk, 1)}, nil
}

// do is DB.Do with the context kept first.
func (c *Catalog) do(ctx context.Context, fn func(Tx) error) error { return c.cfg.DB.Do(ctx, fn) }

// baseFiles reads the base directory, when there is one.
func (c *Catalog) baseFiles() (base.Files, error) {
	if c.cfg.BaseDir == nil {
		return nil, errors.New("importer: no base directory is configured")
	}
	return base.ReadFS(c.cfg.BaseDir)
}
