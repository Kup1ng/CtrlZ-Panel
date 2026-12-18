package app

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/geoipimport"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/importer"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// errEngineNotBuilt is what the geoip importer's seams answer in the one moment the engine does not exist yet: the importer is built
// first, because the engine is given it, so both of its seams (Publish, and the reader of the active bundle) reach the engine through
// a holder that is filled right after updates.New. Nothing calls them in between; the error exists so that a mistake in that order is a
// refusal and not a nil dereference.
var errEngineNotBuilt = errors.New("the update engine is not built yet")

// engineSeam is the engine as the geoip importer sees it (p6-catalog 10.2.1 item 1): its Publisher, and the Published reader that tells
// the importer what the nodes are being offered. The importer is a part of the engine's configuration and the engine is the importer's
// publisher, so the engine is put here once updates.New has made it.
type engineSeam struct {
	mu sync.RWMutex
	e  *updates.Engine
}

func (s *engineSeam) set(e *updates.Engine) {
	s.mu.Lock()
	s.e = e
	s.mu.Unlock()
}

func (s *engineSeam) engine() (*updates.Engine, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.e == nil {
		return nil, errEngineNotBuilt
	}
	return s.e, nil
}

// Publish is updates.Publisher.
func (s *engineSeam) Publish(ctx context.Context, kind updates.Kind, dir string, m *updates.Manifest) (uint64, error) {
	e, err := s.engine()
	if err != nil {
		return 0, err
	}
	return e.Publish(ctx, kind, dir, m)
}

// ActiveGeoip is geoipimport.Published: the active geoip bundle of the engine, which is the version the nodes are told of.
func (s *engineSeam) ActiveGeoip(ctx context.Context) (geoipimport.ActiveBundle, bool, error) {
	e, err := s.engine()
	if err != nil {
		return geoipimport.ActiveBundle{}, false, err
	}
	v, dir, ok, err := e.ActiveBundle(ctx, signv1.Kind_KIND_GEOIP)
	return geoipimport.ActiveBundle{Version: v, Dir: dir}, ok, err
}

// geoipMaintainEvery is the period of the importer's housekeeping step (p6-catalog 10.1: "at start and hourly").
const geoipMaintainEvery = time.Hour

// maintainStep runs a function on the first beat of the engine and then once an hour, as an updates.Stepper. The beat is the engine's own
// (15 s) and the step holds its lease, so two workers never repair the same files. The time of an attempt is kept whether it failed or not,
// so a repair that cannot succeed (a missing key, a full disk) is tried once an hour and not on every beat; the same file offered again
// repairs it sooner, which is the importer's own path.
type maintainStep struct {
	run   func(context.Context) error
	now   func() time.Time
	every time.Duration
	last  time.Time // zero until the first attempt
}

// Step is updates.Stepper.
func (m *maintainStep) Step(ctx context.Context) error {
	now := m.now()
	if !m.last.IsZero() && now.Sub(m.last) < m.every {
		return nil
	}
	m.last = now
	return m.run(ctx)
}

// wireGeoIP registers the `geoip` class with the engine configuration (p6-catalog 10.1, 10.2, 10.2.1): the importer for the kind, the fetch
// function of the class (the same fetcher and registry as the other two classes, so a source the registry does not announce is refused and
// never fetched, D100), the re-signing check that lets the worker sign the active files again under a new date (p6-ops 6.2 item 9), and the
// step of Maintain at start and hourly. The returned seam is to be set with the engine after updates.New.
func wireGeoIP(ucfg *updates.Config, cat *importer.Catalog, dir string, reg *source.Registry, db geoipimport.DB, f *fetcher.Fetcher, online bool, log *slog.Logger) (*engineSeam, error) {
	if err := geoipimport.CheckDir(dir); err != nil {
		return nil, err
	}
	seam := &engineSeam{}
	gi, err := geoipimport.New(geoipimport.Config{Registry: reg, DB: db, Dir: dir, Publisher: seam, Published: seam, Log: log})
	if err != nil {
		return nil, err
	}
	ucfg.Importers = append(ucfg.Importers, gi)
	if cat != nil {
		cat.SetGeoipDecider(geoipDecider{gi: gi, settle: seam})
	}
	// A fetch function only where there is something it may fetch. online is false for a registry the panel must never fetch from (the lab
	// overlay of p6-catalog 13.2): the importer still reads a bundle, but a fetch function would make the engine try a host that does not exist on
	// every schedule and record a failed class on a healthy lab. And a source the registry does not announce is never fetched (D100): with one
	// registered anyway the class would run weekly, find nothing and record a success, so the status page would say "ok" for a class that has
	// never had a file. Without it the class stays offline-only until a release announces the source.
	if src, ok := reg.Get(geoipimport.SourceID); online && ok && src.Fetchable() {
		if ucfg.Fetchers == nil {
			ucfg.Fetchers = map[updates.Class]updates.FetchFunc{}
		}
		ucfg.Fetchers[updates.ClassGeoIP] = f.Func(source.ClassGeoIP)
	}
	// The engine's map is the caller's: a copy of what is there, plus ours.
	resign := map[updates.Kind]updates.ResignCheck{}
	for k, c := range ucfg.Resign {
		resign[k] = c
	}
	resign[gi.Kind()] = gi.ResignCheck
	ucfg.Resign = resign
	ucfg.Steppers = append(ucfg.Steppers, &maintainStep{run: gi.Maintain, now: appclock.Now, every: geoipMaintainEvery})
	return seam, nil
}

// geoipDecider is importer.GeoipDecider over the geoip importer: the admin's accept and reject of a held month reach the importer that knows its
// three files, and its two refusals are the catalogue's own "revision is not in the state this needs". The importer answers in its own tables
// and the engine only sees the class row through its tries, so a decision is also told to the engine (settle); otherwise the page of the class
// would keep saying `held`, with last month's version, until some later month was imported.
type geoipDecider struct {
	gi     geoipLifecycle
	settle classSettler
}

// geoipLifecycle is what the decider needs of the geoip importer; a test replaces it with a fake that answers each Result.
type geoipLifecycle interface {
	Kind() updates.Kind
	Accept(ctx context.Context, id, by uuid.UUID) (updates.Result, error)
	Reject(ctx context.Context, id, by uuid.UUID) error
}

// classSettler is what the decider needs of the engine: the engineSeam gives it, and a test replaces it.
type classSettler interface {
	SettleDecided(ctx context.Context, kind updates.Kind, version uint64, failed updates.Code) error
}

// SettleDecided is classSettler over the engine behind the seam.
func (s *engineSeam) SettleDecided(ctx context.Context, kind updates.Kind, version uint64, failed updates.Code) error {
	e, err := s.engine()
	if err != nil {
		return err
	}
	return e.SettleDecided(ctx, kind, version, failed)
}

func (d geoipDecider) Accept(ctx context.Context, id, by uuid.UUID) (updates.Result, error) {
	res, err := d.gi.Accept(ctx, id, by)
	if err = stateErr(err); err != nil {
		return res, err
	}
	// files_missing is the one failure that leaves the revision held and the rows untouched, so the note stays. Any other answer comes after the
	// release was committed: the rows are active and the wait is over. Only an Activated result names a version the nodes are offered; a
	// failure after the commit (a refused publish, no signing key) leaves the row's version as it was and is a failed try of the class, so the
	// page and the alert say so instead of showing a healthy class while the nodes keep the old month. The importer's next pass repeats the
	// publish.
	var version uint64
	var failed updates.Code
	switch res.Outcome() {
	case updates.OutcomeActivated:
		version = res.Version()
	case updates.OutcomeFailed:
		if res.Code() == updates.CodeFilesMissing {
			return res, nil
		}
		failed = res.Code()
	}
	return res, d.settle.SettleDecided(ctx, d.gi.Kind(), version, failed)
}

func (d geoipDecider) Reject(ctx context.Context, id, by uuid.UUID) error {
	if err := stateErr(d.gi.Reject(ctx, id, by)); err != nil {
		return err
	}
	return d.settle.SettleDecided(ctx, d.gi.Kind(), 0, "")
}

func stateErr(err error) error {
	if errors.Is(err, geoipimport.ErrNotFound) || errors.Is(err, geoipimport.ErrNotHeld) {
		return importer.ErrRevisionState
	}
	return err
}
