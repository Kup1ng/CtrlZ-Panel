package updates

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/rootzone"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Config builds an Engine, the worker half of p6-ops 6: the inbox and import (6.2), the scheduler and status of the classes (6.1), the
// alerts (6.6) and the signing of the panel's own data manifests (6.4, 6.2 item 9).
type Config struct {
	DB  DB
	Log *slog.Logger
	// Now is the application clock; nil reads the machine's.
	Now appclock.Func
	// BundlesDir, InboxDir and TrustDir are /srv/ctrlz/bundles, /srv/ctrlz/inbox and /etc/ctrlz/trust (3.3). Each is opened as one os.Root
	// for the operation that needs it, so a link the worker's own mistakes or an upload plant cannot lead out of it.
	BundlesDir, InboxDir, TrustDir string
	// CatalogKeyFile is the catalog_key secret, the Ed25519 key that signs the geoip and dnsroot manifests. Empty means Publish refuses.
	CatalogKeyFile string
	// Holder names this worker in the lease; default a random id.
	Holder string

	// Importers are the data classes' importers (CAT's, and O8b's for dnsroot). A class with none stages its files and says so.
	Importers []Importer
	// Fetchers are the online halves of the classes that registered one.
	Fetchers map[Class]FetchFunc
	// Steppers are the work a class does on its own beat under the same lease: CAT answers the admin's requests of the catalogue within a pass (15 s,
	// p6-catalog 6.1) and does its hourly step. Each runs after the operator's requests and before the inbox, holding the lease as an importer does.
	Steppers []Stepper
	// Resign are the checks that let the worker sign the active content of a kind again (6.2 item 9): CAT's for geoip (the files must
	// be those of its active rows), O8b's for dnsroot (the zone passes 8.2). A kind with no check is never signed again.
	Resign map[Kind]ResignCheck

	// RootAnchors are the root KSKs the panel proves a root zone against (p6-ops 8.2; internal/rootkey holds the compiled-in list). With
	// them New registers the dnsroot importer, its fetch function and its re-signing check, so none of those may also be given in
	// Importers, Fetchers or Resign. Without them the dnsroot class stages its files and says no_importer.
	RootAnchors []rootzone.Anchor

	// Catalog, Root and Release are the fetch clients of the three classes that have one (6.5). Nil means that source is off.
	Catalog, Root, Release fetch.Getter
	// MirrorBase is CTRLZ_RELEASE_MIRROR, an https base with index.json; empty means offline only.
	MirrorBase string

	// Space reports the free and the total bytes of the filesystem of a path; nil reads statfs. A field so a test can fill a disk.
	Space func(path string) (free, total uint64, err error)
	// Poll is the pause of Run between passes; default 15 s (6.2 item 2).
	Poll time.Duration
}

// ResignCheck is the extra proof a kind asks before the worker signs its active content again: dir holds the files of the active row.
// An error means "do not sign", and is not logged beyond its class.
type ResignCheck func(ctx context.Context, kind Kind, dir string) error

// Engine is the worker's update loop. One Engine runs at a time (lease `updates`); its fields are touched by the one goroutine of Run and
// by the importers that goroutine calls.
type Engine struct {
	db     DB
	log    *slog.Logger
	now    appclock.Func
	holder string
	// beat is leaseBeat unless a test says otherwise.
	beat time.Duration
	// leaseLen is the length of the lease (leaseSecs) unless a test says otherwise.
	leaseLen time.Duration
	cfg      Config
	importer map[Kind]Importer
	fetchers map[Class]FetchFunc
	space    func(string) (uint64, uint64, error)

	// leaseAt is when the last successful take or renewal of the lease began (the clock read before the call, so it is never later than
	// the store's own stamp). holdLease starts its time limit from it and not from the moment the step began: a step can start a minute or
	// more after the last renewal (O3b-r4-3). Nil until the first one. An atomic pointer and no mutex: the beat goroutine and the step both
	// renew, and a mutex beside a time.Time is the shape of a hand-written cache (lint TestNoHandRolledCache).
	leaseAt atomic.Pointer[time.Time]

	started bool
	// firstFail is when a class's failure streak began, for the 24-hour arm of update_failed. In memory: a restart seeds it from the
	// last try, which is later than the true start, so an alert is late and never early.
	firstFail map[Class]time.Time
	// heldBack is the inbox files that did not fit, until when they wait (6.2 item 3).
	heldBack map[string]time.Time
	// mirrorFiles are inbox names the mirror fetch put there in this run, each with the kind the hint that named it promised, so the import
	// knows their origin and holds the file to that kind.
	mirrorFiles map[string]Kind
	// strikes and poisoned are the inbox files whose pass failed with an error of the machinery, and until when a file that failed
	// repeatedly waits (inbox.go). In memory: a restart gives every file a fresh start.
	strikes  map[string]int
	poisoned map[string]time.Time

	alertDirty    bool
	lastAlertSync time.Time
	lastHouse     time.Time
	// nextTrust is when the root and its grants are judged next (trustjudge.go); zero judges at the first pass.
	nextTrust time.Time
}

// unit names the goroutine of this package for the log line of a kept panic (safego).
type unit string

const (
	unitRun   unit = "updates_run"
	unitLease unit = "updates_lease"
)

// Valid reports membership of the closed set.
func (u unit) Valid() bool { return u == unitRun || u == unitLease }

// stage names a step of a pass for the log: a closed type, so a line can carry it.
type stage string

const (
	stageLease    stage = "lease"
	stageStart    stage = "start"
	stageRequests stage = "requests"
	stageCatalog  stage = "catalog"
	stageInbox    stage = "inbox"
	stageClasses  stage = "classes"
	stageHouse    stage = "housekeeping"
	stageAlerts   stage = "alerts"
	stageResign   stage = "resign"
	stageTrust    stage = "trust"
)

// Valid reports membership of the closed set.
func (s stage) Valid() bool {
	switch s {
	case stageLease, stageStart, stageRequests, stageCatalog, stageInbox, stageClasses, stageHouse, stageAlerts, stageResign, stageTrust:
		return true
	}
	return false
}

const (
	leaseName = "updates"
	// leaseSecs is above the longest step the loop makes between two renewals (a 4 GiB import renews inside its copy loop), so a healthy
	// worker never loses the lease and a dead one frees it in minutes.
	leaseSecs = 300
	// defaultPoll is the inbox poll of 12.
	defaultPoll = 15 * time.Second
)

// New checks the configuration and returns the Engine.
func New(cfg Config) (*Engine, error) {
	if cfg.DB == nil || cfg.BundlesDir == "" || cfg.InboxDir == "" || cfg.TrustDir == "" {
		return nil, errors.New("updates: a database and the bundles, inbox and trust directories are required")
	}
	e := &Engine{
		db: cfg.DB, log: cfg.Log, now: appclock.Or(cfg.Now), holder: cfg.Holder, cfg: cfg,
		importer: map[Kind]Importer{}, fetchers: map[Class]FetchFunc{}, space: cfg.Space,
		firstFail: map[Class]time.Time{}, heldBack: map[string]time.Time{}, mirrorFiles: map[string]Kind{},
		strikes: map[string]int{}, poisoned: map[string]time.Time{},
	}
	if e.log == nil {
		e.log = slog.New(slog.DiscardHandler)
	}
	if e.holder == "" {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		e.holder = hex.EncodeToString(b)
	}
	if e.space == nil {
		e.space = statfsSpace
	}
	for _, imp := range cfg.Importers {
		class, ok := ClassOfKind(imp.Kind())
		spec, _ := specOf(class)
		if !ok || !spec.Data {
			return nil, fmt.Errorf("updates: an importer for kind %s, which is not a data kind", KindName(imp.Kind()))
		}
		if _, dup := e.importer[imp.Kind()]; dup {
			return nil, fmt.Errorf("updates: two importers for kind %s", KindName(imp.Kind()))
		}
		e.importer[imp.Kind()] = imp
	}
	for c, f := range cfg.Fetchers {
		spec, ok := specOf(c)
		if !ok || !spec.Data || f == nil {
			return nil, fmt.Errorf("updates: a fetch function for class %s, which has none", c)
		}
		if _, ok := e.importer[spec.Kind]; !ok {
			// A class's fetch writes the directory its importer reads (6.4): one without the other can only fail.
			return nil, fmt.Errorf("updates: class %s has a fetch function and no importer", c)
		}
		e.fetchers[c] = f
	}
	if len(cfg.RootAnchors) > 0 {
		if err := e.registerDNSRoot(cfg); err != nil {
			return nil, err
		}
	}
	return e, nil
}

// registerDNSRoot adds the three halves of the dnsroot class (dnsroot.go). A second owner of any of them is a configuration error, not a
// quiet override: the zone is proven by one check only.
func (e *Engine) registerDNSRoot(cfg Config) error {
	if _, dup := e.importer[signv1.Kind_KIND_DNSROOT]; dup {
		return errors.New("updates: RootAnchors and an importer for dnsroot")
	}
	if _, dup := e.fetchers[ClassDNSRoot]; dup {
		return errors.New("updates: RootAnchors and a fetch function for dnsroot")
	}
	if _, dup := cfg.Resign[signv1.Kind_KIND_DNSROOT]; dup {
		return errors.New("updates: RootAnchors and a re-signing check for dnsroot")
	}
	e.importer[signv1.Kind_KIND_DNSROOT] = dnsrootImporter{e: e}
	e.fetchers[ClassDNSRoot] = e.dnsrootFetch
	// The caller's map is not ours to change.
	resign := make(map[Kind]ResignCheck, len(cfg.Resign)+1)
	for k, f := range cfg.Resign {
		resign[k] = f
	}
	resign[signv1.Kind_KIND_DNSROOT] = e.dnsrootResign
	e.cfg.Resign = resign
	return nil
}

// Run is the worker job: a pass every Poll until the context ends. A pass that fails is logged by its step and the loop goes on.
func (e *Engine) Run(ctx context.Context) error {
	poll := e.cfg.Poll
	if poll <= 0 {
		poll = defaultPoll
	}
	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		e.pass(ctx)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

func (e *Engine) pass(ctx context.Context) {
	defer safego.Keep(e.log, unitRun)
	_ = e.Tick(ctx)
}

// Tick is one pass: take the lease, then the operator's requests, one inbox file, the classes that are due, the hourly work, the daily
// judgement of the root of trust and the alerts. A step's error is logged by its step and joined into the result, which tests read; none of them stops the others.
func (e *Engine) Tick(ctx context.Context) error {
	ok, err := e.lease(ctx)
	if err != nil {
		e.logErr(stageLease, err)
		return err
	}
	if !ok {
		return nil
	}
	var errs []error
	lost := false
	step := func(s stage, fn func(context.Context) error) {
		// A step that lost the lease ends the pass: a second worker may hold it now, and housekeeping and the alerts (which can publish
		// and sign) must not run beside it (O3b-r3-1).
		if lost || ctx.Err() != nil {
			return
		}
		if err := fn(ctx); err != nil && ctx.Err() == nil {
			e.logErr(s, err)
			errs = append(errs, err)
			lost = errors.Is(err, errLeaseLost)
		}
	}
	if !e.started {
		step(stageStart, e.start)
		if len(errs) > 0 {
			if errors.Is(errs[0], errTreeMissing) {
				// The tree is not there, so nothing is imported, fetched or deleted. The alerts step reads only the class rows and touches no
				// file: it keeps the state of each class and update_stale and update_failed true while the engine waits, so the operator
				// sees the stuck engine on the status page and not only in the log (O3b-r3-3, r3-6).
				// The rows also say why (tree_missing), so the hand step that ends the wait is visible there too (O3b-r3-6).
				step(stageAlerts, e.noteTreeMissing)
				step(stageAlerts, e.alerts)
			}
			// Whatever stopped the start (a tree that is not there, a directory the worker may not open), the root of trust is elsewhere
			// and its end is as near. Without this a worker that cannot start says nothing while the grant runs out.
			step(stageTrust, e.judgeTrust)
			return errors.Join(errs...)
		}
		e.started = true
	}
	step(stageRequests, e.requests)
	step(stageCatalog, e.steppers)
	step(stageInbox, e.inbox)
	// The host's runs come first: the mirror hint of a try is compared with the version the panel runs now, and a try that follows an upgrade
	// must not see the release before it.
	step(stageClasses, e.hostClasses)
	step(stageClasses, e.classes)
	step(stageHouse, e.housekeeping)
	step(stageTrust, e.judgeTrust)
	step(stageAlerts, e.alerts)
	return errors.Join(errs...)
}

// lease takes or renews lease `updates`. The importers and the fetches are long, so every step that can be long calls it again.
func (e *Engine) lease(ctx context.Context) (bool, error) {
	var ok bool
	began := e.clock()
	err := e.db.Do(ctx, func(tx Tx) error {
		var err error
		ok, err = tx.LeaseTake(leaseName, e.holder, leaseSecs)
		return err
	})
	if err == nil && ok {
		e.leaseAt.Store(&began)
	}
	return ok, err
}

// clock is the application clock; an Engine built without one reads the machine's (a test builds the struct directly).
func (e *Engine) clock() time.Time { return appclock.Or(e.now)() }

// lastLease is when the lease was last taken or renewed, or the present when it never was in this process.
func (e *Engine) lastLease() time.Time {
	if at := e.leaseAt.Load(); at != nil {
		return *at
	}
	return e.clock()
}

// renew keeps the lease through a long step. Losing it ends the pass: a second worker may already be running the same work.
func (e *Engine) renew(ctx context.Context) error {
	ok, err := e.lease(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return errLeaseLost
	}
	return nil
}

var errLeaseLost = errors.New("updates: the lease was lost")

// errStoreBlink marks an error that came from the store while a file was being read: it says nothing about the file, so it is no strike
// (noteStrike). It is a mark and never returned alone.
var errStoreBlink = errors.New("updates: the store failed under the read")

// leaseBeat is how often holdLease renews: a fifth of the lease, so four beats can fail before it lapses.
const leaseBeat = time.Duration(leaseSecs) * time.Second / 5

// leaseBeatFails is how many beats in a row may fail to renew before the step is ended: the fifth would be at the lease's end.
const leaseBeatFails = 4

// holdLease keeps the lease while one long step runs (a fetch of ten minutes, an importer that reads a large directory), and ends the
// context it returns when the lease is lost, so the step stops before a second worker starts the same work. The returned function ends
// the beat and waits for it; the step calls it when it is done.
func (e *Engine) holdLease(ctx context.Context) (context.Context, func()) {
	beat := leaseBeat
	if e.beat > 0 {
		beat = e.beat // a test runs the loop in milliseconds
	}
	leaseLen := time.Duration(leaseSecs) * time.Second
	if e.leaseLen > 0 {
		leaseLen = e.leaseLen
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	safego.Go(e.log, unitLease, func() {
		defer close(done)
		t := time.NewTicker(beat)
		defer t.Stop()
		failed := 0
		// The time limit counts from the last real renewal, which can be older than the step: seeding it with the present would let the
		// step outlive the lease by the age of that renewal (O3b-r4-3).
		lastOK := e.lastLease()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				// A renewal gets one beat and no more: a store that stalls (a pool with no free connection, a statement that hangs) would
				// otherwise hold the beat for the transaction timeout and the lease would lapse unseen (O3b-r3-2).
				rctx, rcancel := context.WithTimeout(ctx, beat)
				err := e.renew(rctx)
				rcancel()
				switch {
				case err == nil:
					failed = 0
					lastOK = e.lastLease()
				case ctx.Err() != nil:
					return
				case errors.Is(err, errLeaseLost):
					cancel()
					return
				default:
					// A store that blinks (a failover, a timeout) is not a lost lease: the next beat tries again, and the step ends only when
					// the lease could have lapsed, so a ten-minute fetch survives a short outage. That is leaseBeatFails failed beats, or the
					// time since the last renewal reaching the lease length less one beat, whichever comes first.
					failed++
					if failed >= leaseBeatFails || e.clock().Sub(lastOK) >= leaseLen-beat {
						cancel()
						return
					}
				}
			}
		}
	})
	return ctx, func() { cancel(); <-done }
}

// logErr logs a failed step by its closed name and the class of the error, never its text (a path, a URL or a row could be in it).
func (e *Engine) logErr(s stage, err error) {
	e.log.Error("updates step failed", logattr.Enum("stage", s), logattr.TypeName("error_type", err))
}

// classRows reads the ten rows.
func (e *Engine) classRows(ctx context.Context) ([]store.UpdateClass, error) {
	var rows []store.UpdateClass
	err := e.db.Do(ctx, func(tx Tx) error {
		var err error
		rows, err = tx.UpdateStatusAll()
		return err
	})
	return rows, err
}

// record writes the outcome of a try into the row of a class and keeps the failure streak and the alert flag in step.
func (e *Engine) record(ctx context.Context, class Class, o outcome) error {
	spec, ok := specOf(class)
	if !ok {
		return nil
	}
	now := e.now()
	err := e.db.Do(ctx, func(tx Tx) error { return e.recordTx(tx, spec, o, now) })
	if err != nil {
		return err
	}
	e.noteStreak(class, o, now)
	return nil
}

// recordTx is record inside a transaction the caller holds.
func (e *Engine) recordTx(tx Tx, spec Spec, o outcome, now time.Time) error {
	rows, err := tx.UpdateStatusAll()
	if err != nil {
		return blink(err) // a read of the class row says nothing about the file
	}
	for _, st := range rows {
		if Class(st.Class) != spec.Class {
			continue
		}
		next := applyOutcome(spec, st, o, now)
		_, err := tx.UpdateStatusSet(next)
		return err
	}
	return nil
}

func (e *Engine) noteStreak(class Class, o outcome, now time.Time) {
	e.alertDirty = true
	if o.unchanged || o.empty != 0 {
		return // neither a success nor a failure: the streak stands
	}
	if o.code != "" {
		if _, ok := e.firstFail[class]; !ok {
			e.firstFail[class] = now
		}
		return
	}
	delete(e.firstFail, class)
}

// randomName is a 128-bit name for a staging directory or a part file.
func randomName() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// steppers runs each class's Step with the lease held for as long as it runs, as an import does: a step may build for minutes.
func (e *Engine) steppers(ctx context.Context) error {
	var errs []error
	for _, s := range e.cfg.Steppers {
		if ctx.Err() != nil {
			break
		}
		hctx, stop := e.holdLease(ctx)
		err := s.Step(hctx)
		// Read before stop: stop cancels hctx, which would read as a lost lease every time.
		lost := hctx.Err() != nil && ctx.Err() == nil
		stop()
		if lost {
			return errors.Join(append(errs, errLeaseLost)...)
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
