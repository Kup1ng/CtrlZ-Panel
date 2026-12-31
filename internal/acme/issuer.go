package acme

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/intakeseal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
)

// Config is what the issuer is built from. Every field is a value the wiring of the worker reads once at start.
type Config struct {
	Store     Store
	Connector Connector
	// Sealer opens and seals the account keys under acme_key.
	Sealer *Sealer
	// WildcardIntake and WebIntake are the public halves of the intake keys an issued key is sealed to (3.3). The worker
	// mounts neither private half.
	WildcardIntake intakeseal.PublicKey
	WebIntake      intakeseal.PublicKey
	// CAA answers the CAA and CNAME questions of 5.6. Nil means the host certificates can never be ordered.
	CAA CAAResolver
	// Now is the panel's clock.
	Now appclock.Func
	// Log keeps the line of a panic of the lease watcher; nil says nothing.
	Log *slog.Logger
	// Poll is how often Present looks at its challenge row; zero is 500 ms.
	Poll time.Duration
	// Roots replaces the embedded public roots in the result check. Only tests set it.
	Roots *x509.CertPool
}

// Issuer is the worker's half of 5. One Tick does one pass of every duty; Run (worker.go) calls it under lease `acme`.
// It keeps in memory only what the spec says may be lost over a restart: when a check last ran.
type Issuer struct {
	cfg Config
	now appclock.Func

	lastPlan   time.Time
	lastRevoke time.Time
	lastSweep  time.Time
	// lastStatus is when the class row was last judged, and statusGate the switch and the CA it was judged for (status.go).
	lastStatus time.Time
	statusGate statusGate
	// lastAsked is when a CA was last asked for an order, or for a directory while there is no account: the row's last try.
	lastAsked    time.Time
	goneClosed   bool   // the alerts of the keys in gone are closed (plan.go closeGone)
	gone         string // the keys no name set had when they were last closed
	lastTerms    map[CA]time.Time
	lastDeact    map[CA]time.Time
	paused       map[CA]registerPause // registrations that gave no account (accounts.go)
	lastRecords  map[certcheck.Kind]recordsAsked
	lastARI      map[uuid.UUID]time.Time
	refusedRows  map[uuid.UUID]bool
	startChecked bool
	afterIssue   map[uuid.UUID]int // failures after the CA issued, per order (order.go)
	storeWait    time.Duration     // the grace of each store write after the CA issued; StoreGrace, shortened only by a test
}

// New returns an Issuer.
func New(cfg Config) (*Issuer, error) {
	if cfg.Store == nil || cfg.Connector == nil || cfg.Sealer == nil {
		return nil, errors.New("acme: the store, the connector and acme_key are required")
	}
	return &Issuer{
		cfg:         cfg,
		now:         appclock.Or(cfg.Now),
		lastTerms:   map[CA]time.Time{},
		lastDeact:   map[CA]time.Time{},
		paused:      map[CA]registerPause{},
		lastRecords: map[certcheck.Kind]recordsAsked{},
		lastARI:     map[uuid.UUID]time.Time{},
		refusedRows: map[uuid.UUID]bool{},
		afterIssue:  map[uuid.UUID]int{},
		storeWait:   StoreGrace,
	}, nil
}

// Tick runs one pass: accounts, the records of the hosts, revocations, planning and alerts, then at most one order, the class row, and once
// an hour the retention. A step's error or panic does not stop the others; the errors come back joined, and none of them holds a key, a token or a
// CA's text.
func (i *Issuer) Tick(ctx context.Context) error {
	var errs []error
	st, err := i.cfg.Store.Settings(ctx)
	if err != nil {
		return err // nothing below can be judged without the gate
	}
	if !i.startChecked {
		if err := i.cfg.Store.ResetStuck(ctx); err != nil {
			return err
		}
		i.startChecked = true
		// A new run does not wait a minute to see the revocations, and closes what an earlier run left open.
		i.lastRevoke, i.goneClosed = time.Time{}, false
	}
	for _, step := range []func(context.Context, Settings) error{
		i.syncAccounts, i.checkRecords, i.revocationStep, i.plan, i.processOrder, i.classStatus, i.sweep,
	} {
		if ctx.Err() != nil {
			break
		}
		var err error
		if safego.Run(i.cfg.Log, unitPass, func() { err = step(ctx, st) }) {
			err = errPanicked
		}
		if err != nil {
			errs = append(errs, err)
		}
		// A step may change the settings (the records check writes the sightings), so the next one reads them again.
		if next, err := i.cfg.Store.Settings(ctx); err == nil {
			st = next
		}
	}
	return errors.Join(errs...)
}

// revocationStep is processRevocations at the start of a run, after an order stored a certificate and otherwise once a
// minute (5.10 item 6). An order that stored one clears lastRevoke, because the new row may be the successor a revocation waits for.
func (i *Issuer) revocationStep(ctx context.Context, st Settings) error {
	now := i.now()
	if !i.lastRevoke.IsZero() && now.Sub(i.lastRevoke) < RevokeCheck {
		return nil
	}
	i.lastRevoke = now
	return i.processRevocations(ctx, st)
}

// sweep is the hourly retention. The time is set before the call, so a store that fails is asked again in an hour and not at
// every tick.
func (i *Issuer) sweep(ctx context.Context, _ Settings) error {
	now := i.now()
	if !i.lastSweep.IsZero() && now.Sub(i.lastSweep) < SweepEvery {
		return nil
	}
	i.lastSweep = now
	return i.cfg.Store.Sweep(ctx, now)
}

// gateOpen says an order of the chosen CA may be made and taken (5.4): the switch is on and the account is ready and has no
// deactivation requested. accounts is the list as read now.
func gateOpen(s Settings, accounts []Account, ca CA) bool {
	return s.Enabled && accountReady(accounts, ca)
}

func accountReady(accounts []Account, ca CA) bool {
	for _, a := range accounts {
		if a.CA == ca {
			return a.State == AccountReady && a.DeactivateRequested == nil
		}
	}
	return false
}

func accountOf(accounts []Account, ca CA) (Account, bool) {
	for _, a := range accounts {
		if a.CA == ca {
			return a, true
		}
	}
	return Account{}, false
}

// alertKey is the key of a certificate's alert (6.6): `wildcard` for the current zone, `wildcard_prev` for any other live zone,
// `panel` or `admin`.
func alertKey(kind certcheck.Kind, zone string, d Domains) string {
	if kind == certcheck.Wildcard && zone != "" && zone != d.CurrentZone {
		return keyWildcardPrev
	}
	return string(kind)
}
