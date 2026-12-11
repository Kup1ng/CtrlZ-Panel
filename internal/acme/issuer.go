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
	// CAA answers the CAA question of 5.6. Nil means the host certificates can never be ordered.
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

	lastPlan     time.Time
	lastTerms    map[CA]time.Time
	lastDeact    map[CA]time.Time
	lastCAA      map[certcheck.Kind]time.Time
	lastARI      map[uuid.UUID]time.Time
	refusedRows  map[uuid.UUID]bool
	startChecked bool
	afterIssue   map[uuid.UUID]int // failures after the CA issued, per order (order.go)
	storeWait    time.Duration     // the grace of each store write after the CA issued; storeGrace, shortened only by a test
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
		lastCAA:     map[certcheck.Kind]time.Time{},
		lastARI:     map[uuid.UUID]time.Time{},
		refusedRows: map[uuid.UUID]bool{},
		afterIssue:  map[uuid.UUID]int{},
		storeWait:   storeGrace,
	}, nil
}

// Tick runs one pass: accounts, the CAA check, revocations, planning and alerts, then at most one order. A step's error
// does not stop the others; the errors come back joined, and none of them holds a key, a token or a CA's text.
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
	}
	for _, step := range []func(context.Context, Settings) error{
		i.syncAccounts, i.checkCAA, i.processRevocations, i.plan, i.processOrder,
	} {
		if ctx.Err() != nil {
			break
		}
		if err := step(ctx, st); err != nil {
			errs = append(errs, err)
		}
		// A step may change the settings (the CAA check writes caa_*_seen_at), so the next one reads them again.
		if next, err := i.cfg.Store.Settings(ctx); err == nil {
			st = next
		}
	}
	return errors.Join(errs...)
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
		return "wildcard_prev"
	}
	return string(kind)
}
