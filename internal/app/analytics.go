package app

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/api"
	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// analyticsWait is how long the one-shot waits for ClickHouse to answer before it fails, so that Compose's
// restart policy tries again. Ten minutes covers a first start that is still creating its data directory.
const analyticsWait = 10 * time.Minute

// MigrateAnalytics applies the ClickHouse migrations as ctrlz_migrator. It is not a role: it has no Postgres
// connection, no listener and no LoadConfig, so ClickHouse being down or a migration failing stops no login
// (P5 3.4). The address, the user and the path of the password file come from the environment, read here
// with the other commands' environment (the lint lets only this package and admincli read it); the password
// itself is only ever read from the file.
func MigrateAnalytics(ctx context.Context, opts Options) error {
	if opts.Getenv == nil {
		opts.Getenv = os.Getenv
	}
	addr, user, file := opts.Getenv("CTRLZ_CH_ADDR"), opts.Getenv("CTRLZ_CH_USER"), opts.Getenv("CTRLZ_CH_PASSWORD_FILE")
	if addr == "" || user == "" || file == "" {
		return errors.New("CTRLZ_CH_ADDR, CTRLZ_CH_USER and CTRLZ_CH_PASSWORD_FILE must be set")
	}
	return migrate.RunAnalytics(ctx, addr, user, file, analyticsWait)
}

// newAnalyticsPort makes the reader of ClickHouse the api's statistics routes use (p5-analytics 6.1, 6.2): the connection of the reader
// user, the Postgres directory behind it and the admission point both the reader and the routes count their turns, places and slots
// on. With no CTRLZ_CH_ADDR it returns no port, and the api builds one with no ClickHouse behind it. Nothing is dialled here: a
// ClickHouse that is down at start stops no login, and the first statement is analytics_unavailable (3.4). The returned function closes
// the pool after the server has stopped.
func newAnalyticsPort(cfg Config, st *store.Store, log *slog.Logger, nets analytics.Networks) (api.AnalyticsPort, func(), error) {
	if cfg.CHAddr == "" {
		if cfg.Env == EnvProduction {
			log.Warn("CTRLZ_CH_ADDR is not set: statistics and the activity log are unavailable")
		}
		return nil, func() {}, nil
	}
	conn, err := analytics.Connect(analytics.ConnConfig{Addr: cfg.CHAddr, User: cfg.CHUser, Password: cfg.CHPassword.Reveal()})
	if err != nil {
		return nil, nil, err
	}
	ac := admission.AnalyticsConfig{}
	if cfg.SmallProfile {
		ac = admission.AnalyticsConfig{ProcessTurns: admission.AnalyticsProcessTurnsSmall, ProcessStreams: admission.StreamsProcessSmall, ProcessPG: admission.AnalyticsPGProcessSmall}
	}
	adm := admission.NewAnalytics(ac)
	// The names of filters and services come from a snapshot of the catalog that the port renews (analytics_catalog.go).
	cat := newCatalogNames(st, appclock.Now, log)
	r, err := analytics.New(analytics.Config{Conn: conn, Dir: analytics.StoreDirectory{Store: st}, Adm: adm, Catalog: cat, Networks: nets}) // nil nets leaves the network lists with the number only
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return namedPort{AnalyticsPort: api.NewAnalyticsPort(r, adm), cat: cat}, func() { _ = conn.Close() }, nil
}
