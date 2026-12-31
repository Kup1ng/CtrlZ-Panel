package api

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/passkey"
	"github.com/Kup1ng/CtrlZ-Panel/internal/cachex"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

const (
	// configTTL is how long the public configuration is cached (spec 14.2).
	configTTL = 30 * time.Second
	// configRetryAfter is the pause after a failed refresh. Without it every
	// request after the TTL would try the database again, and while the pool is
	// full or Postgres is down each try costs the acquire timeout (review round 1,
	// tenant-r1-2 and -12).
	configRetryAfter = 5 * time.Second
	// configLoadTimeout bounds one refresh. It runs on its own context, so a
	// client that gives up does not fail the refresh the others wait for.
	configLoadTimeout = 3 * time.Second
	// configStaleWait is the longest the request that starts a refresh waits for
	// it while a stale value exists. After that it answers with the stale value
	// and the refresh carries on for the next request, so a slow database costs
	// one request one second, not every request the acquire timeout.
	configStaleWait = time.Second
)

// newConfigCache caches auth_public_config. HostCheck and the CSRF check read it on
// every request, before any rate limit, so it must never turn a slow or missing
// database into a wait for routes that need no database. That is what the
// generic loader does (rule cache-loader): a fresh value is returned at once, one
// refresh runs at a time outside any lock, requests get the last good value while
// it runs or after it failed (for at most the bound of cachex.StalenessOf, ten
// minutes, then 503), and only a process that has never loaded the value
// makes its requests wait for the single load.
func newConfigCache(load func(context.Context) (store.PublicConfig, error), now func() time.Time, log *slog.Logger) *cachex.Loader[store.PublicConfig] {
	return newConfigCacheWait(load, now, configStaleWait, log)
}

// newConfigCacheWait is newConfigCache with the stale wait a test shortens.
func newConfigCacheWait(load func(context.Context) (store.PublicConfig, error), now func() time.Time, staleWait time.Duration, log *slog.Logger) *cachex.Loader[store.PublicConfig] {
	return cachex.New(cachex.Config[store.PublicConfig]{
		Load: load, TTL: configTTL, RetryAfter: configRetryAfter, LoadTimeout: configLoadTimeout, StaleWait: staleWait, Now: now, Name: cachex.NameAuthConfig, Log: log,
	})
}

// panelHost is the HostSource of the tenant pipeline: the database value wins once an operator sets
// it; until then the value of the variable that Caddy also reads (fallback).
func panelHost(cfg *cachex.Loader[store.PublicConfig], fallback string) httpx.HostSource {
	return func(ctx context.Context) (string, error) {
		c, err := cfg.Get(ctx)
		switch {
		case err == nil && c.PanelHost != "":
			return c.PanelHost, nil
		case err == nil:
			return fallback, nil
		default:
			// A boundary that cannot tell never guesses (round 16, tenant-r16-5 and -18). Whatever the reason, a
			// configuration too old (cachex.ErrStale), a load that panicked, a first load that failed because the
			// database was not up yet, or a context that ended: the environment's name is not the answer. When the
			// operator has set another host in the database, a fallback would answer 400 to every browser, which looks
			// like a wrong caller and not an outage, and keep the 5xx alert quiet. Say 503, and the first successful load
			// decides. The cause stays in the error chain (errors.Is still sees ErrStale) and the answer carries none of it.
			return "", fmt.Errorf("the panel host is not known: %w: %w", err, httpx.Unavailable())
		}
	}
}

// ceremonyConfig is the configuration the Passkey relying party is built from: the cached one with its origin replaced by
// https on the host that is served, by the precedence of panelHost. The stored allowed_origins is the host of the last PUT
// /settings/webauthn; after domain-apply moved the panel it names a host that no longer serves (T-105). The change reaches a
// running api with the cache, within configTTL of the apply.
func ceremonyConfig(cfg *cachex.Loader[store.PublicConfig], fallback string) func(context.Context) (store.PublicConfig, error) {
	return func(ctx context.Context) (store.PublicConfig, error) {
		c, err := cfg.Get(ctx)
		if err != nil {
			return c, err
		}
		host := c.PanelHost
		if host == "" {
			host = fallback
		}
		// c is this request's copy of the cached value, and the slice is replaced rather than written into.
		c.AllowedOrigins = []string{passkey.Origin(host)}
		return c, nil
	}
}
