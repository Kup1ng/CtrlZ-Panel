package app

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/geoipimport"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/importer"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/rootkey"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// newUpdates builds the worker's update engine (p6-ops 6.1 to 6.6), or returns nil when this worker has no bundles directory: a dev or test
// run, or a panel host that has not been given the layout of 3.3. The three directories come together or not at all, so a worker that
// can take an upload but cannot read the root never starts half-configured, and the process stops with the name of what is missing.
//
// Importers, fetch functions and re-signing checks of the catalogue classes are CAT's (p6-catalog): they register through updates.Config
// (wireCatalog), and a class that has none stages its files and says `no_importer`. The root zone is registered by the
// engine itself from the anchors (p6-ops 8.2). The binary classes work with only what is
// wired here: the inbox, the release mirror, and the version hint of Xray.
//
// The second result is the loop of the catalogue's daily domain checks (p6-catalog 8.5), or nil when there is none to run: it is a loop of its own and not a
// step of the engine, because it lasts up to an hour.
func newUpdates(cfg Config, st *store.Store, log *slog.Logger, resolver importer.Resolver) (*updates.Engine, func(context.Context) error, error) {
	if cfg.BundlesDir == "" && cfg.InboxDir == "" && cfg.TrustDir == "" {
		return nil, nil, nil
	}
	if cfg.BundlesDir == "" || cfg.InboxDir == "" || cfg.TrustDir == "" {
		return nil, nil, errors.New("the update engine needs CTRLZ_BUNDLES_DIR, CTRLZ_INBOX_DIR and CTRLZ_TRUST_DIR together")
	}
	proxy, err := egressProxy(cfg)
	if err != nil {
		return nil, nil, err
	}
	host, err := fetch.MirrorHost(cfg.ReleaseMirror)
	if err != nil {
		return nil, nil, errors.New("CTRLZ_RELEASE_MIRROR is not an https base with a plain host name on port 443")
	}
	var hosts []string
	if host != "" {
		hosts = []string{host}
	}
	release, err := fetch.New(fetch.Config{Class: fetch.ClassRelease, Hosts: hosts, Proxy: proxy})
	if err != nil {
		return nil, nil, err
	}
	// The root zone source (www.internic.net) has its own client and, with egress_proxy set, the same proxy. The anchors are compiled in:
	// the zone is proven against them before anything is published (8.2), so a source that lies publishes nothing.
	root, err := fetch.New(fetch.Config{Class: fetch.ClassRoot, Proxy: proxy})
	if err != nil {
		return nil, nil, err
	}
	ucfg := updates.Config{
		DB: updates.PG{S: st}, Log: log,
		BundlesDir: cfg.BundlesDir, InboxDir: cfg.InboxDir, TrustDir: cfg.TrustDir, CatalogKeyFile: cfg.CatalogKeyFile,
		Release: release, Root: root, RootAnchors: rootkey.Anchors(), MirrorBase: cfg.ReleaseMirror,
	}
	var checks func(context.Context) error
	var geoSeam *engineSeam
	if cfg.CatalogDir != "" {
		var err error
		if checks, geoSeam, err = wireCatalog(&ucfg, cfg, st, log, resolver, proxy); err != nil {
			return nil, nil, err
		}
	}
	e, err := updates.New(ucfg)
	if err != nil {
		return nil, nil, err
	}
	if geoSeam != nil {
		// The geoip importer was built before the engine and publishes through it, so it learns the engine here.
		geoSeam.set(e)
	}
	return e, checks, nil
}

// egressProxy is the proxy of the worker's outbound fetches, empty for a direct client. The egress_proxy file is one line or empty (p6-ops 3.3); its value may hold
// credentials, so it is read here, for the update engine and for the certificate issuer alike, handed on and never logged.
func egressProxy(cfg Config) (secret.String, error) {
	if cfg.EgressProxyFile == "" {
		return secret.String{}, nil
	}
	p, err := secret.FromFile(cfg.EgressProxyFile)
	if err != nil {
		return secret.String{}, err
	}
	// parseProxy takes the line as it is, so the spaces of a hand-edited file go here.
	return secret.New(strings.TrimSpace(p.Reveal())), nil
}

// wireCatalog registers the catalogue importers (p6-catalog 6): one Catalog behind the filters and services classes, the fetch functions of the same two,
// and the Stepper that answers the admin's requests and does the hourly step. The geoip class is registered here too, but only when the worker has its
// directory (CTRLZ_GEOIP_DIR, read-write on the worker): the importer writes the files nodes load, so with no place to write them the class is left
// without an importer and without a fetch function, and stages what it is given, as before (a file nobody would read must not be fetched). The
// second result is the geoip importer's link to the engine, to be filled once the engine exists, or nil when the class is not registered.
func wireCatalog(ucfg *updates.Config, cfg Config, st *store.Store, log *slog.Logger, resolver importer.Resolver, proxy secret.String) (func(context.Context) error, *engineSeam, error) {
	reg, err := source.Load()
	if err != nil {
		return nil, nil, err
	}
	return wireCatalogOn(reg, ucfg, cfg, st, log, resolver, proxy)
}

// wireCatalogOn is the whole of wireCatalog once the registry is chosen. It is a seam for one reason: whether the fetch functions are registered depends
// on reg.Offline(), which only a lab build's registry says, and a test in a release build can hand it an offline registry here, so the wiring is held in
// every job and not only in the one that builds the lab tag (LABCAT-r4-1).
func wireCatalogOn(reg *source.Registry, ucfg *updates.Config, cfg Config, st *store.Store, log *slog.Logger, resolver importer.Resolver, proxy secret.String) (func(context.Context) error, *engineSeam, error) {
	disk, err := importer.OpenDisk(cfg.CatalogDir)
	if err != nil {
		return nil, nil, err
	}
	icfg := importer.Config{DB: importer.PG{S: st}, Reg: reg, Disk: disk, Resolver: resolver, Holder: uuid.NewString(), Log: log}
	if cfg.CatalogBaseDir != "" {
		icfg.BaseDir = os.DirFS(cfg.CatalogBaseDir)
	}
	cat, err := importer.New(icfg)
	if err != nil {
		return nil, nil, err
	}
	f, err := fetcher.New(fetcher.Config{Registry: reg, State: cat.FetchState(), Now: appclock.Now, Log: log})
	if err != nil {
		return nil, nil, err
	}
	ucfg.Importers = append(ucfg.Importers, cat.Importer(source.ClassFilters), cat.Importer(source.ClassServices))
	ucfg.Steppers = append(ucfg.Steppers, cat.Stepper())
	// The fetch functions of filters and services and the fetch client; a lab (offline) registry gets none (fetcher.Register).
	if err := f.Register(ucfg, proxy); err != nil {
		return nil, nil, err
	}
	var seam *engineSeam
	if cfg.GeoIPDir != "" {
		// The class has the same fetcher and registry as the other two, and the same state table: a source is one row of catalog_sources.
		// Its fetch function is wired by wireGeoIP and not by Register, because only wireGeoIP knows whether the importer exists; the online
		// argument is the rule Register applies, so a lab (offline) registry gets no geoip fetch function either.
		if seam, err = wireGeoIP(ucfg, cat, cfg.GeoIPDir, reg, geoipimport.PG{S: st}, f, !reg.Offline(), log); err != nil {
			return nil, nil, err
		}
	}
	var checks func(context.Context) error
	if resolver != nil {
		checks = cat.RunChecks // the daily domain checks of 8.5, a loop of their own beside the engine
	}
	return checks, seam, nil
}
