package app

import (
	"errors"
	"log/slog"
	"os"
	"strings"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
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
// when that package is built, and until then those classes stage their files and say `no_importer`. The root zone is registered by the
// engine itself from the anchors (p6-ops 8.2). The binary classes work with only what is
// wired here: the inbox, the release mirror, and the version hint of Xray.
func newUpdates(cfg Config, st *store.Store, log *slog.Logger, resolver importer.Resolver) (*updates.Engine, error) {
	if cfg.BundlesDir == "" && cfg.InboxDir == "" && cfg.TrustDir == "" {
		return nil, nil
	}
	if cfg.BundlesDir == "" || cfg.InboxDir == "" || cfg.TrustDir == "" {
		return nil, errors.New("the update engine needs CTRLZ_BUNDLES_DIR, CTRLZ_INBOX_DIR and CTRLZ_TRUST_DIR together")
	}
	// The egress_proxy file is one line or empty (3.3); its value may hold credentials, so it is read here and handed on, never logged.
	var proxy string
	if cfg.EgressProxyFile != "" {
		p, err := secret.FromFile(cfg.EgressProxyFile)
		if err != nil {
			return nil, err
		}
		proxy = strings.TrimSpace(p.Reveal())
	}
	host, err := fetch.MirrorHost(cfg.ReleaseMirror)
	if err != nil {
		return nil, errors.New("CTRLZ_RELEASE_MIRROR is not an https base with a plain host name on port 443")
	}
	var hosts []string
	if host != "" {
		hosts = []string{host}
	}
	release, err := fetch.New(fetch.Config{Class: fetch.ClassRelease, Hosts: hosts, Proxy: proxy})
	if err != nil {
		return nil, err
	}
	// The root zone source (www.internic.net) has its own client and, with egress_proxy set, the same proxy. The anchors are compiled in:
	// the zone is proven against them before anything is published (8.2), so a source that lies publishes nothing.
	root, err := fetch.New(fetch.Config{Class: fetch.ClassRoot, Proxy: proxy})
	if err != nil {
		return nil, err
	}
	ucfg := updates.Config{
		DB: updates.PG{S: st}, Log: log,
		BundlesDir: cfg.BundlesDir, InboxDir: cfg.InboxDir, TrustDir: cfg.TrustDir, CatalogKeyFile: cfg.CatalogKeyFile,
		Release: release, Root: root, RootAnchors: rootkey.Anchors(), MirrorBase: cfg.ReleaseMirror,
	}
	if cfg.CatalogDir != "" {
		if err := wireCatalog(&ucfg, cfg, st, log, resolver, proxy); err != nil {
			return nil, err
		}
	}
	return updates.New(ucfg)
}

// wireCatalog registers the catalogue importers (p6-catalog 6): one Catalog behind the filters and services classes, the fetch functions of the same two,
// and the Stepper that answers the admin's requests and does the hourly step. The geoip class keeps no importer here (P1), so it gets no fetch function either:
// a file nobody would read must not be fetched.
func wireCatalog(ucfg *updates.Config, cfg Config, st *store.Store, log *slog.Logger, resolver importer.Resolver, proxy string) error {
	reg, err := source.Load()
	if err != nil {
		return err
	}
	disk, err := importer.OpenDisk(cfg.CatalogDir)
	if err != nil {
		return err
	}
	icfg := importer.Config{DB: importer.PG{S: st}, Reg: reg, Disk: disk, Resolver: resolver, Holder: uuid.NewString()}
	if cfg.CatalogBaseDir != "" {
		icfg.BaseDir = os.DirFS(cfg.CatalogBaseDir)
	}
	cat, err := importer.New(icfg)
	if err != nil {
		return err
	}
	f, err := fetcher.New(fetcher.Config{Registry: reg, State: cat.FetchState(), Now: appclock.Now, Log: log})
	if err != nil {
		return err
	}
	ucfg.Importers = append(ucfg.Importers, cat.Importer(source.ClassFilters), cat.Importer(source.ClassServices))
	if ucfg.Fetchers == nil {
		ucfg.Fetchers = map[updates.Class]updates.FetchFunc{}
	}
	ucfg.Fetchers[updates.ClassFilters] = f.Func(source.ClassFilters)
	ucfg.Fetchers[updates.ClassServices] = f.Func(source.ClassServices)
	ucfg.Steppers = append(ucfg.Steppers, cat.Stepper())
	// The hosts of the registry go to the fetch client's catalogue class, which the engine builds from Config.Catalog.
	cl, err := fetch.New(fetch.Config{Class: fetch.ClassCatalog, Hosts: fetcher.Hosts(reg), Proxy: proxy})
	if err != nil {
		return err
	}
	ucfg.Catalog = cl
	return nil
}
