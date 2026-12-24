package app

import (
	"log/slog"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// NewRuntimeForTest lets the external test package build a role's runtime without a
// database: newRuntime is what every entry point, services and console tools, goes
// through to get its keys and its hasher (rule argon2-memory-budget).
func NewRuntimeForTest(cfg Config, consoleTool bool) (*Runtime, error) {
	return newRuntime(cfg, discardLog(), consoleTool)
}

// PlainHTTPOriginForTest exposes the mapping from the environment to the Origin scheme policy.
var PlainHTTPOriginForTest = plainHTTPOrigin

// CheckWorkerResolversForTest exposes the start check of the worker's resolvers on a resolv.conf path of the test's choosing.
var CheckWorkerResolversForTest = checkWorkerResolvers

// StartWorkerForTest exposes startWorker, so a test can hold that it makes the resolver check before anything else.
var StartWorkerForTest = startWorker

// PreviewWantedForTest exposes the worker's choice to run the filter mode preview.
var PreviewWantedForTest = previewWanted

// HubCHPasswordForTest returns the exact password startHub hands to hubingest.OpenCH.
func HubCHPasswordForTest(h HubConfig) string { return h.chPassword.Reveal() }

// NewUpdatesForTest exposes newUpdates, so a test can hold the configuration rules of the update engine without a database.
var NewUpdatesForTest = func(cfg Config, st *store.Store, log *slog.Logger) (*updates.Engine, error) {
	e, _, err := newUpdates(cfg, st, log, nil)
	return e, err
}

// WireCatalogForTest runs wireCatalog on an empty engine configuration, with no database (the importer only holds the store until its first use) and
// the resolver of a worker without domain checks, and returns what it put on the configuration: the fetch functions of the classes and whether the
// catalogue fetch client was set. A test holds with it that the lab registry makes the worker register no fetch (LABCAT-r3-3), which no engine
// built from the result could show, since the engine keeps both private. A nil registry is the one the build's own source.Load answers; a test passes
// one (marked offline, say) to hold the wiring in a build that has no lab tag (LABCAT-r4-1).
var WireCatalogForTest = func(cfg Config, reg *source.Registry) (classes []updates.Class, client bool, err error) {
	var ucfg updates.Config
	if reg == nil {
		_, _, err = wireCatalog(&ucfg, cfg, nil, discardLog(), nil, secret.String{})
	} else {
		_, _, err = wireCatalogOn(reg, &ucfg, cfg, nil, discardLog(), nil, secret.String{})
	}
	if err != nil {
		return nil, false, err
	}
	for c := range ucfg.Fetchers {
		classes = append(classes, c)
	}
	return classes, ucfg.Catalog != nil, nil
}

// WireCatalogConfigForTest runs wireCatalogOn on an empty engine configuration, with no database, and returns the configuration it filled, so a
// test can look at the importers, fetch functions and re-signing checks of every class at once, the geoip class's included.
func WireCatalogConfigForTest(cfg Config, reg *source.Registry) (updates.Config, error) {
	var ucfg updates.Config
	_, _, err := wireCatalogOn(reg, &ucfg, cfg, nil, discardLog(), nil, secret.String{})
	return ucfg, err
}

// WireCatalogOnForTest runs wireCatalogOn on an empty engine configuration with a real store, the registry the test chooses and a catalogue
// directory of its own, and returns the configuration it filled: the importers, the fetch functions and the catalogue fetch client, the way the
// worker hands them to updates.New. The test sets what the worker's process sets around them (the database, the directories, the holder) and may
// replace the fetch client; nothing the wiring built is touched. WireCatalogConfigForTest cannot do this: it passes no store, so its importers
// cannot run.
func WireCatalogOnForTest(reg *source.Registry, catalogDir string, st *store.Store) (updates.Config, error) {
	var ucfg updates.Config
	_, _, err := wireCatalogOn(reg, &ucfg, Config{CatalogDir: catalogDir}, st, discardLog(), nil, secret.String{})
	return ucfg, err
}

// NewACMEForTest runs newACME with no database (the adapter only holds the store until its first statement) and says whether it built an issuer, so a
// test can hold the configuration rules of the certificate issuer.
func NewACMEForTest(cfg Config) (bool, error) {
	run, err := newACME(cfg, "", nil, discardLog())
	return run != nil, err
}
