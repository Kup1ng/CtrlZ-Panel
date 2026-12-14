package app

import (
	"log/slog"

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
