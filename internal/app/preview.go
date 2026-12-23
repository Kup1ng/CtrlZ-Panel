package app

import (
	"log/slog"
	"path/filepath"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/batchjobs"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/preview"
)

// previewDeadline is the longest one statement of a preview may run (6.3: the preview's 60 s, where the api's reader has 10).
const previewDeadline = 60 * time.Second

// newPreview makes the runner of the filter mode preview: the analytics reader of `ctrlz_preview`, which reads Postgres through the
// worker's own store, and the catalogue tables of the importer's tree. Nothing is dialled here: ClickHouse down at start stops
// nothing, and the first preview ends analytics_unavailable (3.4).
func newPreview(cfg Config, st *store.Store, log *slog.Logger) (batchjobs.PreviewRunner, error) {
	conn, err := analytics.Connect(analytics.ConnConfig{Addr: cfg.CHAddr, User: "ctrlz_preview", Password: cfg.CHPreviewPassword.Reveal()})
	if err != nil {
		return nil, err
	}
	// A preview takes no analytics turn and charges no wall time (6.2); the reader still wants an admission point for the Postgres slot
	// of its Access read, which is the one of the worker's own process.
	rd, err := analytics.New(analytics.Config{Conn: conn, Dir: analytics.StoreDirectory{Store: st}, Adm: admission.NewAnalytics(admission.AnalyticsConfig{}), Deadline: previewDeadline})
	if err != nil {
		return nil, err
	}
	arts, err := compiler.NewDirArtifacts(previewTablesDir(cfg))
	if err != nil {
		return nil, err
	}
	return preview.New(preview.Config{Store: st, Reader: preview.Adapter{R: rd}, Catalog: preview.FileCatalog{Artifacts: arts}, Log: log})
}

// previewTablesDir is where the preview reads a version's tables: the `tables` directory of the catalogue tree that the importer writes
// (p6-catalog 3.3, 12 item 2), which is the only place a real release's files are. A worker with no catalogue importer (CTRLZ_CATALOG_DIR
// empty: a lab that loads a fixture, a test) has no such tree, and keeps reading the artifacts volume, where load-fixture also writes.
func previewTablesDir(cfg Config) string {
	if cfg.CatalogDir == "" {
		return cfg.ArtifactsDir
	}
	return filepath.Join(cfg.CatalogDir, "tables")
}
