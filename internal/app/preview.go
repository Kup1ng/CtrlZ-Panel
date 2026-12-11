package app

import (
	"log/slog"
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
// worker's own store, and the catalog tables of the artifacts directory. Nothing is dialled here: ClickHouse down at start stops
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
	arts, err := compiler.NewDirArtifacts(cfg.ArtifactsDir)
	if err != nil {
		return nil, err
	}
	return preview.New(preview.Config{Store: st, Reader: preview.Adapter{R: rd}, Catalog: preview.FileCatalog{Artifacts: arts}, Log: log})
}
