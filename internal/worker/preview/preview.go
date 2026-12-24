// Package preview is the filter mode preview job (docs/specs/p5-analytics.md 9): what a tenant's own queries of the last days would have
// been if one filter had another mode. The worker reads the top names of the profile from the raw log as `ctrlz_preview`, builds the
// profile with the compiler's own function once as stored and once with the target mode, judges every name twice with the evaluator
// the nodes run (shared/policy), and keeps the names whose answer changed.
//
// The job ends its own row in every case but a shutdown (9.1): done with a result, failed with a closed code, or cancelled when the
// profile, a floor or the retention changed under it. Whatever it leaves, the sweep of internal/worker/batchjobs ends.
package preview

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The closed end codes of a failed job (9.1). They are the `error` of the row and of the answer; no name is in any of them.
const (
	ErrTimeout     = "timeout"
	ErrUnavailable = "analytics_unavailable"
	ErrTooLarge    = "too_large"
	// ErrCatalogTooBig says the filter tables the preview must hold are over MaxCatalogBytes. It is its own code because
	// too_large tells the user to try a shorter period, which does nothing for this.
	ErrCatalogTooBig = "catalog_too_large"
	ErrInternal      = "internal"
)

// The bounds of the result (9.2 step 5).
const (
	// MaxItems is how many changed names a result lists.
	MaxItems = 2000
	// MaxItemBytes is how many bytes of JSON the list may take, so the result stays far under the 1 MiB of the table's CHECK even
	// after jsonb has spelled it with spaces.
	MaxItemBytes = 512 << 10
	// maxResultBytes is the size the table accepts, less the room the jsonb text form takes over the compact JSON.
	maxResultBytes = 700 << 10
	// SeriesStep is the step of the series of the kept names.
	SeriesStep = 30 * time.Minute
)

// endCode is a closed value for a log line.
type endCode string

func (c endCode) Valid() bool {
	switch c {
	case "done", "cancelled", "lost", ErrTimeout, ErrUnavailable, ErrTooLarge, ErrCatalogTooBig, ErrInternal:
		return true
	}
	return false
}

// Config builds a Runner.
type Config struct {
	Store   *store.Store // the worker's
	Reader  Reader
	Catalog CatalogSource
	// Profiles reads the compile input of a profile; nil reads it from Store, which is what the worker does. A test gives its own.
	Profiles ProfileSource
	Log      *slog.Logger
}

// Runner runs preview jobs. It holds no state between jobs.
type Runner struct {
	cfg      Config
	profiles ProfileSource
}

// New makes a Runner.
func New(cfg Config) (*Runner, error) {
	if cfg.Store == nil || cfg.Reader == nil || cfg.Catalog == nil || cfg.Log == nil {
		return nil, errors.New("preview: Store, Reader, Catalog and Log are required")
	}
	r := &Runner{cfg: cfg, profiles: cfg.Profiles}
	if r.profiles == nil {
		r.profiles = storeProfiles{cfg.Store}
	}
	return r, nil
}

// end is how a run ended.
type end struct {
	status  string // store.PreviewDone, PreviewFailed or PreviewCancelled
	code    string
	covered float64
	result  []byte
}

func failed(code string) end { return end{status: store.PreviewFailed, code: code} }

// errCancelled is what the work returns when the profile, a floor or the retention changed under it.
var errCancelled = errors.New("preview: the state changed during the run")

// Run runs one job of the tenant: claim, work, end. It never returns an error: a failure of the work is the end of the row, and a
// failure to write the end leaves the row to the sweep. A shutdown (the context canceled, not timed out) leaves the row as it is.
func (r *Runner) Run(ctx context.Context, tenant, id uuid.UUID) {
	var e end
	claimed := false
	func() {
		// A panic must not leave the tenant's one place taken until the sweep: it is the end `internal`.
		defer func() {
			if recover() != nil {
				e, claimed = failed(ErrInternal), true
			}
		}()
		var job store.PreviewJob
		var cat store.CatalogVersionRow
		job, cat, claimed, e = r.claim(ctx, tenant, id)
		if !claimed || e.status != "" {
			return
		}
		e = r.work(ctx, tenant, job, cat)
	}()
	if !claimed {
		return
	}
	if e.status == "" {
		return
	}
	if ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		r.cfg.Log.Info("preview left to the sweep", logattr.Enum("end", endCode("lost")))
		return
	}
	// The end is written on a context of its own: a timeout cancelled the job's.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	e, wrote := r.finish(wctx, tenant, id, e)
	if !wrote {
		// The row was ended by another (a sweep) or the write failed: nothing of ours is the end of it.
		r.cfg.Log.Info("preview not ended here", logattr.Enum("end", endCode("lost")))
		return
	}
	r.cfg.Log.Info("preview ended", logattr.Enum("end", endCode(endLabel(e))))
}

func endLabel(e end) string {
	if e.status == store.PreviewFailed {
		return e.code
	}
	if e.status == store.PreviewCancelled {
		return "cancelled"
	}
	return "done"
}

// claim is step 1: the catalog version in force, then the claim of the row, which records it with the profile's version.
func (r *Runner) claim(ctx context.Context, tenant, id uuid.UUID) (job store.PreviewJob, cat store.CatalogVersionRow, claimed bool, e end) {
	err := r.cfg.Store.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
		cat, _, err = g.CompilerCatalogCurrent()
		return err
	})
	if err != nil {
		return job, cat, false, end{}
	}
	err = r.cfg.Store.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
		j, won, err := tx.PreviewClaim(id, cat.Version)
		if err != nil {
			return err
		}
		if !won.Yes() {
			return nil
		}
		job, claimed, e = j, true, end{}
		// A job asked at an older version of the profile (it waited in the install-wide queue while the tenant edited) can only end
		// `cancelled` at step 6, so it ends now, before the catalogue and ClickHouse reads of the one preview worker are spent on it (C5-r2-2).
		v, found, err := tx.PreviewProfileVersion(j.ProfileID)
		if err != nil {
			return err
		}
		if !found || j.ProfileVersion == nil || v != *j.ProfileVersion {
			e = end{status: store.PreviewCancelled}
		}
		return nil
	})
	if err != nil {
		// A claim that did not commit leaves the row queued: River does not retry (one attempt), and the sweep ends it.
		return job, cat, false, end{}
	}
	return job, cat, claimed, e
}

// finish is step 6: one transaction reads the profile's version and the retention and the floors again, and ends the row. A change
// is the end `cancelled`; a result over the table's CHECK is `too_large`. It returns the end that was written, and false when the row
// was not ours to end any more (a sweep ended it first) or the write failed.
//
// A serialization failure gets one more try. The CHECK of the result is not a retry: the result cannot be stored whatever happens, so
// it turns the end into `too_large` at once and that end is written whether or not the retry was spent, or the row would stay running
// until the sweep with the tenant's one place held.
func (r *Runner) finish(ctx context.Context, tenant, id uuid.UUID, e end) (end, bool) {
	retried := false
	for {
		got, wrote, err := r.write(ctx, tenant, id, e)
		switch {
		case err == nil:
			return got, wrote
		case errors.Is(err, store.ErrConstraint) && e.status == store.PreviewDone:
			e = failed(ErrTooLarge)
		case errors.Is(err, store.ErrRetry) && !retried:
			retried = true
		default:
			r.cfg.Log.Warn("preview end not written", logattr.Enum("end", endCode(ErrInternal)))
			return e, false
		}
	}
}

// write is one transaction of finish.
func (r *Runner) write(ctx context.Context, tenant, id uuid.UUID, e end) (end, bool, error) {
	wrote := false
	err := r.cfg.Store.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
		wrote = false
		j, ok, err := tx.PreviewGet(id)
		if err != nil || !ok || j.Status != store.PreviewRunning {
			return err
		}
		if e.status == store.PreviewDone {
			still, err := r.unchanged(tx, j)
			if err != nil {
				return err
			}
			if !still {
				e = end{status: store.PreviewCancelled}
			}
		}
		if e.status == store.PreviewDone && len(e.result) > maxResultBytes {
			e = failed(ErrTooLarge)
		}
		var won store.Won
		if e.status == store.PreviewDone {
			won, err = tx.PreviewFinish(id, e.covered, e.result)
		} else {
			won, err = tx.PreviewEnd(id, e.status, e.code)
		}
		if err != nil {
			return err
		}
		if won.Yes() {
			wrote = true
		}
		return nil
	})
	return e, wrote, err
}

// unchanged is the test of 9.2 step 6 and of 9.1's `cancelled`: the profile is at the version the run read, no floor was written since
// the job was asked for, and the raw retention still covers the window.
func (r *Runner) unchanged(tx store.Tx, j store.PreviewJob) (bool, error) {
	v, found, err := tx.PreviewProfileVersion(j.ProfileID)
	if err != nil || !found || j.ProfileVersion == nil || v != *j.ProfileVersion {
		return false, err
	}
	days, err := tx.PreviewRetention()
	if err != nil || days < j.WindowDays {
		return false, err
	}
	floor, err := tx.PreviewFloorsSince(j.CreatedAt)
	return !floor, err
}

// mapErr turns an error of the work into the end it is.
func mapErr(ctx context.Context, err error) end {
	switch {
	case errors.Is(err, errCancelled):
		return end{status: store.PreviewCancelled}
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return failed(ErrTimeout)
	case errors.Is(err, ErrCatalogTooLarge):
		return failed(ErrCatalogTooBig)
	case errors.Is(err, analytics.ErrTooHeavy):
		return failed(ErrTooLarge)
	case errors.Is(err, analytics.ErrUnavailable), errors.Is(err, admission.ErrAnalyticsBusy), errors.Is(err, admission.ErrAnalyticsBudget):
		return failed(ErrUnavailable)
	}
	return failed(ErrInternal)
}

// marshal makes the result JSON.
func marshal(res *Result) ([]byte, error) { return json.Marshal(res) }
