package updates

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/sweepbatch"
)

// Tx is what the worker needs of one global transaction. store.GlobalTx has exactly these methods, so the real database passes its own
// transaction in (PG below) and a test passes an in-memory one; nothing here widens what the worker's login may do, since every statement is
// the store's and the grants of migration 0117 are the boundary.
type Tx interface {
	BundleStage(store.BundleStage) (uuid.UUID, error)
	BundleGet(kind string, version int64) (store.Bundle, error)
	BundlesOfKind(kind string, limit int) ([]store.Bundle, error)
	BundleSetState(id uuid.UUID, state string, activatedAt *time.Time, errorCode string) (bool, error)
	BundleActivate(kind string, version int64, at time.Time) error
	BundleDelete(id uuid.UUID) (bool, error)
	BundleRequestNext() (store.BundleRequest, bool, error)
	BundleRequestDone(id uuid.UUID, at time.Time, resultCode string) (bool, error)
	BundleRequestSettle(id uuid.UUID, from, to string) (bool, error)
	BundleRollbacksRunning(limit int) ([]uuid.UUID, error)
	BundleUploadsReceivedBySHA256(sha []byte) ([]store.BundleUpload, error)
	BundleUploadsLive(limit int) ([]uuid.UUID, error)
	BundleUploadSetState(id uuid.UUID, state, errorCode string) (bool, error)
	NodeBundleWantsOfKind(kind string, limit int) ([]store.NodeBundleWant, error)
	UpdateStatusAll() ([]store.UpdateClass, error)
	UpdateStatusSet(store.UpdateClass) (bool, error)
	// HostClassRuns is the newest good host run of the classes panel and os: the manifest version it put in use and when it ended (hostclass.go).
	HostClassRuns() (map[string]store.HostRun, error)
	AlertOnce(severity, kind string, key closed.Key, params closed.Params) (bool, error)
	WorkerAlertClose(kind string, key closed.Key) (int, error)
	LeaseTake(name, holder string, secs int) (bool, error)
}

// DB runs a function in one transaction and sweeps the two tables whose old rows the worker deletes. Sweep is a method of its own, and
// not two calls the engine makes on Tx, because the bounded-sweeps rule wants a batch statement called inside WithGlobal inside
// sweepbatch.Drain, which only the one implementation that owns both can show.
type DB interface {
	Do(ctx context.Context, fn func(Tx) error) error
	Sweep(ctx context.Context, now time.Time) error
}

// PG is the DB over the worker's store.
type PG struct{ S *store.Store }

var _ DB = PG{}

// Do runs fn in one global transaction.
func (p PG) Do(ctx context.Context, fn func(Tx) error) error {
	return p.S.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error { return fn(g) })
}

// The retention of the two tables (3.2 item 3): a request lives 30 days, an upload one day. The batch is the rows of one statement and
// the most batches of one run bounds what a backlog may cost, so a table that grew while the worker was down is worked off over several
// runs.
const (
	requestKeep  = 30 * 24 * time.Hour
	uploadKeep   = 24 * time.Hour
	sweepSize    = 500
	sweepBatches = 20
)

// Sweep deletes the requests and uploads past their retention.
func (p PG) Sweep(ctx context.Context, now time.Time) error {
	plan := sweepbatch.Plan{Size: sweepSize, Max: sweepBatches}
	_, err := sweepbatch.Drain(ctx, plan, func(ctx context.Context, size int) (int, bool, error) {
		var n int
		err := p.S.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
			var err error
			n, err = g.BundleRequestsDeleteOldBatch(now.Add(-requestKeep), size)
			return err
		})
		return n, n == size, err
	})
	if err != nil {
		return err
	}
	_, err = sweepbatch.Drain(ctx, plan, func(ctx context.Context, size int) (int, bool, error) {
		var n int
		err := p.S.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
			var err error
			n, err = g.BundleUploadsDeleteOldBatch(now.Add(-uploadKeep), size)
			return err
		})
		return n, n == size, err
	})
	return err
}
