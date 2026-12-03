package batchjobs

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/locations"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// locFlagBatch is how many outbox rows of kind location_flags one pass works.
const locFlagBatch = 100

// DrainLocationFlags works the job_outbox rows of kind location_flags (p4b-proxy 6.3, "a profile's use changed"): for each row, the
// profiles it names are judged again in a transaction of the row's tenant, then the row is deleted. The row is deleted after the
// work, not before: the judgement is a function of the state, so a crash between the two costs a repeat and loses nothing. A profile
// that is gone, or that belongs to another tenant, matches no row of the statements, which are bounded by the tenant of the
// transaction. It returns how many rows it worked.
//
// A row is worked on its own: one whose transaction fails is skipped and kept for the next poll, and the rows of every other tenant
// are still worked and deleted in this pass. The errors are joined and returned at the end, so the loop logs them, and a pass that had a failure
// stops there rather than reading the same failing page again.
func (r *Runner) DrainLocationFlags(ctx context.Context) (int, error) {
	done := 0
	for {
		var rows []store.LocFlagRow
		if err := r.cfg.Store.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
			rows, err = g.LocFlagOutbox(locFlagBatch)
			return err
		}); err != nil {
			return done, err
		}
		var worked []uuid.UUID
		var failed error
		for _, row := range rows {
			err := r.cfg.Store.WithTenant(ctx, row.Tenant, store.TxOpts{}, func(tx store.Tx) error {
				snap, err := locations.Store{}.Snapshot(tx)
				if err != nil {
					return err
				}
				return locations.RecomputeMany(tx, snap, row.Profiles)
			})
			if err != nil {
				if ctx.Err() != nil {
					break
				}
				failed = errors.Join(failed, err)
				continue
			}
			worked = append(worked, row.ID)
		}
		if err := r.cfg.Store.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error { return g.LocFlagOutboxDelete(worked) }); err != nil {
			return done, errors.Join(failed, err)
		}
		done += len(worked)
		if failed != nil || ctx.Err() != nil {
			return done, errors.Join(failed, ctx.Err())
		}
		if len(rows) < locFlagBatch {
			return done, nil
		}
	}
}
