package batchjobs

import (
	"context"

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
		for _, row := range rows {
			err := r.cfg.Store.WithTenant(ctx, row.Tenant, store.TxOpts{}, func(tx store.Tx) error {
				snap, err := locations.Store{}.Snapshot(tx)
				if err != nil {
					return err
				}
				return locations.RecomputeMany(tx, snap, row.Profiles)
			})
			if err != nil {
				return done, err
			}
			worked = append(worked, row.ID)
		}
		if err := r.cfg.Store.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error { return g.LocFlagOutboxDelete(worked) }); err != nil {
			return done, err
		}
		done += len(worked)
		if len(rows) < locFlagBatch {
			return done, nil
		}
	}
}
