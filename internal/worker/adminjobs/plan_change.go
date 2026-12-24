package adminjobs

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// KindPlanChange is the job a plan edit queues (p7-admin-ops 7.2). Of the limits only max_clients_per_endpoint is compiled (the client_cap of
// P3 3.2), so when a plan's value moves each tenant of the plan has its Endpoint records compiled again. The mark is a function of state, not
// of what changed: a tenant whose cap did not move compiles to the same records and emits nothing.
const KindPlanChange = "plan_change"

// planParams are the plans whose tenants are still owed a mark. A job that replaced an unfinished one carries the plans of both, because one
// job of a kind is active at a time (admin_jobs_one_active_uq) and the older one's work must not be lost with it.
type planParams struct {
	Plans []uuid.UUID `json:"plans"`
}

// PlanProgress is the progress of a plan_change job.
type PlanProgress struct {
	Plans   int `json:"plans"`
	Tenants int `json:"tenants"`
}

// planChange pages the tenants of each plan of the job, by id, and marks endpoint_set for each in a transaction of its own. A tenant that
// changed plan since the edit is marked too, which costs one compile and is right for either plan. A tenant being deleted is not paged
// (TenantIDsOfPlan). A walk that fails runs again whole, which is safe: the mark is idempotent (ON CONFLICT DO NOTHING).
func (r *Runner) planChange(ctx context.Context, j store.AdminJob, report Report) (any, error) {
	var p planParams
	if err := json.Unmarshal(j.Params, &p); err != nil || len(p.Plans) == 0 {
		return nil, errBadParams
	}
	var prog PlanProgress
	var retried error
	for _, plan := range p.Plans {
		cursor := uuid.Nil
		for {
			var ids []uuid.UUID
			if err := r.db.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
				ids, err = g.TenantIDsOfPlan(plan, cursor, r.page)
				return err
			}); err != nil {
				return nil, err
			}
			if len(ids) == 0 {
				break
			}
			for _, id := range ids {
				if err := r.db.WithTenant(ctx, id, store.TxOpts{}, func(tx store.Tx) error {
					// The share lock on the job row, held to the end of this transaction, keeps the job from being finished and replaced
					// underneath it: a superseding job lists the plans of this one, so what this walk skips the new one does.
					held, err := tx.AdminJobHold(j.ID)
					if err != nil {
						return err
					}
					if !held {
						return errSuperseded
					}
					return store.MarkDirty(tx, store.AggregateEndpointSet, tx.TenantID())
				}); err != nil {
					// A lost race or lock on one tenant must not hold back every tenant after it in id order; the walk still ends with the
					// error, so the job is not reported as done and runs again.
					if !errors.Is(err, store.ErrRetry) || ctx.Err() != nil {
						return nil, err
					}
					if retried == nil {
						retried = err
					}
				}
				prog.Tenants++
			}
			report(prog)
			cursor = ids[len(ids)-1]
		}
		prog.Plans++
		report(prog)
	}
	if retried != nil {
		return nil, retried
	}
	return prog, nil
}
