package periodic

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/sweepbatch"
)

// endpointFloorAge is how old an Endpoint's floor must be before it can go: the removal of what it hid ends 31 days past the masking
// (P5 7.3) and the hub takes no row older than 30 days (5.4), so once a floor is older than 31 days and no purge of its Endpoint is
// open, it hides nothing the database still holds.
const endpointFloorAge = 31 * 24 * time.Hour

// AnalyticsSweep is the daily sweep of P5 7.6: the Endpoint floors that can hide nothing more, tenant by tenant, and the activity
// coverage hours and lost counter buckets older than 400 days. The account's own floors stay, since they are what keeps a decrease of
// retention from showing again when it is raised. A table that fails leaves the others to run.
func (r *Runner) AnalyticsSweep(ctx context.Context) error {
	var errs []error
	n, err := r.drain(ctx, func(g store.GlobalTx, limit int) (int, error) { return g.AnalyticsBookkeepingSweep(limit) })
	if err != nil {
		errs = append(errs, err)
	}
	floors := 0
	_, _, err = r.walkTenants(ctx, uuid.Nil, func(ctx context.Context, tenant uuid.UUID) error {
		cutoff := appclock.Now().Add(-endpointFloorAge)
		k, err := sweepbatch.Drain(ctx, sweepbatch.Plan{Size: r.batch, Max: 200}, func(ctx context.Context, size int) (n int, more bool, err error) {
			err = r.db.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) (err error) {
				n, err = tx.EndpointFloorsSweep(size, cutoff)
				return err
			})
			return n, n >= size, err
		})
		floors += k
		return err
	})
	if err != nil {
		errs = append(errs, err)
	}
	if n+floors > 0 {
		r.log.Info("analytics sweep", logattr.Int("bookkeeping", n), logattr.Int("endpoint_floors", floors))
	}
	return errors.Join(errs...)
}
