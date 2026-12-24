package periodic

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// phoneChangesPerTenant bounds one pass over one tenant. One change waits for a user at a time, and an account has one user.
const phoneChangesPerTenant = 16

// phoneChangeApplied is the answer of ctrlz_fn.worker_phone_change_apply for a number that was changed.
const phoneChangeApplied = "applied"

// PhoneChanges makes the changes of number whose 72 hours are over (p7-admin-ops 5.12), tenant by tenant, each in a transaction of its
// own. The function decides on the database clock and ends the sessions in the same transaction, so a worker whose clock is wrong changes
// nothing early and one that was down changes the number late. The worker's time goes with the call for the one column that is on the
// application clock, the delay of a lifted Enforce.
func (r *Runner) PhoneChanges(ctx context.Context) error {
	applied, kept := 0, 0
	_, complete, err := r.walkTenants(ctx, uuid.Nil, func(ctx context.Context, tenant uuid.UUID) error {
		var due []uuid.UUID
		if err := r.db.WithTenant(ctx, tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) (err error) {
			due, err = tx.AdminPhoneChangesDue(phoneChangesPerTenant)
			return err
		}); err != nil {
			return err
		}
		var errs []error
		for _, id := range due {
			var out string
			if err := r.db.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) (err error) {
				out, err = tx.AdminPhoneChangeApply(id, r.now())
				return err
			}); err != nil {
				errs = append(errs, err)
				continue
			}
			if out == phoneChangeApplied {
				applied++
			} else {
				kept++
			}
		}
		return errors.Join(errs...)
	})
	// Counts only: a tenant and a user are ids an alert names, and a number is never logged.
	if applied+kept > 0 {
		r.log.Info("changes of number settled", logattr.Int("applied", applied), logattr.Int("not_applied", kept))
	}
	return unfinished(ctx, complete, err)
}
