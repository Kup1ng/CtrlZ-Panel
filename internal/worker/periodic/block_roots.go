package periodic

import (
	"context"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// BlockRoots gives a block root row to the accounts that had a Redirect to a location, Auto or Random before the writers made
// one (p4b-proxy 6.5): without it the hub has nothing to give a certificate, and the temporary page of a location that is down
// cannot be shown over HTTPS. It is a job and not a migration, so it can run while the service does, and again: one account a
// transaction, one row at most for an account, nothing to do the second time. The log carries the number alone.
func (r *Runner) BlockRoots(ctx context.Context) error {
	made := 0
	_, complete, err := r.walkTenants(ctx, uuid.Nil, func(ctx context.Context, tenant uuid.UUID) error {
		var added bool
		err := r.db.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) (err error) {
			added, err = tx.BlockRootForRedirects()
			return err
		})
		if added && err == nil {
			made++
		}
		return err
	})
	if made > 0 {
		r.log.Info("block roots made for accounts with a redirect", logattr.Int("accounts", made))
	}
	return unfinished(ctx, complete, err)
}
