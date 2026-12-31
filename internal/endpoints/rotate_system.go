package endpoints

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// RotateSystem is the rotation of spec 8.1 as a system change, for `ctrlz rotate-endpoint` (p7-admin-ops 9.6 step 10, 9.9). A restore gives an
// Endpoint that returns a random identity nobody holds, `hard_disabled`; this draws the real one, ends the share links and the download links
// built on the old values, and marks `endpoint_set`, exactly as the tenant's own rotation does.
//
// It presents no lock password, as the P4 DDNS worker and the P5 cleanup do not (spec 3.3, "system changes pass the guard"): the identity it
// replaces is one nobody can use, so no device of a locked profile loses a filter it had, and there is no person to ask. It leaves
// `admin_state` alone, so the tenant turns the Endpoint on and sets its devices up again. It runs for a suspended tenant too: the identity is
// made now so that the tenant, once an admin activates the account, finds an Endpoint it can use.
//
// found is false when the tenant has no such Endpoint (another tenant's id is the same answer, spec 3.8), and nothing is written.
func (e *Env) RotateSystem(ctx context.Context, st *store.Store, tenant, id uuid.UUID) (found bool, err error) {
	err = st.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
		locked, err := tx.EndpointsLock([]uuid.UUID{id})
		if err != nil {
			return err
		}
		if len(locked) != 1 {
			return nil
		}
		rid, ct, hash, err := e.credential(id)
		if err != nil {
			return err
		}
		if err := tx.EndpointRotate(id, rid, ct, hash); err != nil {
			if errors.Is(err, store.ErrConflict) {
				// A resolver id drawn twice among 130 bits: the run is repeated, a second draw is another id.
				return errors.New("endpoints: the new resolver id exists already")
			}
			return err
		}
		if err := tx.ShareLinksRevoke(id); err != nil {
			return err
		}
		if err := tx.DownloadLinksDelete(id); err != nil {
			return err
		}
		if err := store.MarkDirty(tx, store.AggregateEndpointSet, tx.TenantID()); err != nil {
			return err
		}
		found = true
		return nil
	})
	return found, err
}
