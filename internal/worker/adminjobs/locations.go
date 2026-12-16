package adminjobs

import (
	"context"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/locations"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// KindLocationsChanged is the job of p4b-proxy 6.3: the availability of locations changed (a config route, a pair or global pair
// change, a node removal, a catalog release), so the flags of every profile are judged again. Like the P4 jobs it is a function of
// the state and not of the change that queued it, so a newer one ends an unfinished older one and walks every tenant again.
const KindLocationsChanged = "locations_changed"

// flagProfilesPerPage is how many profile ids one read of the tenant returns.
const flagProfilesPerPage = 50

// LocationsProgress is the progress of a locations_changed job.
type LocationsProgress struct {
	Tenants  int `json:"tenants"`
	Profiles int `json:"profiles"`
}

// locationsChanged walks every tenant and recomputes the flags of each profile (6.3). The locations read is the tenant
// transaction's own, so a profile is judged against one picture of availability.
func (r *Runner) locationsChanged(ctx context.Context, j store.AdminJob, report Report) (any, error) {
	var prog LocationsProgress
	_, _, err := r.forEachTenantWith(ctx, store.TxOpts{}, walk{SkipRetry: true}, func(tx store.Tx) error {
		held, err := tx.AdminJobHold(j.ID)
		if err != nil {
			return err
		}
		if !held {
			return errSuperseded
		}
		n, err := RecomputeTenant(tx)
		if err != nil {
			return err
		}
		// A transaction that fails is run again whole, so the count is added at the very end.
		prog.Profiles += n
		return nil
	}, func(done int) {
		prog.Tenants = done
		report(prog)
	})
	if err != nil {
		return nil, err
	}
	return prog, nil
}

// RecomputeTenant judges every profile of the tenant of tx, and says how many it judged. The ids are read first, a page at a
// time, and judged together: the marks go after every flag (RecomputeMany), so a second page cannot be written after a mark.
func RecomputeTenant(tx store.Tx) (int, error) {
	snap, err := locations.Store{}.Snapshot(tx)
	if err != nil {
		return 0, err
	}
	var all []uuid.UUID
	var after uuid.UUID
	for {
		ids, err := tx.WorkerProfileIDs(after, flagProfilesPerPage)
		if err != nil {
			return 0, err
		}
		all = append(all, ids...)
		if len(ids) < flagProfilesPerPage {
			break
		}
		after = ids[len(ids)-1]
	}
	return len(all), locations.RecomputeMany(tx, snap, all)
}
