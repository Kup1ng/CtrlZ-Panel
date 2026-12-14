package locations

import (
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// FlagResult is what Recompute did to one profile.
type FlagResult struct {
	// Changed is how many rows had their flag changed.
	Changed int
	// Holds says the profile redirects to a location, Auto or Random somewhere. Such a profile is compiled again on every change of
	// availability even when no flag moved, because the blob carries the set of each Auto and Random target (6.2).
	Holds bool
}

// Recompute is recomputeLocations of p4b-proxy 6.3: it computes the allowed set of the profile and sets or clears the
// location_unavailable column of every rule, folder, service and Default Rule that targets a location, Auto or Random. It writes
// the flag columns only and steps no version; the caller marks the profile in policy_outbox when Changed or Holds say so.
//
// A service is judged against the set limited by the regions of its catalog row, as the picker offers it (SC 10.1).
func Recompute(tx store.Tx, snap Snapshot, profile uuid.UUID) (FlagResult, error) {
	var r FlagResult
	allowed, err := Allowed(tx, snap, profile)
	if err != nil {
		return r, err
	}
	c, err := tx.LocationFlagsApply(profile, snap.IDs(allowed))
	if err != nil {
		return r, err
	}
	r.Changed = c.Rules + c.Folders + c.Default
	svcs, err := tx.LocationServiceTargets(profile)
	if err != nil {
		return r, err
	}
	for _, s := range svcs {
		set := ForService(allowed, s.Regions)
		want := len(set) == 0
		if s.Kind == "location" {
			want = true
			for _, id := range snap.IDs(set) {
				if id == s.Location {
					want = false
				}
			}
		}
		if s.Unavailable == want {
			continue
		}
		ok, err := tx.LocationServiceFlag(profile, s.Slug, want)
		if err != nil {
			return r, err
		}
		if ok {
			r.Changed++
		}
	}
	r.Holds, err = tx.ProfileHoldsLocationTarget(profile)
	return r, err
}

// RecomputeMany is Recompute over a list of profiles, followed by the marks of 6.3: a profile goes into policy_outbox when a flag
// changed or when it holds any location, Auto or Random target, since the set in its blob moved with the availability. It is the
// one body both triggers run (the job locations_changed over every profile, the outbox kind location_flags over the profiles a
// route named).
//
// Every flag is written before any mark: policy_outbox ranks after the content tables in the lock order (internal/lockrank), so a
// mark between two profiles would make the second profile's write refused.
func RecomputeMany(tx store.Tx, snap Snapshot, profiles []uuid.UUID) error {
	var mark []uuid.UUID
	for _, p := range profiles {
		r, err := Recompute(tx, snap, p)
		if err != nil {
			return err
		}
		if r.Changed > 0 || r.Holds {
			mark = append(mark, p)
		}
	}
	for _, p := range mark {
		if err := store.MarkDirty(tx, store.AggregateProfile, p); err != nil {
			return err
		}
	}
	return nil
}
