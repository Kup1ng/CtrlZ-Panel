package store

import (
	"time"

	"github.com/google/uuid"
)

// The claim sweep of D82 (P3 4.6 Sweep, owner answer 73): the one place the worker touches ip_claims, through the definer function
// ip_claim_sweep. It releases the active claims whose owner turned auto_delete on and that nothing has queried, pressed or changed
// since the cutoff. The worker holds no right on the table itself.

// SweepBatch is how many claims one call releases; a run calls again while a call returns a full batch.
const SweepBatch = 1000

// AutoDeleteAfter is how long a claim with the toggle on may go without a query before it is released (owner answer 73).
const AutoDeleteAfter = 7 * 24 * time.Hour

const qClaimsSweepAuto = `SELECT released FROM ctrlz_fn.ip_claim_sweep($1, $2, $3)`

// ClaimsSweepAuto releases at most max claims quiet since before cutoff and marks each touched tenant's endpoint_set under batch. The
// cutoff is the application clock minus AutoDeleteAfter, passed as Unix seconds (a definer function takes no timestamp argument).
func (g GlobalTx) ClaimsSweepAuto(cutoff time.Time, max int, batch uuid.UUID) (int, error) {
	var n int32
	if err := g.tx.QueryRow(g.ctx, qClaimsSweepAuto, cutoff.Unix(), int32(max), batch).Scan(&n); err != nil {
		return 0, sanitize(err)
	}
	return int(n), nil
}

// ---------------------------------------------------------------------------
// The lease of the 10-minute sweep.

const qLeaseTake = `INSERT INTO ctrlz.leases AS l (name, holder, expires_at) VALUES ($1, $2, now() + make_interval(secs => $3::int))
ON CONFLICT (name) DO UPDATE SET holder = EXCLUDED.holder, expires_at = EXCLUDED.expires_at
WHERE l.holder = EXCLUDED.holder OR l.expires_at <= now()
RETURNING name`

// LeaseTake takes or renews the named lease for the holder, for secs seconds. It succeeds when nobody holds it, when the holder
// is the caller, or when the holder's time ran out, so two workers sweeping at once do not both run (the sweep is safe to
// run twice, the lease only saves the work).
func (g GlobalTx) LeaseTake(name, holder string, secs int) (bool, error) {
	var got string
	return notFound(g.tx.QueryRow(g.ctx, qLeaseTake, name, holder, int32(secs)).Scan(&got))
}
