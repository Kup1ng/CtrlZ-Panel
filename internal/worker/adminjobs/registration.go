package adminjobs

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The claim sweep (D82, P3 4.6 Sweep, owner answer 73). It used to walk every tenant for the grace of unproven claims; D82 has no
// unproven claim, so what runs here is one call of ip_claim_sweep, which releases the active claims whose owner turned auto_delete
// on and that nothing has queried for seven days. The goroutine, its lease and its cadence stay; the registration job ends as done
// with nothing to do, because a change of the registration mode no longer reports or touches claims.
//
// Correctness never rests on the job: the sweep runs again every ten minutes under a lease, so a crash or a worker that was down
// leaves nothing wrong for long. The call is bounded and idempotent, so two workers at once do the same work twice and no harm.

const (
	// SweepEvery is the cadence of the periodic sweep.
	SweepEvery = 10 * time.Minute
	// sweepLease is how long a worker holds the lease of the periodic sweep: a worker that died leaves it for the next to take.
	sweepLease = 9 * time.Minute
	// leaseName is the row of ctrlz.leases the periodic sweep holds.
	leaseName = "registration_sweep"
)

// RegistrationProgress is the progress of a registration transition, and the result of one sweep run. The registration fields stay
// so a job row written before D82 reads back; Released is what the auto-delete sweep did.
type RegistrationProgress struct {
	Tenants   int `json:"tenants"`
	Claims    int `json:"claims"`
	Graced    int `json:"graced"`
	Suspended int `json:"suspended"`
	Restored  int `json:"restored"`
	Released  int `json:"released"`
}

// registrationTransition is the handler of the job: after D82 there is nothing for it to do.
func (r *Runner) registrationTransition(context.Context, store.AdminJob, Report) (any, error) {
	return RegistrationProgress{}, nil
}

// SweepClaims runs the auto-delete sweep once, with no job behind it.
func (r *Runner) SweepClaims(ctx context.Context) (RegistrationProgress, error) {
	var prog RegistrationProgress
	for {
		batch, err := uuid.NewV7()
		if err != nil {
			return prog, err
		}
		var n int
		err = r.db.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
			n, err = g.ClaimsSweepAuto(appclock.Now().Add(-store.AutoDeleteAfter), store.SweepBatch, batch)
			return err
		})
		if err != nil {
			return prog, err
		}
		prog.Released += n
		if n < store.SweepBatch {
			return prog, nil
		}
	}
}

// sweepHolder names this worker in the lease. It is made once per Runner from a random id, so two workers never share a holder
// and a restarted one does not inherit its predecessor's lease.
func sweepHolder() string {
	id, err := uuid.NewRandom()
	if err != nil {
		return "worker"
	}
	return id.String()
}

// runSweepOnce takes the lease and, when it wins, sweeps. A worker that does not win does nothing: another is sweeping.
func (r *Runner) runSweepOnce(ctx context.Context) {
	defer safego.Keep(r.log, unitSweep)
	var ok bool
	if err := r.db.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
		ok, err = g.LeaseTake(leaseName, r.holder, int(sweepLease.Seconds()))
		return err
	}); err != nil {
		// Not winning the lease is silent, but a lease that cannot be read is not: the sweep keeps open registration correct when a
		// job was missed, and a broken grant or statement would otherwise stop it with nothing in the log.
		if ctx.Err() == nil {
			r.log.Warn("registration sweep lease failed", logattr.Enum("error_class", errClass(err)))
		}
		return
	} else if !ok {
		return
	}
	if _, err := r.SweepClaims(ctx); err != nil && ctx.Err() == nil {
		r.log.Warn("registration sweep failed", logattr.Enum("error_class", errClass(err)))
	}
}
