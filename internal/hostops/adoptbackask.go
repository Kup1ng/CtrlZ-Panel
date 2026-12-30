package hostops

// `ctrlz adopt back` typed by hand (P7 panel conversion 6.1, 6.4). Its promise is that after it nothing converts the panel. Between
// `start` and the moment the job writes adopt.json the decision table says `nothing` while a run is on its way, so the table alone
// is not the answer: the request of `start` and the job's unit are asked too, and what is found there is taken back.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
)

// AdoptBackByHand starts the way back of a run, or cancels a `start` whose run is not open yet, and returns the line that says which.
// An error says that neither is sure to have happened. hostLock takes the host lock and returns its release. It is asked only when
// nothing was found, because `start` holds that lock from its first check until it has started the job.
func AdoptBackByHand(ctx context.Context, env AdoptWindowEnv, hostLock func(context.Context) (func(), error)) (string, error) {
	env = env.limited()
	guard := env.guard()
	committed := func() bool {
		f := guard.State.Load()
		return f.Problem == nil && f.State.Result == hostlock.AdoptAdopted
	}
	const isCommitted = "committed: the panel runs the release, and writes have been taken since. Nothing was changed; repair with `ctrlz upgrade`"
	if committed() {
		return isCommitted, nil
	}
	v, err := guard.Verdict()
	if err != nil {
		return "", err
	}
	cancelled := false
	if v.Action == AdoptNothing {
		if cancelled, err = cancelAdoptStart(ctx, env); err != nil {
			return "", err
		}
		if !cancelled {
			release, err := hostLock(ctx)
			if err != nil {
				return "", fmt.Errorf("nothing was cancelled: %w; if `adopt start` is still at its checks, run `adopt back` again when it has returned", err)
			}
			// A `start` that ended between the first look and the lock has left its request or its job.
			cancelled, err = cancelAdoptStart(ctx, env)
			release()
			if err != nil {
				return "", err
			}
		}
		// The job may have opened its run while it was being stopped, or ended it.
		if v, err = guard.Verdict(); err != nil {
			return "", err
		}
		if committed() {
			return isCommitted, nil
		}
	}
	if v.Action == AdoptNothing {
		if cancelled {
			return "the start was cancelled before its run was open: the job is stopped and nothing of the panel was changed", nil
		}
		return "nothing to go back from: " + v.Say, nil
	}
	if err := guard.StartBack(ctx); err != nil {
		return "", err
	}
	return AdoptBackUnit + " is started. Follow it: " + env.Guard.Tool() + " adopt status --wait", nil
}

// cancelAdoptStart takes back what `start` handed over and ends the job, which changes nothing before its run is open. It says
// whether there was anything to take back: a request that waits or a job that is not stopped.
func cancelAdoptStart(ctx context.Context, env AdoptWindowEnv) (bool, error) {
	// The request first and the unit second. A job takes the request away as it begins to run, so one that already has it is seen
	// as running afterwards; asked the other way round, a job that started in between would be missed by both. One that is only
	// queued finds no request and does nothing.
	err := os.Remove(filepath.Join(env.Guard.Work, adoptRequestName))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("the request of `adopt start` could not be taken back: %w", err)
	}
	waiting := err == nil
	guard := env.guard()
	state, err := guard.activeState(ctx, AdoptJobUnit)
	if err != nil {
		return false, fmt.Errorf("whether the job of `adopt start` runs is not known: %w", err)
	}
	if !waiting && stopped(state) {
		return false, nil
	}
	if err := guard.StopJob(ctx); err != nil {
		return false, fmt.Errorf("the job of `adopt start` was not stopped: %w", err)
	}
	// A killed job stands as failed, which the next `adopt check` refuses.
	return true, guard.clearFailed(ctx, AdoptJobUnit)
}
