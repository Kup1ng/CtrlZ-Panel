package hostops

// `ctrlz adopt back --unit` (P7 panel conversion 6.4, 10): what the back unit does about a run that did not end by itself, after a
// failure, a deadline, a kill or a boot. It reads the decision table and nothing else: a run that has its result is finished to that
// end and never to the other one.

import (
	"context"
	"fmt"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
)

// AdoptBackRun takes over a run whose job is dead. The caller has stopped the job (AdoptGuard.StopJob) and holds the host lock.
func AdoptBackRun(ctx context.Context, env AdoptWindowEnv) error {
	env = env.limited()
	// A scratch holds every tenant's data and is removed whatever else happens; that it stays does not keep the panel closed.
	sctx, cancel := context.WithTimeout(ctx, adoptBackScratch)
	err := RemoveAdoptScratch(sctx, env.Run, env.Guard)
	cancel()
	if err != nil {
		env.say("adopt back: what a rehearsal left was not removed: %v", err)
	}
	guard := env.guard()
	v, err := guard.Verdict()
	if err != nil {
		return err
	}
	env.say("adopt back: %s", v.Say)
	switch {
	case v.Action == AdoptNothing:
		return guard.StandDown(ctx)
	case v.Action == AdoptAskPerson:
		// Nothing is moved, and a unit that failed here would ask again every five minutes for ever.
		return nil
	case v.Action == AdoptFinish && v.Result == hostlock.AdoptAdopted:
		fctx, cancel := context.WithTimeout(ctx, adoptFinishLimit)
		defer cancel()
		if err := AdoptFinishRun(fctx, env); err != nil {
			return fmt.Errorf("adopt back: the finish of the adopted panel: %w", err)
		}
		return nil
	case v.Action == AdoptFinish:
		fctx, cancel := context.WithTimeout(ctx, adoptFinishLimit)
		defer cancel()
		if err := adoptFinishReverted(fctx, env); err != nil {
			return fmt.Errorf("adopt back: the finish of the way back: %w", err)
		}
		return nil
	}
	return adoptRevert(ctx, env, v)
}

// AdoptBackSteps are the steps of the way back in words, which the dry run prints (5.1 step 6).
func AdoptBackSteps() []string {
	return []string{
		"stop the run and take the host lock",
		"when the old panel was never stopped, go to the last step",
		"close the gate again, put the host files back and load the old firewall",
		"start Docker if it is not running",
		"stop and remove every container and network of the new release, then what it was started from and its node file",
		"rename the old volumes back",
		"start the old panel from /opt/ctrlz/deploy/compose with the images tagged :pre-adopt, its stores first, and make a view of " +
			"ClickHouse that is missing",
		"check the old panel",
		"write the result, open the gate and start the certificate timer again",
	}
}
