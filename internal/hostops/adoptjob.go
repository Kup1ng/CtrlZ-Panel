package hostops

// `ctrlz adopt job` (P7 panel conversion 6.1, 6.3): the conversion run, in its own unit, so that it goes on when the session that
// started it is lost. It does not clean up behind a failure: it records a closed word and ends non-zero, and OnFailure starts the way
// back, which is the same whether the job failed, was killed or ran out of time. Every step that must be undone is written to
// adopt.json, or is on the disk for the way back to find, before it is done.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
)

const (
	// adoptOldCommit is the one panel `adopt` converts; `check` refuses any other state of the host.
	adoptOldCommit = "09ed8b57"
	// adoptGateInName holds what the gate was written from: the way back writes the gate again from it (10 step 3).
	adoptGateInName = "gate.json"
	// adoptLateWrite is the time the job has to record why it failed once the context of the step is over.
	adoptLateWrite = 30 * time.Second
)

// adoptFailed carries the closed word of adopt.json with the error. An error text is never written there (adoptstate.go).
type adoptFailed struct {
	code string
	err  error
}

func (e *adoptFailed) Error() string { return e.err.Error() }
func (e *adoptFailed) Unwrap() error { return e.err }

func adoptCode(code string, err error) error { return &adoptFailed{code: code, err: err} }

type adoptJob struct {
	env   AdoptWindowEnv
	store AdoptStore
	run   string
	adoptChecked
	// appsAt is when the applications were started: a node file written after it is the new worker's.
	appsAt time.Time
}

func (j *adoptJob) now() string { return j.env.Now().UTC().Format(time.RFC3339) }

// AdoptJob runs the conversion that `adopt start` asked for. It returns nil when the panel is adopted and finished, and also when
// step 1 refused: nothing was changed then, and there is nothing to go back from. The caller holds the host lock.
func AdoptJob(ctx context.Context, env AdoptWindowEnv) error {
	env = env.limited()
	req, err := takeAdoptRequest(env.Guard.Work, env.Now())
	if err != nil {
		return err
	}
	v, err := env.guard().Verdict()
	if err != nil {
		return err
	}
	if v.Action != AdoptNothing {
		return fmt.Errorf("%w: %s", ErrAdoptRunOpen, v.Say)
	}
	j := &adoptJob{env: env, store: env.store(), run: req.Run}

	env.say("adopt: step 1, the checks")
	checked, refused := j.checkAgain(ctx, req)
	if len(refused) > 0 {
		for _, r := range refused {
			env.say("adopt: refused %s: %s", r.Word, Printable(r.Detail))
		}
		env.say("adopt: nothing was changed")
		return writeAdoptStartResult(env, req.Run, refused)
	}
	j.adoptChecked = *checked

	if err := j.openRun(ctx, req); err != nil {
		if f := j.store.Load(); !f.Exists || f.State.Run != j.run {
			// The run was never opened: `status --wait` has nowhere else to read why.
			_ = writeAdoptStartResult(env, req.Run, []AdoptRefusal{{Word: AdoptArmFailed, Detail: err.Error()}})
			return err
		}
		return j.failed(ctx, 2, err)
	}
	for _, s := range []struct {
		n     int
		limit time.Duration
		do    func(context.Context) error
	}{
		{3, adoptStep3Limit, func(ctx context.Context) error { return env.guard().CloseGate(ctx) }},
		{4, adoptStep4Limit, j.stopOld},
		{5, adoptStep5Limit, j.copyOld},
		{6, adoptStep6Limit, j.takeOver},
		{7, adoptStep7Limit, j.startData},
		{8, adoptStep8Limit(j.prepared.MigrateSeconds), j.migrate},
		{9, adoptStep9Limit, j.startApps},
		{10, adoptStep10Limit, j.checkStackAndTime},
		{11, adoptStep11Limit, j.commit},
	} {
		if err := j.step(ctx, s.n, s.limit, s.do); err != nil {
			return j.failed(ctx, s.n, err)
		}
	}
	// The window is over. A finish that fails is finished by the back unit, which never goes back from here.
	fctx, cancel := context.WithTimeout(ctx, adoptFinishLimit)
	defer cancel()
	if err := AdoptFinishRun(fctx, env); err != nil {
		return fmt.Errorf("adopt: the panel is adopted and the finish was cut, the back unit goes on with it: %w", err)
	}
	env.say("adopt: the panel is adopted")
	return nil
}

// checkAgain is step 1: everything that `start` asked, asked again by the process that will act on it.
func (j *adoptJob) checkAgain(ctx context.Context, req adoptRequest) (*adoptChecked, []AdoptRefusal) {
	sctx, cancel := context.WithTimeout(ctx, adoptStep1Limit)
	defer cancel()
	if err := RemoveAdoptScratch(sctx, j.env.Run, j.env.Guard); err != nil {
		return nil, []AdoptRefusal{{Word: AdoptScratchLeft, Detail: err.Error()}}
	}
	checked, refused := adoptPrecheck(sctx, j.env, req.File, req.SHA256)
	if len(refused) == 0 && sctx.Err() != nil {
		refused = []AdoptRefusal{{Word: AdoptInputsUnreadable, Detail: "the checks did not end within their limit"}}
	}
	return checked, refused
}

// writeAdoptGateInput keeps what the gate was made of. It is a function of its own because it is the one place of the run that puts
// addresses into text, so the exemption of the network lint covers this write and nothing else.
func writeAdoptGateInput(work string, gate GateInput) error {
	b, err := json.Marshal(gate)
	if err != nil {
		return err
	}
	return WriteAtomic(work, adoptGateInName, b, 0o600, nil)
}

// openRun is step 2: the way back is enabled for boot, the run is written, the way back is armed, the host files are copied and the
// old certificate timer is stopped. The window has not started: the panel is still the old one and open. The copy comes before the stop, so that it holds how the timer
// stood; the other way round a run cut between the two would have stopped it with nothing that says to start it again.
func (j *adoptJob) openRun(ctx context.Context, req adoptRequest) error {
	ctx, cancel := context.WithTimeout(ctx, adoptStep2Limit)
	defer cancel()
	env, guard := j.env, j.env.guard()
	// A copy of an earlier run must be gone before this run is open: its way back must never put old files back.
	for _, d := range []string{adoptFilesDir, adoptFilesDir + ".tmp"} {
		if err := os.RemoveAll(filepath.Join(env.Guard.Work, d)); err != nil {
			return fmt.Errorf("removing an earlier copy of the host files: %w", err)
		}
	}
	if err := writeAdoptGateInput(env.Guard.Work, j.report.Gate); err != nil {
		return fmt.Errorf("writing what the gate is made of: %w", err)
	}
	bootRule, err := guard.BootRule()
	if err != nil {
		return err
	}
	if err := guard.EnableBack(ctx); err != nil {
		return fmt.Errorf("enabling the way back before the run is open: %w", err)
	}
	if err := j.store.Begin(ctx, AdoptState{
		Run: req.Run, Release: j.k.Name, ArchiveSHA256: j.prepared.ArchiveSHA256, OldCommit: adoptOldCommit, StartedAt: j.now(), Step: 2,
		Peers: j.report.Peers, SchemaSHA256: j.prepared.SchemaSHA256, Drift: j.prepared.Drift, BelowFloor: j.report.BelowFloor,
	}, bootRule); err != nil {
		return fmt.Errorf("opening the run: %w", err)
	}
	if err := guard.Arm(ctx, j.report.Gate); err != nil {
		return fmt.Errorf("arming the way back: %w", err)
	}
	if err := keepHostFiles(ctx, env, req.Run); err != nil {
		return fmt.Errorf("copying the host files: %w", err)
	}
	return j.stopRenewTimer(ctx)
}

// stopRenewTimer stops the certificate script of the old layout for the time of the run: it stops and starts Caddy by itself. A
// renewal that began since step 1 ends the run before the window.
func (j *adoptJob) stopRenewTimer(ctx context.Context) error {
	st, err := adoptUnit(ctx, j.env.Run, adoptRenewTimer)
	if err != nil {
		return err
	}
	if st.Enabled == "not-found" {
		return nil
	}
	if _, err := j.env.Run.Run(ctx, "systemctl", "disable", "--now", adoptRenewTimer); err != nil {
		return fmt.Errorf("%s was not stopped", adoptRenewTimer)
	}
	return adoptNoRenewal(ctx, j.env)
}

// step writes the number of a step, which `status` shows, and runs it under its limit.
func (j *adoptJob) step(ctx context.Context, n int, limit time.Duration, do func(context.Context) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := j.store.Update(ctx, func(st *AdoptState) { st.Step = n }); err != nil {
		return err
	}
	j.env.say("adopt: step %d", n)
	sctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return do(sctx)
}

// failed records the closed word of a step that failed and keeps in the journal what explains it, since the way back removes the
// containers (10 step 6).
func (j *adoptJob) failed(ctx context.Context, step int, err error) error {
	code := adoptStepCode(step)
	var f *adoptFailed
	if errors.As(err, &f) {
		code = f.code
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), adoptLateWrite)
	defer cancel()
	j.env.say("adopt: step %d failed (%s): %v", step, code, err)
	if _, werr := j.store.Update(ctx, func(st *AdoptState) { st.Code = code }); werr != nil && !errors.Is(werr, ErrAdoptDecided) {
		j.env.say("adopt: the code was not written: %v", werr)
	}
	if step >= 7 && step <= 10 {
		if _, lerr := j.verb(ctx, adoptLateWrite, "unhealthy-logs"); lerr != nil {
			j.env.say("adopt: the last lines of the services were not read")
		}
	}
	return fmt.Errorf("adopt: step %d failed (%s): %w", step, code, err)
}

// adoptStepCode is the word of a step whose error names none.
func adoptStepCode(step int) string {
	switch step {
	case 2:
		return AdoptArmFailed
	case 3:
		return "gate_failed"
	case 4:
		return "old_stop_failed"
	case 5:
		return "copy_failed"
	case 6:
		return "takeover_failed"
	case 7:
		return "data_failed"
	case 8:
		return "migrate_failed"
	case 9:
		return "apps_failed"
	case 10:
		return "services_unhealthy"
	}
	return "commit_failed"
}

// startData is step 7. The verbs of host-upgrade.sh wait up to 300 s by themselves; the limit of the step ends them earlier.
func (j *adoptJob) startData(ctx context.Context) error { return j.env.Script.Do(ctx, "data", j.k.Dir) }

// migrate is step 8, with the checks that only hold while nothing writes (8 checks 3, 4 and 7).
func (j *adoptJob) migrate(ctx context.Context) error {
	for _, verb := range []string{"bootstrap-repair", "migrate"} {
		if err := j.env.Script.Do(ctx, verb, j.k.Dir); err != nil {
			return fmt.Errorf("%s: %w", verb, err)
		}
	}
	return j.checkDatabase(ctx)
}

// startApps is step 9.
func (j *adoptJob) startApps(ctx context.Context) error {
	if err := j.writeComposeEnv(); err != nil {
		return err
	}
	j.appsAt = j.env.Now()
	return j.env.Script.Do(ctx, "apps", j.k.Dir)
}

// commit is step 11: the write of result adopted is the commit, and nothing else is (9). It and the deadline can not both win: the
// writer of adopt.json writes a result once, under a lock.
func (j *adoptJob) commit(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := j.store.Update(ctx, func(st *AdoptState) { st.Result, st.NotePending, st.Code = hostlock.AdoptAdopted, true, "" })
	if err != nil {
		// An error of a write can come after the rename: what the file holds decides.
		if f := j.store.Load(); f.Problem == nil && f.State.Run == j.run && f.State.Result == hostlock.AdoptAdopted {
			return nil
		}
		return fmt.Errorf("writing the commit: %w", err)
	}
	return nil
}
