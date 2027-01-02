package hostops

// The finish of an adopted panel (P7 panel conversion 9): what follows the commit. It is a list that can be run again from its start,
// by the job or by the back unit after a deadline or a death, until finished_at is written. It never goes back.

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

const (
	// adoptKeepOld is how long the old side is kept after the commit (9 item 4).
	adoptKeepOld = 7 * 24 * time.Hour

	// AdoptCleanupUnit and AdoptCleanupTimer run `adopt cleanup` once a day until the old side is gone.
	AdoptCleanupUnit  = "ctrlz-adopt-cleanup.service"
	AdoptCleanupTimer = "ctrlz-adopt-cleanup.timer"
)

// RenderAdoptCleanup is the unit of the cleanup; tool is the program it runs.
func RenderAdoptCleanup(tool string) string {
	return `# What a finished adopt run still owes (P7 panel conversion 9, 10): the old panel's files go when they were kept long enough.
[Unit]
Description=Ctrl Z panel adopt: cleanup
After=docker.service

[Service]
Type=oneshot
ExecStart=` + tool + ` adopt cleanup --timer
TimeoutStartSec=900
`
}

// RenderAdoptCleanupTimer asks once a day; the command itself knows when the time has come.
func RenderAdoptCleanupTimer() string {
	return `[Unit]
Description=Ctrl Z panel adopt: cleanup, once a day

[Timer]
OnCalendar=*-*-* 03:40:00
RandomizedDelaySec=1800
Persistent=true

[Install]
WantedBy=timers.target
`
}

// AdoptFinishRun does the finish of a run whose result is adopted. The caller holds the host lock.
func AdoptFinishRun(ctx context.Context, env AdoptWindowEnv) error {
	env = env.limited()
	store, guard := env.store(), env.guard()
	f := store.Load()
	if f.Finished {
		return guard.StandDown(ctx)
	}
	if !f.Exists || f.Problem != nil || f.State.Result != hostlock.AdoptAdopted {
		return errors.New("hostops: there is no adopted run to finish")
	}
	st := f.State

	// 1. The panel opens: the boot rule, the gate, the deadline.
	if err := guard.OpenGate(ctx); err != nil {
		return fmt.Errorf("opening the gate: %w", err)
	}
	// 2. The release's timers, which were held, and the certificate timer of the old layout, which the release keeps.
	k, err := adoptKeptRelease(env, st.Release)
	if err != nil {
		return fmt.Errorf("reading the release in use: %w", err)
	}
	if err := ApplyHost(ctx, ApplyHostInput{HostDir: filepath.Join(k.Dir, "host"), Paths: env.Host.HostTool, Run: env.Run, Panel: true}); err != nil {
		return err
	}
	if err := adoptStartRenewTimer(ctx, env); err != nil {
		return err
	}
	// 3. The record of the install and the audit event. Neither failing ends the finish: the pending record is sent with the next one,
	// and note_pending keeps the event owed.
	now := env.Now()
	d := opsrec.UpgradeDetail{Class: "panel", To: k.Name, Code: k.Info.Code, Install: true, Rollback: "no_previous",
		Steps: map[string]string{opsrec.StepFinish: opsrec.StepOK}, Releases: []string{k.Name}}
	if k.Manifest != nil {
		d.ManifestVersion = int64(k.Manifest.Version)
	}
	// The run's own id: a finish that runs again writes the same record and not a second one.
	if err := recordUpgradeRun(ctx, env.Rec, st.Run, opsrec.KindUpgrade, opsrec.StateOK, now, now, d); err != nil {
		env.say("adopt: the record of the install was not sent: %v", err)
	}
	if st.NotePending && env.Rec != nil {
		if err := env.Rec.NoteErr(ctx, EventReleaseUpgraded, map[string]string{"from": "none", "to": k.Name}); err != nil {
			env.say("adopt: the audit event was not written, the cleanup timer writes it: %v", err)
		} else if _, err := store.Update(ctx, func(s *AdoptState) { s.NotePending = false }); err != nil {
			return fmt.Errorf("noting the audit event: %w", err)
		}
	}
	// 4. When the old files go, the timer that removes them, and the end.
	if _, err := store.Update(ctx, func(s *AdoptState) {
		if s.RemoveAfter == "" {
			s.RemoveAfter = now.Add(adoptKeepOld).UTC().Format(time.RFC3339)
		}
	}); err != nil {
		return fmt.Errorf("writing remove_after: %w", err)
	}
	if err := adoptArmCleanup(ctx, env); err != nil {
		return err
	}
	if _, err := store.Update(ctx, func(s *AdoptState) { s.FinishedAt = env.Now().UTC().Format(time.RFC3339) }); err != nil {
		return fmt.Errorf("writing finished_at: %w", err)
	}
	return guard.StandDown(ctx)
}

// adoptStartRenewTimer enables and starts the certificate timer again, when the host has one.
func adoptStartRenewTimer(ctx context.Context, env AdoptWindowEnv) error {
	st, err := adoptUnit(ctx, env.Run, adoptRenewTimer)
	if err != nil {
		return err
	}
	if st.Enabled == "not-found" {
		return nil
	}
	if _, err := env.Run.Run(ctx, "systemctl", "enable", "--now", adoptRenewTimer); err != nil {
		return fmt.Errorf("%s was not started", adoptRenewTimer)
	}
	return nil
}

func adoptArmCleanup(ctx context.Context, env AdoptWindowEnv) error {
	dir := env.Guard.SystemdDir
	for _, u := range []struct{ name, text string }{
		{AdoptCleanupUnit, RenderAdoptCleanup(env.Guard.Tool())},
		{AdoptCleanupTimer, RenderAdoptCleanupTimer()},
	} {
		if err := WriteAtomic(dir, u.name, []byte(u.text), 0o644, nil); err != nil {
			return fmt.Errorf("writing %s: %w", u.name, err)
		}
	}
	if err := flushDir(dir); err != nil {
		return err
	}
	if _, err := env.Run.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return errors.New("systemctl daemon-reload failed")
	}
	if _, err := env.Run.Run(ctx, "systemctl", "enable", "--now", AdoptCleanupTimer); err != nil {
		return fmt.Errorf("%s was not armed", AdoptCleanupTimer)
	}
	return nil
}
