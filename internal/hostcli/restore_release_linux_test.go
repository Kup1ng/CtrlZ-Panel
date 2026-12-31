//go:build linux

package hostcli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/rehearse"
)

// Linux only: the commands take the host lock. Runs on GitHub.

// relStub is a restore.Host that answers only the two calls of the version switch; the embedded nil interface makes any other call a panic, which is the
// point: a release that is refused at step 1 reaches no other call of the host.
type relStub struct {
	restore.Host
	err      error
	checked  []restore.ReleaseSwitch
	switched int
}

func (h *relStub) CheckRelease(_ context.Context, sw restore.ReleaseSwitch) error {
	h.checked = append(h.checked, sw)
	return h.err
}
func (h *relStub) SwitchRelease(context.Context, restore.ReleaseSwitch) error {
	h.switched++
	return nil
}

// `restore full --release N` asks the switch's refusals at step 1, before restore.json is written and before anything stops: the base's release goes with the
// question, the words of the refusal and "nothing was changed" are printed, and the switch itself is never called. Mutation: the old command answered
// ExitNotBuilt to the flag; a command that leaves the question to step 4 writes restore.json and reaches the nil host.
func TestARefusedReleaseStopsRestoreFullAtStepOne(t *testing.T) {
	e, ops := restoreEnv(t)
	e.Now = func() time.Time { return r7Now }
	c := newR7Chain(t, e.Backup.Paths.Repo)
	h := &relStub{err: errors.New("the release is older than the one the backup was made under")}
	d := RestoreDeps{
		Identities: func(string, io.Reader) ([]age.Identity, error) { return nil, nil },
		Host:       func(*backup.Env, []catalog.Line, io.Writer) restore.Host { return h },
	}
	code, _, errs := runRestoreCLI(t, e, d, "full", "--release", "1.2.0", "--last", c.anchor, "--verify-key", c.vk, "--identity", "x")
	if code != ExitFailed || !strings.Contains(errs, "--release 1.2.0") || !strings.Contains(errs, "older than") || !strings.Contains(errs, "nothing was changed") {
		t.Fatalf("exit %d, %q", code, errs)
	}
	if len(h.checked) != 1 || h.checked[0].Release != "1.2.0" || h.checked[0].BaseRelease != "1.0.0" || h.switched != 0 {
		t.Errorf("checked %+v, switched %d", h.checked, h.switched)
	}
	if _, err := os.Stat(restore.Path(ops)); err == nil {
		t.Error("a refused release recorded a restore")
	}
}

type failCleanupRig struct{ failRig }

func (failCleanupRig) Cleanup(context.Context) error { return errors.New("teardown exited 1") }

// JN6-1: a rehearsal whose final clean-up failed may leave its rig, and the staged tree is the only script that can take the rig of a machine with no panel down, so the
// exit keeps it and says what to run; a clean-up that held removes the tree as before. Mutation: the unconditional defer removes the tree in the first case.
func TestAStagedTreeStaysWhenTheRehearsalsCleanUpFailed(t *testing.T) {
	for _, c := range []struct {
		name        string
		rig         rehearse.Rig
		wantRemoved bool
	}{
		{"the clean-up fails", failCleanupRig{}, false},
		{"the clean-up holds", failRig{}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, _ := restoreEnv(t)
			e.Now = func() time.Time { return r7Now }
			ch := newR7Chain(t, e.Backup.Paths.Repo)
			to := ch.walAt.Add(-30 * time.Second).Format(catalog.TimeLayout)
			removed := false
			d := RestoreDeps{
				Identities: func(string, io.Reader) ([]age.Identity, error) { return nil, nil },
				Rehearse: RehearseDeps{
					VerifyRelease: func(Env, string, string) (string, error) { return "2.0.0", nil },
					Installed:     func(Env) string { return "" },
					Stage: func(context.Context, Env, BackupDeps, RehearsalStage) (StagedRelease, error) {
						return StagedRelease{Dir: "/stage/release", Remove: func() { removed = true }}, nil
					},
					Rig: func(*restore.RealHost, restore.Config, restore.Plan, []catalog.Line, time.Time) rehearse.Rig {
						return c.rig
					},
				},
			}
			code, _, errs := runRestoreCLI(t, e, d, "rehearse", "--release", "f", "--root-hash", "h", "--root-file", "r.json", "--here", "--to", to, "--last", ch.anchor, "--verify-key", ch.vk)
			if code != ExitFailed {
				t.Fatalf("exit %d, err %q", code, errs)
			}
			if removed != c.wantRemoved {
				t.Fatalf("tree removed %v, want %v: %q", removed, c.wantRemoved, errs)
			}
			if said := strings.Contains(errs, "restore cleanup"); said == c.wantRemoved {
				t.Fatalf("the hint was said %v: %q", said, errs)
			}
		})
	}
}

// The rehearsal of a release that is not the installed one is staged by the install tree (C3) and the rig runs from the staged release's scripts; the host's
// own link and releases are not named anywhere. The staged tree goes on every way out. The installed release is rehearsed as before, with nothing staged.
// Mutation: the old command answered ExitNotBuilt, and a rig that kept the default scripts would run the installed release's code on a machine that has none.
func TestARehearsalOfAnotherReleaseIsStagedAndRunsFromIt(t *testing.T) {
	e, _ := restoreEnv(t)
	e.Now = func() time.Time { return r7Now }
	c := newR7Chain(t, e.Backup.Paths.Repo)
	to := c.walAt.Add(-30 * time.Second).Format(catalog.TimeLayout)
	var lastOut string
	run := func(installed, tag string, stageErr error) (code int, errs string, live *restore.RealHost, staged []RehearsalStage, removed bool) {
		d := RestoreDeps{
			Identities: func(string, io.Reader) ([]age.Identity, error) { return nil, nil },
			Rehearse: RehearseDeps{
				VerifyRelease: func(Env, string, string) (string, error) { return tag, nil },
				Installed:     func(Env) string { return installed },
				Stage: func(_ context.Context, _ Env, _ BackupDeps, in RehearsalStage) (StagedRelease, error) {
					staged = append(staged, in)
					if stageErr != nil {
						return StagedRelease{}, stageErr
					}
					return StagedRelease{Dir: "/stage/release", Remove: func() { removed = true }}, nil
				},
				Rig: func(l *restore.RealHost, _ restore.Config, _ restore.Plan, _ []catalog.Line, _ time.Time) rehearse.Rig {
					live = l
					return failRig{}
				},
			},
		}
		code, lastOut, errs = runRestoreCLI(t, e, d, "rehearse", "--release", "f", "--root-hash", "h", "--root-file", "r.json", "--here", "--to", to, "--last", c.anchor, "--verify-key", c.vk)
		return
	}

	code, errs, live, staged, removed := run("1.0.0", "2.0.0", nil)
	if code == ExitNotBuilt || live == nil || len(staged) != 1 {
		t.Fatalf("another release: exit %d %q, staged %d", code, errs, len(staged))
	}
	if s := staged[0]; s.File != "f" || s.RootFile != "r.json" || s.RootHash != "h" || s.Tag != "2.0.0" || s.BaseRelease != "1.0.0" {
		t.Errorf("stage request: %+v", s)
	}
	dir := "/stage/release"
	if live.Script != filepath.Join(dir, "scripts", "host-backup.sh") || live.RehearsalScript != filepath.Join(dir, "scripts", "host-rehearsal.sh") ||
		live.ConfDir != filepath.Join(dir, "deploy", "compose", "postgres") || live.Secrets.ReleaseDir == nil || live.Secrets.ReleaseDir() != dir {
		t.Errorf("the rig was not pointed at the staged release: %+v", live)
	}
	if !removed {
		t.Error("the staged tree stayed after the run")
	}

	// A bare machine: nothing is installed.
	if code, errs, live, staged, removed = run("", "2.0.0", nil); code == ExitNotBuilt || live == nil || len(staged) != 1 || !removed {
		t.Errorf("bare machine: exit %d %q, staged %d, removed %v", code, errs, len(staged), removed)
	}
	// J4: the run says how its checks 5 and 7 went (here none held, so it does not claim the replay happened: JN1-3); the stage is told that the machine is bare, so it asks for the rig's own ClickHouse.
	if strings.Contains(lastOut, bareMachineNote) || !strings.Contains(lastOut, "bare machine: check 5 did not run") || !strings.Contains(lastOut, "bare machine: check 7 did not run") || !staged[0].Bare {
		t.Errorf("a bare machine's rehearsal does not say how its checks 5 and 7 ran (%v): %q", staged[0].Bare, lastOut)
	}

	// The installed release: nothing is staged and the scripts are the host's own.
	if code, errs, live, staged, _ = run("1.0.0", "1.0.0", nil); live == nil || len(staged) != 0 || live.Script != "" || live.RehearsalScript != "" {
		t.Errorf("installed release: exit %d %q, staged %d", code, errs, len(staged))
	}

	// A file that cannot be staged ends the run before any rig is built.
	code, errs, live, _, _ = run("1.0.0", "2.0.0", errors.New("the release is older than the one the backup was made under"))
	if code != ExitFailed || live != nil || !strings.Contains(errs, "cannot be staged") {
		t.Errorf("a stage that fails: exit %d %q, rig built %v", code, errs, live != nil)
	}
}
