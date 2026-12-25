package hostcli

// What of the run in its unit (p7-admin-ops 10.11) needs the host lock, which is a Linux file lock.

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// The unit keeps the rules of every other holder of the lock: it waits while another command holds it, and an open restore is no failure
// of the run, so that it is not counted and systemd does not try again.
// Mutations: a job that does not look for a restore (it goes on to read the root of trust and ends with 1), or that runs without the lock.
func TestUpgradeJobKeepsTheLockAndAnOpenRestore(t *testing.T) {
	e, stderr := upgradeTestEnv(t, 0)
	e.TimerLockWait = 50 * time.Millisecond
	var out strings.Builder
	e.Stdout = &out
	if err := os.WriteFile(e.RestorePath, []byte(`{"started_at":"2026-12-01T10:00:00Z"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := Run(context.Background(), []string{"upgrade", "--job"}, e); got != ExitOK || !strings.Contains(out.String(), "the run waits") {
		t.Errorf("an open restore: exit %d, %q, %q", got, out.String(), stderr.String())
	}
	held, err := hostlock.Acquire(context.Background(), e.LockPath, "test", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	if got := Run(context.Background(), []string{"upgrade", "--job"}, e); got != ExitLockBusy {
		t.Errorf("a held lock: exit %d, %q", got, stderr.String())
	}
}

// A second command while the unit works is refused as any command beside a busy lock, and told where to look.
// Mutation: no word of the open run, which leaves the operator with "another command holds the lock".
func TestUpgradeBesideARunningUnit(t *testing.T) {
	e, stderr := upgradeTestEnv(t, 0)
	e.LockWait = 50 * time.Millisecond
	e.Upgrade.View = openRunView(t, openRun(), hostops.UpgradeUnitState{Active: "active"})
	held, err := hostlock.Acquire(context.Background(), e.LockPath, "ctrlz-host upgrade --job", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	for _, args := range [][]string{{"upgrade", "set.ctrlz", "--yes"}, {"rollback", "--yes"}, {"upgrade", "--abandon", "--yes"}} {
		stderr.Reset()
		if got := Run(context.Background(), args, e); got != ExitLockBusy || !strings.Contains(stderr.String(), "upgrade --status --wait") {
			t.Errorf("%v: exit %d, %q", args, got, stderr.String())
		}
	}
}

// The timers' backups of base, ClickHouse and the nightly objects are skipped, with a line and exit 0, while a run is on its way: the
// apps may be stopped between two tries, and the run makes its own.
// Mutation: no skip (the run of the timer holds the lock while the next try waits for it).
func TestTimerBackupsAreSkippedBesideARun(t *testing.T) {
	for _, run := range []string{"base", "clickhouse", "nightly"} {
		r := newScheduleRig(t)
		r.init(t)
		for _, c := range []struct {
			unit    string
			skipped bool
		}{{"activating", true}, {"inactive", false}} {
			r.env.Upgrade.View = openRunView(t, openRun(), hostops.UpgradeUnitState{Active: c.unit})
			code, out, errs := runCLI(t, r.env, unitArgs(t, run)...)
			if got := strings.Contains(out, "rollback run is on its way"); got != c.skipped || c.skipped && code != ExitOK {
				t.Errorf("%s with the unit %s: exit %d, %q, %q", run, c.unit, code, out, errs)
			}
		}
	}
}
