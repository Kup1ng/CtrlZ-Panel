package hostops

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// The backup of a run that is taken up (T407-upgrade-S2). A run can be paused for days between its backup and the move of the panel.

// cutRun runs the upgrade in this process and kills it at the first outside call that begins with at.
func cutRun(t *testing.T, k *upKit, at string) {
	t.Helper()
	k.killIf = func(w string) bool { return strings.HasPrefix(w, at) }
	defer func() {
		if r := recover(); r != errKilled {
			t.Fatalf("the run was not cut at %q (%v)\n%s", at, r, k.out)
		}
		k.killIf = nil
	}()
	k.upgrade(UpgradeConfig{})
}

// clockOf gives the kit a time of day that the test moves.
func clockOf(k *upKit) *time.Time {
	now := installNow
	k.env.Now = func() time.Time { return now }
	return &now
}

// backupsSince is the backup runs of the log from position n on.
func backupsSince(k *upKit, n int) (out []string) {
	for _, l := range k.log[n:] {
		if strings.HasPrefix(l, "backup ") {
			out = append(out, l)
		}
	}
	return out
}

// A run that is taken up with an old backup makes the three runs again before the panel moves, and one with a young backup does not.
//
// Mutations: no renewal (no backup in the second process); a renewal that only asks BackupReady; the renewal after step host; a renewal of
// any taken-up run, however young its backup is.
func TestATakenUpRunRenewsAnOldBackupBeforeThePanelMoves(t *testing.T) {
	want := []string{"backup " + string(opsrec.KindBase), "backup " + string(opsrec.KindClickHouse), "backup " + string(opsrec.KindSecrets)}
	for _, c := range []struct {
		name  string
		cutAt string
		later time.Duration
		renew bool
	}{
		{"paused in the node step for four days", "raise ", 96 * time.Hour, true},
		{"cut at the host step, four days ago", "applyhost@", 96 * time.Hour, true},
		{"cut at the host step, ten minutes ago", "applyhost@", 10 * time.Minute, false},
		{"the clock went back a day", "applyhost@", -24 * time.Hour, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := newUpKit(t)
			now := clockOf(k)
			cutRun(t, k, c.cutAt)
			*now = now.Add(c.later)
			n := len(k.log)
			if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
				t.Fatalf("exit %d\n%s\n%s", code, k.out, strings.Join(k.log[n:], "\n"))
			}
			got := backupsSince(k, n)
			if !c.renew {
				if len(got) != 0 {
					t.Errorf("a young backup was made again: %v", got)
				}
				return
			}
			if !slices.Equal(got, want) {
				t.Fatalf("the backups of the taken-up run: %v\n%s", got, strings.Join(k.log[n:], "\n"))
			}
			tail := k.log[n:]
			apply := slices.IndexFunc(tail, func(l string) bool { return strings.HasPrefix(l, "applyhost@") })
			if last := slices.Index(tail, want[2]); apply < last {
				t.Errorf("the panel moved before the backup was made:\n%s", strings.Join(tail, "\n"))
			}
			if st := k.state0(); st.BackupAt != now.UTC().Format(opsrec.TimeLayout) {
				t.Errorf("backup_at %q, want the time of the renewal", st.BackupAt)
			}
		})
	}
}

// A repository that can not take the backup, or that never shows the WAL again, ends the run with the panel as it was. One whose WAL line
// only lags after a boot is waited for.
//
// Mutations: the error of the runs or of BackupReady dropped; BackupReady asked once.
func TestATakenUpRunThatCanNotBackUpDoesNotMoveThePanel(t *testing.T) {
	stale := errors.New("the newest wal line of the backup is older than ten minutes")
	for _, c := range []struct {
		name  string
		arm   func(*upKit)
		moves bool
	}{
		{"a run fails", func(k *upKit) { k.backupFail = map[opsrec.Kind]error{opsrec.KindClickHouse: errors.New("disk full")} }, false},
		{"the wal never comes", func(k *upKit) { k.env.BackupReady = func(context.Context) error { return stale } }, false},
		{"the wal lags", func(k *upKit) {
			left := 3
			k.env.BackupReady = func(context.Context) error {
				if left > 0 {
					left--
					return stale
				}
				return nil
			}
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := newUpKit(t)
			now := clockOf(k)
			cutRun(t, k, "applyhost@")
			*now = now.Add(96 * time.Hour)
			c.arm(k)
			n := len(k.log)
			code := k.upgrade(UpgradeConfig{})
			st := k.state0()
			if c.moves {
				if code != UpgradeOK || k.link() != "26.12.0" {
					t.Fatalf("exit %d, link %s\n%s", code, k.link(), k.out)
				}
				return
			}
			if code != UpgradeFailed || !st.Ended || st.Error != "no_backup" || st.SwitchedAt != "" || k.link() != "26.11.0" {
				t.Fatalf("exit %d, link %s, %+v\n%s", code, k.link(), st, k.out)
			}
			if slices.ContainsFunc(k.log[n:], func(l string) bool { return strings.HasPrefix(l, "applyhost@") }) {
				t.Errorf("the host step ran:\n%s", strings.Join(k.log[n:], "\n"))
			}
		})
	}
}

// The unit takes a run up after a boot with nobody there, and judges the age of its backup all the same.
//
// Mutation: the renewal only in the typed command's path.
func TestTheUnitRenewsAnOldBackupAfterABoot(t *testing.T) {
	j := withUnitKit(newUpKit(t))
	now := clockOf(j.upKit)
	j.handOver(UpgradeConfig{})
	j.killIf = func(w string) bool { return strings.HasPrefix(w, "applyhost@") }
	if code := j.job(); code != killedTry {
		t.Fatalf("exit %d\n%s", code, j.out)
	}
	j.killIf = nil
	*now = now.Add(96 * time.Hour)
	j.reboot()
	n := len(j.log)
	j.playSystemd()
	if got := backupsSince(j.upKit, n); len(got) != 3 {
		t.Fatalf("the backups after the boot: %v\n%s", got, j.out)
	}
	if st := j.state0(); !st.Ended || st.State != "ok" || j.link() != "26.12.0" {
		t.Errorf("state %+v, link %s", st, j.link())
	}
}
