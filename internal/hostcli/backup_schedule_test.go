package hostcli

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
)

// The install makes the state directory the backup runs write in, and a timer's run waits for the host lock as long as 9.1 says.
//
// Mutation: ApplyHost and the backup runs naming two directories, or a timer's run left with the ten seconds of a typed command.
func TestTimerRunsAndInstallAgreeOnTheirPlaces(t *testing.T) {
	if got, want := hostops.DefaultHostPaths().OpsDir, backup.DefaultPaths().Ops; got != want {
		t.Errorf("ApplyHost makes %q, the backup runs write in %q", got, want)
	}
	e := (Env{}).withDefaults()
	if e.TimerLockWait != hostlock.TimerWait || e.LockWait != hostlock.TypedWait {
		t.Errorf("a timer waits %v and a typed command %v", e.TimerLockWait, e.LockWait)
	}
}
