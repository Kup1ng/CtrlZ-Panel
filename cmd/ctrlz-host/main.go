// Command ctrlz-host is the panel host tool (p6-ops 2, 9.7): a static binary that runs as root on the panel host and is
// installed there as /usr/local/sbin/ctrlz. It is not an image's binary and no container runs it. This is its skeleton, with
// the commands of package O4 (`keys`, `root install`) and O10 (`install`, `firewall apply`, `doctor`, `status`); `bundle verify` and `bundle import` (P6IMP) are built, and only `os upgrade` is P7's.
//
// The offline half is `ctrlz-root`, a program of the release set, which the owner runs on the offline machine.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcli"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostexec"
)

// hangup is named once here so that the test of stopSignals can send it without importing syscall, which the lint keeps out of every test file.
const hangup = syscall.SIGHUP

// stopSignals are the signals that end a run through its deferred clean-up. SIGHUP is among them so that a dropped SSH session does not leave a staged tree behind
// (JR3-SEC-1), but only when the process did not start with SIGHUP ignored: os/signal installs a handler for a signal given to Notify even when it was ignored at
// start, which would turn `nohup ctrlz-host restore full ...` (the way to keep a long restore, rehearsal or upgrade alive across a dropped connection) into a run
// that the drop cancels half way, with the services down and restore.json open.
func stopSignals() []os.Signal {
	sigs := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(hangup) {
		sigs = append(sigs, hangup)
	}
	return sigs
}

// outlivesItsTerminal says whether the command must live on when nobody reads what it writes. Go kills a process that writes to a
// stdout or stderr whose pipe has no reader, as after an SSH session with no terminal has dropped. `os upgrade` would then end with its
// apt still going and nobody to record how it ended (p6-ops 7.3).
func outlivesItsTerminal(args []string) bool {
	return len(args) > 0 && args[0] == "os"
}

func main() {
	if outlivesItsTerminal(os.Args[1:]) {
		// Caught, a write only fails. Notify, not Ignore, so the programs started by the command get the default again.
		signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
	}
	ctx, stop := signal.NotifyContext(context.Background(), stopSignals()...)
	code := hostcli.Run(ctx, os.Args[1:], hostcli.Env{
		// `root install` restarts the services that read the trust directory through the release's compose script, the one place a
		// container runtime is named (internal/hostexec).
		Recreate: hostexec.Compose{Run: hostexec.Runner{}}.RecreateServices,
	})
	stop()
	os.Exit(code)
}
