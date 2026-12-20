// Command ctrlz-host is the panel host tool (p6-ops 2, 9.7): a static binary that runs as root on the panel host and is
// installed there as /usr/local/sbin/ctrlz. It is not an image's binary and no container runs it. This is its skeleton, with
// the commands of package O4 (`keys`, `root install`) and O10 (`install`, `firewall apply`, `doctor`, `status`); `bundle verify` and `bundle import` (P6IMP) are built, and only `os upgrade` is P7's.
//
// The offline half, `ctrlz root`, is part of the ordinary `ctrlz` binary and runs on the owner's offline machine.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcli"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostexec"
)

func main() {
	// SIGHUP too: a dropped SSH session must end a long rehearsal through its deferred clean-up and not leave the staged tree behind (JR3-SEC-1).
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	code := hostcli.Run(ctx, os.Args[1:], hostcli.Env{
		// `root install` restarts the services that read the trust directory through the release's compose script, the one place a
		// container runtime is named (internal/hostexec).
		Recreate: hostexec.Compose{Run: hostexec.Runner{}}.RecreateServices,
	})
	stop()
	os.Exit(code)
}
