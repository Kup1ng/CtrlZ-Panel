// Command ctrlz-host is the panel host tool (p6-ops 2, 9.7): a static binary that runs as root on the panel host and is
// installed there as /usr/local/sbin/ctrlz. It is not an image's binary and no container runs it. This is its skeleton, with
// the commands of package O4 (`keys`, `root install`); the rest of the table of 9.7 is O10's and P7's.
//
// The offline half, `ctrlz root`, is part of the ordinary `ctrlz` binary and runs on the owner's offline machine.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := hostcli.Run(ctx, os.Args[1:], hostcli.Env{})
	stop()
	os.Exit(code)
}
