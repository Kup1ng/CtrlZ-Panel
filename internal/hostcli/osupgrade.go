package hostcli

import (
	"context"
	"fmt"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostexec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
)

// `ctrlz-host os upgrade FILE` (p7-admin-ops 10.9 item 10): the os_debs set of the nodes, installed on the panel host. The work is
// hostops.OSUpgrade; this file is the command line and the guard. It changes the host, so it is guarded like `bundle import`: root on
// Ubuntu 24.04, the host lock and no open restore.

const osUpUsage = "usage: ctrlz-host os upgrade FILE"

// runOS: a set that was installed and a set the host had already are both success; any failure is ExitFailed.
func runOS(ctx context.Context, e Env, args []string) int {
	if len(args) != 2 || args[0] != "upgrade" || args[1] == "" || strings.HasPrefix(args[1], "-") {
		fmt.Fprintln(e.Stderr, osUpUsage)
		return ExitUsage
	}
	file := args[1]
	return guarded(ctx, e, "os upgrade", true, func() int {
		run := e.Ops.Run
		if run == nil {
			run = hostexec.Runner{}
		}
		paths := e.Ops.Paths
		if paths.HostTool.StateDir == "" {
			paths.HostTool = hostops.DefaultHostPaths()
		}
		// The record goes through the admin container, so only the real host has one; a test gives its own through Ops.Rec.
		rec := e.Ops.Rec
		if rec == nil && e.Ops.Run == nil {
			rec = backup.AdminRecorder{Run: run, Pending: backup.DefaultPaths().Ops + "/pending"}
		}
		res, err := hostops.OSUpgrade(ctx, hostops.OSUpgradeConfig{
			Archive: file, TrustDir: e.TrustDir, StateDir: paths.HostTool.StateDir, Now: e.Now, Run: run, Out: e.Stdout, Rec: rec,
		})
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host os upgrade: %v\n", err)
			return ExitFailed
		}
		if res.NotePending {
			return ExitPartial
		}
		return ExitOK
	})
}
