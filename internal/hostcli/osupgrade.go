package hostcli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostexec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
)

// `ctrlz-host os upgrade FILE [--repair] [--yes]` (p7-admin-ops 10.9 item 10, p6-ops 7.3): the os_debs set of the nodes, installed on
// the panel host. The work is hostops.OSUpgrade; this file is the command line, the guard and the question about Docker. It changes the
// host, so it is guarded like `bundle import`: root on Ubuntu 24.04, the host lock and no open restore.

const osUpUsage = "usage: ctrlz-host os upgrade FILE [--repair] [--yes]"

var errOSDeclined = errors.New("not confirmed: nothing was changed")

// runOS: a set that was installed and a set the host had already are both success. A failure of the script keeps its exit code, 10 to
// 15; anything else is ExitFailed.
func runOS(ctx context.Context, e Env, args []string) int {
	fs := flag.NewFlagSet("os upgrade", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	repair := fs.Bool("repair", false, "")
	yes := fs.Bool("yes", false, "")
	pos, err := parseAny(fs, args)
	if err != nil || len(pos) != 2 || pos[0] != "upgrade" || pos[1] == "" {
		fmt.Fprintln(e.Stderr, osUpUsage)
		return ExitUsage
	}
	file := pos[1]
	return guarded(ctx, e, "os upgrade", true, func() int {
		run := e.Ops.Run
		if run == nil {
			run = hostexec.Runner{}
		}
		paths := e.Ops.Paths
		if paths.HostTool.StateDir == "" {
			paths.HostTool = hostops.DefaultHostPaths()
		}
		cfg := hostops.OSUpgradeConfig{
			Archive: file, TrustDir: e.TrustDir, StateDir: paths.HostTool.StateDir, Now: e.Now, Run: run, Out: e.Stdout, Rec: e.Ops.Rec,
			Repair: *repair, Approve: e.approveOS(*yes), UpgradeOpen: e.openUpgrade,
		}
		// The record goes through the admin container and the package lock is the host's own, so only the real host has them; a test
		// gives its own through Ops.Rec and OSUpgrade.
		if e.Ops.Run == nil {
			if cfg.Rec == nil {
				cfg.Rec = backup.AdminRecorder{Run: run, Pending: backup.DefaultPaths().Ops + "/pending"}
			}
			cfg.DpkgBusy = func() (bool, error) { return hostlock.DpkgBusy(hostlock.DpkgLock) }
		}
		if e.OSUpgrade != nil {
			e.OSUpgrade(&cfg)
		}
		res, err := hostops.OSUpgrade(ctx, cfg)
		var script *hostops.OSError
		switch {
		case errors.As(err, &script):
			fmt.Fprintf(e.Stderr, "ctrlz-host os upgrade: %v\n", err)
			return script.Code
		case errors.Is(err, errOSDeclined):
			fmt.Fprintf(e.Stderr, "ctrlz-host os upgrade: %v\n", err)
			return ExitNoConfirm
		case err != nil:
			fmt.Fprintf(e.Stderr, "ctrlz-host os upgrade: %v\n", err)
			return ExitFailed
		}
		if res.StackDown {
			fmt.Fprintln(e.Stderr, "ctrlz-host os upgrade: the set is installed, but the panel did not start again: run `sudo systemctl restart ctrlz-panel.service`, then `sudo ctrlz doctor`")
		}
		if res.NotePending || res.StackDown {
			return ExitPartial
		}
		return ExitOK
	})
}

// approveOS tells the operator what a set that moves Docker does to the panel, and asks unless --yes said it already. An upgrade of the
// panel that is open refuses such a set: its steps start and stop the containers the restart would take down under them.
func (e Env) approveOS(yes bool) func(hostops.OSPlan) error {
	return func(p hostops.OSPlan) error {
		if len(p.Docker) == 0 {
			return nil
		}
		if err := e.openUpgrade(); err != nil {
			return err
		}
		fmt.Fprintln(e.Stdout, "os upgrade: this set updates Docker:")
		for _, m := range p.Docker {
			fmt.Fprintf(e.Stdout, "  %s %s -> %s\n", m.Package, m.From, m.To)
		}
		fmt.Fprintln(e.Stdout, "os upgrade: the update restarts the Docker daemon, which stops the panel: the dashboards, the API and sign-in are away for a few minutes, and this command starts them again if the panel runs now. The nodes keep answering DNS.")
		if yes {
			return nil
		}
		ok, err := confirm(e, "Update Docker and restart the panel now?")
		if err != nil {
			return err
		}
		if !ok {
			return errOSDeclined
		}
		return nil
	}
}
