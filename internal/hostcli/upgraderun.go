package hostcli

// The run of `upgrade` and `rollback` in its own unit (p7-admin-ops 10.11): the program of the unit, `upgrade --status`, the showing of a
// run that was just handed over, and what other commands ask about an open run. The engine is hostops.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
)

// runUpgradeStatus is `upgrade --status [--wait]` (10.11.6): the newest run, the end of its log and its exit code. It changes nothing and
// takes no lock.
func runUpgradeStatus(ctx context.Context, e Env, args []string) int {
	fs := flag.NewFlagSet("upgrade --status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	wait := fs.Bool("wait", false, "")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		fmt.Fprintln(e.Stderr, upgradeUsage)
		return ExitUsage
	}
	if r := hostcheck.Basic(e.Facts()); r != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host upgrade: %s\n", r.Reason)
		return r.Code
	}
	return upgradeView(e).Status(ctx, *wait)
}

// runUpgradeJob is `upgrade --job`, the program of ctrlz-upgrade-run.service (10.11.3). It waits for the host lock as a timer's run does,
// and an open restore or adoption is no failure of the run: the try ends with 0 and is not counted.
func runUpgradeJob(ctx context.Context, e Env) int {
	if r := hostcheck.Basic(e.Facts()); r != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host upgrade: %s\n", r.Reason)
		return r.Code
	}
	lock, err := hostlock.Acquire(ctx, e.LockPath, "ctrlz-host upgrade --job", e.TimerLockWait)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host upgrade: %v\n", err)
		var held *hostlock.HeldError
		if errors.As(err, &held) {
			return ExitLockBusy
		}
		return ExitFailed
	}
	defer lock.Release()
	if err := hostlock.CheckRestore(e.RestorePath); err != nil {
		fmt.Fprintf(e.Stdout, "upgrade: the run waits: %v\n", err)
		return ExitOK
	}
	set, err := upgradeSeams(e, withUnit(e))
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host upgrade: %v\n", err)
		return ExitFailed
	}
	// Nobody is there to answer: what the run needed was asked before it was opened.
	set.Confirm = nil
	return hostops.UpgradeJob(ctx, set)
}

// withUnit gives a command its unit (10.11): the run it opens or takes up is handed to it.
func withUnit(e Env) func(*hostops.UpgradeEnv) {
	o := opsEnv(e)
	return func(set *hostops.UpgradeEnv) {
		set.Unit = &hostops.UpgradeRunUnit{Paths: hostops.UpgradeUnitPathsOf(o.Paths.HostTool), Run: o.Run}
	}
}

// logFrom is where the log of the run stood when the command handed the run over.
func logFrom(u hostops.UpgradeUnit) int64 {
	if l, ok := u.(interface{ LogFrom() int64 }); ok {
		return l.LogFrom()
	}
	return 0
}

// afterRun is what a command does once the host lock is let go: it shows a run that was handed to the unit, to its end and with its exit
// code, and it says where to look when the lock was busy beside an open run.
func afterRun(ctx context.Context, e Env, code int, from int64) int {
	switch code {
	case hostops.UpgradeHandedOver:
		code, _ = upgradeView(e).Follow(ctx, from)
	case ExitLockBusy:
		v := upgradeView(e)
		if st, err := v.State.Read(); err == nil && st != nil && !st.Ended {
			fmt.Fprintf(e.Stderr, "ctrlz-host: a %s run is open; see it with `%s`\n", st.Kind, v.StatusCommand())
		}
	}
	return code
}

// upgradeView is what shows a run of this host.
func upgradeView(e Env) hostops.UpgradeView {
	o := opsEnv(e)
	tree := hostops.ReleaseTree{Opt: o.Paths.Opt, Trust: o.Paths.Trust}
	paths := hostops.UpgradeUnitPathsOf(o.Paths.HostTool)
	run := o.Run
	v := hostops.UpgradeView{
		State: hostops.UpgradeStateStore{Dir: backup.DefaultPaths().Ops}, Log: paths.Log, Tool: paths.Tool(),
		Unit:    func(ctx context.Context) (hostops.UpgradeUnitState, error) { return hostops.ReadUpgradeUnit(ctx, run) },
		Current: tree.Current, Out: e.Stdout,
	}
	if e.Upgrade.View != nil {
		e.Upgrade.View(&v)
	}
	return v
}

// upgradeUnderway says a run of `upgrade` or `rollback` is open and its unit works on it or waits for its next try. A run that a person
// stopped, or that runs in no unit, does not hold the backups back, and neither does a run of the nodes alone: it stops no app of the
// panel and makes no backup of its own.
func upgradeUnderway(ctx context.Context, e Env) bool {
	v := upgradeView(e)
	st, err := v.State.Read()
	if err != nil || st == nil || st.Ended || st.NodesOnly {
		return false
	}
	u, err := v.Unit(ctx)
	return err == nil && u.Working()
}
