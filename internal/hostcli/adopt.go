package hostcli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostexec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// `ctrlz-host adopt ...` moves the hand-made panel to the release layout (p7-panel-convert). This file is the command line; the work is
// hostops'. `check`, `prepare` and `start` are guarded like the ones that change the host: `check` reads a state another command must
// not be changing under it, and an open restore or adopt run is a refusal of its own (precondition 16). The job and the way back are
// the run itself, so an open adopt run is no refusal to them (6.4), and `status` only reads.

const adoptUsage = "usage: ctrlz-host adopt check FILE\n       ctrlz-host adopt prepare FILE [--accept-drift SHA256]\n" +
	"       ctrlz-host adopt start FILE\n       ctrlz-host adopt status [--wait]\n       ctrlz-host adopt back [--dry-run]\n" +
	"       ctrlz-host adopt cleanup"

// AdoptDeps are the seams of `adopt`. The zero value is the real host; Adjust edits the real set after it is built, so a test replaces one
// seam and keeps the rest. Rehearsal does the same for what only `prepare` has, and Window for what the run has.
type AdoptDeps struct {
	Adjust    func(*hostops.AdoptCheckEnv)
	Rehearsal func(*hostops.AdoptPrepareEnv)
	Window    func(*hostops.AdoptWindowEnv)
}

func adoptSeams(e Env) hostops.AdoptCheckEnv {
	o := opsEnv(e)
	paths := hostops.DefaultAdoptHostPaths()
	paths.Secrets, paths.Trust, paths.Ops = e.SecretsDir, e.TrustDir, filepath.Dir(e.RestorePath)
	seams := hostops.AdoptCheckEnv{
		Run: o.Run, Paths: paths, Host: o.Paths, Now: o.Now, MemKiB: o.MemKiB, Disk: hostops.DiskUsage, Interfaces: o.Interfaces,
		SecretsPublic: o.SecretsPublic, AllowLab: o.AllowLab,
	}
	if e.Adopt.Adjust != nil {
		e.Adopt.Adjust(&seams)
	}
	return seams
}

func adoptPrepareEnv(e Env) hostops.AdoptPrepareEnv {
	seams := hostops.AdoptPrepareEnv{AdoptCheckEnv: adoptSeams(e), Guard: hostops.DefaultAdoptPaths(), Out: e.Stdout}
	if e.Adopt.Rehearsal != nil {
		e.Adopt.Rehearsal(&seams)
	}
	return seams
}

// adoptWindowEnv is the set of `start`, the job and the back unit. The release it works on is the one `prepare` unpacked, so the
// script of each verb and of Compose is named by its directory and not by `current`, which the run links in its middle.
func adoptWindowEnv(e Env) hostops.AdoptWindowEnv {
	o := opsEnv(e)
	seams := hostops.AdoptWindowEnv{
		AdoptPrepareEnv: adoptPrepareEnv(e),
		Script:          hostops.UpgradeScript{Run: o.Run, Dir: o.Paths.HostTool.StateDir},
		Compose: func(dir string) hostops.Composer {
			return hostexec.Compose{Run: o.Run, Script: filepath.Join(dir, "scripts", "host-compose.sh")}
		},
		Rec: o.Rec, Chown: o.Chown,
	}
	if e.Adopt.Window != nil {
		e.Adopt.Window(&seams)
	}
	return seams
}

// adoptPrepareArgs reads FILE and the one flag `prepare` has.
func adoptPrepareArgs(args []string) (file, accept string, ok bool) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return "", "", false
	}
	switch {
	case len(args) == 1:
		return args[0], "", true
	case len(args) == 3 && args[1] == "--accept-drift" && regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(args[2]):
		return args[0], args[2], true
	}
	return "", "", false
}

func runAdopt(ctx context.Context, e Env, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(e.Stderr, adoptUsage)
		return ExitUsage
	}
	switch args[0] {
	case "check":
		if len(args) != 2 || strings.HasPrefix(args[1], "-") {
			fmt.Fprintln(e.Stderr, adoptUsage)
			return ExitUsage
		}
		return guarded(ctx, e, "adopt check", true, func() int {
			return printAdopt(e, hostops.AdoptCheck(ctx, adoptSeams(e), args[1]))
		})
	case "prepare":
		file, accept, ok := adoptPrepareArgs(args[1:])
		if !ok {
			fmt.Fprintln(e.Stderr, adoptUsage)
			return ExitUsage
		}
		return guarded(ctx, e, "adopt prepare", true, func() int {
			return printAdoptPrepare(e.Stdout, hostops.AdoptPrepare(ctx, adoptPrepareEnv(e), file, accept))
		})
	case "start":
		if len(args) != 2 || strings.HasPrefix(args[1], "-") {
			fmt.Fprintln(e.Stderr, adoptUsage)
			return ExitUsage
		}
		return guarded(ctx, e, "adopt start", true, func() int { return runAdoptStart(ctx, e, args[1]) })
	case "status":
		if wait := len(args) == 2 && args[1] == "--wait"; wait || len(args) == 1 {
			return runAdoptStatus(ctx, e, wait)
		}
		fmt.Fprintln(e.Stderr, adoptUsage)
		return ExitUsage
	case "job":
		// What ctrlz-adopt-job.service runs. A person starts it with `adopt start`, and without that it has nothing to do.
		if len(args) != 1 {
			fmt.Fprintln(e.Stderr, adoptUsage)
			return ExitUsage
		}
		return adoptLocked(ctx, e, "adopt job", hostops.AdoptHostLockWait, func() int {
			return adoptEnd(e, "adopt job", hostops.AdoptJob(ctx, adoptWindowEnv(e)))
		})
	case "back":
		switch {
		case len(args) == 1:
			return runAdoptBack(ctx, e)
		case len(args) == 2 && args[1] == "--unit":
			return runAdoptBackUnit(ctx, e)
		case len(args) == 2 && args[1] == "--dry-run":
			return adoptLocked(ctx, e, "adopt back", e.LockWait, func() int { return runAdoptDryRun(ctx, e) })
		}
		fmt.Fprintln(e.Stderr, adoptUsage)
		return ExitUsage
	case "cleanup":
		// `--timer` is the run of ctrlz-adopt-cleanup.service, which keeps the old side until remove_after. By hand it goes at once.
		byTimer := len(args) == 2 && args[1] == "--timer"
		if len(args) != 1 && !byTimer {
			fmt.Fprintln(e.Stderr, adoptUsage)
			return ExitUsage
		}
		wait := e.LockWait
		if byTimer {
			wait = hostops.AdoptHostLockWait
		}
		return adoptLocked(ctx, e, "adopt cleanup", wait, func() int {
			return adoptEnd(e, "adopt cleanup", hostops.AdoptCleanup(ctx, adoptWindowEnv(e), byTimer))
		})
	}
	fmt.Fprintln(e.Stderr, adoptUsage)
	return ExitUsage
}

// adoptRefusedHere is the guard of the run's own commands: who runs them and an open restore, which restore.json alone says.
func adoptRefusedHere(e Env, name string) (int, bool) {
	if r := hostcheck.Basic(e.Facts()); r != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host %s: %s\n", name, r.Reason)
		return r.Code, true
	}
	if err := hostlock.CheckRestoreFile(e.RestorePath); err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host %s: %s\n", name, hostops.PrintableLines(err.Error()))
		return ExitRestore, true
	}
	return 0, false
}

// adoptLocked is `guarded` for a command of the run: it takes the same lock and does not refuse the run it belongs to.
func adoptLocked(ctx context.Context, e Env, name string, wait time.Duration, body func() int) int {
	if code, refused := adoptRefusedHere(e, name); refused {
		return code
	}
	lock, err := hostlock.Acquire(ctx, e.LockPath, "ctrlz-host "+name, wait)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host %s: %s\n", name, hostops.PrintableLines(err.Error()))
		var held *hostlock.HeldError
		if errors.As(err, &held) {
			return ExitLockBusy
		}
		return ExitFailed
	}
	defer lock.Release()
	return body()
}

func adoptEnd(e Env, name string, err error) int {
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host %s: %s\n", name, hostops.PrintableLines(err.Error()))
		return ExitFailed
	}
	return ExitOK
}

func runAdoptStart(ctx context.Context, e Env, file string) int {
	env := adoptWindowEnv(e)
	r, err := hostops.AdoptStart(ctx, env, file)
	if err != nil {
		return adoptEnd(e, "adopt start", err)
	}
	if r.Adopted {
		fmt.Fprintf(e.Stdout, "adopt start: already_adopted: the panel runs a release (%s %s); nothing to do\n", r.Release, r.AdoptedAt)
		return ExitOK
	}
	for _, n := range r.Notes {
		fmt.Fprintf(e.Stdout, "note: %s\n", hostops.Printable(n))
	}
	if len(r.Refused) > 0 {
		printAdoptRefusals(e.Stdout, &hostops.AdoptReport{Refused: r.Refused})
		fmt.Fprintf(e.Stdout, "adopt start: refused (%d); nothing was changed\n", len(r.Refused))
		return hostops.AdoptRefused
	}
	tool := env.Guard.Tool()
	fmt.Fprintf(e.Stdout, "adopt start: run %s of release %s is started. It goes on without this session and ends by itself,\n", r.Run, r.Release)
	fmt.Fprintf(e.Stdout, "with the release in use or back on the old panel.\n  follow it:    %s adopt status --wait\n  go back now:  %s adopt back\n", tool, tool)
	return ExitOK
}

func runAdoptStatus(ctx context.Context, e Env, wait bool) int {
	if r := hostcheck.Basic(e.Facts()); r != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host adopt status: %s\n", r.Reason)
		return r.Code
	}
	env := adoptWindowEnv(e)
	var s hostops.AdoptStatus
	var err error
	if wait {
		s, err = hostops.WaitAdoptStatus(ctx, env, e.Stdout)
	} else {
		s, err = hostops.ReadAdoptStatus(ctx, env)
	}
	if err != nil {
		return adoptEnd(e, "adopt status", err)
	}
	s.Print(e.Stdout, env.Guard.Tool())
	return s.Exit()
}

// runAdoptBack is `adopt back` typed by hand. It does not hold the host lock while it acts: the job holds it while it runs, and
// ending the job is the first thing either way. The lock is asked only when there is no run and no job, to tell a host where nothing
// is on its way from one where `start` is still at its checks (hostops.AdoptBackByHand).
func runAdoptBack(ctx context.Context, e Env) int {
	if code, refused := adoptRefusedHere(e, "adopt back"); refused {
		return code
	}
	said, err := hostops.AdoptBackByHand(ctx, adoptWindowEnv(e), func(ctx context.Context) (func(), error) {
		lock, err := hostlock.Acquire(ctx, e.LockPath, "ctrlz-host adopt back", e.LockWait)
		if err != nil {
			return nil, err
		}
		return func() { _ = lock.Release() }, nil
	})
	if err != nil {
		code := adoptEnd(e, "adopt back", err)
		var held *hostlock.HeldError
		if errors.As(err, &held) {
			return ExitLockBusy
		}
		return code
	}
	fmt.Fprintf(e.Stdout, "adopt back: %s\n", said)
	return ExitOK
}

// runAdoptBackUnit is what ctrlz-adopt-back.service runs: the job is ended first, which frees the lock.
func runAdoptBackUnit(ctx context.Context, e Env) int {
	if code, refused := adoptRefusedHere(e, "adopt back"); refused {
		return code
	}
	env := adoptWindowEnv(e)
	guard := hostops.AdoptGuard{Paths: env.Guard, Run: env.Run, State: hostops.AdoptStore{Dir: env.Paths.Ops}}
	sctx, cancel := context.WithTimeout(ctx, hostops.AdoptBackStopLimit)
	err := guard.StopJob(sctx)
	cancel()
	if err != nil {
		return adoptEnd(e, "adopt back", err)
	}
	return adoptLocked(ctx, e, "adopt back", hostops.AdoptHostLockWait, func() int {
		return adoptEnd(e, "adopt back", hostops.AdoptBackRun(ctx, env))
	})
}

func runAdoptDryRun(ctx context.Context, e Env) int {
	if err := hostops.AdoptBackDryRun(ctx, adoptPrepareEnv(e)); err != nil {
		return adoptEnd(e, "adopt back --dry-run", err)
	}
	fmt.Fprintln(e.Stdout, "adopt back --dry-run: what the way back reads is there; nothing was changed. Its steps:")
	for i, step := range hostops.AdoptBackSteps() {
		fmt.Fprintf(e.Stdout, "  %d. %s\n", i+1, step)
	}
	return ExitOK
}

// printAdoptBody writes what both commands say first: a line a note, and what was derived from the host.
func printAdoptBody(w io.Writer, r *hostops.AdoptReport) {
	for _, n := range r.Notes {
		fmt.Fprintf(w, "note: %s\n", hostops.Printable(n))
	}
	if r.HostFile != "" {
		fmt.Fprintf(w, "firewall.conf derived from this host:\n%s", r.HostFile)
	}
	if len(r.Peers) > 0 {
		fmt.Fprintf(w, "node connections come from: %s\n", strings.Join(r.Peers, ", "))
	}
}

// printAdoptRefusals writes a line a refusal with its word first.
func printAdoptRefusals(w io.Writer, r *hostops.AdoptReport) {
	for _, x := range r.Refused {
		fmt.Fprintf(w, "refused %s: %s\n", x.Word, hostops.Printable(x.Detail))
	}
}

// printAdopt writes the report of `check` and ends it with one line that says how it ended.
func printAdopt(e Env, r *hostops.AdoptReport) int {
	if r.Adopted {
		fmt.Fprintf(e.Stdout, "adopt check: already_adopted: the panel runs a release (%s %s); nothing to do\n", r.Release, r.AdoptedAt)
		return ExitOK
	}
	printAdoptBody(e.Stdout, r)
	printAdoptRefusals(e.Stdout, r)
	if len(r.Refused) > 0 {
		fmt.Fprintf(e.Stdout, "adopt check: refused (%d); nothing was changed\n", len(r.Refused))
		return hostops.AdoptRefused
	}
	fmt.Fprintf(e.Stdout, "adopt check: ok: release %s, archive sha256 %s; the schema is judged by the rehearsal of prepare\n", r.Release, r.ArchiveSHA256)
	return ExitOK
}

// printAdoptPrepare writes the report of `prepare`. The list of lacking rights is printed whether it was accepted or not: it is what
// the night keeps.
func printAdoptPrepare(w io.Writer, r *hostops.AdoptPrepareReport) int {
	if r.Adopted && len(r.Refused) == 0 {
		fmt.Fprintf(w, "adopt prepare: already_adopted: the panel runs a release (%s %s); nothing to do\n", r.Release, r.AdoptedAt)
		return ExitOK
	}
	printAdoptBody(w, &r.AdoptReport)
	if r.Netplan != "" {
		fmt.Fprintf(w, "netplan override of the new layout (not applied: adopt leaves the network alone):\n%s", r.Netplan)
	}
	if len(r.Drift) > 0 {
		fmt.Fprintln(w, "rights a clean database gives and the live one lacks (role | object | column | right):")
		for _, line := range r.Drift {
			fmt.Fprintf(w, "  %s\n", hostops.Printable(line))
		}
		fmt.Fprintf(w, "drift sha256: %s\n", r.DriftSHA256)
	}
	printAdoptRefusals(w, &r.AdoptReport)
	if len(r.Refused) > 0 || r.Prepared == nil {
		fmt.Fprintf(w, "adopt prepare: refused (%d); no service was stopped or restarted, and there is no prepared.json of this run\n", len(r.Refused))
		return hostops.AdoptRefused
	}
	fmt.Fprintf(w, "adopt prepare: ok: release %s, archive sha256 %s; bootstrap-repair and migrate took %d s on the copy; rehearsed at %s, start within 6 hours\n",
		r.Prepared.Release, r.Prepared.ArchiveSHA256, r.Prepared.MigrateSeconds, r.Prepared.RehearsedAt)
	return ExitOK
}
