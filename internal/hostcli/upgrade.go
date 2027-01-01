package hostcli

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// `ctrlz-host upgrade FILE [--nodes-only] [--skip-node ID]... [--no-witness ID]... [--yes]` and `ctrlz-host rollback [--yes]` (p7-admin-ops
// 10.9 items 4 and 5, 10.12).
// The work is hostops.Upgrade and hostops.Rollback; this file is the command line, the guard, and the real seams. Both change the host, so
// both are guarded like `bundle import`: root on Ubuntu 24.04, the host lock, and no open restore.
//
// The exit codes are those of hostops (UpgradeStoppedAtNode and the rest), so a wrapper reads one table: 4 notes unwritten, 6 stopped at a
// node, 7 rolled back and healthy, 8 the way back closed, 9 refused by the preflight.

const upgradeUsage = "usage: ctrlz-host upgrade FILE [--nodes-only] [--skip-node ID]... [--no-witness ID]... [--yes] | upgrade --abandon [--yes] | upgrade --status [--wait] | rollback [--yes]"

// UpgradeDeps are the seams of the two commands. The zero value is the real host; Adjust edits the real set after it is built, so a test
// replaces one seam and keeps the rest.
type UpgradeDeps struct {
	Adjust func(*hostops.UpgradeEnv)
	// View edits what `upgrade --status` and the showing of a run read.
	View func(*hostops.UpgradeView)
}

// idList is a flag that can be given more than once.
type idList []string

func (l *idList) String() string     { return strings.Join(*l, ",") }
func (l *idList) Set(v string) error { *l = append(*l, v); return nil }

func runUpgrade(ctx context.Context, e Env, args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "--abandon":
			return runAbandon(ctx, e, args)
		case "--status":
			return runUpgradeStatus(ctx, e, args[1:])
		case "--job":
			// The program of the unit of a run, which no usage line offers to a person.
			if len(args) != 1 {
				fmt.Fprintln(e.Stderr, upgradeUsage)
				return ExitUsage
			}
			return runUpgradeJob(ctx, e)
		}
	}
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var skip, noWitness idList
	nodesOnly := fs.Bool("nodes-only", false, "")
	yes := fs.Bool("yes", false, "")
	fs.Var(&skip, "skip-node", "")
	fs.Var(&noWitness, "no-witness", "")
	// The file may stand before or after the flags.
	var file string
	rest := args
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		file, rest = rest[0], rest[1:]
	}
	if fs.Parse(rest) != nil {
		fmt.Fprintln(e.Stderr, upgradeUsage)
		return ExitUsage
	}
	if file == "" && fs.NArg() == 1 {
		file = fs.Arg(0)
	} else if fs.NArg() != 0 {
		fmt.Fprintln(e.Stderr, upgradeUsage)
		return ExitUsage
	}
	if file == "" || strings.HasPrefix(file, "-") {
		fmt.Fprintln(e.Stderr, upgradeUsage)
		return ExitUsage
	}
	var from int64
	code := guarded(ctx, e, "upgrade", true, func() int {
		if !*yes {
			q := "Upgrade the panel with " + filepath.Base(file) + "? The nodes are raised first, one at a time, then the panel restarts."
			if *nodesOnly {
				q = "Raise the nodes with " + filepath.Base(file) + " and leave the panel as it is?"
			}
			if ok, err := confirm(e, q); err != nil || !ok {
				fmt.Fprintln(e.Stderr, "ctrlz-host upgrade: not confirmed; nothing was changed")
				return ExitNoConfirm
			}
		}
		set, err := upgradeSeams(e, withUnit(e))
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host upgrade: %v\n", err)
			return ExitFailed
		}
		code := hostops.Upgrade(ctx, hostops.UpgradeConfig{Archive: file, NodesOnly: *nodesOnly, Skip: skip, NoWitness: noWitness, Yes: *yes}, set)
		from = logFrom(set.Unit)
		return code
	})
	return afterRun(ctx, e, code, from)
}

// runAbandon is `upgrade --abandon`: it closes an open run that no command can finish (C3-R3-2). It takes the same guard as the commands it
// frees, and asks first, because it leaves the host as it is and ends the record of what was under way. args starts with the word itself,
// which is a flag here like any other so that a document that names it is held to the name (internal/lint).
func runAbandon(ctx context.Context, e Env, args []string) int {
	fs := flag.NewFlagSet("upgrade --abandon", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	abandon := fs.Bool("abandon", false, "")
	yes := fs.Bool("yes", false, "")
	if fs.Parse(args) != nil || fs.NArg() != 0 || !*abandon {
		fmt.Fprintln(e.Stderr, upgradeUsage)
		return ExitUsage
	}
	code := guarded(ctx, e, "upgrade", true, func() int {
		if !*yes {
			if ok, err := confirm(e, "Close the open upgrade or rollback run? The release in use, the link and the stack stay as they are."); err != nil || !ok {
				fmt.Fprintln(e.Stderr, "ctrlz-host upgrade: not confirmed; nothing was changed")
				return ExitNoConfirm
			}
		}
		set, err := upgradeSeams(e, withUnit(e))
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host upgrade: %v\n", err)
			return ExitFailed
		}
		return hostops.AbandonUpgrade(ctx, set)
	})
	return afterRun(ctx, e, code, 0)
}

func runRollback(ctx context.Context, e Env, args []string) int {
	yes := false
	for _, a := range args {
		if a != "--yes" {
			fmt.Fprintln(e.Stderr, upgradeUsage)
			return ExitUsage
		}
		yes = true
	}
	var from int64
	code := guarded(ctx, e, "rollback", true, func() int {
		if !yes {
			if ok, err := confirm(e, "Put the previous release back in use? Nothing of the database is undone and the nodes stay as they are."); err != nil || !ok {
				fmt.Fprintln(e.Stderr, "ctrlz-host rollback: not confirmed; nothing was changed")
				return ExitNoConfirm
			}
		}
		set, err := upgradeSeams(e, withUnit(e))
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host rollback: %v\n", err)
			return ExitFailed
		}
		code := hostops.Rollback(ctx, hostops.RollbackConfig{}, set)
		from = logFrom(set.Unit)
		return code
	})
	return afterRun(ctx, e, code, from)
}

// upgradeSeams builds the real seams of 10.9 and lets a test adjust them. Nothing here reaches a service until a seam is called. with adds
// what one command needs beyond them, before a test adjusts the set.
func upgradeSeams(e Env, with ...func(*hostops.UpgradeEnv)) (hostops.UpgradeEnv, error) {
	o := opsEnv(e)
	root, err := trust.ReadRootFile(filepath.Join(o.Paths.Trust, trust.RootFile))
	if err != nil {
		return hostops.UpgradeEnv{}, errors.New("the root of trust cannot be read: is this host installed?")
	}
	return upgradeEnvOf(e, o, root, with...), nil
}

// upgradeEnvOf builds the set from the root of trust and reads nothing itself, so a test can look at the wiring alone.
func upgradeEnvOf(e Env, o hostops.InstallEnv, root *signv1.Root, with ...func(*hostops.UpgradeEnv)) hostops.UpgradeEnv {
	run := o.Run
	bp := backup.DefaultPaths()
	rec := hostops.UpgradeRecorder(backup.AdminRecorder{Run: run, Pending: filepath.Join(bp.Ops, "pending")})
	if o.Rec != nil {
		rec = o.Rec
	}
	script := hostops.UpgradeScript{Run: run, Dir: o.Paths.HostTool.StateDir}
	psql := func(ctx context.Context, sql string) (string, error) {
		out, err := run.RunStdin(ctx, strings.NewReader(sql), "sh", backup.DefaultBackupScript, "psql")
		return strings.TrimSpace(string(out)), err
	}
	say := func(format string, a ...any) { fmt.Fprintf(e.Stdout, format+"\n", a...) }
	set := hostops.UpgradeEnv{
		Tree:       hostops.ReleaseTree{Opt: o.Paths.Opt, Trust: o.Paths.Trust, Root: root},
		Root:       root,
		State:      hostops.UpgradeStateStore{Dir: bp.Ops},
		Paths:      o.Paths.HostTool,
		Srv:        o.Paths.Srv,
		SecretsDir: o.Paths.Secrets,
		Now:        e.Now,
		Out:        e.Stdout,
		Compose:    o.Compose,
		Script:     script,
		Admin:      hostops.ComposeNodeAdmin{Compose: o.Compose},
		Clock:      hostops.NodeClock{Now: e.Now, Sleep: time.Sleep},
		Rec:        rec,
		Run:        run,
		PSQL:       psql,
		FreeGiB: func(path string) (int64, error) {
			free, _, err := hostops.DiskUsage(path)
			return int64(free >> 30), err
		},
		// The worker takes an imported bundle asynchronously: ten minutes at five-second reads, as an install waits (C3-R1-2).
		Bundles: hostops.BundleStep{Compose: o.Compose, Import: o.ImportBundle, Now: e.Now, Sleep: time.Sleep, Wait: 10 * time.Minute, PollEvery: 5 * time.Second, Say: say},
		Confirm: func(q string) (bool, error) { return confirm(e, q) },
		HubPin: func(ctx context.Context, dir string) ([]byte, error) {
			out, err := script.Output(ctx, "hub-pin", dir)
			if err != nil {
				return nil, err
			}
			return base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
		},
		Health: hostops.HealthEnv{
			Hosts: func() (string, string, error) { return composeEnvHosts(filepath.Join(o.Paths.Etc, "compose.env")) },
			LeaseLive: func(ctx context.Context) (bool, error) {
				out, err := psql(ctx, "SELECT count(*) FROM ctrlz.leases WHERE name = 'compiler' AND expires_at > now();\n")
				return out == "1", err
			},
			Now: e.Now, Sleep: time.Sleep, Within: 120 * time.Second, Every: 5 * time.Second,
		},
	}
	// The three backups run in this process, under the host lock this command holds: backupBase and the others take none of their own.
	set.Backup = func(ctx context.Context, kind opsrec.Kind) error {
		switch kind {
		case opsrec.KindBase:
			return exitErr("backup run base", backupBase(ctx, e))
		case opsrec.KindClickHouse:
			return exitErr("backup run clickhouse", backupClickHouse(ctx, e))
		case opsrec.KindSecrets:
			be, _ := e.backupEnv("upgrade")
			_, err := be.SecretsRun(ctx, true)
			return err
		}
		return errors.New("an unknown backup kind")
	}
	set.BackupReady = func(ctx context.Context) error {
		be, _ := e.backupEnv("upgrade")
		st, err := be.BuildStatus(ctx, nil)
		if err != nil {
			return err
		}
		return backupReady(st, e.Now())
	}
	for _, f := range with {
		f(&set)
	}
	if e.Upgrade.Adjust != nil {
		e.Upgrade.Adjust(&set)
	}
	return set
}

func exitErr(what string, code int) error {
	if code == ExitOK {
		return nil
	}
	return fmt.Errorf("%s ended with %d", what, code)
}

// backupReady is the backup test of the preflight (10.9 item 4): the repository is initialised, the newest `wal` line is under ten minutes
// old (so a restore past this upgrade reaches nearly to now) and a `base` object exists.
func backupReady(st opsrec.Status, now time.Time) error {
	if !st.Initialised {
		return errors.New("the backup is not initialised: run `ctrlz backup init` first")
	}
	wal, ok := st.Newest["wal"]
	if !ok {
		return errors.New("the backup holds no wal line yet")
	}
	t, err := time.Parse(opsrec.TimeLayout, wal.At)
	if err != nil || now.Sub(t) > 10*time.Minute {
		return errors.New("the newest wal line of the backup is older than ten minutes")
	}
	if t.Sub(now) > 5*time.Minute {
		// The clock was set back and nothing has been written since, so the age of the newest line says nothing.
		return errors.New("the newest wal line of the backup is dated after this server's clock: wait for the next wal run, or check the clock")
	}
	if _, ok := st.Newest["base"]; !ok {
		return errors.New("the backup holds no base object yet")
	}
	return nil
}

// composeEnvHosts reads the panel and the admin host names of compose.env; an absent line is an empty name, which the health test leaves out.
func composeEnvHosts(path string) (panel, admin string, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", "", errors.New("compose.env is not readable")
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "CTRLZ_PANEL_HOST":
			panel = strings.TrimSpace(v)
		case "CTRLZ_ADMIN_HOST":
			admin = strings.TrimSpace(v)
		}
	}
	return panel, admin, nil
}
