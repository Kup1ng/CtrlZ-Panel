package hostcli

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostexec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/pull"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

// The commands of package A5 (p7-admin-ops 9): `backup run|status|verify|init|recipients|keygen|pull`. The restore commands are not
// here: they need the facts of 9.7 (package C1) and the services of 9.6, so `restore` says whose it is until those are wired.

// BackupDeps are the seams of the backup commands. A nil field is the real host.
type BackupDeps struct {
	Paths   backup.Paths
	Run     hostops.Runner
	Release func() string
	// Script is scripts/host-backup.sh; empty is the one of the current release.
	Script string
	// ServerMarkers are paths whose presence means this is a server, where `backup keygen` refuses (9.3). Nil means the real ones.
	ServerMarkers []string
	// CreatePullAccount makes the system account ctrlz-pull, or sets an existing one right, and returns its group id (9.5).
	CreatePullAccount func(ctx context.Context) (gid int, err error)
	// PullGroup returns that group id and leaves the account as it is; a restore uses this one.
	PullGroup func(ctx context.Context) (gid int, err error)
	// PullInstall are the places `backup pull --install` writes on the off-site machine.
	PullInstall pull.InstallPaths
	// PullHome and PullGate are where allow-pull puts the account's line and the gate; empty is the real places.
	PullHome, PullGate string
	// Disk reads the free and the total bytes of the disk a path is on, for the pull's 20 percent stop. Nil is the real statfs.
	Disk func(path string) (free, total uint64, err error)
	// AfterCatalogRead is backup.Env's: a test puts a `wal` run beside a verify there. Nil on a host.
	AfterCatalogRead func()
}

// Backup is the field of Env that tests and the lab replace.
func (e Env) backupDeps() BackupDeps {
	d := e.Backup
	if d.Paths == (backup.Paths{}) {
		d.Paths = backup.DefaultPaths()
	}
	if d.Run == nil {
		d.Run = hostexec.Runner{}
	}
	if d.Disk == nil {
		d.Disk = hostops.DiskUsage
	}
	if d.CreatePullAccount == nil {
		run, script := d.Run, d.Script
		d.CreatePullAccount = func(ctx context.Context) (int, error) { return backup.PullAccount(ctx, run, script) }
	}
	if d.PullGroup == nil {
		run, script := d.Run, d.Script
		d.PullGroup = func(ctx context.Context) (int, error) { return backup.PullGroup(ctx, run, script) }
	}
	if d.PullInstall == (pull.InstallPaths{}) {
		d.PullInstall = pull.DefaultInstallPaths()
	}
	if d.Release == nil {
		d.Release = func() string {
			t, err := os.Readlink("/opt/ctrlz/current")
			if err != nil {
				return ""
			}
			return filepath.Base(t)
		}
	}
	return d
}

func (e Env) backupEnv(command string) (*backup.Env, BackupDeps) {
	d := e.backupDeps()
	rec := backup.AdminRecorder{Run: d.Run, Pending: filepath.Join(d.Paths.Ops, "pending")}
	return &backup.Env{
		Paths: d.Paths, Now: e.Now, PG: backup.ScriptPG{Run: d.Run, Script: d.Script}, Release: d.Release,
		Lock: catalog.FileLock{Path: filepath.Join(d.Paths.Ops, "catalog.lock"), Command: "ctrlz " + command},
		CH:   backup.ScriptCH{Run: d.Run, Script: d.Script}, Disk: d.Disk, Rec: rec, Note: rec.NoteErr, Audit: rec,
		AfterCatalogRead: d.AfterCatalogRead,
	}, d
}

func runBackup(ctx context.Context, e Env, args []string) int {
	defer hostops.StandardUmask()()
	if len(args) == 0 {
		return backupUsage(e)
	}
	switch args[0] {
	case "run":
		return runBackupRun(ctx, e, args[1:])
	case "status":
		return runBackupStatus(ctx, e, args[1:])
	case "verify":
		return runBackupVerify(ctx, e, args[1:])
	case "init":
		return runBackupInit(ctx, e, args[1:])
	case "recipients":
		return runBackupRecipients(ctx, e, args[1:])
	case "keygen":
		return runBackupKeygen(e, args[1:])
	case "pull":
		return runBackupPull(ctx, e, args[1:])
	case "allow-pull":
		return runBackupAllowPull(ctx, e, args[1:])
	case "rehearsed":
		return runBackupRehearsed(ctx, e, args[1:])
	}
	return backupUsage(e)
}

func backupUsage(e Env) int {
	fmt.Fprintln(e.Stderr, "usage: ctrlz-host backup run wal|base|clickhouse|nightly [--timer] | status | verify [--verify-key FILE] [--last N:HASH] [--all]")
	fmt.Fprintln(e.Stderr, "       ctrlz-host backup init --recipients FILE | recipients FILE | keygen --out-dir DIR | allow-pull --from ADDRESS --key FILE")
	fmt.Fprintln(e.Stderr, "       ctrlz-host backup init --new --verify-key FILE [--last N:HASH] [--repo DIR] | --new --no-chain")
	fmt.Fprintln(e.Stderr, "       ctrlz-host backup pull --from HOST --dir DIR --verify-key FILE [--key FILE] [--known-hosts FILE] [--install | --accept recipients|chain]")
	fmt.Fprintln(e.Stderr, "       ctrlz-host backup rehearsed FILE")
	return ExitUsage
}

// backupBaseUnit is the unit of deploy/host/units that runs `backup run base`.
const backupBaseUnit = "ctrlz-backup-base.service"

// runBackupRun is `backup run KIND [--timer]`. --timer is what the units of 9.1 pass: nobody typed the command, so it waits two hours
// for the host lock instead of ten seconds, and on a panel where `backup init` never ran it says nothing and succeeds.
func runBackupRun(ctx context.Context, e Env, args []string) int {
	timer := len(args) == 2 && args[1] == "--timer"
	if len(args) != 1 && !timer {
		return backupUsage(e)
	}
	if timer {
		e.LockWait = e.TimerLockWait
	}
	var body func(context.Context, Env) int
	switch args[0] {
	case "wal":
		return backupWAL(ctx, e, timer)
	case "base":
		body = backupBase
	case "nightly":
		body = backupNightly
	case "clickhouse":
		body = backupClickHouse
	default:
		return backupUsage(e)
	}
	name := "backup run " + args[0]
	if be, _ := e.backupEnv(name); be.NeverInitialised() {
		return backupNotSetUp(ctx, e, be, name, timer)
	}
	return guarded(ctx, e, name, true, func() int {
		if timer && upgradeUnderway(ctx, e) {
			// The stack may be stopped between two tries of the run, and the run makes its own backups (10.11.7).
			fmt.Fprintf(e.Stdout, "ctrlz-host %s: skipped: an upgrade or rollback run is on its way\n", name)
			return ExitOK
		}
		return body(ctx, e)
	})
}

// backupNotSetUp is a base, ClickHouse or nightly run on a panel where `backup init` never ran. It records the status row and nothing
// else (9.1): no ops_runs row, which would say a backup was tried and failed, and no wait for the host lock. A timer's run succeeds,
// so that no unit of a new panel stands failed; a typed one is told that nothing was backed up.
func backupNotSetUp(ctx context.Context, e Env, be *backup.Env, name string, timer bool) int {
	if err := be.Tick(ctx, nil); err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host %s: %v\n", name, err)
	}
	if timer {
		return ExitOK
	}
	fmt.Fprintf(e.Stderr, "ctrlz-host %s: %v; nothing was backed up\n", name, backup.ErrNotInitialised)
	return ExitFailed
}

// backupWAL is the minute run. It takes the catalog lock for each append and not the host lock, so it keeps archiving during a base
// run or an upgrade (9.2); only a base that it asks for takes the host lock. One `wal` run goes at a time: the timer's run leaves a run that
// is already going to it, a typed one waits.
func backupWAL(ctx context.Context, e Env, timer bool) int {
	be, d := e.backupEnv("backup run wal")
	be.SkipIfBusy = timer
	rep, err := be.WALRun(ctx)
	if err != nil {
		// The minute timer of a panel with no `backup init` yet would otherwise write this line 1,440 times a day.
		if !timer || !errors.Is(err, backup.ErrNotInitialised) || !be.NeverInitialised() {
			fmt.Fprintf(e.Stderr, "ctrlz-host backup run wal: %v\n", err)
		}
		if errors.Is(err, backup.ErrNotInitialised) || errors.Is(err, seal.ErrNoRecipient) {
			// Before `backup init` the run only records its state and is not a failure of the timer.
			if terr := be.Tick(ctx, nil); terr != nil {
				fmt.Fprintf(e.Stderr, "ctrlz-host backup run wal: %v\n", terr)
			}
			// A repository that lost its key is not "before init": the unit fails, so that the host says so as well as the status row.
			if errors.Is(err, backup.ErrNotInitialised) && be.KeyLost() {
				return ExitFailed
			}
			return ExitOK
		}
		return ExitFailed
	}
	if rep.Busy {
		// The run that holds the lock archives the queue and writes the status row.
		return ExitOK
	}
	fmt.Fprintf(e.Stdout, "archived %d, waiting %d\n", rep.Archived, rep.Waiting)
	// The head line, the secrets set when it changed and the status row (9.1). A failure of one is told and does not change the exit
	// code of the drain, which is what the timer is judged by: the status row says what failed, and its absence is backup_status_stale.
	if terr := be.Tick(ctx, &rep); terr != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup run wal: %v\n", terr)
	}
	code := ExitOK
	if len(rep.Conflicts) > 0 {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup run wal: %d queued file(s) differ from their line (backup_verify_failed)\n", len(rep.Conflicts))
		code = ExitFailed
	}
	if len(rep.Oversize) > 0 {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup run wal: %d queued file(s) are larger than a WAL segment and were left (backup_verify_failed)\n", len(rep.Oversize))
		code = ExitFailed
	}
	// A queued file that cannot be archived does not stop the base that opens the recovery window again.
	if rep.NeedBase {
		// Under the timer the base runs in its own unit. Run here it would keep ctrlz-backup-wal.service active for as long as a base
		// takes, and a timer starts no second run of an active service: no segment archived and no status row in that time (9.2). A
		// base that is running already is left to it. When systemd refuses the start, the base is worth more than the minute runs.
		if timer {
			_, serr := d.Run.Run(ctx, "systemctl", "start", "--no-block", backupBaseUnit)
			if serr == nil {
				return code
			}
			fmt.Fprintf(e.Stderr, "ctrlz-host backup run wal: %s was not started; the base runs here\n", backupBaseUnit)
		}
		if base := guarded(ctx, e, "backup run base", true, func() int { return backupBase(ctx, e) }); base != ExitOK {
			return base
		}
	}
	return code
}

func backupBase(ctx context.Context, e Env) int {
	be, _ := e.backupEnv("backup run base")
	rep, err := be.BaseRecorded(ctx)
	if rep.RecordErr != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup run base: the run record waits to be sent: %v\n", rep.RecordErr)
	}
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup run base: %v\n", err)
		return ExitFailed
	}
	fmt.Fprintf(e.Stdout, "base %s, %d bytes, timeline %d, %s to %s\n", rep.Object, rep.Size, rep.Timeline, rep.StartLSN, rep.EndLSN)
	return ExitOK
}

func backupClickHouse(ctx context.Context, e Env) int {
	be, _ := e.backupEnv("backup run clickhouse")
	rep, err := be.CHRecorded(ctx)
	if rep.RecordErr != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup run clickhouse: the run record waits to be sent: %v\n", rep.RecordErr)
	}
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup run clickhouse: %v\n", err)
		return ExitFailed
	}
	fmt.Fprintf(e.Stdout, "clickhouse %s, %d bytes (%d before compression)\n", rep.Object, rep.Size, rep.Plain)
	return ExitOK
}

// backupNightly is verify, retention, the weekly secrets set and what a killed run left (9.1). The old data volume of a restore (9.6) is removed
// after its seven days by the last step.
func backupNightly(ctx context.Context, e Env) int {
	be, d := e.backupEnv("backup run nightly")
	// First, because every early return below would otherwise leave a plain copy of the database on a server whose repository is damaged.
	sweepPlainCopies(e, &restore.RealHost{PGData: restore.DefaultPGData, Run: d.Run, Ops: d.Paths.Ops}, d.Paths.Ops)
	keys, err := be.LocalKeys()
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup run nightly: %v\n", err)
		return ExitFailed
	}
	rep, err := be.Verify(ctx, keys, nil, false)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup run nightly: verify: %v\n", err)
		return ExitFailed
	}
	for _, p := range rep.Problems {
		fmt.Fprintln(e.Stderr, "problem: "+p)
	}
	// The result goes to the next status row, which the worker's watch judges (backup_verify_failed, 9.5).
	if nerr := be.NoteVerify(ctx, rep.OK()); nerr != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup run nightly: %v\n", nerr)
	}
	auditOK := true
	if rep.OK() {
		// The audit chain is held against the verified heads and restore lines (9.4). A check that could not run keeps the last result.
		ok, aerr := be.AuditVerify(ctx, rep.Chain)
		if aerr != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host backup run nightly: audit-verify: %v\n", aerr)
		} else if !ok {
			auditOK = false
			fmt.Fprintln(e.Stderr, "problem: the audit chain does not match the catalog heads (audit_chain_broken)")
		}
	}
	if !rep.OK() {
		// Retention is not run over a repository that does not verify: it would delete what a restore may still need.
		return ExitFailed
	}
	r, err := be.Retention(ctx)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup run nightly: retention: %v\n", err)
		return ExitFailed
	}
	// The repositories that `backup init --new` moved aside only age (9.4), by the rule of a moved off-site copy: an object goes when its keep
	// time has passed and two newer complete sets of its kind remain, so the last backups of the old chain are not aged away.
	// A failure from here on does not end the run: an earlier repository that does not read would otherwise hold back the weekly secrets set
	// and the removal of the old data volume every night, while the live repository is healthy.
	failed := false
	if r.Held != "" {
		// The clock and the catalog disagree: a failed run, and the status row raises the alert.
		fmt.Fprintf(e.Stderr, "problem: retention held back: %s\n", r.Held)
		failed = true
	}
	n, aerr := pull.AgeRetired(be.Paths.Repo, e.Now())
	if aerr != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup run nightly: aging the earlier repositories: %v\n", aerr)
		failed = true
	}
	if n > 0 {
		fmt.Fprintf(e.Stdout, "aged %d objects of earlier repositories\n", n)
	}
	sayOverdue(e, be.Paths.Repo)
	fmt.Fprintf(e.Stdout, "verified %d lines, %d objects, rehashed %d; deleted %d objects, %d catalog files\n", rep.Lines, rep.Objects, rep.Rehashed, r.Objects, r.Files)
	if xerr := be.NightlyExtras(ctx); xerr != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup run nightly: %v\n", xerr)
		failed = true
	}
	// The old data volume of a finished restore goes seven days after the services stopped (9.6 step 3, D148).
	if code := restoreCleanup(ctx, e, RestoreDeps{}, false); code != ExitOK {
		return code
	}
	if !auditOK || failed {
		return ExitFailed
	}
	return ExitOK
}

// sayOverdue names the earlier repositories, or earlier off-site copies, that nothing but a person ends.
func sayOverdue(e Env, dir string) {
	olds, err := pull.Overdue(dir, e.Now())
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host: the earlier copies beside %s were not looked at: %v\n", dir, err)
		return
	}
	for _, old := range olds {
		fmt.Fprintf(e.Stdout, "%s is an earlier copy from more than 35 days ago, or one whose age cannot be told, and may hold data that users erased since: delete it once you no longer need it\n", old)
	}
}

func runBackupStatus(ctx context.Context, e Env, args []string) int {
	if len(args) != 0 {
		return backupUsage(e)
	}
	be, d := e.backupEnv("backup status")
	files, err := catalog.ReadFiles(d.Paths.Repo)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup status: %v\n", err)
		return ExitFailed
	}
	keys, err := be.LocalKeys()
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup status: %v\n", err)
		return ExitFailed
	}
	chain, err := catalog.Verify(files, keys, nil)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup status: %v\n", err)
		return ExitFailed
	}
	exists := func(l catalog.Line) bool {
		_, err := os.Lstat(filepath.Join(d.Paths.Repo, filepath.FromSlash(catalog.ObjectPath(l))))
		return err == nil
	}
	ws := backup.Windows(chain.Lines, exists)
	if len(ws) == 0 {
		fmt.Fprintln(e.Stdout, "no recovery window")
	}
	for _, w := range ws {
		if w.Point {
			// Only this second: a base whose later WAL is not here. The time is typed as it stands, and the restore says it is a point.
			fmt.Fprintf(e.Stdout, "timeline %d: the point %s alone (restore full --to %s restores the end of that base)\n", w.Timeline, w.From.UTC().Format(catalog.TimeLayout), w.From.UTC().Format(catalog.TimeLayout))
			continue
		}
		fmt.Fprintf(e.Stdout, "timeline %d: %s to %s\n", w.Timeline, w.From.UTC().Format(time.RFC3339), w.To.UTC().Format(time.RFC3339))
	}
	if from, to, ok := restore.ClockSetBack(chain.Lines, 0); ok {
		sayClockSetBack(e, from, to)
	}
	if g, ok := backup.LastGapWithoutBase(chain.Lines); ok {
		fmt.Fprintf(e.Stdout, "a gap since %s has no base after it\n", g.Time)
	}
	sayOverdue(e, d.Paths.Repo)
	return ExitOK
}

func runBackupVerify(ctx context.Context, e Env, args []string) int {
	fs := flag.NewFlagSet("backup verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	keyFile := fs.String("verify-key", "", "the owner's verify.pub")
	last := fs.String("last", "", "LINE:HASH the owner holds")
	all := fs.Bool("all", false, "re-hash every object")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return backupUsage(e)
	}
	be, _ := e.backupEnv("backup verify")
	var keys []ed25519.PublicKey
	var err error
	if *keyFile != "" {
		var b []byte
		if b, err = os.ReadFile(*keyFile); err == nil {
			keys, err = catalog.ParseVerifyKeys(b)
		}
	} else {
		keys, err = be.LocalKeys()
	}
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup verify: %v\n", err)
		return ExitFailed
	}
	var anchor *catalog.Anchor
	if *last != "" {
		n, h, ok := strings.Cut(*last, ":")
		num, perr := strconv.ParseInt(n, 10, 64)
		if !ok || perr != nil || num < 1 || len(h) != 64 {
			fmt.Fprintln(e.Stderr, "ctrlz-host backup verify: --last takes LINE:HASH")
			return ExitUsage
		}
		anchor = &catalog.Anchor{N: num, Hash: h}
	}
	rep, err := be.Verify(ctx, keys, anchor, *all)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup verify: %v\n", err)
		return ExitFailed
	}
	for _, p := range rep.Problems {
		fmt.Fprintln(e.Stderr, "problem: "+p)
	}
	fmt.Fprintf(e.Stdout, "%d lines, %d objects, %d aged, %d rehashed\n", rep.Lines, rep.Objects, rep.Aged, rep.Rehashed)
	if !rep.OK() {
		return ExitFailed
	}
	// 9.4: verify also runs audit-verify with every verified head and restore line.
	ok, aerr := be.AuditVerify(ctx, rep.Chain)
	if aerr != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup verify: audit-verify: %v\n", aerr)
		return ExitFailed
	}
	if !ok {
		fmt.Fprintln(e.Stderr, "ctrlz-host backup verify: the audit chain does not match the catalog heads")
		return ExitFailed
	}
	fmt.Fprintln(e.Stdout, "the audit chain holds")
	return ExitOK
}

func runBackupInit(ctx context.Context, e Env, args []string) int {
	fs := flag.NewFlagSet("backup init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	rfile := fs.String("recipients", "", "recipients.txt of the offline machine")
	fresh := fs.Bool("new", false, "move the repository aside and start a new one under a new key")
	var nf initNewFlags
	fs.BoolVar(&nf.noChain, "no-chain", false, "with --new, where no chain is left: sign the restores the database records")
	fs.StringVar(&nf.verifyKey, "verify-key", "", "with --new: the owner's verify.pub")
	fs.StringVar(&nf.last, "last", "", "with --new: LINE:HASH the owner holds")
	fs.StringVar(&nf.at, "repo", "", "with --new: read the old chain in this copy")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return backupUsage(e)
	}
	if *fresh {
		// The recipients are the ones on the server. --no-chain has no old chain, so nothing that names one goes with it.
		old := nf.verifyKey != "" || nf.last != "" || nf.at != ""
		if *rfile != "" || (nf.noChain && old) || (!nf.noChain && nf.verifyKey == "") {
			return backupUsage(e)
		}
		return runBackupInitNew(ctx, e, nf)
	}
	if *rfile == "" || nf != (initNewFlags{}) {
		return backupUsage(e)
	}
	text, err := os.ReadFile(*rfile)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup init: %v\n", err)
		return ExitFailed
	}
	return guarded(ctx, e, "backup init", true, func() int {
		be, d := e.backupEnv("backup init")
		// The account first: a failure here leaves no key behind, so the same command can be run again. One that is there is left as it is, also
		// because this run may yet be refused (a repository that has a chain).
		gid, err := pullGroupKept(ctx, d)
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host backup init: the pull account: %v\n", err)
			return ExitFailed
		}
		res, err := be.Init(ctx, text, gid)
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host backup init: %v\n", err)
			return ExitFailed
		}
		fmt.Fprintln(e.Stdout, "keep this verify key with the identities, off this server:")
		fmt.Fprint(e.Stdout, res.VerifyPub)
		return ExitOK
	})
}

// runBackupAllowPull is `backup allow-pull --from ADDRESS --key FILE` (9.5): it writes the pull account's one authorized_keys line and
// installs the gate that line names. It makes the account and gives it the repository first: a server rebuilt by a restore has neither,
// since no backup holds them, and `backup init` refuses a repository that has a chain.
func runBackupAllowPull(ctx context.Context, e Env, args []string) int {
	fs := flag.NewFlagSet("backup allow-pull", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	from := fs.String("from", "", "the address the off-site machine connects from")
	keyFile := fs.String("key", "", "its public key file")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *from == "" || *keyFile == "" {
		return backupUsage(e)
	}
	key, err := os.ReadFile(*keyFile)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup allow-pull: %v\n", err)
		return ExitFailed
	}
	return guarded(ctx, e, "backup allow-pull", false, func() int {
		d := e.backupDeps()
		fail := func(err error) int {
			fmt.Fprintf(e.Stderr, "ctrlz-host backup allow-pull: %v\n", err)
			return ExitFailed
		}
		// A key or an address that will be refused is refused before anything on the host changes.
		gate := d.PullGate
		if gate == "" {
			gate = backup.DefaultGate
		}
		if _, err := backup.AuthorizedKeyLine(*from, string(key), gate); err != nil {
			return fail(err)
		}
		gid, err := d.CreatePullAccount(ctx)
		if err != nil {
			return fail(err)
		}
		if err := backup.ShareRepo(d.Paths.Repo, gid); err != nil {
			return fail(err)
		}
		if err := backup.AllowPull(backup.AllowPullOptions{Home: d.PullHome, Gate: d.PullGate, From: *from, Key: string(key)}); err != nil {
			return fail(err)
		}
		return ExitOK
	})
}

func runBackupRecipients(ctx context.Context, e Env, args []string) int {
	if len(args) != 1 {
		return backupUsage(e)
	}
	text, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup recipients: %v\n", err)
		return ExitFailed
	}
	return guarded(ctx, e, "backup recipients", true, func() int {
		be, _ := e.backupEnv("backup recipients")
		if err := be.SetRecipients(text); err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host backup recipients: %v\n", err)
			return ExitFailed
		}
		return ExitOK
	})
}

func runBackupKeygen(e Env, args []string) int {
	fs := flag.NewFlagSet("backup keygen", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	out := fs.String("out-dir", "", "the directory of the two identities")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *out == "" {
		return backupUsage(e)
	}
	markers := e.Backup.ServerMarkers
	if markers == nil {
		markers = []string{"/etc/ctrlz/compose.env", "/var/run/docker.sock", "/run/docker.sock"}
	}
	files, err := backup.Keygen(*out, markers)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup keygen: %v\n", err)
		return ExitFailed
	}
	for _, f := range files {
		fmt.Fprintln(e.Stdout, f)
	}
	return ExitOK
}

func runBackupPull(ctx context.Context, e Env, args []string) int {
	fs := flag.NewFlagSet("backup pull", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	from := fs.String("from", "", "the server")
	dir := fs.String("dir", "", "the copy")
	vk := fs.String("verify-key", "", "the owner's verify.pub")
	key := fs.String("key", "/root/.ssh/ctrlz-pull", "the private key of this machine")
	known := fs.String("known-hosts", "/root/.ssh/ctrlz-known", "the server's host key, pinned")
	accept := fs.String("accept", "", "recipients or chain")
	install := fs.Bool("install", false, "write the timer that runs this pull every 10 minutes")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *dir == "" || *from == "" || *vk == "" || (*install && *accept != "") {
		return backupUsage(e)
	}
	b, err := os.ReadFile(*vk)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup pull: %v\n", err)
		return ExitFailed
	}
	keys, err := catalog.ParseVerifyKeys(b)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup pull: %v\n", err)
		return ExitFailed
	}
	d := e.backupDeps()
	if *install {
		// What the timer would fail on every 10 minutes is told now, to the person who can put it right.
		for _, p := range []string{*key, *known} {
			if _, err := os.Stat(p); err != nil {
				fmt.Fprintf(e.Stderr, "ctrlz-host backup pull: %v\n", err)
				return ExitFailed
			}
		}
		s := pull.Schedule{From: *from, Dir: *dir, VerifyKey: *vk, Key: *key, KnownHosts: *known}
		if err := pull.Install(ctx, d.Run, d.PullInstall, s); err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host backup pull: %v\n", err)
			return ExitFailed
		}
		fmt.Fprintf(e.Stdout, "%s runs every 10 minutes; `journalctl -u %s` shows what it did\n", pull.TimerName, pull.ServiceName)
		return ExitOK
	}
	cfg := pull.Config{
		Dir: *dir, VerifyKeys: keys, Now: e.Now, Disk: d.Disk,
		Remote: pull.RsyncRemote{Run: d.Run, Host: *from, Key: *key, KnownHosts: *known},
	}
	if *accept != "" && *accept != "chain" && *accept != "recipients" {
		return backupUsage(e)
	}
	// One pull at a time on the pull machine, by the same lock file the host tool uses everywhere. The two accepts take it as well: one
	// renames the copy and the other rewrites its state file, which a pull that is running would undo or write into the wrong tree
	// (P7A5-r2-4).
	lock, err := hostlock.Acquire(ctx, e.LockPath, "ctrlz-host backup pull", e.LockWait)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup pull: %v\n", err)
		return ExitLockBusy
	}
	defer lock.Release()
	if *accept == "chain" {
		// The server's new chain must verify under the owner's keys before the copy moves (9.5 step 5).
		to, err := pull.AcceptChain(ctx, cfg)
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host backup pull: %v\n", err)
			if to != "" {
				fmt.Fprintf(e.Stderr, "ctrlz-host backup pull: the earlier copy was already moved to %s; the next pull finishes the new one\n", to)
			}
			return ExitFailed
		}
		fmt.Fprintf(e.Stdout, "the earlier copy is now %s; the next pull starts a new one\n", to)
		return ExitOK
	}
	if *accept == "recipients" {
		if err := pull.AcceptRecipients(ctx, cfg); err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host backup pull: %v\n", err)
			return ExitFailed
		}
		return ExitOK
	}
	rep, err := pull.Run(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup pull: %v\n", err)
		// Both are what a new chain looks like from here, and both are what a rewritten one looks like, so the way out is named with its condition.
		if errors.Is(err, pull.ErrNotPrefix) || errors.Is(err, catalog.ErrSignature) {
			fmt.Fprintln(e.Stderr, "ctrlz-host backup pull: nothing was fetched or deleted. If you ran `backup init --new` on the server, put the verify key it printed, alone, in the --verify-key file and run this once with --accept chain. If you did not, treat the server as broken into")
		}
		return ExitFailed
	}
	fmt.Fprintf(e.Stdout, "%d new lines, %d objects fetched, line %d acknowledged, %d aged out\n", rep.NewLines, rep.Fetched, rep.AckedLine, rep.Deleted)
	sayOverdue(e, *dir)
	return ExitOK
}
