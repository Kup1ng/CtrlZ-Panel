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
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

// The commands of package A5 (p7-admin-ops 9): `backup run|status|verify|init|recipients|keygen|pull`. The restore commands are not
// here: they need the facts of 9.7 (package C1) and the services of 9.6, so `restore` says whose it is until those are wired.

// BackupDeps are the seams of the backup commands. A nil field is the real host.
type BackupDeps struct {
	Paths   backup.Paths
	Run     hostops.Runner
	Release func() string
	// CreatePullAccount makes the system account ctrlz-pull and returns its group id (useradd and getent are not on the closed
	// program list of hostexec, so the account belongs to the install's unit; until it is wired a nil seam leaves it to the owner and
	// `backup init` ends with ExitPartial).
	// ServerMarkers are paths whose presence means this is a server, where `backup keygen` refuses (9.3). Nil means the real ones.
	ServerMarkers     []string
	CreatePullAccount func(ctx context.Context) (gid int, err error)
	// PullHome and PullGate are where allow-pull puts the account's line and the gate; empty is the real places.
	PullHome, PullGate string
	// Disk reads the free and the total bytes of the disk a path is on, for the pull's 20 percent stop. Nil is the real statfs.
	Disk func(path string) (free, total uint64, err error)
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
		Paths: d.Paths, Now: e.Now, PG: backup.ScriptPG{Run: d.Run}, Release: d.Release,
		Lock: catalog.FileLock{Path: filepath.Join(d.Paths.Ops, "catalog.lock"), Command: "ctrlz " + command},
		CH:   backup.ScriptCH{Run: d.Run}, Disk: d.Disk, Rec: rec, Note: rec.NoteErr, Audit: rec,
	}, d
}

func runBackup(ctx context.Context, e Env, args []string) int {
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
	fmt.Fprintln(e.Stderr, "usage: ctrlz-host backup run wal|base|nightly | status | verify [--verify-key FILE] [--last N:HASH] [--all]")
	fmt.Fprintln(e.Stderr, "       ctrlz-host backup init --recipients FILE | recipients FILE | keygen --out-dir DIR | allow-pull --from ADDRESS --key FILE")
	fmt.Fprintln(e.Stderr, "       ctrlz-host backup pull --from HOST --dir DIR --verify-key FILE [--key FILE] [--known-hosts FILE] [--accept recipients|chain]")
	fmt.Fprintln(e.Stderr, "       ctrlz-host backup rehearsed FILE")
	return ExitUsage
}

func runBackupRun(ctx context.Context, e Env, args []string) int {
	if len(args) != 1 {
		return backupUsage(e)
	}
	switch args[0] {
	case "wal":
		return backupWAL(ctx, e)
	case "base":
		return guarded(ctx, e, "backup run base", true, func() int { return backupBase(ctx, e) })
	case "nightly":
		return guarded(ctx, e, "backup run nightly", true, func() int { return backupNightly(ctx, e) })
	case "clickhouse":
		return guarded(ctx, e, "backup run clickhouse", true, func() int { return backupClickHouse(ctx, e) })
	}
	return backupUsage(e)
}

// backupWAL is the minute run. It takes the catalog lock for each append and not the host lock, so it keeps archiving during a base
// run or an upgrade (9.2); only a base that it asks for takes the host lock.
func backupWAL(ctx context.Context, e Env) int {
	be, _ := e.backupEnv("backup run wal")
	rep, err := be.WALRun(ctx)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup run wal: %v\n", err)
		if errors.Is(err, backup.ErrNotInitialised) || errors.Is(err, seal.ErrNoRecipient) {
			// Before `backup init` the run only records its state and is not a failure of the timer.
			if terr := be.Tick(ctx, nil); terr != nil {
				fmt.Fprintf(e.Stderr, "ctrlz-host backup run wal: %v\n", terr)
			}
			return ExitOK
		}
		return ExitFailed
	}
	fmt.Fprintf(e.Stdout, "archived %d, waiting %d\n", rep.Archived, rep.Waiting)
	// The head line, the secrets set when it changed and the status row (9.1). A failure of one is told and does not change the exit
	// code of the drain, which is what the timer is judged by: the status row says what failed, and its absence is backup_status_stale.
	if terr := be.Tick(ctx, &rep); terr != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup run wal: %v\n", terr)
	}
	if len(rep.Conflicts) > 0 {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup run wal: %d queued file(s) differ from their line (backup_verify_failed)\n", len(rep.Conflicts))
		return ExitFailed
	}
	if rep.NeedBase {
		return guarded(ctx, e, "backup run base", true, func() int { return backupBase(ctx, e) })
	}
	return ExitOK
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
	be, _ := e.backupEnv("backup run nightly")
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
	fmt.Fprintf(e.Stdout, "verified %d lines, %d objects, rehashed %d; deleted %d objects, %d catalog files\n", rep.Lines, rep.Objects, rep.Rehashed, r.Objects, r.Files)
	if xerr := be.NightlyExtras(ctx); xerr != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup run nightly: %v\n", xerr)
		return ExitFailed
	}
	// The old data volume of a finished restore goes seven days after the services stopped (9.6 step 3, D148).
	if code := restoreCleanup(ctx, e, RestoreDeps{}, false); code != ExitOK {
		return code
	}
	if !auditOK {
		return ExitFailed
	}
	return ExitOK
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
		fmt.Fprintf(e.Stdout, "timeline %d: %s to %s\n", w.Timeline, w.From.UTC().Format(time.RFC3339), w.To.UTC().Format(time.RFC3339))
	}
	if g, ok := backup.LastGapWithoutBase(chain.Lines); ok {
		fmt.Fprintf(e.Stdout, "a gap since %s has no base after it\n", g.Time)
	}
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
	if fs.Parse(args) != nil || fs.NArg() != 0 || *rfile == "" {
		return backupUsage(e)
	}
	text, err := os.ReadFile(*rfile)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup init: %v\n", err)
		return ExitFailed
	}
	return guarded(ctx, e, "backup init", true, func() int {
		be, d := e.backupEnv("backup init")
		gid, partial := -1, d.CreatePullAccount == nil
		if d.CreatePullAccount != nil {
			g, err := d.CreatePullAccount(ctx)
			if err != nil {
				fmt.Fprintf(e.Stderr, "ctrlz-host backup init: the pull account: %v\n", err)
				return ExitFailed
			}
			gid = g
		}
		res, err := be.Init(ctx, text, gid)
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host backup init: %v\n", err)
			return ExitFailed
		}
		fmt.Fprintln(e.Stdout, "keep this verify key with the identities, off this server:")
		fmt.Fprint(e.Stdout, res.VerifyPub)
		if partial {
			fmt.Fprintln(e.Stderr, "ctrlz-host backup init: the repository and the catalog key are made; the account ctrlz-pull is not (its creation is not wired yet)")
			return ExitPartial
		}
		return ExitOK
	})
}

// runBackupAllowPull is `backup allow-pull --from ADDRESS --key FILE` (9.5): it writes the pull account's one authorized_keys line and
// installs the gate that line names.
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
		err := backup.AllowPull(backup.AllowPullOptions{Home: d.PullHome, Gate: d.PullGate, From: *from, Key: string(key)})
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host backup allow-pull: %v\n", err)
			return ExitFailed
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
	if fs.Parse(args) != nil || fs.NArg() != 0 || *dir == "" || *from == "" || *vk == "" {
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
		return ExitFailed
	}
	fmt.Fprintf(e.Stdout, "%d new lines, %d objects fetched, line %d acknowledged, %d aged out\n", rep.NewLines, rep.Fetched, rep.AckedLine, rep.Deleted)
	return ExitOK
}
