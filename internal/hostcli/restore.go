package hostcli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/phone"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/tenant"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

// `ctrlz-host restore full|abort|tenant|phone|rotate-endpoint|cleanup|rehearse` (p7-admin-ops 9.6 to 9.10). The row of commands() is runRestore
// (hooked by int-27). `--release N` is the version switch of package C3 (restore_release.go) and the rehearsal of a release that is not the installed one
// stages it (rehearse_stage.go).

// RestoreDeps are the seams of the restore commands. A nil field is the real host.
type RestoreDeps struct {
	// Host builds the machine side of a restore. Nil makes a restore.RealHost over the backup seams.
	Host func(be *backup.Env, lines []catalog.Line, out io.Writer) restore.Host
	// Identities reads the owner's age identities. Nil reads the file named by --identity ("-" is standard input): the identity is in the
	// memory of this process only and in no file of the server (9.6 step 5).
	Identities func(path string, stdin io.Reader) ([]age.Identity, error)
	// TenantHost and PhoneHost replace the machine side of `restore tenant` and `restore phone`; nil is the real one.
	TenantHost func(live *restore.RealHost, cfg restore.Config, p restore.Plan, lines []catalog.Line, rec backup.AdminRecorder) tenant.Host
	PhoneHost  func(live *restore.RealHost, rec backup.AdminRecorder) phone.Host
	// Rehearse are the seams of `restore rehearse` (rehearse.go).
	Rehearse RehearseDeps
	// Preflight measures the machine for the preflight of `restore full` (restore_preflight.go); nil fields are the real ones.
	Preflight PreflightDeps
	// PGData is the live data directory the cleanup sweeps look under; empty is restore.DefaultPGData. A test points it at a temporary directory so that the sweep of scratch
	// data never reaches the real path of the machine that runs it (which the sweep may not read as an ordinary user).
	PGData string
	// PGUID is restore.Config.PGUID: 0 is the postgres user of the image. A test that is not root passes -1 to leave ownership alone.
	PGUID int
	// Release replaces the calls of `restore full --release` into the install tree (restore_release.go); nil fields are the real ones.
	Release ReleaseDeps
}

// reasonOK says whether v is one of the REASON values of 9.7: `mistake`, `compromise` or a value of 3 item 4. No free text: the audit chain is kept for good.
func reasonOK(v string) bool {
	switch v {
	case "mistake", "compromise", "user_request", "support", "abuse", "payment", "security", "legal", "test", "other":
		return true
	}
	return false
}

// reasonFlag collects `--stale-facts REASON` and the like: the flag takes the reason, and its name goes into restore.json with it.
type reasonFlag struct {
	name   string
	set    bool
	reason string
}

func (r *reasonFlag) String() string { return r.reason }
func (r *reasonFlag) Set(v string) error {
	if !reasonOK(v) {
		return fmt.Errorf("--%s takes one of mistake, compromise, user_request, support, abuse, payment, security, legal, test, other", r.name)
	}
	r.set, r.reason = true, v
	return nil
}

func runRestore(ctx context.Context, e Env, args []string) int {
	// A restore writes into the repository too: the catalog of --repo and the drain of the queue.
	defer hostops.StandardUmask()()
	return runRestoreWith(ctx, e, RestoreDeps{}, args)
}

func restoreUsage(e Env) int {
	fmt.Fprintln(e.Stderr, "usage: ctrlz-host restore full [--to TIME] [--clickhouse] [--stale-facts REASON] [--closing-only REASON] [--undelete REASON]")
	fmt.Fprintln(e.Stderr, "                               [--identity FILE|-] [--verify-key FILE] [--confirm TEXT] [--resume]")
	fmt.Fprintln(e.Stderr, "                               [--release N] [--secrets] [--repo DIR] [--last LINE:HASH] [--last-worked TIME] [--skip-clickhouse REASON, with --resume]")
	fmt.Fprintln(e.Stderr, "                               [--skip-end-test REASON, with --resume, when only https, compiler or hub of the end test fail]")
	fmt.Fprintln(e.Stderr, "       ctrlz-host restore abort [--put-data-back]")
	fmt.Fprintln(e.Stderr, "       ctrlz-host restore tenant --tenant UUID --to TIME [--only profile:ID|rules:PROFILE|endpoint:ID]... [--dry-run] [--undo-erasure REASON] [--accept-no-sign-in]")
	fmt.Fprintln(e.Stderr, "                                 [--identity FILE|-] [--verify-key FILE]")
	fmt.Fprintln(e.Stderr, "       ctrlz-host restore phone TENANT | rotate-endpoint")
	fmt.Fprintln(e.Stderr, "       ctrlz-host restore cleanup")
	fmt.Fprintln(e.Stderr, "       ctrlz-host restore rehearse --release FILE --root-hash HASH [--root-file FILE] [--to TIME] [--here] [--identity FILE|-] [--verify-key FILE] [--repo DIR] [--last LINE:HASH]")
	return ExitUsage
}

func runRestoreWith(ctx context.Context, e Env, d RestoreDeps, args []string) int {
	if len(args) == 0 {
		return restoreUsage(e)
	}
	switch args[0] {
	case "full":
		// Flags are read before the lock: a usage error or a flag that is not built needs no host and takes no lock.
		rf, code := parseRestoreFull(e, args[1:])
		if rf == nil {
			return code
		}
		return guarded(ctx, e, "restore full", false, func() int { return restoreFull(ctx, e, d, rf) })
	case "abort":
		fs := flag.NewFlagSet("restore abort", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		back := fs.Bool("put-data-back", false, "put the data of before the restore back, after it has moved")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return restoreUsage(e)
		}
		return guarded(ctx, e, "restore abort", false, func() int { return restoreAbort(ctx, e, d, *back) })
	case "tenant":
		return runRestoreTenant(ctx, e, d, args[1:])
	case "phone":
		return runRestorePhone(ctx, e, d, args[1:])
	case "rotate-endpoint":
		return runRestoreRotate(ctx, e, d, args[1:])
	case "rehearse":
		return runRestoreRehearse(ctx, e, d, args[1:])
	case "cleanup":
		if len(args) != 1 {
			return restoreUsage(e)
		}
		return guarded(ctx, e, "restore cleanup", false, func() int { return restoreCleanup(ctx, e, d, true) })
	}
	return restoreUsage(e)
}

func (d RestoreDeps) host(be *backup.Env, bd BackupDeps, lines []catalog.Line, out io.Writer) restore.Host {
	if d.Host != nil {
		return d.Host(be, lines, out)
	}
	return d.realHost(be, bd, lines, out)
}

// realHost is the RealHost over the backup seams, which `restore tenant` and `restore phone` use as the live side.
func (d RestoreDeps) realHost(be *backup.Env, bd BackupDeps, lines []catalog.Line, out io.Writer) *restore.RealHost {
	h := &restore.RealHost{
		Run: bd.Run, PGData: restore.DefaultPGData, ConfDir: restore.DefaultConfDir, Feed: restore.DefaultFeed, Ops: bd.Paths.Ops,
		Now: be.Now, Lines: lines, Out: out,
		Drain: func(ctx context.Context) error {
			// Until its queue is empty: a run that archives a file may leave another that the server wrote meanwhile (9.6 step 3).
			for i := 0; i < 64; i++ {
				rep, err := be.WALRun(ctx)
				if err != nil {
					return err
				}
				if len(rep.Conflicts) > 0 {
					return errors.New("the WAL queue holds files that differ from their catalog lines")
				}
				if rep.Waiting == 0 {
					return nil
				}
			}
			return errors.New("the WAL queue did not empty")
		},
		ArchiveHistory: be.ArchiveHistory,
		AuditVerify:    nil, // filled below, once the chain is known
	}
	if len(lines) > 0 {
		h.SysID = lines[len(lines)-1].SysID
	}
	return h
}

func readIdentities(path string, stdin io.Reader) ([]age.Identity, error) {
	if path == "" {
		return nil, errors.New("--identity is required (a file, or - for standard input)")
	}
	var r io.Reader = stdin
	if path != "-" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	}
	return seal.ParseIdentities(r)
}

// restoreFlags is what the command line of `restore full` says.
type restoreFlags struct {
	target                      time.Time
	flags                       []string
	clickhouse, resume, secrets bool
	// skipCH is the reason of `--resume --skip-clickhouse REASON`, the way out of a step 9 that cannot finish (restore.SkipClickHouse).
	skipCH string
	// skipEndTest is the reason of `--resume --skip-end-test REASON`, the way out of an end test of step 10 that fails for a reason outside the restore.
	skipEndTest                  string
	identity, verifyKey, confirm string
	// repo reads the catalog and the objects from DIR and never writes there (p7-admin-ops 9.6 step 4, 9.13 item 17).
	repo string
	// release is `--release N`: the kept release the restore runs under (9.6 step 4). A resume follows the one restore.json holds.
	release string
	// lastWorked is `--last-worked TIME`: when the operator says the server last worked, which 9.7 judges the newest recoverable state by.
	lastWorked time.Time
	// last is `--last LINE:HASH`: the chain is taken up to that line and no further (9.4).
	last *catalog.Anchor
}

// parseRestoreFull returns nil and the exit code when the command line is refused.
func parseRestoreFull(e Env, args []string) (*restoreFlags, int) {
	fs := flag.NewFlagSet("restore full", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	to := fs.String("to", "", "the point in time, RFC 3339 UTC")
	release := fs.String("release", "", "a kept release to run the restore under (the version switch of step 4)")
	ch := fs.Bool("clickhouse", false, "restore ClickHouse into empty tables")
	secrets := fs.Bool("secrets", false, "put the secrets set in place of the live files")
	lastWorked := fs.String("last-worked", "", "UTC time: when the server last worked (9.6 step 1)")
	last := fs.String("last", "", "LINE:HASH, the newest catalog line the owner trusts; nothing after it is read")
	repoDir := fs.String("repo", "", "read the catalog and the objects from DIR; nothing is written there")
	idfile := fs.String("identity", "", "the owner's age identity file, - for standard input")
	vkey := fs.String("verify-key", "", "the owner's verify.pub")
	confirm := fs.String("confirm", "", "the time the plan printed, typed back")
	resume := fs.Bool("resume", false, "go on with the restore that restore.json records")
	stale, closing, undelete := &reasonFlag{name: "stale-facts"}, &reasonFlag{name: "closing-only"}, &reasonFlag{name: "undelete"}
	fs.Var(stale, "stale-facts", "REASON")
	fs.Var(closing, "closing-only", "REASON")
	fs.Var(undelete, "undelete", "REASON")
	skip := &reasonFlag{name: "skip-clickhouse"}
	fs.Var(skip, "skip-clickhouse", "REASON")
	skipEnd := &reasonFlag{name: "skip-end-test"}
	fs.Var(skipEnd, "skip-end-test", "REASON")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", err)
		}
		return nil, restoreUsage(e)
	}
	if *release != "" && !releaseFlagOK(*release) {
		fmt.Fprintln(e.Stderr, "ctrlz-host restore full: --release is the name of a kept release, such as 1.4.2")
		return nil, ExitUsage
	}
	var target time.Time
	if *to != "" {
		t, err := time.Parse(catalog.TimeLayout, *to)
		if err != nil {
			fmt.Fprintln(e.Stderr, "ctrlz-host restore full: --to is a UTC time such as 2026-12-01T10:00:00Z")
			return nil, ExitUsage
		}
		target = t
	}
	if skip.set && !*resume {
		fmt.Fprintln(e.Stderr, "ctrlz-host restore full: --skip-clickhouse is given with --resume: it ends the ClickHouse step of a restore that is open")
		return nil, ExitUsage
	}
	if skipEnd.set && !*resume {
		fmt.Fprintln(e.Stderr, "ctrlz-host restore full: --skip-end-test is given with --resume: it ends the end test of a restore that is open")
		return nil, ExitUsage
	}
	var flags []string
	for _, f := range []*reasonFlag{stale, closing, undelete} {
		if f.set {
			flags = append(flags, f.name+":"+f.reason)
		}
	}
	if *ch {
		flags = append(flags, "clickhouse")
	}
	if *secrets {
		flags = append(flags, "secrets")
	}
	var worked time.Time
	if *lastWorked != "" {
		t, werr := time.Parse(catalog.TimeLayout, *lastWorked)
		if werr != nil {
			fmt.Fprintln(e.Stderr, "ctrlz-host restore full: --last-worked is a UTC time such as 2026-12-01T10:00:00Z")
			return nil, ExitUsage
		}
		worked = t
	}
	anchor, lerr := parseLast(*last)
	if lerr != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", lerr)
		return nil, ExitUsage
	}
	if *repoDir != "" && (!filepath.IsAbs(*repoDir) || filepath.Clean(*repoDir) != *repoDir) {
		fmt.Fprintln(e.Stderr, "ctrlz-host restore full: --repo is an absolute directory path")
		return nil, ExitUsage
	}
	return &restoreFlags{target: target, flags: flags, clickhouse: *ch, resume: *resume, skipCH: skip.reason, skipEndTest: skipEnd.reason, secrets: *secrets, release: *release, repo: *repoDir, last: anchor, lastWorked: worked, identity: *idfile, verifyKey: *vkey, confirm: *confirm}, 0
}

func restoreFull(ctx context.Context, e Env, d RestoreDeps, rf *restoreFlags) int {
	target, flags := rf.target, rf.flags

	be, bd := e.backupEnv("restore full")
	// A `backup init --new` that was stopped in the middle keeps every catalog writer shut, and step 3 writes the catalog: refused before
	// anything stops.
	if be.ReinitOpen() {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", backup.ErrReinitOpen)
		return ExitFailed
	}
	// --repo reads the catalog and the objects from DIR; the catalog writer of step 10 still writes the repository of this server (9.6 step 4).
	serverRepo := bd.Paths.Repo
	// A resume reads the backups from where its run did. Judged first: a command that is refused writes nothing into restore.json.
	if rf.resume {
		if st, lerr := restore.Load(restore.Path(bd.Paths.Ops)); lerr == nil && st.FinishedAt == "" && st.Repo != "" && filepath.Clean(rf.repo) != st.Repo {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore full: this restore reads the backups in %s: give --repo %s with --resume (a copy of the same backups put at that path serves). Nothing was changed\n", st.Repo, st.Repo)
			return ExitUsage
		}
	}
	if rf.repo != "" {
		if fi, err := os.Stat(rf.repo); err != nil || !fi.IsDir() {
			again := ""
			if rf.resume {
				again = "; a resume is served by a copy of the same backups put at that path"
			}
			fmt.Fprintln(e.Stderr, "ctrlz-host restore full: --repo is not a directory"+again)
			return ExitUsage
		}
		be.Paths.Repo, bd.Paths.Repo = rf.repo, rf.repo
	}
	// The identity on standard input is read to its end, and a closing-only restore asks its two answers on the same stream: refused here, before
	// anything is read or stops, since the run would reach step 8 with the old data moved and the base extracted and then find no answer
	// (C1-r1-2). The flags of a resume are the ones restore.json holds.
	fl := rf.flags
	if rf.resume && rf.skipCH != "" {
		partial, serr := restore.SkipClickHouse(restore.Path(bd.Paths.Ops), rf.skipCH)
		if serr != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", serr)
			return ExitFailed
		}
		if partial {
			// The swap had begun: some tables hold the set and the others are empty or as the failed swap left them (R3-7). The set stays in the purge cutoff.
			fmt.Fprintln(e.Stdout, "the ClickHouse step is skipped AFTER its swap began: the analytics tables are PART restored (some from the set, some empty), and the purge cutoff still reaches back to the time of the set. `restore full --resume` without --skip-clickhouse stages the set again")
		} else {
			fmt.Fprintln(e.Stdout, "the ClickHouse step is skipped: the set is not restored and the analytics purges are judged by the base alone")
		}
	}
	if rf.resume && rf.skipEndTest != "" {
		if serr := restore.SkipEndTest(restore.Path(bd.Paths.Ops), rf.skipEndTest); serr != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", serr)
			return ExitFailed
		}
		fmt.Fprintln(e.Stdout, "the end test may fail at https, compiler or hub: the restore closes if only those fail, and the record says the test was skipped")
	}
	// last is the anchor the chain is read with: the one typed, or on a resume the one restore.json holds (F1 of the C1R review).
	last := rf.last
	if rf.resume {
		if st, lerr := restore.Load(restore.Path(bd.Paths.Ops)); lerr == nil {
			fl = st.Flags
			if len(rf.flags) > 0 || rf.release != "" || !rf.target.IsZero() {
				fmt.Fprintln(e.Stdout, "--resume follows the flags that restore.json holds; the flags given now are ignored")
			}
			var aerr error
			if last, aerr = resumeAnchor(st.Last, rf.last); aerr != nil {
				fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", aerr)
				return ExitUsage
			}
		}
	}
	if rf.identity == "-" && hasClosingOnly(fl) {
		fmt.Fprintln(e.Stderr, "ctrlz-host restore full: --closing-only asks its answers on standard input, so the identity cannot come from there: give --identity FILE, on your offline medium or a copy in /dev/shm (delete only such a copy afterwards)")
		return ExitUsage
	}
	// Step 2 stops every service but the database, so the audit-verify of step 8 cannot exec in a running admin container: it runs in a
	// one-off one (host-compose.sh admin-oneoff).
	be.Audit = backup.AdminRecorder{Run: bd.Run, Pending: filepath.Join(bd.Paths.Ops, "pending"), Oneoff: true}
	var keys []ed25519.PublicKey
	var err error
	if rf.verifyKey != "" {
		var b []byte
		if b, err = os.ReadFile(rf.verifyKey); err == nil {
			keys, err = catalog.ParseVerifyKeys(b)
		}
	} else {
		keys, err = be.LocalKeys()
	}
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", err)
		return ExitFailed
	}
	// Every object that the plan reads is hashed again by Config.Start; here the chain and the objects that have a line are checked as
	// `backup verify --all` does, so a tree with an object that has no line stops the restore before it starts.
	rep, err := be.Verify(ctx, keys, last, false)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", err)
		return ExitFailed
	}
	if rf.resume {
		// Step 7 writes an object and then its line; a kill between them must not stop the run that goes on and writes both again.
		if st, lerr := restore.Load(restore.Path(bd.Paths.Ops)); lerr == nil && st.NewTimeline > 0 {
			rep.Forgive(backup.HistoryObject(st.NewTimeline))
		}
	}
	if !rep.OK() {
		for _, p := range rep.Problems {
			fmt.Fprintln(e.Stderr, "problem: "+p)
		}
		return ExitFailed
	}
	// Before anything stops: with --repo the restore copies that chain here and signs its own lines on it. A resume is not asked again, since the data
	// has moved by then and the first run was.
	if rf.repo != "" && !rf.resume {
		other, err := be.SignsOtherThan(rep.Chain.Key)
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore full: the signing key of this server does not read: %v; nothing was changed\n", err)
			return ExitFailed
		}
		if other {
			fmt.Fprintln(e.Stderr, "ctrlz-host restore full: the chain of --repo ends under another signing key than this server holds, so the lines of this restore would not verify on it: it is the repository that `backup init --new` moved aside, or a copy older than a `rotate backup-sign`. Nothing was changed. Restore from it on a rebuilt server, which takes the key of that chain from its secrets set")
			return ExitFailed
		}
	}
	sayAnchor(e.Stdout, last, rep)
	lines := rep.Chain.Lines
	getID := d.Identities
	if getID == nil {
		getID = readIdentities
	}
	ids, err := getID(rf.identity, e.Stdin)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", err)
		return ExitFailed
	}
	// Everything that writes (the WAL drain of step 3, the catalog writer of step 10, the base and the record after it) goes to the server's own
	// repository through serverBe; be reads from --repo and never writes there. The writer is opened when step 10 first needs it and never here:
	// on a new server sign.key arrives in step 4, so opening it at the start would fail before step 1 (C1R-3, C1R-4).
	serverBe := serverEnv(be, serverRepo)
	host := d.host(serverBe, bd, lines, e.Stdout)
	if rh, ok := host.(*restore.RealHost); ok {
		rh.AuditVerify = func(ctx context.Context) (bool, error) { return be.AuditVerify(ctx, rep.Chain) }
		// The ClickHouse set, the secrets objects and the release name are wired whatever this command line says (restore_secrets.go): a resume follows
		// the flags that restore.json holds (C1-r1-4).
		wireRestoreSeams(rh, be, bd, ids, lines)
		wireReleaseSeams(rh, e, d.Release, bd)
		rh.Ask = func(diffs []string) (string, string, error) { return askAnswers(e, diffs) }
	}
	cfg := restore.Config{Repo: bd.Paths.Repo, Ops: bd.Paths.Ops, Host: host, Identities: ids, Now: e.Now,
		OpenWriter: serverBe.CatalogWriter, ServerRepo: serverRepo, NewRunID: uuid.NewString, Last: formatLast(last), Out: e.Stdout, Release: rf.release, PGUID: d.PGUID}
	if rf.repo != "" && rf.repo != filepath.Clean(serverRepo) {
		cfg.From = rf.repo
	}
	started := e.Now()
	in := restore.Inputs{Lines: lines, To: target, Exists: func(l catalog.Line) bool {
		_, err := os.Lstat(filepath.Join(bd.Paths.Repo, filepath.FromSlash(catalog.ObjectPath(l))))
		return err == nil
	}}
	// What the recovery reads when that is less than the server's repository will hold after the drain, or "".
	limit := recoveryLimit(rf.repo, serverRepo, last)
	// The drain of step 3 writes lines after rep was read, and recovery needs them (restore.Config.Reread).
	cfg.Reread = func(ctx context.Context) ([]catalog.Line, error) {
		chain, err := be.ReadGrown(ctx, keys, last, rep.Chain)
		if err != nil {
			return nil, err
		}
		if limit != "" && in.To.IsZero() && !in.Point {
			sayNotReplayed(e.Stdout, serverRepo, chain.Lines)
		}
		return chain.Lines, nil
	}

	if rf.resume {
		st, err := restore.Load(restore.Path(bd.Paths.Ops))
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", err)
			return ExitFailed
		}
		// A restore that finished but was killed before its record leaves restore.json closed. Run would refuse it, and the failure record that followed
		// would put a failed row beside a good restore: the resume only writes the record (R3-5).
		if st.FinishedAt != "" {
			shareRestoredRepo(ctx, e, serverRepo)
			return resumeFinished(ctx, e, cfg, serverBe)
		}
		// The recorded target and no other: a --to given now would turn an open restore to the end of the WAL into a timed one that
		// nobody confirmed.
		in.To = time.Time{}
		if st.To != "" {
			if in.To, err = time.Parse(catalog.TimeLayout, st.To); err != nil {
				fmt.Fprintln(e.Stderr, "ctrlz-host restore full: restore.json holds a bad time")
				return ExitFailed
			}
		}
		in.Point = st.Point
		in.Resume = st.Recorded()
		p, err := restore.Choose(in)
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", err)
			return ExitFailed
		}
		return finishRestore(ctx, e, cfg, p, lines, serverBe, started, rf.repo)
	}

	p, err := restore.Choose(in)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", err)
		return ExitFailed
	}
	// A ClickHouse set so old that the purges since it can no longer be reopened is refused here, before anything stops (C1R-SEC-7).
	if rf.clickhouse {
		chl, cerr := restore.ChooseCHSet(lines, p.Target)
		if cerr == nil {
			// The age of the set is judged against the state the database is restored to, not against the older base it starts from (R2-7).
			until := p.To
			if !p.Target.IsZero() {
				until = p.Target
			}
			if _, perr := time.Parse(catalog.TimeLayout, p.Base.StartTime); perr != nil {
				cerr = errors.New("the base line has no start time, so the purges cannot be judged")
			} else {
				cerr = restore.CHSetFreshEnough(until, chl)
			}
		}
		if cerr != nil {
			fmt.Fprintln(e.Stderr, "ctrlz-host restore full:", cerr)
			return ExitFailed
		}
	}
	// Step 1 for the version switch: every refusal of the switch is known now, before restore.json is written and before anything stops, so a release
	// that is not kept, not signed, older than the base or below the floor costs nothing (9.6 step 1, the switch of step 4 asks the same again).
	if rf.release != "" {
		if err := cfg.CheckRelease(ctx, rf.release, p); err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore full: --release %s: %v\n", rf.release, err)
			fmt.Fprintln(e.Stderr, "ctrlz-host restore full: nothing was changed")
			return ExitFailed
		}
	}
	// Step 1 for the secrets set: before restore.json is written and before anything stops (9.6). The Compose file that names the secrets is the one of the
	// release the restore runs under, which is N's when --release is given, and not the one in use that the link still names.
	if rh, ok := host.(*restore.RealHost); ok {
		if rf.release != "" {
			opt := opsEnv(e).Paths.Opt
			rh.Secrets.ReleaseDir = func() string { return filepath.Join(opt, "releases", rf.release) }
		}
		err := secretsPreflight(ctx, rh, rf, lines, ids, bd.Paths.Repo)
		rh.Secrets.ReleaseDir = nil // from step 4 on the link has moved, and the placing follows it
		if err != nil {
			fmt.Fprintln(e.Stderr, "ctrlz-host restore full:", err)
			return ExitFailed
		}
	}
	printPlan(e, p, flags)
	sayRelease(e, rf.release, p.Base.Release)
	// An anchored run must not sign its restore line on top of lines the anchor left out: refused before restore.json is written (C1R-SEC-r1-3).
	if last != nil {
		if aerr := anchorRepoProblem(bd.Paths.Repo, serverRepo, rep.Chain.Ignored); aerr != nil {
			fmt.Fprintln(e.Stderr, "ctrlz-host restore full:", aerr)
			return ExitFailed
		}
	}
	if rf.repo != "" && rf.repo != serverRepo {
		if lerr := laterRestoreProblem(serverRepo, lines); lerr != nil {
			fmt.Fprintln(e.Stderr, "ctrlz-host restore full:", lerr)
			fmt.Fprintln(e.Stderr, "ctrlz-host restore full: nothing was changed")
			return ExitFailed
		}
	}
	// A restore to a time brings the facts back at step 8; without a database of this system to take them from it would run steps 3 to 7 and fail there with
	// `restore abort` refused (C1R-R3-1). Refused here, with nothing changed.
	if prob := factsSourceProblem(ctx, host, p); prob != "" {
		fmt.Fprintln(e.Stderr, "ctrlz-host restore full:", prob)
		fmt.Fprintln(e.Stderr, "ctrlz-host restore full: nothing was changed")
		return ExitFailed
	}
	// The preflight of 9.6: disk, the clock and the time the operator types (stale facts). Nothing has stopped and restore.json is not written. The live
	// database is the newest state only when it is this system's own (R6-1); memory is a warning here and a refusal at step 5 (C1R-SEC-r1-5).
	pf := d.Preflight
	pf.WorkDir = restore.WorkDir(bd.Paths.Ops)
	if pf.LiveDatabase == nil {
		pf.LiveDatabase = ownDatabaseOf(ctx, host)
	}
	if note := memoryNote(pf); note != "" {
		fmt.Fprintln(e.Stdout, note)
	}
	if problems := preflightProblems(p, pf, e.Now(), rf.lastWorked, hasFlagPrefix(flags, "stale-facts")); len(problems) > 0 {
		for _, pr := range problems {
			fmt.Fprintln(e.Stderr, "preflight: "+pr)
		}
		fmt.Fprintln(e.Stderr, "ctrlz-host restore full: nothing was changed")
		return ExitFailed
	}
	want := planConfirm(p, e.Now())
	if warn := clockWarning(p, e.Now()); warn != "" {
		fmt.Fprintln(e.Stdout, warn)
	}
	// Before the confirmation: "the end of the WAL" is then the end of what is read, and the server may have written past it.
	if limit != "" && p.Target.IsZero() {
		sayRecoveryLimit(e.Stdout, limit, serverRepo, p.To)
	}
	if rf.confirm != want {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore full: nothing was changed. To go on, run it again with --confirm %s\n", want)
		return ExitUsage
	}
	if _, err := cfg.Start(ctx, in, flags); err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", err)
		return ExitFailed
	}
	return finishRestore(ctx, e, cfg, p, lines, serverBe, started, rf.repo)
}

// planConfirm is the text the operator types back: the point the restore goes to, so a command pasted from another day does not run.
// When the chain has lines dated after this server's clock it names the newest of them too, so that going on is a decision about both
// times. A clock that once ran ahead leaves such lines for as long as they are kept, and refusing them outright would refuse every
// restore until that date (T407-backup-S4).
func planConfirm(p restore.Plan, now time.Time) string {
	want := p.Target.UTC().Format(catalog.TimeLayout)
	if p.Target.IsZero() {
		want = "end-of-wal-" + p.To.UTC().Format(catalog.TimeLayout)
	}
	if linesAhead(p, now) {
		want += ",lines-up-to-" + p.Newest.UTC().Format(catalog.TimeLayout)
	}
	return want
}

// linesAhead says that the chain holds a line dated later than this server's clock.
func linesAhead(p restore.Plan, now time.Time) bool {
	return !p.Newest.IsZero() && now.Before(p.Newest)
}

// clockWarning shows both times before the operator types the confirmation that accepts them, or "".
func clockWarning(p restore.Plan, now time.Time) string {
	if !linesAhead(p, now) {
		return ""
	}
	return fmt.Sprintf("the clock of this server says %s and the newest catalog line is of %s. If the clock is wrong now, set it and start again. If it is right, that line was written while the clock ran ahead: the confirmation below names both the point and that time, and a restore line written now is dated before it",
		now.UTC().Format(catalog.TimeLayout), p.Newest.UTC().Format(catalog.TimeLayout))
}

func printPlan(e Env, p restore.Plan, flags []string) {
	fmt.Fprintf(e.Stdout, "timeline %d, base %s (line %d)\n", p.Timeline, p.Base.Name, p.Base.N)
	fmt.Fprintf(e.Stdout, "window %s to %s; newest catalog line %s\n", p.From.UTC().Format(catalog.TimeLayout), p.To.UTC().Format(catalog.TimeLayout), p.Newest.UTC().Format(catalog.TimeLayout))
	switch {
	case p.Point:
		// Said before the confirmation: this is one state and not a second of a window.
		fmt.Fprintf(e.Stdout, "point restore: the state at the end of the base, %s, because the WAL after it cannot be replayed to a time (it is not in this repository, or a wrong clock dated it); nothing later comes back except what the facts bring\n", p.Target.UTC().Format(catalog.TimeLayout))
	case p.Target.IsZero():
		fmt.Fprintln(e.Stdout, "restores to the end of the WAL")
	default:
		fmt.Fprintf(e.Stdout, "restores to %s; what happened after it is lost, except what the facts bring back\n", p.Target.UTC().Format(catalog.TimeLayout))
	}
	if !p.Point && !p.SetBackTo.IsZero() {
		sayClockSetBack(e, p.SetBackFrom, p.SetBackTo)
		fmt.Fprintln(e.Stdout, "check what comes back against what you expect")
	}
	for _, f := range flags {
		fmt.Fprintln(e.Stdout, "flag: "+f)
	}
}

// sayClockSetBack tells that the clock went back. The times a wrong clock wrote are left out where the dates show when it had jumped
// ahead, which they cannot always do: a server that stood still while its clock was wrong hides it (restore.ClockSetBack).
func sayClockSetBack(e Env, from, to time.Time) {
	fmt.Fprintf(e.Stdout, "note: the clock of this server was set back from %s to %s. A time that the wrong clock touched may restore less than asked if the server stood still while the clock was wrong\n",
		from.UTC().Format(catalog.TimeLayout), to.UTC().Format(catalog.TimeLayout))
}

// sayRelease prints the release the restore runs under, with the plan (9.6 step 1: "print the window, the base, the data loss and the release").
func sayRelease(e Env, rel, base string) {
	if rel == "" {
		fmt.Fprintf(e.Stdout, "runs under the release in use (the base was made under %s)\n", base)
		return
	}
	fmt.Fprintf(e.Stdout, "runs under the kept release %s, which the link is moved to at step 4 (the base was made under %s)\n", rel, base)
}

// serverEnv is the Env of the server's own repository: a copy of be with Paths.Repo put back. be reads from --repo; every write of a restore (the
// WAL drain, the catalog writer, the base and its line after the restore) goes through this one, so a read-only offline copy is never written (C1R-3).
func serverEnv(be *backup.Env, serverRepo string) *backup.Env {
	c := *be
	c.Paths.Repo = serverRepo
	return &c
}

// finishRestore runs the steps and then the record. be is the Env of the server's own repository, so the base after the restore and its line are
// written there; repo is the --repo DIR the command read from, which a resume must be given again.
func finishRestore(ctx context.Context, e Env, cfg restore.Config, p restore.Plan, lines []catalog.Line, be *backup.Env, started time.Time, repo string) int {
	err := cfg.Run(ctx, p, lines)
	// Whatever the run's result: one that failed after it made a new repository would leave the off-site copy shut out until someone
	// noticed backup_offsite_late.
	shareRestoredRepo(ctx, e, be.Paths.Repo)
	if err != nil {
		recordRestoreFailure(ctx, e, cfg, be, started, err)
		fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", err)
		sayRestoreStopped(e, cfg.Ops, err)
		if repo != "" {
			fmt.Fprintf(e.Stderr, "give --repo %s again with --resume (the --last anchor is kept and need not be given)\n", repo)
		}
		return ExitFailed
	}
	recordRestoreDone(ctx, e, cfg, be)
	fmt.Fprintln(e.Stdout, "the restore is finished")
	if st, err := restore.Load(restore.Path(cfg.Ops)); err == nil {
		printRestoreSummary(e, st)
	}
	return ExitOK
}

// askAnswers prints the differences of a closing-only replay and reads the two typed words, `facts` or `restored` (9.7), one for the
// machines and one for the domain, from standard input.
func askAnswers(e Env, diffs []string) (string, string, error) {
	for _, d := range diffs {
		fmt.Fprintln(e.Stdout, "difference: "+d)
	}
	rd := bufio.NewReader(e.Stdin)
	ask := func(what string) (string, error) {
		fmt.Fprintf(e.Stdout, "%s: type `facts` or `restored`: ", what)
		line, err := rd.ReadString('\n')
		if err != nil && line == "" {
			return "", err
		}
		a := strings.TrimSpace(line)
		if a != "facts" && a != "restored" {
			return "", errors.New("the answer is `facts` or `restored`")
		}
		return a, nil
	}
	m, err := ask("machines")
	if err != nil {
		return "", "", err
	}
	dm, err := ask("domain")
	return m, dm, err
}

// restoreAbort is `restore abort`, which ends a restore that moved nothing, and with back the one that puts the moved data back first.
func restoreAbort(ctx context.Context, e Env, d RestoreDeps, back bool) int {
	be, bd := e.backupEnv("restore abort")
	cfg := restore.Config{Repo: bd.Paths.Repo, Ops: bd.Paths.Ops, Host: d.host(be, bd, nil, e.Stdout), Now: e.Now, Out: e.Stdout}
	run, done := cfg.Abort, "the restore is aborted and the services start"
	if back {
		run, done = cfg.PutDataBack, "the restore is undone: the data of before it is back and the services start"
	}
	if err := run(ctx); err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore abort: %v\n", err)
		return ExitFailed
	}
	fmt.Fprintln(e.Stdout, done)
	return ExitOK
}

// sweepPlainCopies removes what a killed or an undone restore left in plain text. The nightly run calls it before it looks at the
// repository; the caller holds the host lock.
func sweepPlainCopies(e Env, host restore.Host, ops string) {
	sweepBaseTars(e, ops)
	sweepUndoneLeft(e, host, ops)
}

func sweepBaseTars(e Env, ops string) {
	if _, err := restore.SweepBaseTars(restore.WorkDir(ops)); err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore cleanup: %v\n", err)
	}
}

func sweepUndoneLeft(e Env, host restore.Host, ops string) (removed []string) {
	removed, err := restore.SweepUndone(ops, host)
	for _, p := range removed {
		fmt.Fprintf(e.Stdout, "removed %s, which an undone restore had left\n", filepath.Base(p))
	}
	if err != nil && !errors.Is(err, restore.ErrRestoreOpen) {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore cleanup: undone restore: %v\n", err)
	}
	return removed
}

// restoreCleanup removes the old data volume of a finished restore (9.6 step 3): now is the command, which removes it at once, and not now is
// the nightly run, which removes what is past its seven days. The host lock is held by the caller, so no restore starts while it runs.
func restoreCleanup(ctx context.Context, e Env, d RestoreDeps, now bool) int {
	be, bd := e.backupEnv("restore cleanup")
	pgdata := restore.DefaultPGData
	if d.PGData != "" {
		pgdata = d.PGData
	}
	rh := &restore.RealHost{PGData: pgdata, Run: bd.Run, Ops: bd.Paths.Ops}
	var host restore.Host = rh
	if d.Host != nil {
		host, rh = d.Host(nil, nil, e.Stdout), nil
	}
	// A rig that a killed rehearsal left is taken down by the scripts of the tree that made it, not by the installed release's, which a machine with no panel does
	// not have (JNS3-2). It goes first, so the scratch sweep below runs with those scripts too. The tree holds the only script that can take the rig down on such a
	// machine, and the rig holds the decrypted copy of the database and of the analytics, so the tree stays, with a word to the operator, until the rig is gone.
	// SweepScratch's own teardown cannot decide this: its drop of the live extract schema fails on a machine with no database. A stage runs the same helper (JNS5-1).
	rigLeft := false
	if rh != nil {
		if rerr := sweepStagedRig(ctx, rh, bd); rerr != nil {
			rigLeft = true
			switch {
			case errors.Is(rerr, errStagedSeveralReleases):
				// Rerunning cannot help here: nothing of this tree is ever removed by ctrlz-host (JN6-2).
				fmt.Fprintf(e.Stderr, "ctrlz-host restore cleanup: %v; %s\n", rerr, severalReleasesHint(bd.Paths.Ops))
			case errors.Is(rerr, errStagedRestoreOpen):
				fmt.Fprintf(e.Stderr, "ctrlz-host restore cleanup: %v; run this command again after the restore has finished\n", rerr)
			default:
				fmt.Fprintf(e.Stderr, "ctrlz-host restore cleanup: %v; run this command again\n", rerr)
			}
		}
	}
	cfg := restore.Config{Ops: bd.Paths.Ops, Host: host, Now: e.Now}
	// What a killed `restore tenant` or rehearsal left (a plain recovered cluster and the live tenant_extract schema, which every base backup would
	// copy for the whole retention) goes on both paths. An open restore owns the recovery container, so it is left alone; the volume step below says so.
	if serr := restore.SweepScratch(ctx, bd.Paths.Ops, host); serr != nil && !errors.Is(serr, restore.ErrRestoreOpen) {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore cleanup: scratch: %v\n", serr)
	}
	// The plain copies that an undone restore (`restore abort --put-data-back`) could not remove itself go on both paths too.
	undone := sweepUndoneLeft(e, host, bd.Paths.Ops)
	// The tree that a killed rehearsal of another release staged (rehearse_stage.go) is a whole release with its scripts: it goes with the rest, once its rig is
	// gone. The host lock this command holds keeps a rehearsal from running meanwhile.
	if !rigLeft { // otherwise the tree and the image tags it lists wait for the next run
		if rerr := removeStagedRelease(ctx, e, bd); rerr != nil {
			fmt.Fprintln(e.Stderr, "ctrlz-host restore cleanup: the staged release of a rehearsal was not all removed")
		}
	}
	// The staged ClickHouse tables of a killed restore or rehearsal go too, unless a restore is open: its step 9 may be using the `__restore` set.
	if open, _ := hostlock.RestoreOpen(restore.Path(bd.Paths.Ops)); !open {
		if serr := be.SweepStagedCH(ctx); serr != nil {
			fmt.Fprintln(e.Stderr, "ctrlz-host restore cleanup: the staged ClickHouse tables were not all dropped")
		}
	}
	if !now {
		// What a killed run left in plain text goes with the nightly run (13.4 item 4). A failure here is told and does not stop the rest.
		sweepBaseTars(e, bd.Paths.Ops)
		if _, serr := restore.SweepStageFiles(bd.Paths.Ops, bd.Paths.CHBackups, e.Now(), restore.StageMaxAge); serr != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore cleanup: %v\n", serr)
		}
	}
	rep, err := cfg.CleanupOldVolumes(ctx, now)
	for _, p := range rep.Removed {
		fmt.Fprintf(e.Stdout, "removed the old data volume %s\n", filepath.Base(p))
	}
	for _, v := range rep.Kept {
		fmt.Fprintf(e.Stdout, "the old data volume %s stays until %s\n", filepath.Base(v.Path), v.EndsAt.UTC().Format(time.RFC3339))
	}
	if errors.Is(err, restore.ErrRestoreOpen) && !now {
		return ExitOK // the nightly run leaves an open restore alone; the next night looks again
	}
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore cleanup: %v\n", err)
		return ExitFailed
	}
	if rigLeft {
		return ExitFailed
	}
	if now && len(rep.Removed) == 0 && len(undone) == 0 {
		fmt.Fprintln(e.Stdout, "there is no old data volume to remove")
	}
	return ExitOK
}

// hasClosingOnly says whether the flags of a restore hold `--closing-only`.
func hasClosingOnly(flags []string) bool {
	for _, f := range flags {
		if strings.HasPrefix(f, "closing-only:") {
			return true
		}
	}
	return false
}
