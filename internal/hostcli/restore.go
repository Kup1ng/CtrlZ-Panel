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

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/phone"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/tenant"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

// `ctrlz-host restore full|abort` (p7-admin-ops 9.6). The row of commands() still says "not built": it is changed to runRestore with the
// integration that wires package C1 (int-26), so until then only the tests reach this file. `restore tenant`, `phone`, `rotate-endpoint`
// and `cleanup` are the later groups of C1.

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
	return runRestoreWith(ctx, e, RestoreDeps{}, args)
}

func restoreUsage(e Env) int {
	fmt.Fprintln(e.Stderr, "usage: ctrlz-host restore full [--to TIME] [--clickhouse] [--stale-facts REASON] [--closing-only REASON] [--undelete REASON]")
	fmt.Fprintln(e.Stderr, "                               [--identity FILE|-] [--verify-key FILE] [--confirm TEXT] [--resume]")
	fmt.Fprintln(e.Stderr, "       ctrlz-host restore abort")
	fmt.Fprintln(e.Stderr, "       ctrlz-host restore tenant --tenant UUID --to TIME [--only profile:ID|rules:PROFILE|endpoint:ID]... [--dry-run] [--undo-erasure REASON]")
	fmt.Fprintln(e.Stderr, "                                 [--identity FILE|-] [--verify-key FILE]")
	fmt.Fprintln(e.Stderr, "       ctrlz-host restore phone TENANT | rotate-endpoint")
	fmt.Fprintln(e.Stderr, "       ctrlz-host restore cleanup")
	fmt.Fprintln(e.Stderr, "       ctrlz-host restore rehearse --release FILE --root-hash HASH [--to TIME] [--here] [--identity FILE|-] [--verify-key FILE]")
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
		if len(args) != 1 {
			return restoreUsage(e)
		}
		return guarded(ctx, e, "restore abort", false, func() int { return restoreAbort(ctx, e, d) })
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
		AuditVerify: nil, // filled below, once the chain is known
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
	target                       time.Time
	flags                        []string
	clickhouse, resume           bool
	identity, verifyKey, confirm string
}

// parseRestoreFull returns nil and the exit code when the command line is refused.
func parseRestoreFull(e Env, args []string) (*restoreFlags, int) {
	fs := flag.NewFlagSet("restore full", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	to := fs.String("to", "", "the point in time, RFC 3339 UTC")
	release := fs.String("release", "", "a kept release (not built yet)")
	ch := fs.Bool("clickhouse", false, "restore ClickHouse into empty tables")
	secrets := fs.Bool("secrets", false, "put the secrets set in place of the live files (not built yet)")
	idfile := fs.String("identity", "", "the owner's age identity file, - for standard input")
	vkey := fs.String("verify-key", "", "the owner's verify.pub")
	confirm := fs.String("confirm", "", "the time the plan printed, typed back")
	resume := fs.Bool("resume", false, "go on with the restore that restore.json records")
	stale, closing, undelete := &reasonFlag{name: "stale-facts"}, &reasonFlag{name: "closing-only"}, &reasonFlag{name: "undelete"}
	fs.Var(stale, "stale-facts", "REASON")
	fs.Var(closing, "closing-only", "REASON")
	fs.Var(undelete, "undelete", "REASON")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", err)
		}
		return nil, restoreUsage(e)
	}
	if *release != "" || *secrets {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore full: --release and --secrets: %v (the link move and the secrets set wait for a later group of package C1)\n", ErrNotBuilt)
		return nil, ExitNotBuilt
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
	var flags []string
	for _, f := range []*reasonFlag{stale, closing, undelete} {
		if f.set {
			flags = append(flags, f.name+":"+f.reason)
		}
	}
	if *ch {
		flags = append(flags, "clickhouse")
	}
	return &restoreFlags{target: target, flags: flags, clickhouse: *ch, resume: *resume, identity: *idfile, verifyKey: *vkey, confirm: *confirm}, 0
}

func restoreFull(ctx context.Context, e Env, d RestoreDeps, rf *restoreFlags) int {
	target, flags := rf.target, rf.flags

	be, bd := e.backupEnv("restore full")
	// The identity on standard input is read to its end, and a closing-only restore asks its two answers on the same stream: refused here, before
	// anything is read or stops, since the run would reach step 8 with the old data moved and the base extracted and then find no answer
	// (C1-r1-2). The flags of a resume are the ones restore.json holds.
	fl := rf.flags
	if rf.resume {
		if st, lerr := restore.Load(restore.Path(bd.Paths.Ops)); lerr == nil {
			fl = st.Flags
			if len(rf.flags) > 0 {
				fmt.Fprintln(e.Stdout, "--resume follows the flags that restore.json holds; the flags given now are ignored")
			}
		}
	}
	if rf.identity == "-" && hasClosingOnly(fl) {
		fmt.Fprintln(e.Stderr, "ctrlz-host restore full: --closing-only asks its answers on standard input, so the identity cannot come from there: give --identity FILE (and remove the file afterwards)")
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
	rep, err := be.Verify(ctx, keys, nil, false)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", err)
		return ExitFailed
	}
	if !rep.OK() {
		for _, p := range rep.Problems {
			fmt.Fprintln(e.Stderr, "problem: "+p)
		}
		return ExitFailed
	}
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
	w, err := be.CatalogWriter()
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", err)
		return ExitFailed
	}
	host := d.host(be, bd, lines, e.Stdout)
	if rh, ok := host.(*restore.RealHost); ok {
		rh.AuditVerify = func(ctx context.Context) (bool, error) { return be.AuditVerify(ctx, rep.Chain) }
		// Wired whatever this command line says: RestoreOthers runs it only when restore.json holds the flag, and a resume has to follow the
		// first run's flags, not its own (C1-r1-4).
		rh.ClickHouse = func(ctx context.Context) error {
			// The target is the one restore.json holds, so a resumed run restores the set of the same point.
			var to time.Time
			if st, err := restore.Load(restore.Path(bd.Paths.Ops)); err == nil && st.To != "" {
				t, perr := time.Parse(catalog.TimeLayout, st.To)
				if perr != nil {
					return errors.New("restore.json holds a bad time")
				}
				to = t
			}
			return be.CHRestore(ctx, ids, lines, to)
		}
		rh.Ask = func(diffs []string) (string, string, error) { return askAnswers(e, diffs) }
	}
	cfg := restore.Config{Repo: bd.Paths.Repo, Ops: bd.Paths.Ops, Host: host, Identities: ids, Writer: w, Now: e.Now}
	in := restore.Inputs{Lines: lines, To: target, Exists: func(l catalog.Line) bool {
		_, err := os.Lstat(filepath.Join(bd.Paths.Repo, filepath.FromSlash(catalog.ObjectPath(l))))
		return err == nil
	}}

	if rf.resume {
		st, err := restore.Load(restore.Path(bd.Paths.Ops))
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", err)
			return ExitFailed
		}
		if st.To != "" {
			if in.To, err = time.Parse(catalog.TimeLayout, st.To); err != nil {
				fmt.Fprintln(e.Stderr, "ctrlz-host restore full: restore.json holds a bad time")
				return ExitFailed
			}
		}
		p, err := restore.Choose(in)
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", err)
			return ExitFailed
		}
		return finishRestore(ctx, e, cfg, p, lines)
	}

	p, err := restore.Choose(in)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", err)
		return ExitFailed
	}
	printPlan(e, p, flags)
	want := planConfirm(p)
	if rf.confirm != want {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore full: nothing was changed. To go on, run it again with --confirm %s\n", want)
		return ExitUsage
	}
	if _, err := cfg.Start(ctx, in, flags); err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", err)
		return ExitFailed
	}
	return finishRestore(ctx, e, cfg, p, lines)
}

// planConfirm is the text the operator types back: the point the restore goes to, so a command pasted from another day does not run.
func planConfirm(p restore.Plan) string {
	if p.Target.IsZero() {
		return "end-of-wal-" + p.To.UTC().Format(catalog.TimeLayout)
	}
	return p.Target.UTC().Format(catalog.TimeLayout)
}

func printPlan(e Env, p restore.Plan, flags []string) {
	fmt.Fprintf(e.Stdout, "timeline %d, base %s (line %d)\n", p.Timeline, p.Base.Name, p.Base.N)
	fmt.Fprintf(e.Stdout, "window %s to %s; newest catalog line %s\n", p.From.UTC().Format(catalog.TimeLayout), p.To.UTC().Format(catalog.TimeLayout), p.Newest.UTC().Format(catalog.TimeLayout))
	if p.Target.IsZero() {
		fmt.Fprintln(e.Stdout, "restores to the end of the WAL")
	} else {
		fmt.Fprintf(e.Stdout, "restores to %s; what happened after it is lost, except what the facts bring back\n", p.Target.UTC().Format(catalog.TimeLayout))
	}
	for _, f := range flags {
		fmt.Fprintln(e.Stdout, "flag: "+f)
	}
}

func finishRestore(ctx context.Context, e Env, cfg restore.Config, p restore.Plan, lines []catalog.Line) int {
	if err := cfg.Run(ctx, p, lines); err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore full: %v\n", err)
		fmt.Fprintln(e.Stderr, "the restore is recorded: fix the cause and run `restore full --resume`, or `restore abort` before the data moved")
		return ExitFailed
	}
	fmt.Fprintln(e.Stdout, "the restore is finished")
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

func restoreAbort(ctx context.Context, e Env, d RestoreDeps) int {
	be, bd := e.backupEnv("restore abort")
	cfg := restore.Config{Repo: bd.Paths.Repo, Ops: bd.Paths.Ops, Host: d.host(be, bd, nil, e.Stdout), Now: e.Now}
	if err := cfg.Abort(ctx); err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore abort: %v\n", err)
		return ExitFailed
	}
	fmt.Fprintln(e.Stdout, "the restore is aborted and the services start")
	return ExitOK
}

// restoreCleanup removes the old data volume of a finished restore (9.6 step 3): now is the command, which removes it at once, and not now is
// the nightly run, which removes what is past its seven days. The host lock is held by the caller, so no restore starts while it runs.
func restoreCleanup(ctx context.Context, e Env, d RestoreDeps, now bool) int {
	_, bd := e.backupEnv("restore cleanup")
	var host restore.Host = &restore.RealHost{PGData: restore.DefaultPGData, Run: bd.Run, Ops: bd.Paths.Ops}
	if d.Host != nil {
		host = d.Host(nil, nil, e.Stdout)
	}
	cfg := restore.Config{Ops: bd.Paths.Ops, Host: host, Now: e.Now}
	// What a killed `restore tenant` or rehearsal left (a plain recovered cluster and the live tenant_extract schema, which every base backup would
	// copy for the whole retention) goes on both paths. An open restore owns the recovery container, so it is left alone; the volume step below says so.
	if serr := restore.SweepScratch(ctx, bd.Paths.Ops, host); serr != nil && !errors.Is(serr, restore.ErrRestoreOpen) {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore cleanup: scratch: %v\n", serr)
	}
	if !now {
		// What a killed run left in plain text goes with the nightly run (13.4 item 4). A failure here is told and does not stop the rest.
		if _, serr := restore.SweepBaseTars(restore.DefaultPGData); serr != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore cleanup: %v\n", serr)
		}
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
	if now && len(rep.Removed) == 0 {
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
