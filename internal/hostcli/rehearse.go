package hostcli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/rehearse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	releasepkg "github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// `ctrlz-host restore rehearse` (p7-admin-ops 9.10). It restores the repository into a scratch database of its own and judges ten checks.
// The release file is verified against the root and judged by the hash the owner typed. When it is the installed release, all ten checks run on it
// (9.13 item 17). Any other release, or a machine with no panel (the bare machine of 9.10), is staged by package C3's install tree into a tree of its own
// (rehearse_stage.go) and the checks run from that release's scripts. A machine with no panel has no live database or ClickHouse to read the facts of check 5 from or to
// stage check 7 in, so it uses its own forms (J4, 9.13 item 20): check 2 first recovers to the end of the copy's WAL and reads the facts there, and check 7 restores into
// a ClickHouse of the rig's own. The record is good only when all ten held.

// RehearseDeps are the seams of the rehearsal; nil is the real one.
type RehearseDeps struct {
	// VerifyRelease checks the release file against the hash of the root and returns its release tag.
	VerifyRelease func(e Env, file, rootHash string) (string, error)
	// Installed is the release this host runs ("" when none is installed).
	Installed func(e Env) string
	// Stage makes a release file that is not the installed one ready for the run (rehearse_stage.go); nil is the real one.
	Stage func(ctx context.Context, e Env, bd BackupDeps, in RehearsalStage) (StagedRelease, error)
	// Rig builds the machine side of the run.
	Rig func(live *restore.RealHost, cfg restore.Config, plan restore.Plan, lines []catalog.Line, target time.Time) rehearse.Rig
}

// checkRootHash says whether b is the root file that the owner named by its SHA-256.
func checkRootHash(b []byte, rootHash string) error {
	sum := sha256.Sum256(b)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(rootHash)) {
		return errors.New("--root-hash is not the hash of the root file")
	}
	return nil
}

func realVerifyRelease(e Env, rootFile, file, rootHash string) (string, error) {
	root, err := readRehearsalRoot(e, rootFile, rootHash)
	if err != nil {
		return "", err
	}
	m, err := hostops.VerifyFirstEntry(file, root, e.Now())
	if err != nil {
		return "", err
	}
	return m.GetTag(), nil
}

func realInstalled(e Env) string {
	v, err := trust.ReadVersions(e.TrustDir)
	if err != nil {
		return ""
	}
	return v.Panel
}

// errLiveServerUnclear is the refusal when the host cannot say whether it is the live panel server.
var errLiveServerUnclear = errors.New("this machine may be the live panel server, but its installed state cannot be read")

// checkNotAnUnclearServer is the second look that realInstalled cannot give: an absent versions.json is a bare machine, but one that cannot be read (damaged, half
// written, no permission) must not read as one, and neither must a host that has a release in use under /opt/ctrlz/current while versions.json names no panel. A
// bare machine hands the owner's identity to the run without --here and starts a ClickHouse of its own beside whatever is running, so a live server taken for
// one could be pushed into an out-of-memory stop (JNS1-3).
func checkNotAnUnclearServer(trustDir, opt string) error {
	v, err := trust.ReadVersions(trustDir)
	if err != nil {
		return errLiveServerUnclear
	}
	if v.Panel != "" {
		return nil
	}
	if cur, cerr := (hostops.ReleaseTree{Opt: opt}).Current(); cerr != nil || cur != "" {
		return errLiveServerUnclear
	}
	return nil
}

func runRestoreRehearse(ctx context.Context, e Env, d RestoreDeps, args []string) int {
	fs := flag.NewFlagSet("restore rehearse", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	release := fs.String("release", "", "the panel archive of the release the base names")
	rootHash := fs.String("root-hash", "", "the sha256 of root.json")
	rootFile := fs.String("root-file", "", "the root.json the release is judged by; the installed one without it (a bare machine has none)")
	to := fs.String("to", "", "the second to restore, RFC 3339 UTC; a random second of the window without it")
	here := fs.Bool("here", false, "allow this machine, which is the live panel server")
	idfile := fs.String("identity", "", "the owner's age identity file, - for standard input")
	vkey := fs.String("verify-key", "", "the owner's verify.pub")
	repoDir := fs.String("repo", "", "read the catalog and the objects from DIR; nothing is written there")
	last := fs.String("last", "", "LINE:HASH, the newest catalog line the owner trusts; nothing after it is read")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore rehearse: %v\n", err)
		}
		return restoreUsage(e)
	}
	anchor, lerr := parseLast(*last)
	if lerr != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host restore rehearse: %v\n", lerr)
		return ExitUsage
	}
	if *release == "" || *rootHash == "" {
		fmt.Fprintln(e.Stderr, "ctrlz-host restore rehearse: --release and --root-hash are required")
		return ExitUsage
	}
	var target time.Time
	if *to != "" {
		t, err := time.Parse(catalog.TimeLayout, *to)
		if err != nil {
			fmt.Fprintln(e.Stderr, "ctrlz-host restore rehearse: --to is a UTC time such as 2026-12-01T10:00:00Z")
			return ExitUsage
		}
		target = t
	}
	rd := d.Rehearse
	installed := rd.Installed
	if installed == nil {
		installed = realInstalled
	}
	if rd.Installed == nil {
		if err := checkNotAnUnclearServer(e.TrustDir, opsEnv(e).Paths.Opt); err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore rehearse: %v: repair versions.json or the release link first, or run the rehearsal on another machine\n", err)
			return ExitFailed
		}
	}
	// It hands the host the identity, so the live server needs an explicit word (9.10).
	if installed(e) != "" && !*here {
		fmt.Fprintln(e.Stderr, "ctrlz-host restore rehearse: this machine is the live panel server and the rehearsal hands it the identity: add --here, or run it on another machine")
		return ExitUsage
	}
	return guarded(ctx, e, "restore rehearse", true, func() int {
		verify := rd.VerifyRelease
		if verify == nil {
			verify = func(e Env, file, rootHash string) (string, error) {
				return realVerifyRelease(e, *rootFile, file, rootHash)
			}
		}
		tag, err := verify(e, *release, *rootHash)
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore rehearse: the release file is refused: %v\n", err)
			return ExitFailed
		}
		inst := installed(e)
		be, bd := e.backupEnv("restore rehearse")
		if *repoDir != "" {
			if !filepath.IsAbs(*repoDir) || filepath.Clean(*repoDir) != *repoDir {
				fmt.Fprintln(e.Stderr, "ctrlz-host restore rehearse: --repo is an absolute directory path")
				return ExitUsage
			}
			be.Paths.Repo, bd.Paths.Repo = *repoDir, *repoDir
		}
		var keys []ed25519.PublicKey
		if *vkey != "" {
			b, rerr := os.ReadFile(*vkey)
			if rerr == nil {
				keys, rerr = catalog.ParseVerifyKeys(b)
			}
			if rerr != nil {
				fmt.Fprintf(e.Stderr, "ctrlz-host restore rehearse: %v\n", rerr)
				return ExitFailed
			}
		} else if keys, err = be.LocalKeys(); err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore rehearse: %v\n", err)
			return ExitFailed
		}
		started := e.Now()
		rep, err := be.Verify(ctx, keys, anchor, false)
		if err != nil || !rep.OK() {
			if err != nil {
				fmt.Fprintf(e.Stderr, "ctrlz-host restore rehearse: %v\n", err)
			}
			for _, p := range rep.Problems {
				fmt.Fprintln(e.Stderr, "problem: "+p)
			}
			return ExitFailed
		}
		sayAnchor(e.Stdout, anchor, rep)
		lines := rep.Chain.Lines
		exists := func(l catalog.Line) bool {
			_, err := os.Lstat(filepath.Join(bd.Paths.Repo, filepath.FromSlash(catalog.ObjectPath(l))))
			return err == nil
		}
		if target.IsZero() {
			if target, err = randomSecond(lines, exists, e.Now()); err != nil {
				fmt.Fprintf(e.Stderr, "ctrlz-host restore rehearse: %v\n", err)
				return ExitFailed
			}
			fmt.Fprintf(e.Stdout, "target: %s (a random second of the window)\n", target.UTC().Format(catalog.TimeLayout))
		}
		plan, err := restore.Choose(restore.Inputs{Lines: lines, To: target, Exists: exists})
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore rehearse: %v\n", err)
			return ExitFailed
		}
		getID := d.Identities
		if getID == nil {
			getID = readIdentities
		}
		ids, err := getID(*idfile, e.Stdin)
		if err != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore rehearse: %v\n", err)
			return ExitFailed
		}
		live := d.realHost(be, bd, lines, e.Stdout)
		wireRestoreSeams(live, be, bd, ids, lines)
		// A release that is not the installed one is staged and the rig runs from it (rehearse_stage.go). Nothing is staged, loaded or removed on the
		// installed path, which is what the rehearsal of the live server has always done.
		staged := inst == "" || inst != tag
		keepStaged := false
		if staged {
			stage := rd.Stage
			if stage == nil {
				stage = stageRehearsalRelease
			}
			sr, serr := stage(ctx, e, bd, RehearsalStage{File: *release, RootFile: *rootFile, RootHash: *rootHash, Tag: tag, BaseRelease: plan.Base.Release, Bare: inst == ""})
			if serr != nil {
				fmt.Fprintf(e.Stderr, "ctrlz-host restore rehearse: the release file cannot be staged: %v\n", serr)
				return ExitFailed
			}
			// The tree is the only copy of the script that can take the rig of a machine with no panel down. When the run's own final clean-up failed the rig may still
			// be there, so the tree stays for `restore cleanup` and the next stage, which take the rig down first (JN6-1).
			if sr.Remove != nil {
				defer func() {
					if keepStaged {
						return
					}
					sr.Remove()
				}()
			}
			live.Script = filepath.Join(sr.Dir, "scripts", "host-backup.sh")
			live.ConfDir = filepath.Join(sr.Dir, "deploy", "compose", "postgres")
			live.RehearsalScript = filepath.Join(sr.Dir, "scripts", "host-rehearsal.sh")
			live.Secrets.ReleaseDir = func() string { return sr.Dir }
			// A machine with no panel has no compose.env for `docker compose config`, so the images come from the staged tree's own release.yml (J4-D1).
			live.ImageOf = func(_ context.Context, service string) (string, error) {
				return releasepkg.ServiceImage(sr.Dir, service, tag)
			}
			fmt.Fprintf(e.Stdout, "release %s is staged for this rehearsal; the host's own release and link are not touched\n", tag)
		}
		// What a killed rehearsal left (the container, the tmpfs with its passwords, the artifacts) goes before this one starts (9.10).
		if serr := live.SweepRehearsal(ctx); serr != nil {
			fmt.Fprintln(e.Stderr, "ctrlz-host restore rehearse: what an earlier rehearsal left could not all be removed")
		}
		cfg := restore.Config{Repo: bd.Paths.Repo, Ops: bd.Paths.Ops, Identities: ids, Now: e.Now, ScratchSpace: scratchSpace(d.Preflight)}
		var rig rehearse.Rig
		if rd.Rig != nil {
			rig = rd.Rig(live, cfg, plan, lines, target)
		} else {
			h := live.ForRehearsal()
			cfg.Host = h
			rr := &rehearse.RealRig{Cfg: cfg, Host: h, Plan: plan, Lines: lines, Target: target, Now: e.Now, Live: restore.Psql{Run: bd.Run}, Checks: map[int]func(context.Context) (map[string]int, error){
				// Check 7 stages the newest ClickHouse set beside the live tables and compares counts; it truncates and attaches nothing (9.10).
				7: func(ctx context.Context) (map[string]int, error) { return check7(be.CHRehearsalCheck(ctx, ids, lines)) },
			}}
			if inst == "" {
				// The recovery to the end of the WAL (no target) whose facts check 5 replays, and the rig's own ClickHouse for check 7 with its own client verb (J4).
				var tail *restore.Plan
				tp, terr := restore.Choose(restore.Inputs{Lines: lines, Exists: exists})
				if terr == nil {
					tail = &tp
				}
				beRig := *be
				beRig.CH = backup.ScriptCH{Run: bd.Run, Script: live.RehearsalScript, Client: []string{"ch-client"}}
				beRig.Paths.CHBackups = restore.DefaultRehearsalCH + "/backups"
				bareMachine(rr, tail, terr, ownClickHouseCheck(h.RehearsalCHStart, h.RehearsalCHStop, func(ctx context.Context) (map[string]int, error) {
					return check7(beRig.CHRehearsalCheck(ctx, ids, lines))
				}))
			}
			rig = rr
		}
		out, runErr := rehearse.Run(ctx, rehearse.Config{Rig: rig, Ops: bd.Paths.Ops, Now: e.Now, Release: tag, Target: target,
			Sizes: map[string]int{"base_bytes": int(min(plan.Base.Size, 1<<31-1))}})
		var cleanupFailed *rehearse.CleanupError
		if staged && errors.As(runErr, &cleanupFailed) {
			keepStaged = true
			fmt.Fprintln(e.Stderr, "ctrlz-host restore rehearse: the rehearsal's rig may still be there, so the staged release that can remove it is kept; run `ctrlz-host restore cleanup`")
		}
		for _, r := range out.Results {
			fmt.Fprintln(e.Stdout, r.Line())
		}
		if out.File != "" {
			fmt.Fprintf(e.Stdout, "record: %s (sha256 %s)\n", filepath.Base(out.File), out.SHA256)
		}
		if inst == "" {
			bareMachineClosing(e.Stdout, out)
		} else if st := statusOf(out, 5); st != rehearse.StatusOK {
			// The live form turned the targets its facts cannot judge from failed into partial (J4), so the operator needs the words too (JN2-2).
			fmt.Fprintln(e.Stdout, check5Words(st, out.Why[5], "the facts of the live database"))
		}
		if st := statusOf(out, 7); inst != "" && st != rehearse.StatusOK && st != "" {
			// A deduplicated ClickHouse set is a partial 7 on the live form too, and the operator has no other way to tell it from a damaged one (JN3-1).
			fmt.Fprintln(e.Stdout, check7Words(st, out.Why[7], false))
		}
		// The record is for the page and the alerts (9.11): only a good rehearsal is an ok row, so the due date moves for no other.
		if rerr := be.RecordRun(ctx, opsrec.KindRehearsal, started, runErr, backup.RunDetail(out.Detail())); rerr != nil {
			fmt.Fprintln(e.Stderr, "ctrlz-host restore rehearse: the run record was not written")
		}
		if runErr != nil {
			fmt.Fprintf(e.Stderr, "ctrlz-host restore rehearse: %v\n", runErr)
			return ExitFailed
		}
		return ExitOK
	})
}

// bareMachineNote is said at the end of every rehearsal on a machine with no panel (J4, 9.13 item 20). Such a run can be good: the two checks that need the
// live server have forms of their own here. The record still reaches the server only through `ctrlz-host backup rehearsed`, which is what moves the due date.
const bareMachineNote = "bare machine: check 5 replayed the facts of a recovery to the end of this copy's WAL, and check 7 restored into a ClickHouse of its own. A good record from here is taken by `ctrlz-host backup rehearsed FILE` on the server. The copy ends at its last pull"

// bareMachineClosing ends the output of a rehearsal on a machine with no panel (J4, 9.13 item 20). bareMachineNote says what checks 5 and 7 were made of, so it is
// said only when both are ok; for any other answer a line says why in words and what to do, because "check 5 partial" followed by a note that claims the replay
// happened told the operator the opposite of what was true (JN1-3).
func bareMachineClosing(w io.Writer, rep rehearse.Report) {
	status := map[int]rehearse.Status{5: statusOf(rep, 5), 7: statusOf(rep, 7)}
	if status[5] == rehearse.StatusOK && status[7] == rehearse.StatusOK {
		fmt.Fprintln(w, bareMachineNote)
		return
	}
	if s := status[5]; s != rehearse.StatusOK {
		fmt.Fprintln(w, "bare machine: "+check5Words(s, rep.Why[5], "the facts of this copy's WAL"))
	}
	if s := status[7]; s != rehearse.StatusOK {
		fmt.Fprintln(w, "bare machine: "+check7Words(s, rep.Why[7], true))
	}
	fmt.Fprintln(w, "bare machine: this record is not good, so there is nothing to take to the server with `ctrlz-host backup rehearsed`")
}

// check7 turns the answer of a deduplicated ClickHouse set into a partial check (JN3-1). Such a set was written before the BACKUP carried `deduplicate_files = 0`, so its
// zip names fewer rows than the table holds and check 7 cannot call it damaged; it cannot call it good either, so the record is not good until a new set exists.
func check7(facts map[string]int, err error) (map[string]int, error) {
	if errors.Is(err, backup.ErrCHCountsLowerBound) {
		return facts, rehearse.Partial(rehearse.WhyCHDedup, err.Error())
	}
	return facts, err
}

// check7Words says why check 7 is not ok, for a partial one with the cause named (JN3-1) and for the others in general words. bare says which machine it is: only a bare machine restores into a ClickHouse of its own (JN4-2).
func check7Words(s rehearse.Status, why string, bare bool) string {
	switch {
	case s == rehearse.StatusSkipped:
		return "check 7 did not run, a check it needs did not hold"
	case s == rehearse.StatusPartial && why == rehearse.WhyCHDedup:
		return "check 7 is partial, the newest ClickHouse set was written by a release before this one with file deduplication, so its count files cannot prove the rows. " +
			"The staged tables restored and passed CHECK TABLE. Run `ctrlz-host backup run clickhouse` on the server, and rehearse again once that set is in the repository"
	case !bare:
		return "check 7 did not hold, the staged tables of the live ClickHouse do not hold the rows of the zip, or were not built"
	default:
		return "check 7 did not hold, the restore into the ClickHouse of its own was not judged good"
	}
}

// statusOf is the status of check n in a report, "" when there is no such result.
func statusOf(rep rehearse.Report, n int) rehearse.Status {
	for _, r := range rep.Results {
		if r.N == n {
			return r.Status
		}
	}
	return ""
}

// check5Words says in words why check 5 is not ok and what to do, for the bare machine (facts of the copy's WAL) and the live server (facts of the live database)
// alike: a partial 5 is not a damaged copy, and the operator has no other way to tell them apart (JN2-2).
func check5Words(s rehearse.Status, why, facts string) string {
	switch {
	case s == rehearse.StatusPartial && why == rehearse.WhyNoRows:
		return "check 5 is partial, " + facts + " hold no audit row to judge the target by. Rehearse without --to, or with a --to on the newest timeline"
	case s == rehearse.StatusPartial && why == rehearse.WhyOlder:
		return "check 5 is partial, the target is older than the 36 days of facts " + facts + " hold. Rehearse without --to, or with a later --to on the newest timeline"
	case s == rehearse.StatusPartial && why == rehearse.WhyCut:
		return "check 5 is partial, the target lies on a branch that a later restore cut away. Rehearse without --to, or with a --to after that restore, on the newest timeline"
	case s == rehearse.StatusPartial:
		return "check 5 is partial, there were no facts to replay on this run. Rehearse without --to, or with a --to on the newest timeline"
	case s == rehearse.StatusSkipped:
		return "check 5 did not run, a check it needs did not hold"
	default:
		return "check 5 did not hold, the recovered audit chain does not match the head lines, or " + facts + " were not replayed whole into the rehearsal"
	}
}

// bareMachine gives a rig the forms of checks 5 and 7 that need no live server (J4): the facts of check 5 come from a recovery to the end of the copy's WAL (tail,
// or tailErr when that plan could not be made, which check 5 then answers as failed), so the live reader is gone, and check 7 restores into a ClickHouse of the
// rig's own (ch7). Every other check is the rig's own.
func bareMachine(rr *rehearse.RealRig, tail *restore.Plan, tailErr error, ch7 func(context.Context) (map[string]int, error)) {
	rr.Live = nil
	rr.Tail, rr.TailErr = tail, tailErr
	rr.Checks = map[int]func(context.Context) (map[string]int, error){7: ch7}
}

// ownClickHouseCheck is check 7 of a machine with no panel: the rig starts its own ClickHouse, the unchanged check judges the newest set in it, and the server is
// removed on every way out, a failed check or a cancelled context included. The counts are those of the zip, as on the live server (9.13 item 20).
func ownClickHouseCheck(start, stop func(context.Context) error, check func(context.Context) (map[string]int, error)) func(context.Context) (map[string]int, error) {
	return func(ctx context.Context) (f map[string]int, err error) {
		if err = start(ctx); err != nil {
			return nil, err
		}
		defer func() {
			if serr := stop(context.WithoutCancel(ctx)); serr != nil && err == nil {
				err = serr
			}
		}()
		f, err = check(ctx)
		if f != nil {
			f["own_clickhouse"] = 1
		}
		return f, err
	}
}

// randomSecond picks a second of the newest recovery window at now (backup.NewestWindow; 9.10: without --to a random second of the
// window). A window holds only seconds that step 1 accepts, so the pick never falls into a hole of the WAL.
func randomSecond(lines []catalog.Line, exists func(catalog.Line) bool, now time.Time) (time.Time, error) {
	w, ok := backup.NewestWindow(backup.Windows(lines, exists), now)
	if !ok {
		return time.Time{}, errors.New("the catalog has no recovery window")
	}
	span := int64(w.To.Sub(w.From) / time.Second)
	if span <= 0 {
		return w.To, nil
	}
	n, err := rand.Int(rand.Reader, big.NewInt(span+1))
	if err != nil {
		return time.Time{}, err
	}
	return w.From.Add(time.Duration(n.Int64()) * time.Second), nil
}
