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
			if target, err = randomSecond(lines, exists); err != nil {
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
			if sr.Remove != nil {
				defer sr.Remove()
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
		cfg := restore.Config{Repo: bd.Paths.Repo, Ops: bd.Paths.Ops, Identities: ids, Now: e.Now}
		var rig rehearse.Rig
		if rd.Rig != nil {
			rig = rd.Rig(live, cfg, plan, lines, target)
		} else {
			h := live.ForRehearsal()
			cfg.Host = h
			rr := &rehearse.RealRig{Cfg: cfg, Host: h, Plan: plan, Lines: lines, Target: target, Now: e.Now, Live: restore.Psql{Run: bd.Run}, Checks: map[int]func(context.Context) (map[string]int, error){
				// Check 7 stages the newest ClickHouse set beside the live tables and compares counts; it truncates and attaches nothing (9.10).
				7: func(ctx context.Context) (map[string]int, error) { return be.CHRehearsalCheck(ctx, ids, lines) },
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
					return beRig.CHRehearsalCheck(ctx, ids, lines)
				}))
			}
			rig = rr
		}
		out, runErr := rehearse.Run(ctx, rehearse.Config{Rig: rig, Ops: bd.Paths.Ops, Now: e.Now, Release: tag, Target: target,
			Sizes: map[string]int{"base_bytes": int(min(plan.Base.Size, 1<<31-1))}})
		for _, r := range out.Results {
			fmt.Fprintf(e.Stdout, "check %2d %-24s %s\n", r.N, r.Name, r.Status)
		}
		if out.File != "" {
			fmt.Fprintf(e.Stdout, "record: %s (sha256 %s)\n", filepath.Base(out.File), out.SHA256)
		}
		if inst == "" {
			fmt.Fprintln(e.Stdout, bareMachineNote)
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

// randomSecond picks a second of the newest recovery window that a base can start (9.10: without --to a random second of the window).
func randomSecond(lines []catalog.Line, exists func(catalog.Line) bool) (time.Time, error) {
	ws := backup.Windows(lines, exists)
	if len(ws) == 0 {
		return time.Time{}, errors.New("the catalog has no recovery window")
	}
	w := ws[len(ws)-1]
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
