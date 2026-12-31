package hostcli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

func restoreEnv(t *testing.T) (Env, string) {
	t.Helper()
	root := t.TempDir()
	d := BackupDeps{Run: &captureRunner{}, Paths: backup.Paths{
		Repo: filepath.Join(root, "repo"), Ops: filepath.Join(root, "ops"), Conf: filepath.Join(root, "conf"),
		WALArchive: filepath.Join(root, "wal"), Staging: filepath.Join(root, "st"),
	}}
	if err := os.MkdirAll(d.Paths.Ops, 0o755); err != nil {
		t.Fatal(err)
	}
	e := Env{Backup: d, LockPath: filepath.Join(root, "lock"), RestorePath: filepath.Join(root, "restore.json"), LockWait: 150 * time.Millisecond,
		Facts: func() hostcheck.Facts {
			return hostcheck.Facts{Euid: 0, OSRelease: "ID=ubuntu\nVERSION_ID=\"24.04\"\n", Arch: "amd64", PID1: "systemd"}
		}}
	return e.withDefaults(), d.Paths.Ops
}

func runRestoreCLI(t *testing.T, e Env, d RestoreDeps, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	e.Stdout, e.Stderr = &out, &errb
	if e.Stdin == nil {
		e.Stdin = strings.NewReader("")
	}
	return runRestoreWith(context.Background(), e, d, args), out.String(), errb.String()
}

func TestRestoreUsageAndTheLaterGroups(t *testing.T) {
	e, _ := restoreEnv(t)
	for _, args := range [][]string{{}, {"nonsense"}, {"abort", "extra"}, {"abort", "--put-data-back", "extra"}, {"abort", "--putdataback"}, {"full", "--no-such-flag"}, {"full", "stray"}, {"full", "--to", "yesterday"}} {
		if code, _, _ := runRestoreCLI(t, e, RestoreDeps{}, args...); code != ExitUsage {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	if code, _, _ := runRestoreCLI(t, e, RestoreDeps{}, "cleanup", "extra"); code != ExitUsage {
		t.Errorf("cleanup with an argument: exit %d", code)
	}
}

// There is no free text in a flag's REASON (9.7): the audit chain is kept for good, so a value that is not on the list is refused before
// anything is read, and no restore is recorded.
func TestRestoreReasonsAreAClosedList(t *testing.T) {
	e, ops := restoreEnv(t)
	for _, flag := range []string{"--stale-facts", "--closing-only", "--undelete"} {
		for _, bad := range []string{"", "because I said so", "Mistake", "mistake; DROP"} {
			if code, _, errs := runRestoreCLI(t, e, RestoreDeps{}, "full", flag, bad); code != ExitUsage || !strings.Contains(errs, strings.TrimPrefix(flag, "--")) {
				t.Errorf("%s %q: exit %d, %q", flag, bad, code, errs)
			}
		}
	}
	if _, err := os.Stat(restore.Path(ops)); err == nil {
		t.Fatal("a refused flag recorded a restore")
	}
}

// --release takes the name of a kept release (the version switch of C3, joined to the restore): anything else is a usage error and changes nothing.
// Mutation: the old refusal answered ExitNotBuilt to every value, a valid name included.
func TestRestoreReleaseIsAReleaseName(t *testing.T) {
	e, ops := restoreEnv(t)
	for _, bad := range []string{"3", "1.2.3.4", "1.2.x", "../1.2.0", "1.2.0 ", "latest", "1.1000"} {
		if code, _, errs := runRestoreCLI(t, e, RestoreDeps{}, "full", "--release", bad); code != ExitUsage || !strings.Contains(errs, "--release") {
			t.Errorf("--release %q: exit %d %q", bad, code, errs)
		}
	}
	for _, good := range []string{"1.2", "26.12.0"} {
		rf, code := parseRestoreFull(e, []string{"--release", good})
		if rf == nil || code != 0 || rf.release != good {
			t.Errorf("--release %q: %+v %d", good, rf, code)
		}
	}
	if _, err := os.Stat(restore.Path(ops)); err == nil {
		t.Fatal("a refusal recorded a restore")
	}
}

// The command line of `restore tenant` and `restore phone` is judged before any host is read: a missing or malformed value is a usage error
// and nothing is recorded (9.9).
func TestRestoreTenantAndPhoneUsage(t *testing.T) {
	e, _ := restoreEnv(t)
	tn := "00000000-0000-4000-8000-0000000000a1"
	to := "2026-12-01T10:00:00Z"
	for name, args := range map[string][]string{
		"no arguments":           {"tenant"},
		"no tenant":              {"tenant", "--to", to},
		"a tenant that is no id": {"tenant", "--tenant", "nope", "--to", to},
		"an upper-case id":       {"tenant", "--tenant", strings.ToUpper(tn), "--to", to},
		"no --to":                {"tenant", "--tenant", tn},
		"a bad --to":             {"tenant", "--tenant", tn, "--to", "yesterday"},
		"a bad --only":           {"tenant", "--tenant", tn, "--to", to, "--only", "profile"},
		"an --only of a kind":    {"tenant", "--tenant", tn, "--to", to, "--only", "tenant:" + tn},
		"a free-text reason":     {"tenant", "--tenant", tn, "--to", to, "--undo-erasure", "she asked nicely"},
		"a stray argument":       {"tenant", "--tenant", tn, "--to", to, "extra"},
		"phone with no tenant":   {"phone"},
		"phone with a bad id":    {"phone", "nope"},
		"phone with two":         {"phone", tn, tn},
		"rotate with an arg":     {"rotate-endpoint", "x"},
	} {
		if code, _, _ := runRestoreCLI(t, e, RestoreDeps{}, args...); code != ExitUsage {
			t.Errorf("%s: exit %d", name, code)
		}
	}
}

// cleanupStubHost is a restore.Host that only knows where the data directory is: cleanup asks nothing else of it.
type cleanupStubHost struct {
	restore.Host
	data string
}

func (h cleanupStubHost) DataDir() string { return h.data }
func (h cleanupStubHost) WorkDir() string { return filepath.Join(filepath.Dir(h.data), "work") }

// `restore cleanup` removes the old data volume of a finished restore and says so, and leaves an open one alone.
func TestRestoreCleanupCommand(t *testing.T) {
	e, ops := restoreEnv(t)
	data := filepath.Join(t.TempDir(), "data")
	old := data + ".pre-restore-20261201T120000Z"
	if err := os.MkdirAll(old, 0o750); err != nil {
		t.Fatal(err)
	}
	st := restore.State{StartedAt: "2026-12-01T12:00:00Z", StoppedAt: "2026-12-01T12:00:00Z", FinishedAt: "2026-12-01T13:00:00Z", Step: 10, PreRestore: old}
	if err := restore.Save(restore.Path(ops), st); err != nil {
		t.Fatal(err)
	}
	d := RestoreDeps{Host: func(*backup.Env, []catalog.Line, io.Writer) restore.Host { return cleanupStubHost{data: data} }}
	e.Now = func() time.Time { return time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC) }
	code, out, errs := runCleanup(e, d, true)
	if code != ExitOK || !strings.Contains(out, "removed the old data volume data.pre-restore-20261201T120000Z") {
		t.Fatalf("exit %d, out %q, err %q", code, out, errs)
	}
	if _, err := os.Lstat(old); !os.IsNotExist(err) {
		t.Fatalf("the volume is still there: %v", err)
	}
	if code, out, _ = runCleanup(e, d, true); code != ExitOK || !strings.Contains(out, "no old data volume") {
		t.Fatalf("a second cleanup: %d %q", code, out)
	}
	// An open restore: the command fails and names why; the nightly path (not now) is silent. (The host lock is the caller's and needs Linux,
	// so the body is called without it.)
	if code, out, errs = runCleanup(e, d, false); code != ExitOK || out != "" || errs != "" {
		t.Fatalf("the nightly run over a finished, young restore: %d %q %q", code, out, errs)
	}
	st.FinishedAt = ""
	if err := restore.Save(restore.Path(ops), st); err != nil {
		t.Fatal(err)
	}
	if code, _, errs = runCleanup(e, d, true); code != ExitFailed || !strings.Contains(errs, "a restore is open") {
		t.Fatalf("cleanup over an open restore: %d %q", code, errs)
	}
	if code, out, errs = runCleanup(e, d, false); code != ExitOK || out != "" || errs != "" {
		t.Fatalf("the nightly run over an open restore: %d %q %q", code, out, errs)
	}
}

// sweepStubHost is a cleanup host that can sweep scratch, and counts the sweeps (C1-r2-1).
type sweepStubHost struct {
	cleanupStubHost
	sweeps *int
	err    error
}

func (h sweepStubHost) SweepScratch(context.Context) error { *h.sweeps++; return h.err }

// The nightly run and `restore cleanup` both sweep what a killed tenant restore or rehearsal left, unless a restore is open; a failure is told
// and does not stop the volume cleanup.
func TestRestoreCleanupSweepsScratch(t *testing.T) {
	e, ops := restoreEnv(t)
	data := filepath.Join(t.TempDir(), "data")
	var sweeps int
	var sweepErr error
	d := RestoreDeps{Host: func(*backup.Env, []catalog.Line, io.Writer) restore.Host {
		return sweepStubHost{cleanupStubHost: cleanupStubHost{data: data}, sweeps: &sweeps, err: sweepErr}
	}}
	for _, now := range []bool{false, true} {
		sweeps = 0
		// No restore has run: the sweep still happens (a tenant restore never opens one).
		if code, _, errs := runCleanup(e, d, now); sweeps != 1 || errs != "" || (now && code != ExitOK) {
			t.Fatalf("now=%v, no restore: %d sweeps, exit %d, err %q", now, sweeps, code, errs)
		}
	}
	st := restore.State{StartedAt: "2026-12-01T12:00:00Z", StoppedAt: "2026-12-01T12:00:00Z", FinishedAt: "2026-12-01T13:00:00Z", Step: 10}
	if err := restore.Save(restore.Path(ops), st); err != nil {
		t.Fatal(err)
	}
	sweeps = 0
	if code, _, errs := runCleanup(e, d, false); code != ExitOK || sweeps != 1 || errs != "" {
		t.Fatalf("a finished restore: exit %d, %d sweeps, err %q", code, sweeps, errs)
	}
	// An open restore owns the recovery container: no sweep, and the nightly run is silent.
	st.FinishedAt = ""
	if err := restore.Save(restore.Path(ops), st); err != nil {
		t.Fatal(err)
	}
	sweeps = 0
	if code, out, errs := runCleanup(e, d, false); code != ExitOK || sweeps != 0 || out != "" || errs != "" {
		t.Fatalf("an open restore: exit %d, %d sweeps, out %q, err %q", code, sweeps, out, errs)
	}
	// A failed sweep is told and the rest of the cleanup still runs.
	st.FinishedAt = "2026-12-01T13:00:00Z"
	if err := restore.Save(restore.Path(ops), st); err != nil {
		t.Fatal(err)
	}
	sweepErr = errors.New("psql down")
	if code, _, errs := runCleanup(e, d, false); code != ExitOK || !strings.Contains(errs, "psql down") {
		t.Fatalf("a failed sweep: exit %d, err %q", code, errs)
	}
}

func runCleanup(e Env, d RestoreDeps, now bool) (int, string, string) {
	var out, errb bytes.Buffer
	e.Stdout, e.Stderr = &out, &errb
	return restoreCleanup(context.Background(), e, d, now), out.String(), errb.String()
}

// TestRestoreFullTakesSecretsAndRepo (9.13 item 17): --secrets joins the flag words that restore.json and the restore line carry, and --repo is an absolute
// clean path. Mutation: leaving --secrets out of flags fails the first check; accepting a relative --repo fails the second.
func TestRestoreFullTakesSecretsAndRepo(t *testing.T) {
	var out, errb strings.Builder
	e := Env{Stdout: &out, Stderr: &errb}
	repo := filepath.Join(t.TempDir(), "repo")
	rf, code := parseRestoreFull(e, []string{"--secrets", "--repo", repo, "--clickhouse"})
	if rf == nil || code != 0 || !rf.secrets || rf.repo != repo {
		t.Fatalf("parse: %+v %d %q", rf, code, errb.String())
	}
	if got := strings.Join(rf.flags, ","); got != "clickhouse,secrets" {
		t.Fatalf("flags %q", got)
	}
	for _, bad := range []string{"relative/repo", repo + "/../b"} {
		if rf, code := parseRestoreFull(e, []string{"--repo", bad}); rf != nil || code != ExitUsage {
			t.Errorf("--repo %s: %v %d", bad, rf, code)
		}
	}
}

// verbRunner records every `sh SCRIPT VERB` and fails the verbs it is told to.
type verbRunner struct {
	calls []string
	fail  map[string]bool
}

func (v *verbRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return v.RunStdin(ctx, nil, name, args...)
}
func (v *verbRunner) RunStdin(_ context.Context, _ io.Reader, _ string, args ...string) ([]byte, error) {
	if len(args) >= 2 {
		v.calls = append(v.calls, filepath.ToSlash(args[0])+" "+args[1])
		if v.fail[args[1]] {
			return nil, &hostops.ExitError{Name: "sh", Code: 1}
		}
	}
	return nil, nil
}

// JNS3-2 and JNS4-1: a rehearsal killed on a machine with no panel leaves its rig (the recovered database, the rig's ClickHouse with the decrypted analytics). `restore cleanup`
// takes it down with the scripts of the tree that made it, since /opt/ctrlz/current does not exist there, and removes the tree only when the teardown held; a failed
// teardown keeps the tree, says so and fails the command. The tree has the layout ReleaseTree.Stage makes, <tree>/releases/<tag>/scripts. Mutations: a host with the default
// scripts calls /opt/ctrlz/current in the first case; removing the tree first loses the only script that can retry in the second; looking for the scripts at
// <tree>/scripts (the layout a stage never makes) fails the first two; the third shows that path is not read; the fourth keeps a tree with two releases and the fifth
// leaves the rig of an open restore alone (JNS4-2).
func TestRestoreCleanupUsesTheStagedTreeToTakeTheRigDown(t *testing.T) {
	for _, c := range []struct {
		name      string
		fail      map[string]bool
		scriptsAt []string // folders below the tree that get the two scripts
		openRest  bool
		wantStage bool // a teardown by the staged script
		wantTree  bool
		wantExit  int
	}{
		{"the teardown holds", nil, []string{"releases/1.2.0"}, false, true, false, ExitOK},
		{"the teardown fails", map[string]bool{"teardown": true}, []string{"releases/1.2.0"}, false, true, true, ExitFailed},
		{"scripts only at the layout a stage never makes", nil, []string{"."}, false, false, false, ExitOK},
		{"two release folders", nil, []string{"releases/1.2.0", "releases/1.3.0"}, false, false, true, ExitFailed},
		{"a restore is open", nil, []string{"releases/1.2.0"}, true, false, true, ExitFailed},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, ops := restoreEnv(t)
			tree := filepath.Join(ops, rehearsalReleaseDir)
			for _, at := range c.scriptsAt {
				dir := filepath.Join(tree, filepath.FromSlash(at), "scripts")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				for _, f := range []string{"host-backup.sh", "host-rehearsal.sh"} {
					if err := os.WriteFile(filepath.Join(dir, f), []byte("#"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if c.openRest { // no finished_at: the restore is open
				if err := os.WriteFile(restore.Path(ops), []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			vr := &verbRunner{fail: c.fail}
			e.Backup.Run = vr
			// The live data directory is a temporary one: the sweep of scratch data must not reach the real path of the runner (permission denied there, a missing path on a bare machine).
			code, _, errs := runCleanup(e, RestoreDeps{PGData: filepath.Join(ops, "pgdata")}, true)
			if code != c.wantExit {
				t.Fatalf("exit %d, err %q", code, errs)
			}
			staged := filepath.ToSlash(filepath.Join(tree, "releases", "1.2.0")) + "/scripts/host-rehearsal.sh teardown"
			seen := false
			for _, call := range vr.calls {
				if call == staged {
					seen = true
				}
				if strings.Contains(call, "/opt/ctrlz/current") && strings.HasSuffix(call, "teardown") && c.wantStage {
					t.Errorf("the installed script took the rig down: %q", call)
				}
				if !c.wantStage && strings.HasPrefix(call, filepath.ToSlash(tree)) && strings.HasSuffix(call, "teardown") {
					t.Errorf("a script of the tree took the rig down: %q", call)
				}
			}
			if seen != c.wantStage {
				t.Fatalf("teardown by the staged script %v, want %v: %q", seen, c.wantStage, vr.calls)
			}
			if _, err := os.Stat(tree); (err == nil) != c.wantTree {
				t.Fatalf("tree present %v, want %v", err == nil, c.wantTree)
			}
			if c.wantTree != strings.Contains(errs, "is kept") {
				t.Fatalf("err %q", errs)
			}
			if two := len(c.scriptsAt) > 1; two != strings.Contains(errs, "remove the folder by hand") || (two && strings.Contains(errs, "run this command again")) {
				t.Fatalf("hint for %v: err %q", c.name, errs)
			}
			if c.openRest && !strings.Contains(errs, "after the restore has finished") {
				t.Fatalf("open restore: err %q", errs)
			}
		})
	}
}
