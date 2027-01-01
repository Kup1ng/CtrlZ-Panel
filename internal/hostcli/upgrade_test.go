package hostcli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

func upgradeTestEnv(t *testing.T, euid int) (Env, *bytes.Buffer) {
	var stderr bytes.Buffer
	e := Env{
		Stdout: &bytes.Buffer{}, Stderr: &stderr, Stdin: strings.NewReader(""), Now: func() time.Time { return time.Unix(1, 0) },
		Facts: func() hostcheck.Facts {
			return hostcheck.Facts{Euid: euid, OSRelease: "ID=ubuntu\nVERSION_ID=\"24.04\"\n", Arch: "amd64", PID1: "systemd"}
		},
		LockPath: t.TempDir() + "/lock", RestorePath: t.TempDir() + "/restore.json", TrustDir: t.TempDir(), SecretsDir: t.TempDir(),
	}
	e.Ops.Run = neverRun{t}
	return e, &stderr
}

// upgrade and rollback are commands of the table with their own usage; both are guarded, so a caller that is not root is refused before a
// program starts, and a root that does not confirm changes nothing.
// Mutation: calling hostops.Upgrade outside guarded(), or skipping confirm, starts a program (neverRun fails) for these callers.
func TestUpgradeAndRollbackAreGuardedCommands(t *testing.T) {
	e, stderr := upgradeTestEnv(t, 1000)
	for _, args := range [][]string{{"upgrade"}, {"upgrade", "--yes"}, {"upgrade", "a", "b"}, {"upgrade", "f", "--force"}, {"rollback", "now"}, {"upgrade", "--skip-node"}, {"upgrade", "f", "--no-witness"},
		{"upgrade", "--abandon", "f"}, {"upgrade", "--abandon", "--abandon=false"}, {"upgrade", "--status", "f"}, {"upgrade", "--status", "--yes"}, {"upgrade", "--job", "f"}} {
		stderr.Reset()
		if got := Run(context.Background(), args, e); got != ExitUsage || !strings.Contains(stderr.String(), upgradeUsage) {
			t.Errorf("%v: exit %d, %q", args, got, stderr.String())
		}
	}
	for _, args := range [][]string{{"upgrade", "set.ctrlz", "--yes"}, {"rollback", "--yes"}} {
		stderr.Reset()
		if got := Run(context.Background(), args, e); got == ExitOK || got == ExitUsage || got == ExitNotBuilt {
			t.Errorf("%v as a non-root caller: exit %d, %q", args, got, stderr.String())
		}
	}
	root, stderr := upgradeTestEnv(t, 0)
	if runtime.GOOS != "linux" {
		// The host lock is a Linux file lock; the confirmation is reached behind it.
		return
	}
	for _, args := range [][]string{{"upgrade", "set.ctrlz"}, {"rollback"}} {
		stderr.Reset()
		if got := Run(context.Background(), args, root); got != ExitNoConfirm || !strings.Contains(stderr.String(), "not confirmed") {
			t.Errorf("%v with no answer: exit %d, %q", args, got, stderr.String())
		}
	}
	// Every exit of 10.9 is one number for a wrapper: 4, 6, 7, 8, 9.
	if hostops.UpgradeNotesPending != 4 || hostops.UpgradeStoppedAtNode != 6 || hostops.UpgradeRolledBack != 7 || hostops.UpgradeWayBackClosed != 8 || hostops.UpgradeRefused != 9 {
		t.Error("an exit code of the upgrade moved")
	}
}

// The preflight reads the backup status: initialised, a wal line under ten minutes old and not dated ahead, a base object. Mutation: dropping
// one test makes a row pass.
func TestBackupReady(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) string { return now.Add(-d).Format(opsrec.TimeLayout) }
	good := opsrec.Status{Initialised: true, Newest: map[string]opsrec.Newest{"wal": {At: at(2 * time.Minute)}, "base": {At: at(30 * time.Hour)}}}
	if err := backupReady(good, now); err != nil {
		t.Fatalf("a good status: %v", err)
	}
	cases := map[string]func(*opsrec.Status){
		"not initialised":  func(s *opsrec.Status) { s.Initialised = false },
		"no wal":           func(s *opsrec.Status) { delete(s.Newest, "wal") },
		"old wal":          func(s *opsrec.Status) { s.Newest["wal"] = opsrec.Newest{At: at(11 * time.Minute)} },
		"bad time":         func(s *opsrec.Status) { s.Newest["wal"] = opsrec.Newest{At: "yesterday"} },
		"a wal line ahead": func(s *opsrec.Status) { s.Newest["wal"] = opsrec.Newest{At: at(-time.Hour)} },
		"no base":          func(s *opsrec.Status) { delete(s.Newest, "base") },
	}
	for name, mut := range cases {
		st := opsrec.Status{Initialised: true, Newest: map[string]opsrec.Newest{"wal": good.Newest["wal"], "base": good.Newest["base"]}}
		mut(&st)
		if backupReady(st, now) == nil {
			t.Errorf("%s: ready", name)
		}
	}
}

func TestComposeEnvHosts(t *testing.T) {
	p := filepath.Join(t.TempDir(), "compose.env")
	if err := os.WriteFile(p, []byte("A=1\nCTRLZ_PANEL_HOST=panel.example\n# CTRLZ_ADMIN_HOST=old\nCTRLZ_ADMIN_HOST = admin.example \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	panel, admin, err := composeEnvHosts(p)
	if err != nil || panel != "panel.example" || admin != "admin.example" {
		t.Fatalf("%q %q %v", panel, admin, err)
	}
	if _, _, err := composeEnvHosts(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("a missing file was read")
	}
}

// The real wiring of the upgrade gives the bundle import the waits of an install. A zero Wait reads the rows once, so the new node bundle,
// which the worker takes asynchronously, is "not taken" and the check that follows would judge the old row (C3-R1-2). The kit of hostops
// injects its own Bundles, so only this test sees the real set.
// Mutation: dropping Wait or PollEvery from upgradeEnvOf fails here; so does a missing Confirm for the skipped nodes.
func TestUpgradeSeamsGiveTheBundleStepItsWaits(t *testing.T) {
	e, _ := upgradeTestEnv(t, 0)
	set := upgradeEnvOf(e, opsEnv(e), nil)
	if set.Bundles.Wait < 10*time.Minute || set.Bundles.PollEvery <= 0 {
		t.Errorf("Bundles wait %v poll %v", set.Bundles.Wait, set.Bundles.PollEvery)
	}
	if set.Confirm == nil || set.Health.Within != 120*time.Second {
		t.Errorf("confirm %v, within %v", set.Confirm != nil, set.Health.Within)
	}
}

// The claim link's name is verify.<domain> (D82), and install writes it beside the panel host: an admin host of that name would give
// Caddy two sites of one name, so it is refused as wrong use, before the host is looked at.
// Mutations: drop the refusal (the first call reaches hostops and ends as a caller that is not root); compare with the panel host's
// name instead of the claim host's (the same); refuse every --admin-host (the second call ends as wrong use).
func TestInstallRefusesTheClaimNameAsAdminHost(t *testing.T) {
	e, stderr := upgradeTestEnv(t, 1000)
	e.Ops.Facts = func(context.Context) (hostcheck.InstallFacts, error) {
		return hostcheck.InstallFacts{Basic: e.Facts()}, nil
	}
	args := func(admin string) []string {
		return []string{"install", "--check", "--root-hash", "ab", "--panel-host", "panel.example.ir", "--admin-host", admin, "panel.ctrlz"}
	}
	if got := Run(context.Background(), args("verify.example.ir"), e); got != ExitUsage || !strings.Contains(stderr.String(), "claim link") {
		t.Errorf("the claim host as admin host: exit %d, %q", got, stderr.String())
	}
	stderr.Reset()
	if got := Run(context.Background(), args("admin.example.ir"), e); got != hostcheck.CodeNotRoot {
		t.Errorf("another admin host: exit %d, want %d, %q", got, hostcheck.CodeNotRoot, stderr.String())
	}
}
