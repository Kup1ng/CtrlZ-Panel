package hostcli

import (
	"io"

	"bytes"
	"context"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
)

func runCLI(t *testing.T, env Env, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	env.Stdout, env.Stderr = &out, &errb
	code := Run(context.Background(), args, env)
	return code, out.String(), errb.String()
}

// `backup keygen` makes the identities where it is run, and refuses on a server (a marker path exists), so a key is never made next
// to the repository it protects.
func TestBackupKeygen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	code, out, _ := runCLI(t, Env{Backup: BackupDeps{ServerMarkers: []string{}}}, "backup", "keygen", "--out-dir", dir)
	if code != ExitOK || strings.Count(out, "\n") < 3 {
		t.Fatalf("keygen: %d %q", code, out)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) < 3 {
		t.Fatalf("files: %v", ents)
	}
	marker := filepath.Join(t.TempDir(), "docker.sock")
	os.WriteFile(marker, nil, 0o600)
	dir2 := filepath.Join(t.TempDir(), "keys")
	code, _, errText := runCLI(t, Env{Backup: BackupDeps{ServerMarkers: []string{marker}}}, "backup", "keygen", "--out-dir", dir2)
	if code != ExitFailed || !strings.Contains(errText, "server") {
		t.Fatalf("on a server: %d %q", code, errText)
	}
	if _, err := os.Lstat(dir2); err == nil {
		t.Fatal("a key directory was made on a server")
	}
}

// The restore row of commands() is runRestore (C1): `restore` alone is a usage error, no longer "not built". `--release` is the version switch of C3
// (the join of C1R and C3): a value that is no release name is a usage error from the same table, before any lock or host is touched.
func TestBackupUsageAndRestoreRouted(t *testing.T) {
	for _, args := range [][]string{{"backup"}, {"backup", "run"}, {"backup", "run", "weekly"}, {"backup", "pull"}, {"backup", "init"}} {
		if code, _, _ := runCLI(t, Env{}, args...); code != ExitUsage {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	for _, args := range [][]string{{"restore"}, {"restore", "nonsense"}, {"restore", "abort", "extra"}} {
		if code, _, errText := runCLI(t, Env{}, args...); code != ExitUsage || !strings.Contains(errText, "restore full") {
			t.Errorf("%v: exit %d %q", args, code, errText)
		}
	}
	for _, args := range [][]string{{"restore", "full", "--release", "3"}, {"restore", "full", "--release", "../1.2.0"}} {
		if code, _, errText := runCLI(t, Env{}, args...); code != ExitUsage || !strings.Contains(errText, "--release") {
			t.Errorf("%v: exit %d %q", args, code, errText)
		}
	}
}

// Every restore subcommand is reached through the merged table and sits behind guarded(): a caller that is not root is refused with
// code 20 before a lock is taken or a host is read. A row that went back to notBuilt would answer 3, and one that lost its guarded()
// call would not answer 20, so either change fails here (INT27-r1-2).
func TestRestoreSubcommandsRoutedAndRootOnly(t *testing.T) {
	const tenantID = "0b1c2d3e-4f50-4162-8374-95a6b7c8d9e0"
	notRoot := Env{Facts: func() hostcheck.Facts {
		return hostcheck.Facts{Euid: 1000, OSRelease: "ID=ubuntu\nVERSION_ID=\"24.04\"\n", Arch: "amd64", PID1: "systemd"}
	}}
	for _, args := range [][]string{
		{"restore", "full"},
		{"restore", "abort"},
		{"restore", "cleanup"},
		{"restore", "tenant", "--tenant", tenantID, "--to", "2026-12-01T10:00:00Z"},
		{"restore", "phone", tenantID},
		{"restore", "rotate-endpoint"},
		{"restore", "rehearse", "--release", "r.tar", "--root-hash", "abc", "--here"},
	} {
		code, _, errText := runCLI(t, notRoot, args...)
		if code != hostcheck.CodeNotRoot || !strings.Contains(errText, "root") {
			t.Errorf("%v as a non-root caller: exit %d %q", args, code, errText)
		}
	}
	// A shape error is answered before the root check, with the usage text.
	if code, _, errText := runCLI(t, notRoot, "restore", "cleanup", "extra"); code != ExitUsage || !strings.Contains(errText, "restore full") {
		t.Errorf("restore cleanup extra: exit %d %q", code, errText)
	}
}

// The pull reads the real disk unless a test gives one (P7A5-r1-5): without a default the 20 percent stop of 9.5 step 5 was never made.
func TestBackupPullHasADiskCheckByDefault(t *testing.T) {
	if (Env{}).backupDeps().Disk == nil {
		t.Fatal("the pull has no disk check by default")
	}
}

type captureRunner struct{ stdin []string }

func (c *captureRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return c.RunStdin(ctx, nil, name, args...)
}
func (c *captureRunner) RunStdin(_ context.Context, in io.Reader, _ string, args ...string) ([]byte, error) {
	if in != nil && len(args) >= 3 && args[1] == "admin" && args[2] == "ops-record" {
		b, _ := io.ReadAll(in)
		c.stdin = append(c.stdin, string(b))
	}
	return nil, nil
}

// Before `backup init` the minute run still writes the status row, so the page can say "not initialised" instead of showing nothing, and
// it is not a failure of the timer.
func TestBackupWALBeforeInitWritesAStatusRow(t *testing.T) {
	root := t.TempDir()
	cr := &captureRunner{}
	d := BackupDeps{Run: cr, Paths: backup.Paths{
		Repo: filepath.Join(root, "repo"), Ops: filepath.Join(root, "ops"), Conf: filepath.Join(root, "conf"),
		WALArchive: filepath.Join(root, "wal"), Staging: filepath.Join(root, "st"),
	}}
	code, _, _ := runCLI(t, Env{Backup: d}, "backup", "run", "wal")
	if code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	if len(cr.stdin) != 1 || !strings.Contains(cr.stdin[0], `"initialised":false`) || !strings.Contains(cr.stdin[0], `"status"`) {
		t.Fatalf("records %q", cr.stdin)
	}
}

// `rotate backup-sign` is a command now (it answered a usage error before B6), takes no argument, and before `backup init` has no key to
// rotate: it fails and says so, and writes nothing.
func TestRotateBackupSignBeforeInitFailsAndTakesNoArgument(t *testing.T) {
	root := t.TempDir()
	d := BackupDeps{Run: &captureRunner{}, Paths: backup.Paths{
		Repo: filepath.Join(root, "repo"), Ops: filepath.Join(root, "ops"), Conf: filepath.Join(root, "conf"),
		WALArchive: filepath.Join(root, "wal"), Staging: filepath.Join(root, "st"),
	}}
	e := Env{Backup: d, LockPath: filepath.Join(root, "lock"), RestorePath: filepath.Join(root, "restore.json"), LockWait: 150 * time.Millisecond,
		Facts: func() hostcheck.Facts {
			return hostcheck.Facts{Euid: 0, OSRelease: "ID=ubuntu\nVERSION_ID=\"24.04\"\n", Arch: "amd64", PID1: "systemd"}
		}}
	code, out, errs := runCLI(t, e, "rotate", "backup-sign")
	if code != ExitFailed || out != "" || !strings.Contains(errs, "rotate backup-sign") {
		t.Fatalf("exit %d, out %q, err %q", code, out, errs)
	}
	if code, _, _ := runCLI(t, e, "rotate", "backup-sign", "--now"); code != ExitUsage {
		t.Fatalf("an argument: exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(root, "conf", "sign.key")); err == nil {
		t.Fatal("a failed rotation made a key")
	}
}
