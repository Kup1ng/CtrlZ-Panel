package hostcli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

func TestBackupUsageAndRestoreNotBuilt(t *testing.T) {
	for _, args := range [][]string{{"backup"}, {"backup", "run"}, {"backup", "run", "weekly"}, {"backup", "pull"}, {"backup", "init"}} {
		if code, _, _ := runCLI(t, Env{}, args...); code != ExitUsage {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	if code, _, _ := runCLI(t, Env{}, "restore", "full"); code != ExitNotBuilt {
		t.Errorf("restore: exit %d", code)
	}
}

// The pull reads the real disk unless a test gives one (P7A5-r1-5): without a default the 20 percent stop of 9.5 step 5 was never made.
func TestBackupPullHasADiskCheckByDefault(t *testing.T) {
	if (Env{}).backupDeps().Disk == nil {
		t.Fatal("the pull has no disk check by default")
	}
}
