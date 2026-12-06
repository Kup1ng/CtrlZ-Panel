package lint_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// install step 7 (p6-ops 9.3) runs `host-compose.sh admin-bootstrap OUT`. The admin container is read-only and its image has no /tmp
// and no rm, so the first version of the verb never made an admin and install still ended with exit 0 (O10-r1-1, O10-r1-6). These
// tests run the verb against a stub docker on the PATH, so no container is needed.

// bootstrapRun runs the verb with the stub in a mode: ok (the container writes the password file in the inbox), exists, fail, or
// link (a compromised container leaves a link at the file's name). It returns the exit code, what the script printed, and the paths.
func bootstrapRun(t *testing.T, mode string) (code int, out string, outFile, inbox, secretTarget string) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		git := `C:\Program Files\Git\usr\bin\sh.exe`
		if _, statErr := os.Stat(git); statErr != nil {
			t.Skip("no sh on PATH")
		}
		sh = git
	}
	bin := t.TempDir()
	work := t.TempDir()
	inbox = filepath.Join(work, "inbox")
	if err := os.Mkdir(inbox, 0o700); err != nil {
		t.Fatal(err)
	}
	secretTarget = filepath.Join(work, "root.json")
	if err := os.WriteFile(secretTarget, []byte("{\"trusted\":true}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	envFile := filepath.Join(work, "compose.env")
	if err := os.WriteFile(envFile, []byte("X=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The stub answers like ctrlz-admin: the container's path /srv/ctrlz/inbox is the host's $CTRLZ_INBOX_DIR.
	docker := `#!/bin/sh
f="$CTRLZ_INBOX_DIR/.bootstrap-password"
case "$FAKE_MODE" in
  ok) printf 'one-time password: CANARY-PASSWORD\n' > "$f"; echo "admin created" >&2 ;;
  exists) echo "ctrlz-admin: an admin already exists" >&2; exit 1 ;;
  fail) echo "ctrlz-admin: --out-file: the file cannot be created" >&2; exit 1 ;;
  link) ln -s "$FAKE_TARGET" "$f" ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(docker), 0o755); err != nil {
		t.Fatal(err)
	}
	outFile = filepath.Join(work, "bootstrap-password")
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "scripts", "host-compose.sh"))
	cmd := exec.Command(sh, script, "admin-bootstrap", filepath.ToSlash(outFile))
	cmd.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"CTRLZ_COMPOSE_ENV="+filepath.ToSlash(envFile), "CTRLZ_INBOX_DIR="+filepath.ToSlash(inbox),
		"FAKE_MODE="+mode, "FAKE_TARGET="+filepath.ToSlash(secretTarget))
	b, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, string(b), outFile, inbox, secretTarget
}

func TestAdminBootstrapVerbMovesThePasswordFromTheInboxToOut(t *testing.T) {
	code, out, outFile, inbox, _ := bootstrapRun(t, "ok")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if got := slurp(t, outFile); got != "one-time password: CANARY-PASSWORD\n" {
		t.Errorf("OUT holds %q", got)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(outFile); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("OUT mode: %v, %v", fi, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(inbox, ".bootstrap-password")); err == nil {
		t.Error("the password file is still in the inbox")
	}
	if strings.Contains(out, "CANARY-PASSWORD") {
		t.Error("the verb printed the password")
	}
}

// Exit 10 is the one code install step 7 reads as "no failure".
func TestAdminBootstrapVerbTellsAnExistingAdminFromAFailure(t *testing.T) {
	code, out, outFile, _, _ := bootstrapRun(t, "exists")
	if code != 10 {
		t.Fatalf("exit %d, want 10 for an admin that exists\n%s", code, out)
	}
	if _, err := os.Lstat(outFile); err == nil {
		t.Error("a file was made for an admin that already existed")
	}
	code, out, outFile, _, _ = bootstrapRun(t, "fail")
	if code == 0 || code == 10 {
		t.Fatalf("exit %d for a container that could not write the file\n%s", code, out)
	}
	if _, err := os.Lstat(outFile); err == nil {
		t.Error("a file was made for a failed bootstrap")
	}
}

// A link the container planted must never be read (or chmod-ed) through by the root script.
func TestAdminBootstrapVerbRefusesALinkInTheInbox(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need a Unix host")
	}
	code, out, outFile, inbox, target := bootstrapRun(t, "link")
	if code == 0 {
		t.Fatalf("exit 0 for a link\n%s", out)
	}
	if _, err := os.Lstat(outFile); err == nil {
		t.Error("OUT was made from a link")
	}
	if fi, err := os.Stat(target); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("the target of the link was changed: %v, %v", fi, err)
	}
	if _, err := os.Lstat(filepath.Join(inbox, ".bootstrap-password")); err == nil {
		t.Error("the link was left in the inbox")
	}
}
