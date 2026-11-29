package hubtrust_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtrust"
)

// dropInScript reads the shell script of the ExecStartPost line of the chrony drop-in, as systemd hands it to sh (a "$$" is a "$").
func dropInScript(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "chrony", "ctrlz-nts-started.conf"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		rest, ok := strings.CutPrefix(line, "ExecStartPost=-/bin/sh -c '")
		if !ok {
			continue
		}
		script, tail, ok := strings.Cut(rest, "' sh ")
		if !ok || !strings.HasSuffix(tail, "/"+hubtrust.NTSStartedFile) {
			t.Fatalf("the ExecStartPost line is not the shape this test reads: %q", line)
		}
		return strings.ReplaceAll(strings.ReplaceAll(script, "$$", "$"), "/usr/bin/touch", "touch")
	}
	t.Fatal("no ExecStartPost line with /bin/sh in the drop-in")
	return ""
}

func runDropIn(t *testing.T, script, mark string) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on this host")
	}
	if _, err := exec.LookPath("touch"); err != nil {
		t.Skip("no touch on this host")
	}
	if out, err := exec.Command(sh, "-c", script, "sh", filepath.ToSlash(mark)).CombinedOutput(); err != nil {
		t.Fatalf("the drop-in command failed: %v: %s", err, out)
	}
}

// HA-r2-1: GNU "touch --no-dereference" never creates a file, so a mark made with it alone is never there on a new host. The line the
// host runs must create the mark when it is absent, and must only move the time of one that exists.
// Fails if: the line is "touch --no-dereference" and nothing else, which exits 1 on an absent file and leaves the alert open for ever.
func TestDropInCreatesTheMarkAndMovesItsTime(t *testing.T) {
	script := dropInScript(t)
	mark := filepath.Join(t.TempDir(), hubtrust.NTSStartedFile)
	runDropIn(t, script, mark)
	fi, err := os.Lstat(mark)
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("the mark was not made as a regular file: %v", err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(mark, old, old); err != nil {
		t.Fatal(err)
	}
	runDropIn(t, script, mark)
	fi, err = os.Lstat(mark)
	if err != nil || !fi.ModTime().After(old.Add(30*time.Minute)) {
		t.Fatalf("a start did not move the time of the mark: %v", err)
	}
}

// A link planted at the name of the mark (the directory is one the hub container writes) must not let root's command make or change
// a file elsewhere, whether the link points at a file that exists or at one that does not.
func TestDropInFollowsNoLink(t *testing.T) {
	script := dropInScript(t)
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(victim, old, old); err != nil {
		t.Fatal(err)
	}
	absent := filepath.Join(dir, "absent")
	for name, target := range map[string]string{"existing": victim, "dangling": absent} {
		mark := filepath.Join(dir, name+hubtrust.NTSStartedFile)
		if err := os.Symlink(target, mark); err != nil {
			t.Skipf("no symlinks on this host: %v", err)
		}
		runDropIn(t, script, mark)
		if fi, err := os.Stat(victim); err != nil || !fi.ModTime().Before(old.Add(time.Minute)) {
			t.Fatalf("%s: the link's target was touched: %v", name, err)
		}
		if _, err := os.Lstat(absent); err == nil {
			t.Fatalf("%s: the link's target was created", name)
		}
	}
}
