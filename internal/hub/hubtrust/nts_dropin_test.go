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

// dropInLine reads the ExecStartPost line of the chrony drop-in.
func dropInLine(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "chrony", "ctrlz-nts-started.conf"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "ExecStartPost="); ok {
			return rest
		}
	}
	t.Fatal("no ExecStartPost line in the drop-in")
	return ""
}

// HA-r1-3: the mark is made by a plain touch, with no shell, in a directory of its own that is not the NTS directory. A shell
// redirection cannot make a name safe that someone else controls (it follows a link to a FIFO or a device), so the safety is in who can
// write the directory, and the hub container gets it read-only.
// Fails if: the line loses the "!" (the packaged Ubuntu chrony.service runs ExecStartPost as _chrony, so the touch is refused and the "-" hides it), goes back to a shell, or the mark is put back in the directory the hub container writes.
func TestDropInIsAPlainTouchInARootsDirectory(t *testing.T) {
	line := dropInLine(t)
	fields := strings.Fields(line)
	if len(fields) != 3 || fields[0] != "-!/usr/bin/touch" || fields[1] != "--" || filepath.Base(fields[2]) != hubtrust.NTSStartedFile {
		t.Fatalf("the ExecStartPost line is not a plain touch of the mark, or lacks the \"!\" that makes it run as root (the packaged chrony unit sets User=_chrony, which cannot write the root-owned directory): %q", line)
	}
	if strings.Contains(line, "sh ") || strings.ContainsAny(line, "$;<>|&") {
		t.Fatalf("the ExecStartPost line runs a shell: %q", line)
	}
	if got := filepath.Base(filepath.Dir(fields[2])); got != "nts-mark" {
		t.Fatalf("the mark is in %q, not in a directory of its own", got)
	}
	compose, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(compose), "../../deploy/chrony/nts-mark:/var/lib/ctrlz/nts-mark:ro") {
		t.Fatal("the hub does not get the mark's directory read-only")
	}
}

// The command the host runs makes the mark when it is absent and moves its time when it is there.
func TestDropInCreatesTheMarkAndMovesItsTime(t *testing.T) {
	_, err := exec.LookPath("touch")
	if err != nil {
		t.Skip("no touch on this host")
	}
	mark := filepath.Join(t.TempDir(), hubtrust.NTSStartedFile)
	run := func() {
		t.Helper()
		if out, err := exec.Command("touch", "--", filepath.ToSlash(mark)).CombinedOutput(); err != nil {
			t.Fatalf("touch failed: %v: %s", err, out)
		}
	}
	run()
	fi, err := os.Lstat(mark)
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("the mark was not made as a regular file: %v", err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(mark, old, old); err != nil {
		t.Fatal(err)
	}
	run()
	fi, err = os.Lstat(mark)
	if err != nil || !fi.ModTime().After(old.Add(30*time.Minute)) {
		t.Fatalf("a start did not move the time of the mark: %v", err)
	}
}

// HA-r1-3: with no MarkDir the hub reads no mark: a name with no directory would be the working directory's.
func TestNoMarkDirReadsNoMark(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile(filepath.Join(dir, hubtrust.NTSStartedFile), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	fresh := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(dir, hubtrust.NTSStartedFile), fresh, fresh); err != nil {
		t.Fatal(err)
	}
	al := &resolvingAlerts{}
	now := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	n := &hubtrust.NTS{CA: newCA(t, now), Dir: dir, Hosts: "hub.example.net", Now: func() time.Time { return now }, Alerts: al}
	if _, err := n.Ensure(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(al.ended) != 0 {
		t.Fatalf("a mark in the working directory ended the alert: %v", al.ended)
	}
}
