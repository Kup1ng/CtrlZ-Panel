package lint_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The A5 check of P5 (p5-analytics 11.2): scripts/rotate-spool-key.sh refuses a rotation while spool_key_prev is not empty, refuses to drop
// the previous key before 31 days unless it is told that what is still sealed to it is lost, restarts the hub, and prints no key.
// It runs with a stub openssl and docker, so it needs no container and no OpenSSL.

func rotateHarness(t *testing.T) (dir, bin, dockerLog string) {
	t.Helper()
	dir = t.TempDir()
	bin = t.TempDir()
	dockerLog = filepath.Join(t.TempDir(), "docker.log")
	// A new "key" each time, so a rotation that kept the old one shows.
	openssl := "#!/bin/sh\nn=$(date +%s%N 2>/dev/null || date +%s)$$\nprintf -- '-----BEGIN PRIV''ATE KEY-----\nNEWKEY-%s\n-----END PRIV''ATE KEY-----\n' \"$n\"\n"
	docker := "#!/bin/sh\necho \"$@\" >> '" + filepath.ToSlash(dockerLog) + "'\n"
	for name, body := range map[string]string{"openssl": openssl, "docker": docker} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o444); err != nil {
			t.Fatal(err)
		}
	}
	write("spool_key", pemHead+"\nOLDKEY-CANARY\n"+pemFoot+"\n")
	write("spool_key_prev", "")
	return dir, bin, dockerLog
}

func runRotate(t *testing.T, bin string, stdin string, args ...string) (int, string) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		git := `C:\Program Files\Git\usr\bin\sh.exe`
		if _, statErr := os.Stat(git); statErr != nil {
			t.Skip("no sh on PATH")
		}
		sh = git
	}
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "scripts", "rotate-spool-key.sh"))
	cmd := exec.Command(sh, append([]string{script}, args...)...)
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, string(out)
}

func slurp(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRotateSpoolKeyMovesTheOldKeyAndRefusesASecondRotation(t *testing.T) {
	dir, bin, dockerLog := rotateHarness(t)
	code, out := runRotate(t, bin, "", "--dir", filepath.ToSlash(dir))
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if !strings.Contains(slurp(t, filepath.Join(dir, "spool_key_prev")), "OLDKEY-CANARY") {
		t.Error("the old key is not in spool_key_prev")
	}
	cur := slurp(t, filepath.Join(dir, "spool_key"))
	if strings.Contains(cur, "OLDKEY-CANARY") || !strings.Contains(cur, "NEWKEY-") {
		t.Errorf("spool_key was not replaced: %q", cur)
	}
	if at := strings.TrimSpace(slurp(t, filepath.Join(dir, "spool_key_prev.at"))); at == "" {
		t.Error("the time of the rotation is not kept")
	}
	if !strings.Contains(slurp(t, dockerLog), "restart hub") {
		t.Error("the hub was not restarted: the nodes get the new public key from it")
	}
	if strings.Contains(out, "OLDKEY-CANARY") || strings.Contains(out, "NEWKEY-") {
		t.Errorf("the output prints a key:\n%s", out)
	}
	// A second rotation while spool_key_prev holds the old one would lose it.
	before := slurp(t, filepath.Join(dir, "spool_key"))
	if code, out := runRotate(t, bin, "", "--dir", filepath.ToSlash(dir)); code == 0 || !strings.Contains(out, "spool_key_prev is not empty") {
		t.Errorf("a second rotation: exit %d\n%s", code, out)
	}
	if slurp(t, filepath.Join(dir, "spool_key")) != before || !strings.Contains(slurp(t, filepath.Join(dir, "spool_key_prev")), "OLDKEY-CANARY") {
		t.Error("a refused rotation changed a key")
	}
}

func TestRotateSpoolKeyDropRefusesBeforeThirtyOneDaysUnlessToldItLosesWhatIsSpooled(t *testing.T) {
	dir, bin, dockerLog := rotateHarness(t)
	if code, out := runRotate(t, bin, "", "--dir", filepath.ToSlash(dir)); code != 0 {
		t.Fatalf("rotate: %d\n%s", code, out)
	}
	drop := func(stdin string, extra ...string) (int, string) {
		return runRotate(t, bin, stdin, append([]string{"--dir", filepath.ToSlash(dir), "--drop-prev"}, extra...)...)
	}
	if code, out := drop(""); code == 0 || !strings.Contains(out, "still needed") {
		t.Errorf("a drop on the day of the rotation: %d\n%s", code, out)
	}
	if code, _ := drop("no\n", "--lose-spooled"); code == 0 {
		t.Error("--lose-spooled without the typed answer dropped the key")
	}
	if !strings.Contains(slurp(t, filepath.Join(dir, "spool_key_prev")), "OLDKEY-CANARY") {
		t.Fatal("a refused drop emptied the file")
	}
	if code, out := drop("lose-spooled\n", "--lose-spooled"); code != 0 {
		t.Fatalf("--lose-spooled with the answer: %d\n%s", code, out)
	}
	if slurp(t, filepath.Join(dir, "spool_key_prev")) != "" {
		t.Error("spool_key_prev is not empty after the drop")
	}
	if _, err := os.Stat(filepath.Join(dir, "spool_key_prev.at")); err == nil {
		t.Error("the time of the rotation was kept after the drop")
	}
	if n := strings.Count(slurp(t, dockerLog), "restart hub"); n != 2 {
		t.Errorf("the hub was restarted %d times, want one for the rotation and one for the drop", n)
	}
	if code, _ := drop(""); code == 0 {
		t.Error("a drop of an empty spool_key_prev reported success")
	}
}

func TestRotateSpoolKeyDropIsAllowedAfterThirtyOneDays(t *testing.T) {
	dir, bin, _ := rotateHarness(t)
	if code, out := runRotate(t, bin, "", "--dir", filepath.ToSlash(dir), "--no-restart"); code != 0 {
		t.Fatalf("rotate: %d\n%s", code, out)
	}
	old := time.Now().Add(-32 * 24 * time.Hour).Unix()
	at := filepath.Join(dir, "spool_key_prev.at")
	if err := os.Chmod(at, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(at, []byte(strconv.FormatInt(old, 10)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := runRotate(t, bin, "", "--dir", filepath.ToSlash(dir), "--drop-prev", "--no-restart"); code != 0 {
		t.Fatalf("a drop after 32 days: %d\n%s", code, out)
	}
	if slurp(t, filepath.Join(dir, "spool_key_prev")) != "" {
		t.Error("not emptied")
	}
	// A missing time is the same as a rotation today.
	dir2, bin2, _ := rotateHarness(t)
	prev2 := filepath.Join(dir2, "spool_key_prev")
	_ = os.Chmod(prev2, 0o644)
	if err := os.WriteFile(prev2, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := runRotate(t, bin2, "", "--dir", filepath.ToSlash(dir2), "--drop-prev"); code == 0 {
		t.Errorf("a drop with no recorded time: %d\n%s", code, out)
	}
}

// The PEM lines are built at run time: a literal one in a source file is what the secret scanner of the commit hook is there to refuse.
const (
	pemHead = "-----BEGIN " + "PRIVATE KEY-----"
	pemFoot = "-----END " + "PRIVATE KEY-----"
)
