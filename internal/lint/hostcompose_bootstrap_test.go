package lint_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// install step 7 (p6-ops 9.3) runs `host-compose.sh admin-bootstrap OUT`. The admin container is read-only and its image has no /tmp
// and no rm, so the first version of the verb never made an admin and install still ended with exit 0 (O10-r1-1, O10-r1-6). The
// second passed the password through the inbox, which the worker also mounts (O10-r1-7 of round 2): the verb now gives a one-off
// admin container a private directory of root's. These tests run the verb against a stub docker on the PATH, so no container is needed.

// bootstrapRun runs the verb with the stub in a mode: ok (the container writes the password file in the directory it was given),
// exists, fail, link (a compromised container leaves a link at the file's name) or extra (a second entry beside the file). It returns
// the exit code, what the script printed, and the places the test looks at.
type bootstrapResult struct {
	code         int
	out          string
	outFile      string
	inbox        string
	runDir       string // where the verb makes its private directory
	secretTarget string
	seenDir      string // the file the stub writes the directory it was given and its mode to
}

func bootstrapRun(t *testing.T, mode string) bootstrapResult {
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
	r := bootstrapResult{
		inbox:        filepath.Join(work, "inbox"),
		runDir:       filepath.Join(work, "run"),
		secretTarget: filepath.Join(work, "root.json"),
		seenDir:      filepath.Join(work, "seen"),
		outFile:      filepath.Join(work, "bootstrap-password"),
	}
	for _, d := range []string{r.inbox, r.runDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(r.secretTarget, []byte("{\"trusted\":true}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	envFile := filepath.Join(work, "compose.env")
	if err := os.WriteFile(envFile, []byte("X=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The stub answers like ctrlz-admin run in a one-off container: the directory after -v is mounted at /out, and the container
	// writes /out/otp. It records the directory and its mode, and touches the inbox never: a stub that wrote there would fail the
	// test of the inbox below.
	docker := `#!/bin/sh
dir=
prev=
for a in "$@"; do
  [ "$prev" = "-v" ] && dir=${a%:/out}
  prev=$a
done
[ -n "$dir" ] || { echo "stub docker: no -v" >&2; exit 64; }
f="$dir/otp"
ls -ld "$dir" > "$FAKE_SEEN"
echo "$dir" >> "$FAKE_SEEN"
case "$FAKE_MODE" in
  ok) printf 'one-time password: CANARY-PASSWORD\n' > "$f"; echo "admin created" >&2 ;;
  exists) echo "ctrlz-admin: an admin already exists" >&2; exit 1 ;;
  fail) echo "ctrlz-admin: --out-file: the file cannot be created" >&2; exit 1 ;;
  link) ln -s "$FAKE_TARGET" "$f" ;;
  extra) printf 'one-time password: CANARY-PASSWORD\n' > "$f"; printf x > "$dir/other" ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(docker), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "scripts", "host-compose.sh"))
	cmd := exec.Command(sh, script, "admin-bootstrap", filepath.ToSlash(r.outFile))
	cmd.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"CTRLZ_COMPOSE_ENV="+filepath.ToSlash(envFile), "CTRLZ_INBOX_DIR="+filepath.ToSlash(r.inbox),
		"CTRLZ_RUN_DIR="+filepath.ToSlash(r.runDir), "CTRLZ_BOOTSTRAP_UID="+currentUID(t),
		"FAKE_MODE="+mode, "FAKE_TARGET="+filepath.ToSlash(r.secretTarget), "FAKE_SEEN="+filepath.ToSlash(r.seenDir))
	b, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); ok {
		r.code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	r.out = string(b)
	return r
}

// currentUID is the uid the verb hands the private directory to: the test is no root, so it is its own. Windows has no uid, and
// chown there changes nothing (the verb's modes are asserted on Linux only).
func currentUID(t *testing.T) string {
	t.Helper()
	if u := os.Getuid(); u >= 0 {
		return strconv.Itoa(u)
	}
	return "0"
}

func TestAdminBootstrapVerbCopiesThePasswordFromAPrivateDirectoryToOut(t *testing.T) {
	r := bootstrapRun(t, "ok")
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.out)
	}
	if got := slurp(t, r.outFile); got != "one-time password: CANARY-PASSWORD\n" {
		t.Errorf("OUT holds %q", got)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(r.outFile); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("OUT mode: %v, %v", fi, err)
		}
	}
	if strings.Contains(r.out, "CANARY-PASSWORD") {
		t.Error("the verb printed the password")
	}
	// The directory the container wrote in is root's own, under the run directory (never the inbox the worker mounts), closed to
	// everyone else, and gone when the verb ends.
	seen := strings.Split(strings.TrimSpace(slurp(t, r.seenDir)), "\n")
	if len(seen) != 2 {
		t.Fatalf("the stub saw %v", seen)
	}
	dir := seen[1]
	// (The paths are compared by their last two names: Git Bash on Windows spells the same directory another way.)
	if !strings.HasPrefix(filepath.Base(dir), "ctrlz-bootstrap.") || filepath.Base(filepath.Dir(dir)) != filepath.Base(r.runDir) {
		t.Errorf("the password directory %q is not made under the run directory %q", dir, r.runDir)
	}
	if filepath.Base(filepath.Dir(dir)) == filepath.Base(r.inbox) {
		t.Error("the password went through the inbox")
	}
	if runtime.GOOS != "windows" && !strings.HasPrefix(seen[0], "drwx------") {
		t.Errorf("the private directory is not 0700: %s", seen[0])
	}
	if _, err := os.Lstat(dir); err == nil {
		t.Error("the private directory was left behind")
	}
	if ents, _ := os.ReadDir(r.inbox); len(ents) != 0 {
		t.Errorf("the inbox holds %d entries after the verb", len(ents))
	}
}

// Exit 10 is the one code install step 7 reads as "no failure".
func TestAdminBootstrapVerbTellsAnExistingAdminFromAFailure(t *testing.T) {
	r := bootstrapRun(t, "exists")
	if r.code != 10 {
		t.Fatalf("exit %d, want 10 for an admin that exists\n%s", r.code, r.out)
	}
	if _, err := os.Lstat(r.outFile); err == nil {
		t.Error("a file was made for an admin that already existed")
	}
	r = bootstrapRun(t, "fail")
	if r.code == 0 || r.code == 10 {
		t.Fatalf("exit %d for a container that could not write the file\n%s", r.code, r.out)
	}
	if _, err := os.Lstat(r.outFile); err == nil {
		t.Error("a file was made for a failed bootstrap")
	}
}

// A link the container planted, or an entry beside the file, must never be read through by the root script.
func TestAdminBootstrapVerbRefusesALinkOrAStrangerInThePrivateDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need a Unix host")
	}
	for _, mode := range []string{"link", "extra"} {
		r := bootstrapRun(t, mode)
		if r.code == 0 {
			t.Fatalf("%s: exit 0\n%s", mode, r.out)
		}
		if _, err := os.Lstat(r.outFile); err == nil {
			t.Errorf("%s: OUT was made", mode)
		}
		if fi, err := os.Stat(r.secretTarget); err != nil || fi.Mode().Perm() != 0o644 {
			t.Errorf("%s: the target of the link was changed: %v, %v", mode, fi, err)
		}
		if ents, _ := os.ReadDir(r.runDir); len(ents) != 0 {
			t.Errorf("%s: the run directory holds %d entries after the verb", mode, len(ents))
		}
	}
}
