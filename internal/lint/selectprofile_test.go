package lint_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
)

// TestSelectProfileForceKeepsTheOldEnv (round 17 fix gate, admin-r17-25): the marker error of Compose and the
// README send an install that is upgrading to `scripts/select-profile.sh --force`, which writes the whole .env
// again from .env.example and a profile. The host names, ports and secret directory of that install were lost
// with no way back, so the script keeps the old file first, under the first free name, and never overwrites a
// backup. The script runs in a scratch tree that has only the files it reads.
func TestSelectProfileForceKeepsTheOldEnv(t *testing.T) {
	tree, write, run, read := selectProfileTree(t)
	// A first run writes the file and keeps nothing: there was nothing to keep.
	if out, err := run("small"); err != nil {
		t.Fatalf("the first run failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(tree, "deploy", "compose", ".env.bak")); err == nil {
		t.Error("a backup was made although there was no .env to keep")
	}
	// An operator's own values, then --force: the values are in the backup and the new file is the template.
	write("deploy/compose/.env", "CTRLZ_PANEL_HOST=panel.example.org\nCTRLZ_SECRETS_DIR=/srv/secrets\n")
	if out, err := run("small"); err == nil {
		t.Fatalf("an existing .env was replaced without --force:\n%s", out)
	}
	if got := read("deploy/compose/.env"); !strings.Contains(got, "panel.example.org") {
		t.Fatalf("a refused run changed the .env: %q", got)
	}
	if out, err := run("small", "--force"); err != nil || !strings.Contains(out, ".env.bak") {
		t.Fatalf("--force failed or did not say where the old file went: %v\n%s", err, out)
	}
	if got := read("deploy/compose/.env.bak"); !strings.Contains(got, "panel.example.org") || !strings.Contains(got, "/srv/secrets") {
		t.Errorf("the backup does not hold the operator's values: %q", got)
	}
	if got := read("deploy/compose/.env"); strings.Contains(got, "panel.example.org") || !strings.Contains(got, "panel.localhost") {
		t.Errorf("the new .env is not the template: %q", got)
	}
	// A second --force keeps the first backup and writes the next name.
	write("deploy/compose/.env", "CTRLZ_PANEL_HOST=second.example.org\n")
	if out, err := run("small", "--force"); err != nil {
		t.Fatalf("the second --force failed: %v\n%s", err, out)
	}
	if got := read("deploy/compose/.env.bak"); !strings.Contains(got, "panel.example.org") {
		t.Errorf("the first backup was overwritten: %q", got)
	}
	if got := read("deploy/compose/.env.bak.2"); !strings.Contains(got, "second.example.org") {
		t.Errorf("the second backup is not the file that was replaced: %q", got)
	}
}

// selectProfileTree is a scratch tree with select-profile.sh, a template and the three profiles. run reads the memory of the
// file the test names by write("meminfo", ...), never of the machine the test runs on.
func selectProfileTree(t *testing.T) (tree string, write func(rel, content string), run func(args ...string) (string, error), read func(rel string) string) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		git := `C:\Program Files\Git\usr\bin\sh.exe`
		if _, statErr := os.Stat(git); statErr != nil {
			t.Skip("no sh on PATH")
		}
		sh = git
	}
	tree = t.TempDir()
	write = func(rel, content string) {
		p := filepath.Join(tree, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	script, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "select-profile.sh"))
	if err != nil {
		t.Fatal(err)
	}
	write("scripts/select-profile.sh", strings.ReplaceAll(string(script), "\r\n", "\n"))
	write("deploy/compose/.env.example", "CTRLZ_PANEL_HOST=panel.localhost\n")
	for _, p := range hostcheck.Profiles() {
		write("deploy/compose/profiles/"+p+".env", "CTRLZ_PROFILE="+p+"\n")
	}
	write("meminfo", "MemTotal:       16000000 kB\n")
	run = func(args ...string) (string, error) {
		cmd := exec.Command(sh, append([]string{filepath.ToSlash(filepath.Join(tree, "scripts", "select-profile.sh"))}, args...)...)
		cmd.Env = append(os.Environ(), "CTRLZ_MEMINFO="+filepath.ToSlash(filepath.Join(tree, "meminfo")))
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	read = func(rel string) string {
		b, err := os.ReadFile(filepath.Join(tree, filepath.FromSlash(rel)))
		if err != nil {
			return "<" + err.Error() + ">"
		}
		return string(b)
	}
	return tree, write, run, read
}

// The script chooses by the rule of `ctrlz install` (internal/hostcheck): at both sides of each edge, with no name and with each
// name, it writes the profile ChooseProfile writes and refuses where that refuses.
//
// Mutations: an edge of the script other than the one of profile.go; a larger profile taken because it was named; the floor
// left out.
func TestSelectProfileFollowsTheRuleOfTheInstall(t *testing.T) {
	_, write, run, read := selectProfileTree(t)
	for _, mem := range []int64{
		hostcheck.MiniMinMemKiB - 1, hostcheck.MiniMinMemKiB, 6067412,
		hostcheck.MinMemKiB - 1, hostcheck.MinMemKiB, hostcheck.StandardMinMemKiB - 1, hostcheck.StandardMinMemKiB,
	} {
		for _, name := range append([]string{""}, hostcheck.Profiles()...) {
			write("meminfo", fmt.Sprintf("MemFree: 1 kB\nMemTotal:       %d kB\n", mem))
			want, refusal := hostcheck.ChooseProfile(name, mem)
			args := []string{"--force"}
			if name != "" {
				args = append(args, name)
			}
			// A fresh tree has no .env, so nothing is kept.
			write("deploy/compose/.env", "")
			out, err := run(args...)
			if refusal != nil {
				if err == nil {
					t.Errorf("%d KiB, %q: taken, the install refuses it:\n%s", mem, name, out)
				}
				continue
			}
			if err != nil || !strings.Contains(read("deploy/compose/.env"), "\nCTRLZ_PROFILE="+want+"\n") {
				t.Errorf("%d KiB, %q: want %s: %v\n%s", mem, name, want, err, out)
			}
		}
	}
}

// --force over an .env that names a profile keeps it when none is given, on a host whose memory would choose another or none:
// an existing server keeps the profile it has.
//
// Mutations: the kept profile ignored; the kept profile judged against the memory; a name that is no profile kept.
func TestSelectProfileKeepsTheProfileOfAnExistingServer(t *testing.T) {
	_, write, run, read := selectProfileTree(t)
	write("meminfo", "MemTotal:       6067412 kB\n")
	write("deploy/compose/.env", "CTRLZ_PROFILE=small\n")
	for _, args := range [][]string{{"--force"}, {"--force", "small"}} {
		if out, err := run(args...); err != nil || !strings.Contains(read("deploy/compose/.env"), "\nCTRLZ_PROFILE=small\n") {
			t.Errorf("%v over a server that runs small: %v\n%s", args, err, out)
		}
	}
	if out, err := run("--force", "standard"); err == nil {
		t.Errorf("a larger profile than the memory allows was taken over a server that runs small:\n%s", out)
	}
	write("deploy/compose/.env", "CTRLZ_PROFILE=huge\n")
	if out, err := run("--force"); err != nil || !strings.Contains(read("deploy/compose/.env"), "\nCTRLZ_PROFILE=mini\n") {
		t.Errorf("an .env with no known profile: want the one of the memory: %v\n%s", err, out)
	}
}
