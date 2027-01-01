package lint_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// `host-compose.sh admin` is the host tool's only way to ctrlz-admin, so a command the tool calls and the script refuses stops it at the
// first call. `ctrlz upgrade` (p7-admin-ops 10.4) reads `nodes` and raises a target with `node-target`; the test runs the verb against a
// stub docker, so no container is needed.
func TestHostComposeAdminPassesTheCommandsOfTheHostTool(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		git := `C:\Program Files\Git\usr\bin\sh.exe`
		if _, statErr := os.Stat(git); statErr != nil {
			t.Skip("no sh on PATH")
		}
		sh = git
	}
	bin, work := t.TempDir(), t.TempDir()
	envFile := filepath.Join(work, "compose.env")
	if err := os.WriteFile(envFile, []byte("X=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The stub echoes its arguments, so the test sees what would have reached the container.
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte("#!/bin/sh\necho \"ARGS: $*\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "scripts", "host-compose.sh"))
	run := func(args ...string) (int, string) {
		cmd := exec.Command(sh, append([]string{script, "admin"}, args...)...)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "CTRLZ_COMPOSE_ENV="+filepath.ToSlash(envFile))
		b, err := cmd.CombinedOutput()
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(b)
		} else if err != nil {
			t.Fatal(err)
		}
		return 0, string(b)
	}
	for _, args := range [][]string{{"bundles", "--json"}, {"trust"}, {"nodes"}, {"node-target", "00000000-0000-4000-8000-0000000000a1", "4"}, {"node-target", "00000000-0000-4000-8000-0000000000a1", "--clear"}} {
		code, out := run(args...)
		if code != 0 || !strings.Contains(out, "ctrlz-admin "+strings.Join(args, " ")) {
			t.Errorf("admin %v: exit %d, %q", args, code, out)
		}
	}
	// Anything else stays refused: the verb is no way to run any command of the admin container.
	if code, out := run("reset-password", "--user", "x"); code != 2 || strings.Contains(out, "ARGS") {
		t.Errorf("a command outside the list: exit %d, %q", code, out)
	}
}
