package lint_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The two verbs of `host-compose.sh` that a restore uses (p7-admin-ops 9.6 step 10, 9.9): `rotate-endpoint` reaches the api container with ids
// and nothing else, and `admin-oneoff` runs only the three ctrlz-admin commands a restore needs, in a one-off container with standard input
// open. Run against a stub docker, so no container is needed.
func TestHostComposeRestoreVerbs(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	bin, work := t.TempDir(), t.TempDir()
	envFile := filepath.Join(work, "compose.env")
	if err := os.WriteFile(envFile, []byte("X=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte("#!/bin/sh\necho \"ARGS: $*\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "scripts", "host-compose.sh"))
	run := func(args ...string) (int, string) {
		cmd := exec.Command(sh, append([]string{script}, args...)...)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "CTRLZ_COMPOSE_ENV="+filepath.ToSlash(envFile))
		b, err := cmd.CombinedOutput()
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(b)
		} else if err != nil {
			t.Fatal(err)
		}
		return 0, string(b)
	}
	const a, b = "00000000-0000-4000-8000-0000000000a1", "00000000-0000-4000-8000-0000000000b2"
	if code, out := run("rotate-endpoint", a, b); code != 0 || !strings.Contains(out, "exec -T api ctrlz rotate-endpoint "+a+" "+b) {
		t.Errorf("rotate-endpoint: exit %d, %q", code, out)
	}
	for _, bad := range [][]string{{"rotate-endpoint"}, {"rotate-endpoint", a}, {"rotate-endpoint", a, "x; reboot"}, {"rotate-endpoint", a, strings.ToUpper(b)}, {"rotate-endpoint", a, b + "0"}} {
		if code, out := run(bad...); code != 2 || strings.Contains(out, "ARGS") {
			t.Errorf("%v: exit %d, %q", bad, code, out)
		}
	}
	for _, ok := range []string{"audit-verify", "audit-note", "ops-record"} {
		if code, out := run("admin-oneoff", ok); code != 0 || !strings.Contains(out, "run --rm --no-deps -T admin-cli ctrlz-admin "+ok) {
			t.Errorf("admin-oneoff %s: exit %d, %q", ok, code, out)
		}
	}
	if code, out := run("admin-oneoff", "reset-password"); code != 2 || strings.Contains(out, "ARGS") {
		t.Errorf("a command outside the list: exit %d, %q", code, out)
	}
}
