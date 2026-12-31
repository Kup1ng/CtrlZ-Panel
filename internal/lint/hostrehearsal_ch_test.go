package lint_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The verbs of scripts/host-rehearsal.sh that start the rig's own ClickHouse (J4, 9.13 item 20). They need root and /run/ctrlz-rehearsal, so the test runs the
// paths that need neither (`caps` and the refusals, against a stub docker that logs every call) and reads the text of `ch-start` for what it must never do.
func TestHostRehearsalCHStartArguments(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	bin, work := t.TempDir(), t.TempDir()
	log := filepath.Join(work, "docker.log")
	stub := "#!/bin/sh\necho \"ARGS: $*\" >> '" + filepath.ToSlash(log) + "'\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(repoRoot(t), "scripts", "host-rehearsal.sh")
	script := filepath.ToSlash(scriptPath)
	run := func(args ...string) (int, string) {
		cmd := exec.Command(sh, append([]string{script}, args...)...)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		b, err := cmd.CombinedOutput()
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(b)
		} else if err != nil {
			t.Fatal(err)
		}
		return 0, string(b)
	}
	if code, out := run("caps"); code != 0 || strings.TrimSpace(out) != "clickhouse" {
		t.Errorf("caps: exit %d, %q", code, out)
	}
	for _, bad := range [][]string{
		{"ch-start"}, {"ch-start", "ctrlz/clickhouse-server:2.0.0"}, {"ch-start", "ctrlz/x; reboot", "2304m"}, {"ch-start", "ctrlz/clickhouse-server:2.0.0", "lots"},
		{"ch-start", "ctrlz/clickhouse-server:2.0.0", "2304m --privileged"}, {"ch-start", "ctrlz/clickhouse-server:2.0.0", "2304m"}, // the last has no files below /run/ctrlz-rehearsal
		{"ch-client", "x"}, {"ch-stop", "x"}, {"caps", "x"},
	} {
		if code, out := run(bad...); code != 2 {
			t.Errorf("%v: exit %d, %q", bad, code, out)
		}
	}
	if b, err := os.ReadFile(log); err == nil && len(b) > 0 {
		t.Errorf("a refusal called docker: %s", b)
	}

	raw, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	start := strings.Index(text, "  ch-start)")
	end := strings.Index(text[start:], "\n    ;;\n")
	if start < 0 || end < 0 {
		t.Fatal("ch-start is not in the script")
	}
	verb := text[start : start+end]
	runFrom := strings.Index(verb, "docker run -d")
	runTo := strings.Index(verb, "/ctrlz-entry.sh >/dev/null")
	if runFrom < 0 || runTo < runFrom {
		t.Fatal("the docker run of ch-start is not found")
	}
	runCmd := verb[runFrom:runTo]
	for _, want := range []string{"--network none", "--pull never", "--cap-drop ALL", "--security-opt no-new-privileges", "--entrypoint /bin/sh",
		`-v "$dir/clickhouse/ctrlz.xml:/etc/clickhouse-server/config.d/ctrlz.xml:ro"`, `-v "$dir/clickhouse/users.xml:/etc/clickhouse-server/users.d/ctrlz-users.xml:ro"`,
		`-v "$dir/clickhouse/client.sh:/ctrlz-clickhouse/client.sh:ro"`, `-v "$base/secrets/clickhouse:/run/secrets:ro"`, `-v "$base/ch-entry.sh:/ctrlz-entry.sh:ro"`} {
		if !strings.Contains(runCmd, want) {
			t.Errorf("ch-start lacks %q", want)
		}
	}
	// No published port, no volume or network of the live stack, no docker.sock, no host network, and no password in an argument (the files are mounted).
	for _, bad := range []string{" -p ", "--publish", "--network host", "--network=", "docker.sock", "--privileged", "--volumes-from", "-e ", "--env ", "PASSWORD="} {
		if strings.Contains(runCmd, bad) {
			t.Errorf("ch-start has %q", bad)
		}
	}
	if m := regexp.MustCompile(`--network (\S+)`).FindAllStringSubmatch(runCmd, -1); len(m) != 1 || m[0][1] != "none" {
		t.Errorf("ch-start networks: %v", m)
	}
	for _, mount := range regexp.MustCompile(`-v "([^"]+)"`).FindAllStringSubmatch(runCmd, -1) {
		src := mount[1]
		if !strings.HasPrefix(src, "$dir/") && !strings.HasPrefix(src, "$base/") && !strings.HasPrefix(src, "$chdir/") {
			t.Errorf("a mount from outside the staged tree and the rig's directories: %s", src)
		}
	}
	// Teardown and ch-stop remove the container and the directory, so nothing outlives a killed rehearsal.
	for _, verbName := range []string{"  ch-stop)", "  teardown)"} {
		i := strings.Index(text, verbName)
		j := strings.Index(text[i:], "\n    ;;\n")
		if i < 0 || j < 0 || !strings.Contains(text[i:i+j], `"$chname"`) || !strings.Contains(text[i:i+j], `rm -rf`) || !strings.Contains(text[i:i+j], `"$chdir"`) {
			t.Errorf("%s does not remove the rig's ClickHouse and its directory", strings.TrimSpace(verbName))
		}
	}
}
