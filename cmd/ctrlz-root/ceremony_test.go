package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// asProgram runs this test binary as ctrlz-root (TestMain) and returns its exit status and error output.
func asProgram(t *testing.T, args ...string) (int, string) {
	t.Helper()
	return outcome(t, exec.Command(os.Args[0], args...))
}

// outcome runs cmd, in which every ctrlz-root that starts is this test binary, and returns its exit status and error output.
func outcome(t *testing.T, cmd *exec.Cmd) (int, string) {
	t.Helper()
	cmd.Env = append(os.Environ(), "CTRLZ_AS_ROOT=1")
	var errw bytes.Buffer
	cmd.Stderr = &errw
	err := cmd.Run()
	if err == nil {
		return 0, errw.String()
	}
	ee, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("%s cannot be run: %v", cmd.Path, err)
	}
	return ee.ExitCode(), errw.String()
}

// The messages name the program the owner typed: `ctrlz root` is not a command of a machine that holds only the release
// files. Mutation: a main that leaves Env.Prog empty.
func TestItNamesItselfInItsMessages(t *testing.T) {
	code, msg := asProgram(t)
	if code != 2 || !strings.Contains(msg, "usage: ctrlz-root keygen --out FILE") || strings.Contains(msg, "ctrlz root") {
		t.Errorf("no command: exit %d, %q", code, msg)
	}
	if code, msg = asProgram(t, "keygen"); code != 2 || !strings.HasPrefix(msg, "ctrlz-root keygen: ") {
		t.Errorf("keygen with no --out: exit %d, %q", code, msg)
	}
}

// The lab's ceremony (scripts/vmlab/lab-root.sh), which the lab runs on its client machine with the release's ctrlz-root,
// run here with this program as the tool. The lab's other tests put a stand-in in its place, so a flag or a file name that
// the program does not take would first be seen with four machines booted. Mutations caught: a command of the script that
// the program refuses, and a file the lab copies back that the ceremony no longer writes under that name.
func TestTheLabCeremonyRunsOnThisProgram(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	sh, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("bash is needed to run the lab's ceremony: %v", err)
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "vmlab", "lab-root.sh"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	at := func(p ...string) string { return filepath.ToSlash(filepath.Join(append([]string{dir}, p...)...)) }
	if err := os.Mkdir(at("pubs"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The two public halves `ctrlz-host keys` writes on the panel.
	for _, n := range []string{"policy_key_pub", "catalog_key_pub"} {
		if code, msg := asProgram(t, "keygen", "--out", at(n+".key"), "--i-understand-online"); code != 0 {
			t.Fatalf("keygen: exit %d, %q", code, msg)
		}
		if err := os.Rename(at(n+".key.pub"), at("pubs", n)); err != nil {
			t.Fatal(err)
		}
	}
	// The runner of this test may have a Docker socket, as the lab's runner does; the client machine passes no override.
	code, msg := outcome(t, exec.Command(sh, filepath.ToSlash(script), filepath.ToSlash(self), at("pubs"), at("out"), "--i-understand-online"))
	if code != 0 {
		t.Fatalf("lab-root.sh: exit %d, %q", code, msg)
	}
	root, err := trust.ReadRootFile(at("out", trust.RootFile))
	if err != nil || root.Version != 1 {
		t.Fatalf("root.json: version %v, %v", root.GetVersion(), err)
	}
	for _, n := range []string{"root-2.json", "root-nohostkey.json"} {
		if _, err := trust.ReadEnvelopeFile(at("out", n)); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	// What step_install_panel copies back to the runner, which signs the bundles with these.
	for _, n := range []string{"root-1.key", "root-2.key", "catalog_offline.key", "catalog_offline.key.pub"} {
		if _, err := os.Stat(at("out", n)); err != nil {
			t.Errorf("the ceremony wrote no %s: %v", n, err)
		}
	}
}
