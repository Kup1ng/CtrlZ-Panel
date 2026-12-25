package backup

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostexec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// The two shell scripts of this package run in a container and on the server, so their tests need `sh` and the coreutils they use;
// where those are missing the test says so and skips, and GitHub runs it on Linux.
func needSh(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the scripts run on Linux; sync of a file is not supported by the shell tools of Windows")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	for _, tool := range []string{"cmp", "find", "wc", "cp", "mv", "sync"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s", tool)
		}
	}
	return sh
}

func runScript(t *testing.T, sh string, script []byte, env []string, args ...string) (string, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "script.sh")
	if err := os.WriteFile(path, script, 0o755); err != nil {
		t.Fatal(err)
	}
	// Only the host tool's own Runner may start `sh` (the exec lint), and it gives the program a fixed environment, so the variables of
	// the test are exported by a wrapper shell that then execs the script. Only standard output comes back.
	var pre strings.Builder
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		pre.WriteString("export " + k + "=" + shQuote(v) + "\n")
	}
	out, err := hostexec.Runner{}.Run(context.Background(), "sh", append([]string{"-c", pre.String() + `exec sh "$@"`, "_", path}, args...)...)
	return string(out), err
}

// shQuote single-quotes a value for the wrapper shell.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// archive.sh (9.2): without `.on` a segment is dropped with success; with it, a copy lands under its name; the same file again is
// success and another one under the same name fails; past the limit the segment is dropped and `.gap` is written; a name that is
// not a WAL name is refused.
func TestArchiveScript(t *testing.T) {
	sh := needSh(t)
	dir := t.TempDir()
	src := filepath.Join(t.TempDir(), "seg")
	os.WriteFile(src, []byte("content"), 0o600)
	env := []string{"CTRLZ_WALARCHIVE=" + dir, "CTRLZ_WALARCHIVE_LIMIT=2"}
	run := func(name string) error {
		_, err := runScript(t, sh, ArchiveScript(), env, src, name)
		return err
	}
	if err := run(seg3); err != nil {
		t.Fatalf("without .on: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, seg3)); err == nil {
		t.Fatal("a segment was kept with no recipient")
	}
	os.WriteFile(filepath.Join(dir, ".on"), nil, 0o644)
	if err := run(seg3); err != nil {
		t.Fatalf("with .on: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, seg3)); string(b) != "content" {
		t.Fatalf("copy: %q", b)
	}
	if err := run(seg3); err != nil {
		t.Fatalf("the same file again: %v", err)
	}
	os.WriteFile(src, []byte("another"), 0o600)
	if err := run(seg3); err == nil {
		t.Fatal("other content under a queued name succeeded")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, seg3)); string(b) != "content" {
		t.Fatal("the queued file was replaced")
	}
	if err := run(seg4); err != nil {
		t.Fatal(err)
	}
	// Two are queued: the limit. The third is dropped with success and `.gap` is made; the fourth is dropped without a look.
	if err := run("000000010000000000000005"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".gap")); err != nil {
		t.Fatal("no .gap at the limit")
	}
	if _, err := os.Stat(filepath.Join(dir, "000000010000000000000005")); err == nil {
		t.Fatal("a segment past the limit was kept")
	}
	if err := run("000000010000000000000006"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"../x", ".hidden", "a b", "x;y"} {
		if err := run(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// No temporary file is left behind by any of it.
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".tmp.") {
			t.Fatalf("temporary file left: %s", e.Name())
		}
	}
}

// The embedded script and the one B0 puts in the Compose tree are one file. Until B0 adds it the check has nothing to compare.
func TestArchiveScriptMatchesCompose(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "compose", "postgres", "archive.sh"))
	if err != nil {
		t.Skip("package B0 has not put archive.sh in deploy/compose/postgres yet")
	}
	if !bytes.Equal(b, ArchiveScript()) {
		t.Fatal("deploy/compose/postgres/archive.sh differs from internal/hostops/backup/archive.sh")
	}
}

// pull-gate.sh (9.5): an exact ack is written to one file; any other form is refused and writes nothing; every other command goes to
// rrsync, read only, on the repository, and nothing the client sent reaches a shell.
func TestPullGate(t *testing.T) {
	sh := needSh(t)
	home := t.TempDir()
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "rrsync"), []byte("#!/bin/sh\necho \"rrsync $*\"\n"), 0o755)
	ack := filepath.Join(home, "ack")
	hash := strings.Repeat("ab", 32)
	gate := func(cmd string) (string, error) {
		return runScript(t, sh, PullGateScript(), []string{"CTRLZ_PULL_ACK=" + ack, "CTRLZ_BACKUP_DIR=/repo", "SSH_ORIGINAL_COMMAND=" + cmd, "PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")})
	}
	if _, err := gate(AckLine(42, hash)); err != nil {
		t.Fatalf("a good ack: %v", err)
	}
	if b, _ := os.ReadFile(ack); string(b) != "ack 42 "+hash+"\n" {
		t.Fatalf("ack file: %q", b)
	}
	good := string(mustRead(t, ack))
	for _, bad := range []string{
		"ack 42", "ack 42 " + hash + " extra", "ack 4x " + hash, "ack 42 " + strings.ToUpper(hash), "ack 42 " + hash[:63], "ack 1234567890123 " + hash,
		"ack  42  " + hash + "; touch " + filepath.Join(home, "pwn"), "ack $(touch " + filepath.Join(home, "pwn") + ") " + hash,
	} {
		if _, err := gate(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
		if string(mustRead(t, ack)) != good {
			t.Errorf("%q changed the ack file", bad)
		}
		if _, err := os.Stat(filepath.Join(home, "pwn")); err == nil {
			t.Fatalf("%q reached a shell", bad)
		}
	}
	out, err := gate("rsync --server --sender -vlogDtpre.iLsfxCIvu . /repo/base/")
	if err != nil || !strings.Contains(out, "rrsync -ro /repo") {
		t.Fatalf("a read: %q %v", out, err)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The ack counts only when the catalog has that line with that hash (9.5): a pull that starts and never ends counts for nothing, and
// a file that is a link, is long, or is of another form counts for nothing either.
func TestReadAck(t *testing.T) {
	r := newRig(t)
	r.queue(seg3, "x")
	if _, err := r.env.WALRun(testCtx()); err != nil {
		t.Fatal(err)
	}
	rep := r.verify()
	last, hash, _ := rep.Chain.Last()
	dir := t.TempDir()
	path := filepath.Join(dir, "ack")
	write := func(s string) { os.Remove(path); os.WriteFile(path, []byte(s), 0o644) }
	write(AckLine(last.N, hash) + "\n")
	if l, ok := ReadAck(path, rep.Chain); !ok || l.N != last.N {
		t.Fatalf("a good ack: %v %v", l, ok)
	}
	for name, content := range map[string]string{
		"another hash":  AckLine(last.N, strings.Repeat("0", 64)) + "\n",
		"a later line":  AckLine(last.N+1, hash) + "\n",
		"a line below":  AckLine(0, hash) + "\n",
		"a long file":   AckLine(last.N, hash) + "\n" + strings.Repeat(" ", 100),
		"a second line": AckLine(last.N, hash) + "\nack 1 " + hash + "\n",
		"another form":  "ack " + hash + "\n",
		"empty":         "",
	} {
		write(content)
		if _, ok := ReadAck(path, rep.Chain); ok {
			t.Errorf("%s: counted", name)
		}
	}
	if _, ok := ReadAck(filepath.Join(dir, "missing"), rep.Chain); ok {
		t.Error("a missing file counted")
	}
	// A link at the name, to a good file, counts for nothing. Where the system cannot make links the case has nothing to test.
	good := filepath.Join(dir, "good")
	os.WriteFile(good, []byte(AckLine(last.N, hash)+"\n"), 0o644)
	os.Remove(path)
	if err := os.Symlink(good, path); err == nil {
		if _, ok := ReadAck(path, rep.Chain); ok {
			t.Error("a link counted")
		}
	}
	_ = catalog.Genesis
}
