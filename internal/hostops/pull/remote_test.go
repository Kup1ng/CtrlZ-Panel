package pull

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostexec"
)

// recorder is a hostops.Runner that records the program and the arguments, and what was sent on standard input.
type recorder struct {
	calls [][]string
	stdin string
}

func (r *recorder) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return r.RunStdin(ctx, nil, name, args...)
}

func (r *recorder) RunStdin(_ context.Context, in io.Reader, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string{name}, args...))
	if in != nil {
		b, _ := io.ReadAll(in)
		r.stdin = string(b)
	}
	return nil, nil
}

func goodRemote(r *recorder) RsyncRemote {
	return RsyncRemote{Run: r, Host: "backup.example.net", Key: "/root/.ssh/ctrlz-pull", KnownHosts: "/root/.ssh/ctrlz-known"}
}

// Every value that reaches an rsync or ssh command line was judged first: a name that could add an option or a command is refused
// before anything starts.
func TestRsyncRemoteJudgesItsArguments(t *testing.T) {
	r := &recorder{}
	rm := goodRemote(r)
	ctx := context.Background()
	if err := rm.FetchCatalog(ctx, "/var/backups/copy/.incoming-1/catalog"); err != nil {
		t.Fatal(err)
	}
	if err := rm.FetchObjects(ctx, []string{"base/base-20261201T100000Z-1.zst.age", "wal/00000001/000000010000000000000003.zst.age"}, "/var/backups/copy/.incoming-1/objects", 1<<30); err != nil {
		t.Fatal(err)
	}
	if err := rm.Ack(ctx, 42, strings.Repeat("ab", 32)); err != nil {
		t.Fatal(err)
	}
	if want := strings.Join([]string{"base/base-20261201T100000Z-1.zst.age", "wal/00000001/000000010000000000000003.zst.age", ""}, "\n"); r.stdin != want {
		t.Fatalf("the object list on standard input: %q", r.stdin)
	}
	if len(r.calls) != 3 || r.calls[0][0] != "sh" || r.calls[0][1] != "-c" || r.calls[0][3] != "pull.sh" || r.calls[0][4] != "catalog" {
		t.Fatalf("calls: %v", r.calls)
	}
	bad := func(name string, err error) {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	bad("an option as host", RsyncRemote{Run: r, Host: "-oProxyCommand=x", Key: rm.Key, KnownHosts: rm.KnownHosts}.FetchCatalog(ctx, "/d"))
	bad("a space in host", RsyncRemote{Run: r, Host: "a b", Key: rm.Key, KnownHosts: rm.KnownHosts}.FetchCatalog(ctx, "/d"))
	bad("a relative key", RsyncRemote{Run: r, Host: rm.Host, Key: "key", KnownHosts: rm.KnownHosts}.FetchCatalog(ctx, "/d"))
	bad("a space in a path", rm.FetchCatalog(ctx, "/a b"))
	bad("a dot dot object", rm.FetchObjects(ctx, []string{"base/../../etc/passwd"}, "/d", 1))
	bad("an absolute object", rm.FetchObjects(ctx, []string{"/etc/passwd"}, "/d", 1))
	bad("an option object", rm.FetchObjects(ctx, []string{"--delete"}, "/d", 1))
	bad("no size", rm.FetchObjects(ctx, []string{"base/x"}, "/d", 0))
	bad("a short hash", rm.Ack(ctx, 1, "abc"))
	bad("no line", rm.Ack(ctx, 0, strings.Repeat("a", 64)))
}

// pull.sh with an rsync and an ssh that only write down what they were given: no --delete anywhere, the files-from list is read from
// standard input, the host key is pinned and never learned, and the ack is one ssh command with the exact form.
func TestPullScriptCommandLines(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the transport runs on Linux")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "log")
	for _, n := range []string{"rsync", "ssh"} {
		os.WriteFile(filepath.Join(bin, n), []byte("#!/bin/sh\necho \""+n+" $*\" >> "+log+"\n[ \""+n+"\" = rsync ] && cat > /dev/null\nexit 0\n"), 0o755)
	}
	run := func(args ...string) {
		t.Helper()
		// Only the host tool's Runner may start `sh`, with a fixed environment, so the fake tools' directory is put on PATH by a
		// wrapper shell that then runs the script text as `sh -c`.
		pre := "export PATH=" + bin + ":/usr/bin:/bin\n"
		a := append([]string{"-c", pre + `exec sh -c "$@"`, "_", Script(), "pull.sh"}, args...)
		var r hostexec.Runner
		if _, err := r.RunStdin(context.Background(), strings.NewReader("base/x\n"), "sh", a...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	run("catalog", "h.example", "/k", "/kh", "/dest")
	run("objects", "h.example", "/k", "/kh", "/dest", "123")
	run("ack", "h.example", "/k", "/kh", "42", strings.Repeat("ab", 32))
	b, _ := os.ReadFile(log)
	text := string(b)
	for _, want := range []string{
		"rsync -d --no-times", "--include=catalog-*.jsonl --exclude=*", "-e ssh -i /k -o BatchMode=yes", "UserKnownHostsFile=/kh -o StrictHostKeyChecking=yes", "ctrlz-pull@h.example:./ /dest/",
		"--files-from=- --ignore-existing", "--max-size=123", "--no-links --no-devices --no-specials",
		"ssh -i /k -o BatchMode=yes", "ctrlz-pull@h.example ack 42 " + strings.Repeat("ab", 32),
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the command lines lack %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "--delete") || strings.Contains(text, "--remove") {
		t.Errorf("a command line deletes:\n%s", text)
	}
}
