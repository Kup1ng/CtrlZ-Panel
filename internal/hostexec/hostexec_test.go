package hostexec

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOnlyTheClosedListRuns(t *testing.T) {
	for _, bad := range []string{"docker", "podman", "bash", "curl", "/usr/sbin/nft", "nft "} {
		if _, err := (Runner{}).Run(context.Background(), bad); err == nil || !strings.Contains(err.Error(), "not a program of the host tool") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestChildGetsAFixedEnvironmentAndAnExitIsOnlyANameAndCode(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on this machine")
	}
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")
	t.Setenv("HTTPS_PROXY", "http://user:SECRET@proxy.example:1")
	out, err := (Runner{}).Run(context.Background(), "sh", "-c", `printf '%s|%s|%s' "${LD_PRELOAD-unset}" "${HTTPS_PROXY-unset}" "$LC_ALL"`)
	if err != nil || string(out) != "unset|unset|C" {
		t.Fatalf("%q %v", out, err)
	}
	_, err = (Runner{}).Run(context.Background(), "sh", "-c", "echo SECRET >&2; exit 7")
	if err == nil || err.Error() != "sh ended with code 7" || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("%v", err)
	}
}

func TestOutputOverTheCapIsAnError(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on this machine")
	}
	_, err := (Runner{}).Run(context.Background(), "sh", "-c", "head -c 9000000 /dev/zero")
	if err == nil || !strings.Contains(err.Error(), "more than 8 MiB") {
		t.Fatalf("%v", err)
	}
}

type fakeRunner struct {
	out  string
	args []string
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.args = append([]string{name}, args...)
	return []byte(f.out), nil
}
func (f *fakeRunner) RunStdin(ctx context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	return f.Run(ctx, name, args...)
}

func TestWorkerCreated(t *testing.T) {
	f := &fakeRunner{out: "2026-12-06T10:00:00.123456789Z\n"}
	c := Compose{Run: f, Script: "/x/host-compose.sh"}
	at, running, err := c.WorkerCreated(context.Background())
	if err != nil || !running || !at.Equal(time.Date(2026, 12, 6, 10, 0, 0, 123456789, time.UTC)) {
		t.Fatalf("%v %v %v", at, running, err)
	}
	if strings.Join(f.args, " ") != "sh /x/host-compose.sh worker-created" {
		t.Fatalf("%v", f.args)
	}
	f.out = "\n"
	if _, running, _ := c.WorkerCreated(context.Background()); running {
		t.Fatal("a stopped worker is running")
	}
	f.out = "yesterday"
	if _, _, err := c.WorkerCreated(context.Background()); err == nil {
		t.Fatal("a bad time is accepted")
	}
}

// The limit of one call can be raised (the facts of restore 9.7 pass 8 MiB), and an answer over the raised limit is still an error.
func TestOutputLimitOfOneCallCanBeRaised(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on this machine")
	}
	out, err := (Runner{}).RunStdinLimit(context.Background(), 16<<20, nil, "sh", "-c", "head -c 9000000 /dev/zero")
	if err != nil || len(out) != 9000000 {
		t.Fatalf("%d %v", len(out), err)
	}
	if _, err := (Runner{}).RunStdinLimit(context.Background(), 1<<20, nil, "sh", "-c", "head -c 9000000 /dev/zero"); err == nil || !strings.Contains(err.Error(), "more than 1 MiB") {
		t.Fatalf("%v", err)
	}
}

// JNS3-1: the verbs that run a SQL client do not pass the client's stderr on: psql prints the failing row of a violated constraint there, with emails and hashes in it,
// and a detached restore keeps its stderr in nohup.out. A verb that prints fixed lines still reaches the operator. Mutation: inheriting os.Stderr for every `sh` call
// puts the row into the file in the first four cases.
func TestSQLClientVerbsDoNotPassOnTheirStderr(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on this machine")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "verb.sh")
	if err := os.WriteFile(script, []byte("echo \"DETAIL:  Failing row contains (ROWTEXT)\" >&2\nexit 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		verb    string
		visible bool
	}{{"psql", false}, {"scratch-psql", false}, {"chclient", false}, {"ch-client", false}, {"teardown", true}} {
		t.Run(c.verb, func(t *testing.T) {
			f, err := os.Create(filepath.Join(dir, "stderr-"+c.verb))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			old := os.Stderr
			os.Stderr = f
			_, err = (Runner{}).RunStdin(context.Background(), strings.NewReader("SELECT 1;\n"), "sh", script, c.verb)
			os.Stderr = old
			if err == nil || err.Error() != "sh ended with code 3" {
				t.Fatalf("%v", err)
			}
			b, rerr := os.ReadFile(f.Name())
			if rerr != nil {
				t.Fatal(rerr)
			}
			if got := strings.Contains(string(b), "ROWTEXT"); got != c.visible {
				t.Fatalf("stderr shown: %v, want %v (%q)", got, c.visible, b)
			}
		})
	}
}
