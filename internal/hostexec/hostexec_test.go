package hostexec

import (
	"context"
	"io"
	"os/exec"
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
