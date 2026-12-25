package hostcli

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
)

type neverRun struct{ t *testing.T }

func (n neverRun) Run(context.Context, string, ...string) ([]byte, error) {
	n.t.Error("a program was started")
	return nil, nil
}

func (n neverRun) RunStdin(context.Context, io.Reader, string, ...string) ([]byte, error) {
	n.t.Error("a program was started")
	return nil, nil
}

// `os` is a command of the table with its own usage, and `os upgrade` is a guarded command: a caller that is not root on Ubuntu 24.04
// is refused before any program starts.
// Mutation: putting notBuilt back in the table answers ExitNotBuilt to both; calling hostops.OSUpgrade outside guarded() starts a
// program for the non-root caller.
func TestOSIsInTheCommandTable(t *testing.T) {
	var stderr bytes.Buffer
	e := Env{
		Stdout: &bytes.Buffer{}, Stderr: &stderr, Now: func() time.Time { return time.Unix(1, 0) },
		Facts: func() hostcheck.Facts {
			return hostcheck.Facts{Euid: 1000, OSRelease: "ID=ubuntu\nVERSION_ID=\"24.04\"\n", Arch: "amd64", PID1: "systemd"}
		},
		LockPath: t.TempDir() + "/lock", RestorePath: t.TempDir() + "/restore.json", TrustDir: t.TempDir(), SecretsDir: t.TempDir(),
	}
	e.Ops.Run = neverRun{t}
	for _, args := range [][]string{{"os"}, {"os", "upgrade"}, {"os", "install", "f"}, {"os", "upgrade", "--force"}, {"os", "upgrade", "a", "b"}} {
		stderr.Reset()
		if got := Run(context.Background(), args, e); got != ExitUsage || !strings.Contains(stderr.String(), osUpUsage) {
			t.Errorf("%v: exit %d, %q", args, got, stderr.String())
		}
	}
	stderr.Reset()
	if got := Run(context.Background(), []string{"os", "upgrade", "set.ctrlz"}, e); got == ExitOK || got == ExitUsage || got == ExitNotBuilt || !strings.Contains(stderr.String(), "os upgrade") {
		t.Errorf("a non-root caller: exit %d, %q", got, stderr.String())
	}
}
