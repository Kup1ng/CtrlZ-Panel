//go:build linux

package hostcli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
)

// Linux only: the host lock the command takes needs Linux.
type callRunner struct {
	calls [][]string
	fail  int // the 1-based call that fails, 0 for none
}

func (c *callRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return c.RunStdin(ctx, nil, name, args...)
}
func (c *callRunner) RunStdin(_ context.Context, _ io.Reader, _ string, args ...string) ([]byte, error) {
	c.calls = append(c.calls, append([]string(nil), args...))
	if len(c.calls) == c.fail {
		return nil, os.ErrInvalid
	}
	return []byte("cleared\n"), nil
}

// `unlock-user` writes the audit note first, runs the api container's tool second, and does the second only when the first got through.
func TestUnlockUserWritesTheNoteBeforeItClears(t *testing.T) {
	root := t.TempDir()
	id := "0b6f6a58-5c43-4f0e-9d0c-1f0a2b3c4d5e"
	run := func(rr *callRunner, arg string) (int, string, string) {
		e := Env{Backup: BackupDeps{Run: rr, Paths: backup.Paths{Ops: filepath.Join(root, "ops")}}, LockPath: filepath.Join(root, "lock"), RestorePath: filepath.Join(root, "restore.json"), LockWait: 150 * time.Millisecond,
			Facts: func() hostcheck.Facts {
				return hostcheck.Facts{Euid: 0, OSRelease: "ID=ubuntu\nVERSION_ID=\"24.04\"\n", Arch: "amd64", PID1: "systemd"}
			}}
		return runCLI(t, e, "unlock-user", arg)
	}
	ok := &callRunner{}
	if code, out, errs0 := run(ok, id); code != ExitOK || out != "cleared\n" || len(ok.calls) != 2 {
		t.Fatalf("exit %d, out %q, %d calls, err %q", code, out, len(ok.calls), errs0)
	}
	if strings.Join(ok.calls[0][1:], " ") != "admin audit-note user.unlock --tenant "+id || ok.calls[1][1] != "unlock-user" || ok.calls[1][2] != id {
		t.Fatalf("calls %q", ok.calls)
	}
	// The note fails: nothing is cleared.
	noNote := &callRunner{fail: 1}
	if code, _, errs := run(noNote, id); code != ExitFailed || len(noNote.calls) != 1 || !strings.Contains(errs, "nothing was cleared") {
		t.Fatalf("exit %d, %d calls, %q", code, len(noNote.calls), errs)
	}
	// An id that is not the canonical text never reaches a runner.
	for _, bad := range []string{"", "x", strings.ToUpper(id), "{" + id + "}", id + ";id", "00000000-0000-0000-0000-000000000000"} {
		none := &callRunner{}
		if code, _, _ := run(none, bad); code != ExitUsage || len(none.calls) != 0 {
			t.Errorf("%q: exit %d, %d calls", bad, code, len(none.calls))
		}
	}
}
