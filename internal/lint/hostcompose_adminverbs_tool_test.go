//go:build linux

package lint_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminname"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcli"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// The host tool over the same names and hints as the script (p7-admin-ops 10.10.4 item 1, one table). The tool refuses everything the
// script refuses, so a 12 of the script always means a bug; and it passes on every name and hint it does not refuse, so a line that
// `sms pending` prints or a name the install took is never refused by the next command. Linux only, like the host lock.

type argsRunner struct{ calls [][]string }

func (r *argsRunner) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string(nil), args...))
	return nil, nil
}

func (r *argsRunner) RunStdin(ctx context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	return r.Run(ctx, name, args...)
}

// adminTool runs `ctrlz-host admin ...` on a scratch tree and returns the exit code and the words of the last script verb that is not
// the reap (nil when none ran).
func adminTool(t *testing.T, args ...string) (int, []string, string) {
	t.Helper()
	d := t.TempDir()
	run := &argsRunner{}
	var out, errb bytes.Buffer
	code := hostcli.Run(context.Background(), append([]string{"admin"}, args...), hostcli.Env{
		Stdin: bytes.NewReader(nil), Stdout: &out, Stderr: &errb,
		Facts: func() hostcheck.Facts {
			return hostcheck.Facts{Euid: 0, OSRelease: "ID=ubuntu\nVERSION_ID=\"24.04\"\n", Arch: "amd64", PID1: "systemd"}
		},
		LockPath: filepath.Join(d, "lock"), RestorePath: filepath.Join(d, "restore.json"), LockWait: 150 * time.Millisecond,
		Ops: hostops.InstallEnv{Run: run, AdminOwner: func(os.FileInfo) (int, int, bool) { return 0, 0, true },
			Paths: hostops.InstallPaths{Opt: filepath.Join(d, "opt"), Etc: filepath.Join(d, "etc"), Run: filepath.Join(d, "run"), AdminOTP: filepath.Join(d, "run", "ctrlz", "admin-otp")}},
	})
	var verb []string
	for _, c := range run.calls {
		if len(c) > 1 && c[1] != "admin-reap" {
			verb = c[1:]
		}
	}
	return code, verb, errb.String()
}

func TestAdminToolJudgesTheHintsOfTheTable(t *testing.T) {
	for _, h := range scriptHints {
		t.Run(h.label, func(t *testing.T) {
			code, verb, errs := adminTool(t, "sms", "confirm", "sms_ir", "--hint", h.hint, "--fingerprint", fingerprint)
			if !h.ok || h.toolRefuses {
				if code != hostcli.ExitUsage || verb != nil {
					t.Errorf("the tool took it: exit %d, ran %q", code, verb)
				}
				return
			}
			want := []string{"admin-sms", "confirm", "sms_ir", h.hint, fingerprint}
			if code != hostcli.ExitOK || !slices.Equal(verb, want) {
				t.Errorf("exit %d, ran %q, want %q: %s", code, verb, want, errs)
			}
		})
	}
}

func TestAdminToolJudgesTheNamesOfTheTable(t *testing.T) {
	for _, n := range scriptNames {
		t.Run(n.label, func(t *testing.T) {
			// The install and every `ctrlz admin` command judge a name with this one function.
			if adminname.Valid(n.name) != n.ok {
				t.Fatalf("adminname.Valid is %v and the script's answer is %v", !n.ok, n.ok)
			}
			code, verb, errs := adminTool(t, "unlock", "--user", n.name)
			if !n.ok {
				if code != hostcli.ExitUsage || verb != nil {
					t.Errorf("the tool took it: exit %d, ran %q", code, verb)
				}
				return
			}
			if want := []string{"admin-unlock", n.name}; code != hostcli.ExitOK || !slices.Equal(verb, want) {
				t.Errorf("exit %d, ran %q, want %q: %s", code, verb, want, errs)
			}
		})
	}
}
