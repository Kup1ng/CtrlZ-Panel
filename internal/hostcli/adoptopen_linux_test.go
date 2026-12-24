package hostcli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// An open adopt run stops, through the real command line, the condition of ctrlz-panel.service and a command that asks for a closed
// restore, with exit 30 and the word adopt_open (6.4). Mutation: CheckRestore reading restore.json alone lets both through.
func TestAdoptRunRefusesTheCommandsThatAskForAClosedRestore(t *testing.T) {
	rb := newRootBox(t)
	file := rb.rotation(trust.RotateInput{})
	adopt := hostlock.AdoptPath(rb.restore)
	if err := os.WriteFile(adopt, []byte(`{"run":"r1","started_at":"2026-12-01T10:00:00Z","result":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"restore-closed"}, {"root", "install", "--yes", file}} {
		if got := rb.run(true, args...); got != ExitRestore || !strings.Contains(rb.stderr.String(), "adopt_open") {
			t.Errorf("%s: exit %d, %q", args[0], got, rb.stderr.String())
		}
	}
	if rb.installedVersion() != 1 || len(rb.recreated) != 0 {
		t.Error("a refused command changed the host")
	}
	if err := os.WriteFile(adopt, []byte(`{"result":"reverted","finished_at":"2026-12-01T11:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := rb.run(false, "restore-closed"); got != ExitOK {
		t.Errorf("a finished run: exit %d, %q", got, rb.stderr.String())
	}
}

// The commands that run over an open restore refuse an open adopt run too (6.4): the host is half converted, and each of them reads or
// writes what the conversion moves. Mutation: guarded asking nothing when a command does not ask for a closed restore lets every one of
// these through to its body.
func TestAdoptRunRefusesTheCommandsThatRunOverAnOpenRestore(t *testing.T) {
	rb := newRootBox(t)
	if err := os.WriteFile(hostlock.AdoptPath(rb.restore), []byte(`{"run":"r1","started_at":"2026-12-01T10:00:00Z","result":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// An open restore beside it changes nothing: these are the commands that would go on over that one.
	if err := os.WriteFile(rb.restore, []byte(`{"started_at":"2026-12-01T09:00:00Z"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(t.TempDir(), "pull.pub")
	if err := os.WriteFile(key, []byte("ssh-ed25519 AAAA pull\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"restore", "full"},
		{"restore", "abort"},
		{"restore", "cleanup"},
		{"unlock-user", "11111111-1111-4111-8111-111111111111"},
		{"backup", "allow-pull", "--from", "192.0.2.1", "--key", key},
		{"install", "--restore", "--root-hash", strings.Repeat("0", 64), "panel.ctrlz"},
	} {
		name := strings.Join(args[:min(2, len(args))], " ")
		if got := rb.run(false, args...); got != ExitRestore || !strings.Contains(rb.stderr.String(), "adopt_open") {
			t.Errorf("%s: exit %d, %q", name, got, rb.stderr.String())
		}
	}
}

// deadRunner is a host on which no program answers.
type deadRunner struct{}

func (deadRunner) Run(context.Context, string, ...string) ([]byte, error) {
	return nil, errors.New("no program")
}

func (deadRunner) RunStdin(context.Context, io.Reader, string, ...string) ([]byte, error) {
	return nil, errors.New("no program")
}

// `adopt check` through the command line: a refused precondition is exit 9 with its word, an open run refuses it before it looks
// (precondition 16), and it takes one FILE. Mutation: dropping the guard of `adopt check`, or ending with 0 over a refusal, fails here.
func TestAdoptCheckCommandLine(t *testing.T) {
	rb := newRootBox(t)
	dir := t.TempDir()
	env := rb.env(false)
	env.Adopt.Adjust = func(a *hostops.AdoptCheckEnv) {
		a.Run = deadRunner{}
		a.Paths.Opt, a.Paths.Etc, a.Paths.Proc, a.Paths.ChronyConf = dir, dir, dir, filepath.Join(dir, "chrony.conf")
		a.Paths.ChronyDir, a.Paths.DaemonJSON = filepath.Join(dir, "nodes.d"), filepath.Join(dir, "daemon.json")
	}
	run := func(args ...string) (int, string) {
		var out, errOut bytes.Buffer
		env.Stdout, env.Stderr = &out, &errOut
		code := Run(context.Background(), args, env)
		return code, out.String() + errOut.String()
	}
	code, out := run("adopt", "check", filepath.Join(dir, "panel.ctrlz"))
	if code != hostops.AdoptRefused || !strings.Contains(out, "refused stack_down: ") || !strings.Contains(out, "nothing was changed") {
		t.Errorf("exit %d, %q", code, out)
	}
	for _, args := range [][]string{{"adopt"}, {"adopt", "check"}, {"adopt", "check", "a", "b"}, {"adopt", "check", "--yes"}, {"adopt", "nope"}} {
		if code, out := run(args...); code != ExitUsage {
			t.Errorf("%v: exit %d, %q", args, code, out)
		}
	}
	for _, args := range [][]string{{"adopt", "prepare"}, {"adopt", "prepare", "a", "b"}, {"adopt", "prepare", "--yes"},
		{"adopt", "prepare", "a", "--accept-drift"}, {"adopt", "prepare", "a", "--accept-drift", "yes"}} {
		if code, out := run(args...); code != ExitUsage {
			t.Errorf("%v: exit %d, %q", args, code, out)
		}
	}
	// `prepare` on a host where no program answers: the checks refuse, and so does a scratch that can not be seen to be gone.
	// Mutation: going on to unpack over a refusal would leave a releases/ directory below Opt.
	env.Adopt.Rehearsal = func(p *hostops.AdoptPrepareEnv) {
		p.Guard = hostops.AdoptPaths{Work: filepath.Join(dir, "work"), SystemdDir: filepath.Join(dir, "systemd")}
	}
	code, out = run("adopt", "prepare", filepath.Join(dir, "panel.ctrlz"), "--accept-drift", strings.Repeat("a", 64))
	if code != hostops.AdoptRefused || !strings.Contains(out, "refused scratch_left: ") || !strings.Contains(out, "refused stack_down: ") {
		t.Errorf("prepare on a dead host: exit %d, %q", code, out)
	}
	if _, err := os.Lstat(filepath.Join(dir, "releases")); err == nil {
		t.Error("a refused prepare unpacked a release")
	}
	for _, sub := range []string{"start", "status", "back", "cleanup"} {
		if code, out := run("adopt", sub); code != ExitNotBuilt {
			t.Errorf("adopt %s: exit %d, %q", sub, code, out)
		}
	}
	if err := os.WriteFile(hostlock.AdoptPath(rb.restore), []byte(`{"run":"r1","started_at":"2026-12-01T10:00:00Z","result":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := run("adopt", "check", filepath.Join(dir, "panel.ctrlz")); code != ExitRestore || !strings.Contains(out, "adopt_open") || strings.Contains(out, "refused stack_down") {
		t.Errorf("over an open run: exit %d, %q", code, out)
	}
	// `prepare` over an open run would load images and copy the database of a half converted host.
	if code, out := run("adopt", "prepare", filepath.Join(dir, "panel.ctrlz")); code != ExitRestore || !strings.Contains(out, "adopt_open") || strings.Contains(out, "refused ") {
		t.Errorf("prepare over an open run: exit %d, %q", code, out)
	}
}
