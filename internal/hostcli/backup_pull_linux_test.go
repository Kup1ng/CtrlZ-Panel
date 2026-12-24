//go:build linux

package hostcli

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/pull"
)

// pullRun answers the pull-account verb with the test's own group, which a chgrp by a user that is not root may give. That the account
// of another group can read what it is given is TestTheOffSitePullRunsOnARealHost's to show.
type pullRun struct {
	scheduleRun
	fail bool
}

func (r *pullRun) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return r.RunStdin(ctx, nil, name, args...)
}

func (r *pullRun) RunStdin(ctx context.Context, in io.Reader, name string, args ...string) ([]byte, error) {
	if len(args) == 2 && args[1] == "pull-gid" {
		if !slices.Contains(r.calls, name+" "+args[0]+" pull-account") || r.fail {
			return nil, &hostops.ExitError{Name: name, Code: 3}
		}
		return []byte(strconv.Itoa(os.Getgid()) + "\n"), nil
	}
	if len(args) == 2 && args[1] == "pull-account" {
		r.calls = append(r.calls, name+" "+strings.Join(args, " "))
		if r.fail {
			return nil, errors.New("useradd failed")
		}
		return []byte(strconv.Itoa(os.Getgid()) + "\n"), nil
	}
	return r.scheduleRun.RunStdin(ctx, in, name, args...)
}

const testPullKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderPlaceholderPlaceholder0000000 pull@offsite"

type pullCLI struct {
	*scheduleRig
	run        *pullRun
	recipients string
	key        string
}

func newPullCLI(t *testing.T) *pullCLI {
	t.Helper()
	r := &pullCLI{scheduleRig: newScheduleRig(t), run: &pullRun{}}
	// The repository below a directory of its own, as /var/backups/ctrlz/repo is: init makes both.
	r.p.Repo = filepath.Join(filepath.Dir(r.p.Repo), "backups", "repo")
	dir := t.TempDir()
	r.env.Backup = BackupDeps{Run: r.run, Paths: r.p, Script: "/scripts/host-backup.sh", PullHome: filepath.Join(dir, "home"), PullGate: filepath.Join(dir, "lib", "pull-gate.sh"),
		ServerMarkers: []string{}}
	keys := filepath.Join(dir, "keys")
	if code, _, errs := runCLI(t, r.env, "backup", "keygen", "--out-dir", keys); code != ExitOK {
		t.Fatal(errs)
	}
	r.recipients = filepath.Join(keys, "recipients.txt")
	r.key = filepath.Join(dir, "pull.pub")
	if err := os.WriteFile(r.key, []byte(testPullKey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return r
}

func wantShared(t *testing.T, repo string) {
	t.Helper()
	parent, err := os.Stat(filepath.Dir(repo))
	if err != nil || parent.Mode().Perm()&0o011 != 0o011 {
		t.Errorf("the account cannot pass the directory above the repository: %v %v", parent.Mode(), err)
	}
	err = filepath.WalkDir(repo, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		want := fs.FileMode(0o640)
		if d.IsDir() {
			want = 0o750
		}
		if fi.Mode().Perm() != want || d.IsDir() && fi.Mode()&fs.ModeSetgid == 0 {
			t.Errorf("%s has mode %v", p, fi.Mode())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// T-353: with no seam given by cmd/ctrlz-host, `backup init` makes the pull account by the release's script, gives it the repository
// and ends well. It ended with exit 4 on every installed panel.
//
// Mutation: a nil CreatePullAccount that is left nil (exit 4, or no verb run), an init that does not hand the repository to the group,
// or one that leaves the directory above it closed to the account.
func TestBackupInitMakesThePullAccountAndSharesTheRepository(t *testing.T) {
	r := newPullCLI(t)
	code, out, errs := runCLI(t, r.env, "backup", "init", "--recipients", r.recipients)
	if code != ExitOK || out == "" {
		t.Fatalf("exit %d: %q %q", code, out, errs)
	}
	if !slices.Contains(r.run.calls, "sh /scripts/host-backup.sh pull-account") {
		t.Fatalf("calls %q", r.run.calls)
	}
	wantShared(t, r.p.Repo)
}

// Mutation: going on after the account failed, which leaves a key behind and a second `backup init` that is refused once a chain grows.
func TestBackupInitWithoutTheAccountMakesNoKey(t *testing.T) {
	r := newPullCLI(t)
	r.run.fail = true
	code, _, errs := runCLI(t, r.env, "backup", "init", "--recipients", r.recipients)
	if code != ExitFailed || !strings.Contains(errs, "pull account") {
		t.Fatalf("exit %d: %q", code, errs)
	}
	if _, err := os.Lstat(r.p.SignKeyFile()); err == nil {
		t.Fatal("a catalog key was made")
	}
}

// `allow-pull` on a server whose repository was made before the account, or filled by a restore on a new machine: it makes the account,
// gives it what is there and writes its line.
//
// Mutation: allow-pull that only writes authorized_keys, or that changes the host before it judged the key.
func TestAllowPullMakesTheAccountAndRepairsTheRepository(t *testing.T) {
	r := newPullCLI(t)
	if code, _, errs := runCLI(t, r.env, "backup", "init", "--recipients", r.recipients); code != ExitOK {
		t.Fatal(errs)
	}
	seg := filepath.Join(r.p.Repo, "wal", "00000001")
	if err := os.MkdirAll(seg, 0o700); err != nil {
		t.Fatal(err)
	}
	obj := filepath.Join(seg, "000000010000000000000001.zst.age")
	if err := os.WriteFile(obj, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Dir(r.p.Repo), r.p.Repo, seg} {
		if err := os.Chmod(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	home := r.env.Backup.PullHome
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}

	bad := filepath.Join(t.TempDir(), "bad.pub")
	if err := os.WriteFile(bad, []byte("command=\"sh\" "+testPullKey), 0o644); err != nil {
		t.Fatal(err)
	}
	before := len(r.run.calls)
	if code, _, _ := runCLI(t, r.env, "backup", "allow-pull", "--from", "192.0.2.7", "--key", bad); code != ExitFailed || len(r.run.calls) != before {
		t.Fatalf("a refused key: exit %d, calls %q", code, r.run.calls[before:])
	}

	code, _, errs := runCLI(t, r.env, "backup", "allow-pull", "--from", "192.0.2.7", "--key", r.key)
	if code != ExitOK {
		t.Fatalf("exit %d: %q", code, errs)
	}
	if !slices.Contains(r.run.calls[before:], "sh /scripts/host-backup.sh pull-account") {
		t.Fatalf("calls %q", r.run.calls[before:])
	}
	wantShared(t, r.p.Repo)
	line, err := os.ReadFile(filepath.Join(home, ".ssh", "authorized_keys"))
	if err != nil || !strings.HasPrefix(string(line), `restrict,from="192.0.2.7",command="`) {
		t.Fatalf("authorized_keys %q, %v", line, err)
	}
}

// `backup pull --install` writes the tool, the two units and enables the timer (9.5), and tells what the timer would fail on.
//
// Mutation: no --install flag, a timer that is not enabled or not every 10 minutes, a unit that runs another command, or installing
// with a key that is not there.
func TestBackupPullInstall(t *testing.T) {
	dir := t.TempDir()
	run := &scheduleRun{}
	self := filepath.Join(dir, "self")
	vk := filepath.Join(dir, "verify.pub")
	key := filepath.Join(dir, "key")
	known := filepath.Join(dir, "known")
	for p, body := range map[string]string{self: "the tool", key: "k", known: "h"} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	marker := filepath.Join(dir, "compose.env")
	rig := newPullCLI(t)
	code, out, errs := runCLI(t, rig.env, "backup", "init", "--recipients", rig.recipients)
	if code != ExitOK {
		t.Fatal(errs)
	}
	_, pub, _ := strings.Cut(out, "\n")
	if err := os.WriteFile(vk, []byte(pub), 0o644); err != nil {
		t.Fatal(err)
	}
	p := pull.InstallPaths{Self: self, Tool: filepath.Join(dir, "sbin", "ctrlz"), UnitDir: filepath.Join(dir, "units"), PanelMarker: marker}
	env := Env{Backup: BackupDeps{Run: run, PullInstall: p}}
	args := []string{"backup", "pull", "--from", "panel.example.net", "--dir", "/srv/copy", "--verify-key", vk, "--key", key, "--known-hosts", known}

	if code, _, _ := runCLI(t, env, append(args, "--install", "--accept", "chain")...); code != ExitUsage {
		t.Errorf("--install with --accept: exit %d", code)
	}
	missing := slices.Clone(args)
	missing[len(missing)-3] = filepath.Join(dir, "no-such-key")
	if code, _, _ := runCLI(t, env, append(missing, "--install")...); code != ExitFailed || len(run.calls) != 0 {
		t.Errorf("a key that is not there: exit %d, %q", code, run.calls)
	}
	if _, err := os.Lstat(p.UnitDir); err == nil {
		t.Fatal("a refused install wrote units")
	}

	code, out, errs = runCLI(t, env, append(args, "--install")...)
	if code != ExitOK || !strings.Contains(out, pull.TimerName) {
		t.Fatalf("exit %d: %q %q", code, out, errs)
	}
	if b, err := os.ReadFile(p.Tool); err != nil || string(b) != "the tool" {
		t.Fatalf("the tool: %q, %v", b, err)
	}
	if fi, err := os.Stat(p.Tool); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("the tool's mode: %v %v", fi.Mode(), err)
	}
	svc, err := os.ReadFile(filepath.Join(p.UnitDir, pull.ServiceName))
	if err != nil {
		t.Fatal(err)
	}
	want := "ExecStart=" + p.Tool + " backup pull --from panel.example.net --dir /srv/copy --verify-key " + vk + " --key " + key + " --known-hosts " + known + "\n"
	if !strings.Contains(string(svc), want) || !strings.Contains(string(svc), "Type=oneshot\n") {
		t.Fatalf("the service: %s", svc)
	}
	timer, err := os.ReadFile(filepath.Join(p.UnitDir, pull.TimerName))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{"OnCalendar=*:0/10\n", "Unit=" + pull.ServiceName + "\n", "WantedBy=timers.target\n"} {
		if !strings.Contains(string(timer), l) {
			t.Errorf("the timer lacks %q", l)
		}
	}
	if !slices.Equal(run.calls, []string{"systemctl daemon-reload", "systemctl enable --now " + pull.TimerName}) {
		t.Fatalf("calls %q", run.calls)
	}
}
