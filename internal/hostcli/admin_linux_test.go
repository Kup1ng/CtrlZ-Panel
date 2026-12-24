//go:build linux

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
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostexec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// `sudo ctrlz admin ...` and the first admin's username at install (p7-admin-ops 10.10, tests of 10.10.4 item 3). Linux only, like the
// lock the commands take.

const (
	canary   = "CANARY-ONE-TIME-PASSWORD-0123456789"
	adminSh  = hostexec.DefaultScript
	testName = "labadmin"
)

type fakeCall struct {
	kind  string // "Run" or "RunStdin"
	name  string
	args  []string
	stdin io.Reader
}

// adminFake is the hostops.Runner of these tests: it records which method was called, the program, the arguments and the stdin given,
// and answers a script verb with `on`.
type adminFake struct {
	calls []fakeCall
	on    func(verb string, args []string) ([]byte, error)
}

func (f *adminFake) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	return f.do("Run", nil, name, args)
}

func (f *adminFake) RunStdin(_ context.Context, stdin io.Reader, name string, args ...string) ([]byte, error) {
	return f.do("RunStdin", stdin, name, args)
}

func (f *adminFake) do(kind string, stdin io.Reader, name string, args []string) ([]byte, error) {
	f.calls = append(f.calls, fakeCall{kind, name, append([]string(nil), args...), stdin})
	if name == "sh" && len(args) >= 2 && f.on != nil {
		return f.on(args[1], args[2:])
	}
	return nil, nil
}

// verbs lists the script verbs called, each as "verb arg arg", and fails the test when one was not `Run` with the script of the release.
func (f *adminFake) verbs(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, c := range f.calls {
		if c.kind != "Run" || c.stdin != nil || c.name != "sh" || c.args[0] != adminSh {
			t.Errorf("a call that is not Run of sh with the release's script and no stdin: %+v", c)
		}
		out = append(out, strings.Join(c.args[1:], " "))
	}
	return out
}

type adminRig struct {
	t     *testing.T
	dir   string
	fake  *adminFake
	env   Env
	paths hostops.InstallPaths
	stdin string
	facts hostcheck.Facts
}

func rootOwner(os.FileInfo) (int, int, bool) { return 0, 0, true }

func newAdminRig(t *testing.T) *adminRig {
	t.Helper()
	d := t.TempDir()
	r := &adminRig{t: t, dir: d, fake: &adminFake{},
		facts: hostcheck.Facts{Euid: 0, OSRelease: "ID=ubuntu\nVERSION_ID=\"24.04\"\n", Arch: "amd64", PID1: "systemd"}}
	r.paths = hostops.InstallPaths{Opt: filepath.Join(d, "opt"), Etc: filepath.Join(d, "etc"), Srv: filepath.Join(d, "srv"),
		Secrets: filepath.Join(d, "secrets"), Run: filepath.Join(d, "run"), AdminOTP: filepath.Join(d, "run", "ctrlz", "admin-otp")}
	for _, p := range []string{r.paths.Run, r.paths.Etc} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

var fixedNow = time.Date(2026, 12, 20, 9, 8, 7, 0, time.UTC)

// run runs one command of the host tool and returns the exit code, stdout and stderr.
func (r *adminRig) run(args ...string) (int, string, string) {
	r.t.Helper()
	return r.runCtx(context.Background(), args...)
}

// runCtx is run under a context the test can cancel, as a Ctrl-C does.
func (r *adminRig) runCtx(ctx context.Context, args ...string) (int, string, string) {
	r.t.Helper()
	var out, errb bytes.Buffer
	e := Env{
		Stdin: strings.NewReader(r.stdin), Stdout: &out, Stderr: &errb, Now: func() time.Time { return fixedNow },
		Rand:  bytes.NewReader([]byte{0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef}),
		Facts: func() hostcheck.Facts { return r.facts }, LockPath: filepath.Join(r.dir, "lock"), RestorePath: filepath.Join(r.dir, "restore.json"),
		LockWait: 150 * time.Millisecond,
		Ops:      hostops.InstallEnv{Run: r.fake, Paths: r.paths, AdminOwner: rootOwner},
	}
	r.env = e
	code := Run(ctx, args, e)
	return code, out.String(), errb.String()
}

func (r *adminRig) makeDrop(t *testing.T) {
	t.Helper()
	if err := os.MkdirAll(r.paths.AdminOTP, 0o700); err != nil {
		t.Fatal(err)
	}
}

// writeFile is what the script does for a reset that worked: it copies the container's file to FILE, which holds the canary.
func writeFile(args []string) error {
	return os.WriteFile(args[1], []byte("one-time password: "+canary+"\n"), 0o600)
}

func TestAdminResetRunsRunNeverRunStdinAndNeverPrintsThePassword(t *testing.T) {
	for _, args := range [][]string{
		{"admin", "reset-password", "--user", testName},
		{"admin", "--user", testName, "reset-password"},
		{"admin", "reset-password", "--user=" + testName},
	} {
		r := newAdminRig(t)
		r.fake.on = func(verb string, a []string) ([]byte, error) {
			if verb == "admin-otp" {
				return []byte(a[1] + "\n"), writeFile(a)
			}
			return nil, nil
		}
		code, out, errs := r.run(args...)
		if code != ExitOK {
			t.Fatalf("%v: exit %d: %s", args, code, errs)
		}
		v := r.fake.verbs(t)
		if len(v) != 2 || v[0] != "admin-reap" {
			t.Fatalf("%v: calls %v, want the reap first", args, v)
		}
		file := filepath.Join(r.paths.AdminOTP, "reset-password-20261220T090807Z-deadbeef")
		if v[1] != "admin-otp reset-password "+file+" "+testName {
			t.Fatalf("%v: the verb was %q", args, v[1])
		}
		if !strings.Contains(out, file) {
			t.Errorf("stdout does not name the file: %q", out)
		}
		if strings.Contains(out+errs, canary) {
			t.Errorf("the password reached the terminal: %q %q", out, errs)
		}
		if strings.Contains(out+errs, testName) {
			t.Errorf("the name was printed: %q %q", out, errs)
		}
		if !strings.Contains(out, "root only, valid 24 hours, gone after a reboot") {
			t.Errorf("no hint about the file: %q", out)
		}
	}
}

// A failure after the copy: the file was written, the script was then stopped. The tool never opens the file, says it may hold the
// password and gives the path, and says the reset may have been made.
func TestAdminResetFailureAfterTheCopySaysTheFileMayHoldThePassword(t *testing.T) {
	r := newAdminRig(t)
	r.fake.on = func(verb string, a []string) ([]byte, error) {
		if verb == "admin-otp" {
			_ = writeFile(a)
			return nil, &hostops.ExitError{Name: "sh", Code: 143}
		}
		return nil, nil
	}
	code, out, errs := r.run("admin", "reset-totp", "--user", testName)
	if code != ExitFailed {
		t.Fatalf("exit %d", code)
	}
	file := filepath.Join(r.paths.AdminOTP, "reset-totp-20261220T090807Z-deadbeef")
	for _, want := range []string{"the reset may have been made", "run the same command again", file + " was written and may hold the new password"} {
		if !strings.Contains(errs, want) {
			t.Errorf("stderr lacks %q: %q", want, errs)
		}
	}
	if strings.Contains(out+errs, canary) || strings.Contains(out+errs, testName) {
		t.Errorf("a secret or the name reached the terminal: %q %q", out, errs)
	}
	// With no file, the text has no such clause.
	r2 := newAdminRig(t)
	r2.fake.on = func(verb string, a []string) ([]byte, error) {
		if verb == "admin-otp" {
			return nil, &hostops.ExitError{Name: "sh", Code: 1}
		}
		return nil, nil
	}
	if code, _, errs := r2.run("admin", "reset-password", "--user", testName); code != ExitFailed || strings.Contains(errs, "may hold the new password") || !strings.Contains(errs, "the reset may have been made") {
		t.Errorf("exit %d, %q", code, errs)
	}
}

func TestAdminExitCodesAndTheirTexts(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		want     int
		contains []string
		banned   []string
	}{
		{"11 names no admin", &hostops.ExitError{Name: "sh", Code: 11}, ExitNoSuchAdmin, []string{"no admin has that name"}, []string{testName}},
		{"2 is the skew text", &hostops.ExitError{Name: "sh", Code: 2}, ExitUsage, []string{"has no host verb", "ctrlz-admin", "install -d -m 700 -o 65532 -g 65532 $DIR"}, []string{"sudo ctrlz admin", testName}},
		{"12 is a bug", &hostops.ExitError{Name: "sh", Code: 12}, ExitFailed, []string{"refused an argument this tool accepted: this is a bug; nothing was changed"}, nil},
		{"1 may have been made", &hostops.ExitError{Name: "sh", Code: 1}, ExitFailed, []string{"the reset may have been made"}, nil},
		{"-1 is a kill after the delay", &hostops.ExitError{Name: "sh", Code: -1}, ExitFailed, []string{"the reset may have been made"}, nil},
		{"not an exit at all", errors.New("hostexec: sh did not start"), ExitFailed, []string{"the reset may have been made"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newAdminRig(t)
			r.fake.on = func(verb string, _ []string) ([]byte, error) {
				if verb == "admin-otp" {
					return nil, c.err
				}
				return nil, nil
			}
			code, _, errs := r.run("admin", "reset-password", "--user", testName)
			if code != c.want {
				t.Fatalf("exit %d, want %d: %s", code, c.want, errs)
			}
			for _, w := range c.contains {
				if !strings.Contains(errs, w) {
					t.Errorf("stderr lacks %q: %q", w, errs)
				}
			}
			for _, b := range c.banned {
				if strings.Contains(errs, b) {
					t.Errorf("stderr holds %q: %q", b, errs)
				}
			}
		})
	}
}

// Unlock and sms have no file: "its message is above" is true of the container's 1 alone. After a signal or a kill the change may have
// been committed, so the text must not read as a plain failure (ABS1-3).
func TestAdminStoppedTextsOfUnlockAndSMS(t *testing.T) {
	const above, maybe, again = "its message is above", "the change may have been made: run sudo ctrlz admin sms pending", "stopped; run the same command again"
	commands := []struct {
		args    []string
		stopped string
	}{
		{[]string{"unlock", "--user", testName}, again},
		{[]string{"sms", "pending"}, again},
		{[]string{"sms", "confirm", "sms_ir", "--hint", "x", "--fingerprint", "0123456789abcdef"}, maybe},
		{[]string{"sms", "discard", "sms_ir"}, maybe},
	}
	for _, c := range commands {
		for _, code := range []int{1, 129, 130, 143, -1} {
			r := newAdminRig(t)
			r.fake.on = func(verb string, _ []string) ([]byte, error) {
				if verb == "admin-reap" {
					return nil, nil
				}
				return nil, &hostops.ExitError{Name: "sh", Code: code}
			}
			want, banned := c.stopped, above
			if code == 1 {
				want, banned = above, "stopped"
			}
			got, _, errs := r.run(append([]string{"admin"}, c.args...)...)
			if got != ExitFailed || !strings.Contains(errs, want) || strings.Contains(errs, banned) {
				t.Errorf("%q, code %d: exit %d, %q", c.args, code, got, errs)
			}
			// A 1 can follow a commit too, so the two verbs that change the gateway say how to look after every failure, and only they.
			if looks := strings.Contains(errs, "sms pending to see what still waits"); looks != (c.stopped == maybe) {
				t.Errorf("%q, code %d: the pointer to sms pending is there: %v, %q", c.args, code, looks, errs)
			}
		}
	}
}

// A Ctrl-C while the reap runs comes before any verb. The text must not say that a change may have been made, or to run the same
// command again: after a wrong name that would reset the wrong admin.
func TestAdminStoppedDuringTheReapRunsNoVerb(t *testing.T) {
	for _, args := range [][]string{
		{"reset-password", "--user", testName},
		{"reset-totp", "--user", testName},
		{"unlock", "--user", testName},
		{"sms", "pending"},
		{"sms", "confirm", "sms_ir", "--hint", "x", "--fingerprint", "0123456789abcdef"},
		{"sms", "discard", "sms_ir"},
	} {
		r := newAdminRig(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r.fake.on = func(verb string, _ []string) ([]byte, error) {
			if verb == "admin-reap" {
				cancel()
			}
			return nil, nil
		}
		code, out, errs := r.runCtx(ctx, append([]string{"admin"}, args...)...)
		if code != ExitFailed || !strings.Contains(errs, "stopped before anything ran; nothing was changed") {
			t.Errorf("%q: exit %d, %q", args, code, errs)
		}
		if strings.Contains(out+errs, "may have been made") || strings.Contains(out+errs, "run the same command") {
			t.Errorf("%q: the text of a verb that ran: %q", args, out+errs)
		}
		if got := r.fake.verbs(t); len(got) != 1 || got[0] != "admin-reap" {
			t.Errorf("%q: calls %v, want the reap alone", args, got)
		}
	}
}

// 30 (a restore is open), 31 (the lock is held) and 20 (not root) come from guarded, and nothing runs.
func TestAdminRefusalsOfTheGuard(t *testing.T) {
	t.Run("restore open", func(t *testing.T) {
		r := newAdminRig(t)
		if err := os.WriteFile(filepath.Join(r.dir, "restore.json"), []byte(`{"started_at":"2026-12-01T10:00:00Z"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := r.run("admin", "unlock", "--user", testName); code != ExitRestore || len(r.fake.calls) != 0 {
			t.Fatalf("exit %d, %d calls", code, len(r.fake.calls))
		}
	})
	t.Run("lock held", func(t *testing.T) {
		r := newAdminRig(t)
		l, err := hostlock.Acquire(context.Background(), filepath.Join(r.dir, "lock"), "ctrlz-host backup", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Release()
		code, _, errs := r.run("admin", "unlock", "--user", testName)
		if code != ExitLockBusy || len(r.fake.calls) != 0 || !strings.Contains(errs, "backup") {
			t.Fatalf("exit %d, %d calls, %q", code, len(r.fake.calls), errs)
		}
	})
	t.Run("not root", func(t *testing.T) {
		r := newAdminRig(t)
		r.facts.Euid = 1000
		if code, _, _ := r.run("admin", "unlock", "--user", testName); code != hostcheck.CodeNotRoot || len(r.fake.calls) != 0 {
			t.Fatalf("exit %d, %d calls", code, len(r.fake.calls))
		}
	})
}

// A refusal of the arguments is exit 2 and no call: no fake call, so nothing was run, not even the reap.
func TestAdminRefusesBeforeAnyRun(t *testing.T) {
	good := strings.Repeat("0123456789abcdef", 1)
	for _, args := range [][]string{
		{"admin"},
		{"admin", "frobnicate"},
		{"admin", "reset-password"},
		{"admin", "reset-password", "--user", ""},
		{"admin", "reset-password", "--user", "has space"},
		{"admin", "reset-password", "--user", "tab\tname"},
		{"admin", "unlock", "--user", testName, "extra"},
		{"admin", "sms"},
		{"admin", "sms", "pending", "extra"},
		{"admin", "sms", "confirm", "sms_ir", "--fingerprint", good},                      // no --hint at all
		{"admin", "sms", "confirm", "other", "--hint", "x", "--fingerprint", good},        // unknown provider
		{"admin", "sms", "confirm", "sms_ir", "--hint", "x", "--fingerprint", good[:15]},  // 15 digits
		{"admin", "sms", "confirm", "sms_ir", "--hint", "x", "--fingerprint", good + "0"}, // 17 digits
		{"admin", "sms", "confirm", "sms_ir", "--hint", "x", "--fingerprint", strings.ToUpper(good[:15]) + "F"}, // upper case
		{"admin", "sms", "confirm", "sms_ir", "--hint", "a\tb", "--fingerprint", good},
		{"admin", "sms", "confirm", "sms_ir", "--hint", "a\x7fb", "--fingerprint", good},
		{"admin", "sms", "confirm", "sms_ir", "--hint", "12\u009b8m", "--fingerprint", good}, // a C1 control
		{"admin", "sms", "confirm", "sms_ir", "--hint", "12\u202e34", "--fingerprint", good}, // a bidi override
		{"admin", "sms", "confirm", "sms_ir", "--hint", "12\u200b34", "--fingerprint", good}, // a zero-width mark
		{"admin", "sms", "confirm", "sms_ir", "--hint", strings.Repeat("a", 65), "--fingerprint", good},
		{"admin", "sms", "confirm", "sms_ir", "--hint", "\xff\xfe", "--fingerprint", good}, // not UTF-8
		{"admin", "sms", "discard"},
		{"admin", "sms", "discard", "nope"},
	} {
		r := newAdminRig(t)
		if code, _, errs := r.run(args...); code != ExitUsage || len(r.fake.calls) != 0 {
			t.Errorf("%q: exit %d, %d calls, %q", args, code, len(r.fake.calls), errs)
		}
	}
}

// Every form of sms confirm that must work gives `admin-sms confirm P H F` and nothing else.
func TestAdminSMSConfirmParsesFlagsAndPositionalsInAnyOrder(t *testing.T) {
	const fp = "0123456789abcdef"
	cases := []struct {
		args []string
		hint string
	}{
		{[]string{"sms", "confirm", "sms_ir", "--hint", "7731", "--fingerprint", fp}, "7731"},
		{[]string{"sms", "confirm", "--hint", "7731", "--fingerprint", fp, "sms_ir"}, "7731"},
		{[]string{"sms", "confirm", "sms_ir", "--hint", "", "--fingerprint", fp}, ""},
		{[]string{"sms", "confirm", "sms_ir", "--hint", "-ab", "--fingerprint", fp}, "-ab"},
		{[]string{"sms", "confirm", "sms_ir", "--hint=a b", "--fingerprint=" + fp}, "a b"},
		{[]string{"sms", "confirm", "sms_ir", "--hint", "$(w)", "--fingerprint", fp}, "$(w)"},
		{[]string{"sms", "confirm", "sms_ir", "--hint", "`w`", "--fingerprint", fp}, "`w`"},
	}
	for _, c := range cases {
		r := newAdminRig(t)
		if code, _, errs := r.run(append([]string{"admin"}, c.args...)...); code != ExitOK {
			t.Fatalf("%q: exit %d: %s", c.args, code, errs)
		}
		v := r.fake.verbs(t)
		if len(r.fake.calls) != 2 || v[0] != "admin-reap" || v[1] != "admin-sms confirm sms_ir "+c.hint+" "+fp {
			t.Errorf("%q: calls %q", c.args, v)
		}
		// The hint is one word: the fake saw it as one argument.
		last := r.fake.calls[1].args
		if len(last) != 6 || last[4] != c.hint {
			t.Errorf("%q: the hint did not reach the script as one argument: %q", c.args, last)
		}
	}
	r := newAdminRig(t)
	r.fake.on = func(verb string, a []string) ([]byte, error) {
		if verb == "admin-sms" && a[0] == "pending" {
			return []byte("sms_ir: hint \"7731\"\n"), nil
		}
		return nil, nil
	}
	if code, out, _ := r.run("admin", "sms", "pending"); code != ExitOK || out != "sms_ir: hint \"7731\"\n" || strings.Join(r.fake.verbs(t), "|") != "admin-reap|admin-sms pending" {
		t.Errorf("pending: exit %d, out %q, calls %v", code, out, r.fake.verbs(t))
	}
	r = newAdminRig(t)
	if code, _, _ := r.run("admin", "sms", "discard", "melipayamak"); code != ExitOK || strings.Join(r.fake.verbs(t), "|") != "admin-reap|admin-sms discard melipayamak" {
		t.Errorf("discard: exit %d, calls %v", code, r.fake.verbs(t))
	}
}

// The reap comes first in every command, and a reap that fails skips sweep (b), warns once, and leaves the verb its own exit code.
func TestAdminReapFailureSkipsSweepBAndTheVerbStillRuns(t *testing.T) {
	r := newAdminRig(t)
	left := filepath.Join(r.paths.Run, "ctrlz-otp.k1")
	if err := os.MkdirAll(left, 0o700); err != nil {
		t.Fatal(err)
	}
	r.fake.on = func(verb string, _ []string) ([]byte, error) {
		switch verb {
		case "admin-reap":
			return nil, &hostops.ExitError{Name: "sh", Code: 1}
		case "admin-unlock":
			return nil, &hostops.ExitError{Name: "sh", Code: 11}
		}
		return nil, nil
	}
	code, _, errs := r.run("admin", "unlock", "--user", testName)
	if code != ExitNoSuchAdmin {
		t.Fatalf("exit %d: the verb's own code was changed by the failed reap", code)
	}
	if got := r.fake.verbs(t); len(got) != 2 || got[0] != "admin-reap" {
		t.Fatalf("calls %v", got)
	}
	if !exists(left) {
		t.Error("sweep (b) ran after a failed reap")
	}
	if strings.Count(errs, "warning") != 1 {
		t.Errorf("stderr %q: want one warning", errs)
	}
}

func TestAdminDropDirectoryIsMadeAnd0700AndRefusedWhenLooseOrALink(t *testing.T) {
	r := newAdminRig(t)
	if code, _, errs := r.run("admin", "reset-password", "--user", testName); code != ExitOK {
		t.Fatalf("exit %d %s", code, errs)
	}
	for _, p := range []string{filepath.Dir(r.paths.AdminOTP), r.paths.AdminOTP} {
		if fi, err := os.Lstat(p); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v %v", p, fi, err)
		}
	}
	for _, c := range []struct {
		name string
		mess func(r *adminRig)
	}{
		{"0750", func(r *adminRig) { _ = os.Chmod(r.paths.AdminOTP, 0o750) }},
		{"a link", func(r *adminRig) {
			_ = os.Remove(r.paths.AdminOTP)
			_ = os.Symlink(r.dir, r.paths.AdminOTP)
		}},
		{"the parent is a link", func(r *adminRig) {
			_ = os.RemoveAll(filepath.Dir(r.paths.AdminOTP))
			_ = os.Symlink(r.dir, filepath.Dir(r.paths.AdminOTP))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newAdminRig(t)
			r.makeDrop(t)
			c.mess(r)
			code, _, errs := r.run("admin", "reset-password", "--user", testName)
			if code != ExitFailed || len(r.fake.calls) != 0 || !strings.Contains(errs, "not usable") {
				t.Fatalf("exit %d, %d calls, %q", code, len(r.fake.calls), errs)
			}
		})
	}
}

// Sweep (a) removes the files that are older than 25 hours and nothing else, on every command, and not through a link.
func TestAdminSweepOfTheDropOnEveryCommand(t *testing.T) {
	for _, cmd := range [][]string{{"admin", "unlock", "--user", testName}, {"admin", "sms", "pending"}, {"admin", "reset-totp", "--user", testName}} {
		r := newAdminRig(t)
		r.makeDrop(t)
		outside := t.TempDir()
		victim := filepath.Join(outside, "victim")
		if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		old, fresh, link := filepath.Join(r.paths.AdminOTP, "old"), filepath.Join(r.paths.AdminOTP, "fresh"), filepath.Join(r.paths.AdminOTP, "link")
		for p, age := range map[string]time.Duration{old: 26 * time.Hour, fresh: time.Hour} {
			if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			at := time.Now().Add(-age)
			_ = os.Chtimes(p, at, at)
		}
		if err := os.Symlink(victim, link); err != nil {
			t.Skip("no links here")
		}
		at := time.Now().Add(-90 * time.Hour)
		_ = os.Chtimes(victim, at, at)
		// The tool's clock is fixed in the past of the files, so the sweep reads the files' age from the real clock: use the real one here.
		r.fake.on = nil
		var out, errb bytes.Buffer
		e := r.envWithRealClock(&out, &errb)
		if code := Run(context.Background(), cmd, e); code != ExitOK {
			t.Fatalf("%v: exit %d: %s", cmd, code, errb.String())
		}
		if exists(old) || !exists(fresh) || !exists(link) || !exists(victim) {
			t.Errorf("%v: old %v fresh %v link %v victim %v", cmd, exists(old), exists(fresh), exists(link), exists(victim))
		}
	}
	// A drop that is a link: nothing is removed anywhere.
	r := newAdminRig(t)
	outside := t.TempDir()
	victim := filepath.Join(outside, "old-victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-90 * time.Hour)
	_ = os.Chtimes(victim, at, at)
	if err := os.MkdirAll(filepath.Dir(r.paths.AdminOTP), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, r.paths.AdminOTP); err != nil {
		t.Skip("no links here")
	}
	var out, errb bytes.Buffer
	if code := Run(context.Background(), []string{"admin", "unlock", "--user", testName}, r.envWithRealClock(&out, &errb)); code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	if !exists(victim) {
		t.Fatal("a file outside the drop was removed through a link")
	}
}

func (r *adminRig) envWithRealClock(out, errb io.Writer) Env {
	return Env{Stdin: strings.NewReader(""), Stdout: out, Stderr: errb,
		Facts: func() hostcheck.Facts { return r.facts }, LockPath: filepath.Join(r.dir, "lock"), RestorePath: filepath.Join(r.dir, "restore.json"),
		LockWait: 150 * time.Millisecond, Ops: hostops.InstallEnv{Run: r.fake, Paths: r.paths, AdminOwner: rootOwner}}
}

// Sweep (b): both names go, a link stays with its target, and a leftover of a SIGKILLed run is gone after the next unlock. A sweep that
// fails (the run path is a file) changes no exit code.
func TestAdminSweepOfTheRunDirectories(t *testing.T) {
	r := newAdminRig(t)
	outside := t.TempDir()
	for _, d := range []string{"ctrlz-otp.k1", "ctrlz-bootstrap.k2"} {
		if err := os.MkdirAll(filepath.Join(r.paths.Run, d), 0o700); err != nil {
			t.Fatal(err)
		}
		// What a SIGKILLed script leaves: a directory with the container's file in it.
		if err := os.WriteFile(filepath.Join(r.paths.Run, d, "otp"), []byte("not-a-real-password"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(r.paths.Run, "ctrlz-otp.link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skip("no links here")
	}
	if code, _, errs := r.run("admin", "unlock", "--user", testName); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	for _, d := range []string{"ctrlz-otp.k1", "ctrlz-bootstrap.k2"} {
		if exists(filepath.Join(r.paths.Run, d)) {
			t.Errorf("%s was left", d)
		}
	}
	if !exists(link) || !exists(outside) {
		t.Error("a link was followed or removed")
	}
	// A run path that cannot be listed: one warning, and the verb's own exit code.
	r2 := newAdminRig(t)
	r2.paths.Run = filepath.Join(r2.dir, "a-file")
	if err := os.WriteFile(r2.paths.Run, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errs := r2.run("admin", "unlock", "--user", testName)
	if code != ExitOK || !strings.Contains(errs, "warning") {
		t.Fatalf("a failed sweep: exit %d, %q", code, errs)
	}
}

// status prints the line of the doctor row.
func TestStatusPrintsTheOneTimePasswordLine(t *testing.T) {
	r := newAdminRig(t)
	code, out, _ := r.run("status")
	if code != ExitOK || !strings.Contains(out, "one-time passwords: no one-time password files") {
		t.Fatalf("exit %d, %q", code, out)
	}
	r.makeDrop(t)
	if err := os.WriteFile(filepath.Join(r.paths.AdminOTP, "reset-password-SECRETNAME"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.paths.Etc, "bootstrap-password.interrupted"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out, _ = r.run("status")
	if !strings.Contains(out, "1 file in "+r.paths.AdminOTP) || !strings.Contains(out, "bootstrap-password.interrupted present") || strings.Contains(out, "SECRETNAME") {
		t.Errorf("%q", out)
	}
}

// usage() lists the new group and the new flag.
func TestUsageNamesTheAdminGroupAndTheInstallFlag(t *testing.T) {
	var errb bytes.Buffer
	if code := Run(context.Background(), nil, Env{Stderr: &errb}); code != ExitUsage {
		t.Fatal(code)
	}
	for _, want := range []string{"--admin-username NAME", "admin reset-password|reset-totp|unlock --user NAME", "admin sms pending|confirm PROVIDER --hint H --fingerprint F|discard PROVIDER"} {
		if !strings.Contains(errb.String(), want) {
			t.Errorf("usage lacks %q", want)
		}
	}
}
