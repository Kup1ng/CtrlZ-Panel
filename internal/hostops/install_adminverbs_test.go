package hostops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Install step 7 with the verb admin-otp (p7-admin-ops 10.10.1, 10.10.4 item 3).

const secretLookingName = "labadmin-NAMEMARK"

func runStep7(t *testing.T, name string, errs map[string]error) (calls [][]string, out string, err error, env InstallEnv) {
	t.Helper()
	k := newInstallKit(t)
	e, buf, comp := k.env(t, goodFacts())
	comp.errs = errs
	err = (&installRun{env: e, cfg: InstallConfig{AdminUsername: name, AdminHost: "admin.example.test"}}).step7(context.Background())
	return comp.calls, buf.String(), err, e
}

// The reap comes first, then the verb with the name as one word, whatever the name begins with.
func TestStep7RunsTheReapThenAdminOTPBootstrapWithTheName(t *testing.T) {
	for _, name := range []string{"labadmin", "-ops", "نام", "a=b"} {
		calls, out, err, env := runStep7(t, name, nil)
		if err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		if len(calls) != 2 || strings.Join(calls[0], " ") != "admin-reap" {
			t.Fatalf("%q: calls %v, want the reap first", name, calls)
		}
		want := []string{"admin-otp", "bootstrap", filepath.Join(env.Paths.Etc, "bootstrap-password.new"), name}
		if strings.Join(calls[1], "\x00") != strings.Join(want, "\x00") {
			t.Fatalf("%q: the verb was %q", name, calls[1])
		}
		if strings.Contains(out, name) && name != "a=b" {
			t.Errorf("%q: step 7 printed the name: %s", name, out)
		}
		for _, w := range []string{"the first admin was created; its one-time password is in", "root only, valid 24 hours", "https://admin.example.test", "kek_root"} {
			if !strings.Contains(out, w) {
				t.Errorf("%q: output lacks %q: %s", name, w, out)
			}
		}
	}
}

// Sweep (b) runs before the verb, and only the run directories of the script go: a link of the same name stays and so does its target.
func TestStep7SweepsTheRunDirectoriesBeforeTheVerb(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links are read on Linux")
	}
	k := newInstallKit(t)
	env, _, comp := k.env(t, goodFacts())
	env.Paths.Run = filepath.Join(t.TempDir(), "run")
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "victim"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"ctrlz-otp.k1", "ctrlz-bootstrap.k2"} {
		if err := os.MkdirAll(filepath.Join(env.Paths.Run, d), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(env.Paths.Run, d, "otp"), []byte("not-a-real-password"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(env.Paths.Run, "ctrlz-otp.link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skip("no links here")
	}
	if err := (&installRun{env: env, cfg: InstallConfig{AdminUsername: "labadmin"}}).step7(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"ctrlz-otp.k1", "ctrlz-bootstrap.k2"} {
		if exists(filepath.Join(env.Paths.Run, d)) {
			t.Errorf("%s was left", d)
		}
	}
	if !exists(link) || !exists(filepath.Join(outside, "victim")) {
		t.Error("a link was followed or removed")
	}
	if len(comp.calls) != 2 || comp.calls[0][0] != "admin-reap" {
		t.Errorf("calls %v", comp.calls)
	}
}

// A reap that fails is one warning, sweep (b) is skipped, and the verb still runs with its own result.
func TestStep7ReapFailureIsAWarningAndTheVerbStillRuns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links are read on Linux")
	}
	k := newInstallKit(t)
	env, out, comp := k.env(t, goodFacts())
	comp.errs = map[string]error{"admin-reap": &ExitError{Name: "sh", Code: 2}}
	env.Paths.Run = filepath.Join(t.TempDir(), "run")
	left := filepath.Join(env.Paths.Run, "ctrlz-otp.k1")
	if err := os.MkdirAll(left, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := (&installRun{env: env, cfg: InstallConfig{AdminUsername: "labadmin"}}).step7(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !exists(left) {
		t.Error("sweep (b) ran after a failed reap")
	}
	if !strings.Contains(out.String(), "could not be removed") {
		t.Errorf("no warning: %s", out.String())
	}
	if len(comp.calls) != 2 || comp.calls[1][0] != "admin-otp" {
		t.Errorf("the verb did not run: %v", comp.calls)
	}
}

// A Ctrl-C while the reap runs comes before the verb: step 7 runs none, moves no file, and does not say that an admin may exist.
// Mutation caught: step 7 goes on after CleanRun without looking at the context.
func TestStep7StoppedDuringTheReapRunsNoVerbAndMovesNothing(t *testing.T) {
	k := newInstallKit(t)
	env, _, comp := k.env(t, goodFacts())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	comp.onDo = func(verb string) {
		if verb == "admin-reap" {
			cancel()
		}
	}
	// The file an interrupted earlier run left: it is the only copy of a password and stays under its name.
	left := filepath.Join(env.Paths.Etc, "bootstrap-password.new")
	if err := os.MkdirAll(env.Paths.Etc, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(left, []byte("not-a-real-password"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := (&installRun{env: env, cfg: InstallConfig{AdminUsername: "labadmin"}}).step7(ctx)
	if err == nil || !strings.Contains(err.Error(), "stopped before anything ran; no admin was created by this run") {
		t.Fatalf("error %v", err)
	}
	if strings.Contains(err.Error(), "may have been created") || strings.Contains(err.Error(), "reset-password") {
		t.Errorf("the text of a verb that ran: %v", err)
	}
	if len(comp.calls) != 1 || comp.calls[0][0] != "admin-reap" {
		t.Errorf("calls %v, want the reap alone", comp.calls)
	}
	if !exists(left) || exists(filepath.Join(env.Paths.Etc, "bootstrap-password.interrupted")) {
		t.Error("a password file was moved by a run that did nothing")
	}
}

// The codes of the verb as step 7 reads them (10.10.1 item 3), and the texts of item 4.
func TestStep7TextsFollowTheCodeOfTheVerb(t *testing.T) {
	exit := func(c int) map[string]error { return map[string]error{"admin-otp": &ExitError{Name: "sh", Code: c}} }
	cases := []struct {
		name     string
		errs     map[string]error
		wantErr  string // a part of the error, "" for none
		wantSay  string
		banSay   []string
		banError []string
	}{
		{"exists", exit(10), "", "the first admin exists already: the username given was not used and no password was made (sudo ctrlz admin reset-password --user NAME makes a new one)", []string{"one-time password is in"}, nil},
		{"12 is a bug", exit(12), "refused admin-otp: this is a bug; the first admin was not created", "", nil, nil},
		{"2 is a bug", exit(2), "refused admin-otp: this is a bug; the first admin was not created", "", nil, nil},
		{"1", exit(1), "the first admin may have been created", "", nil, []string{"ctrlz-admin bootstrap", "was not created"}},
		{"143 (a signal)", exit(143), "run sudo ctrlz admin reset-password --user NAME", "", nil, []string{"ctrlz-admin bootstrap"}},
		{"-1 (killed after the delay)", exit(-1), "the first admin may have been created", "", nil, nil},
		{"not an exit at all", map[string]error{"admin-otp": errors.New("hostexec: sh did not start")}, "the first admin may have been created", "", nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, out, err, _ := runStep7(t, secretLookingName, c.errs)
			if c.wantErr == "" && err != nil {
				t.Fatalf("an error: %v", err)
			}
			if c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
				t.Fatalf("error %v, want %q", err, c.wantErr)
			}
			if c.wantSay != "" && !strings.Contains(out, c.wantSay) {
				t.Errorf("output lacks %q: %s", c.wantSay, out)
			}
			all := out
			if err != nil {
				all += err.Error()
			}
			for _, ban := range append(append([]string{}, c.banSay...), c.banError...) {
				if strings.Contains(all, ban) {
					t.Errorf("output holds %q: %s", ban, all)
				}
			}
			if strings.Contains(all, secretLookingName) {
				t.Errorf("step 7 printed the name: %s", all)
			}
		})
	}
}
