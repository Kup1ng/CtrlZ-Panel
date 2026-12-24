package hostexec

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// The verbs of the admin console (p7-admin-ops 10.10.2, 10.10.4 item 4).

// stub writes a script for Compose.Script. It is run as `sh SCRIPT VERB ARGS`, as the real script is.
func stub(t *testing.T, body string) (script, dir string) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on this machine")
	}
	dir = t.TempDir()
	script = filepath.Join(dir, "host-compose.sh")
	if err := os.WriteFile(script, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return script, dir
}

func waitFor(t *testing.T, path string) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s did not appear", path)
}

// The three verbs run `sh SCRIPT VERB ARGS...` with no standard input and the fixed environment of three variables, and nothing of the
// caller's environment (a canary in it) reaches the script.
func TestAdminVerbsGetTheArgumentsAndAFixedEnvironmentAndNoStandardInput(t *testing.T) {
	script, dir := stub(t, `d=$(dirname "$0")
printf '%s\n' "$@" > "$d/args"
env > "$d/vars"
cat > "$d/stdin"
`)
	t.Setenv("CTRLZ_CANARY", "do-not-pass-this")
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")
	c := Compose{Run: Runner{}, Script: script}
	for _, v := range [][]string{
		{"admin-otp", "reset-password", "/run/ctrlz/admin-otp/x", "-ops"},
		{"admin-unlock", "-ops"},
		{"admin-sms", "confirm", "sms_ir", "-ab", "0123456789abcdef"},
	} {
		if _, err := c.Do(context.Background(), v[0], v[1:]...); err != nil {
			t.Fatalf("%v: %v", v, err)
		}
		args, _ := os.ReadFile(filepath.Join(dir, "args"))
		if got := strings.Split(strings.TrimSpace(string(args)), "\n"); strings.Join(got, "|") != strings.Join(v, "|") {
			t.Errorf("arguments %q, want %q", got, v)
		}
		vars, _ := os.ReadFile(filepath.Join(dir, "vars"))
		for _, line := range strings.Split(strings.TrimSpace(string(vars)), "\n") {
			name, _, _ := strings.Cut(line, "=")
			switch name {
			case "PATH", "LC_ALL", "HOME", "PWD", "SHLVL", "_", "OLDPWD":
			default:
				t.Errorf("%s: the script got %q from the caller", v[0], name)
			}
		}
		if in, _ := os.ReadFile(filepath.Join(dir, "stdin")); len(in) != 0 {
			t.Errorf("%s: the script read %d bytes on standard input", v[0], len(in))
		}
	}
}

// pgrpOf reads the process group of a process from /proc: the fields after the closing parenthesis of the name are state, parent and group.
func pgrpOf(pid string) (string, error) {
	b, err := os.ReadFile("/proc/" + pid + "/stat")
	if err != nil {
		return "", err
	}
	s := string(b)
	i := strings.LastIndex(s, ") ")
	if i < 0 {
		return "", errors.New("unexpected stat")
	}
	f := strings.Fields(s[i+2:])
	if len(f) < 3 {
		return "", errors.New("unexpected stat")
	}
	return f[2], nil
}

// A cancel of one of the verbs that trap sends TERM to sh, so the script's traps run, and the call returns with the script's own code. The
// stub waits in the background (`sleep & wait`) because dash would otherwise run its trap only when a foreground sleep ended: the
// script's run_oneoff is written the same way, and a stub that slept in the foreground would not tell a working trap from a missing one
// (AV3-4).
func TestCancelOfAVerbThatTrapsSendsTermToTheScript(t *testing.T) {
	for _, verb := range []string{"admin-otp", "admin-unlock", "admin-sms", "admin-rekey", "admin-declare-lost", "keytool-rekey", "keytool-declare-lost", "admin-key-counts", "keytool-counts", "up"} {
		t.Run(verb, func(t *testing.T) {
			run := Runner{termWaitDelay: 20 * time.Second}
			script, dir := stub(t, `d=$(dirname "$0")
trap 'kill $p 2>/dev/null; echo term > "$d/marker"; exit 143' TERM
sleep 30 >/dev/null 2>&1 &
p=$!
: > "$d/ready"
wait $p
`)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := Compose{Run: run, Script: script}.Do(ctx, verb, "x"); done <- err }()
			waitFor(t, filepath.Join(dir, "ready"))
			cancel()
			select {
			case err := <-done:
				var ee *hostops.ExitError
				if !errors.As(err, &ee) || ee.Code != 143 {
					t.Fatalf("%v, want the script's own code 143", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the call did not return after the cancel")
			}
			if _, err := os.Stat(filepath.Join(dir, "marker")); err != nil {
				t.Fatal("the trap did not run: the cancel killed the script")
			}
		})
	}
}

// A script that ignores TERM is killed when the delay ends. Go makes Wait return the ExitError of the signalled process before it
// looks at the context, so the result is an ExitError with code -1 and not ctx.Err(); the tool reads any such code as "failed" (AV3-3).
// The script is in the test's own process group, which shows no group was made.
func TestAScriptThatIgnoresTermIsKilledAfterTheDelayInTheCallersGroup(t *testing.T) {
	mine, err := pgrpOf(strconv.Itoa(os.Getpid()))
	if err != nil {
		t.Skip("no /proc/PID/stat here")
	}
	run := Runner{termWaitDelay: 600 * time.Millisecond}
	script, dir := stub(t, `d=$(dirname "$0")
trap 'echo term > "$d/marker"' TERM
sed 's/.*) //' /proc/$$/stat | cut -d' ' -f3 > "$d/pgid"
: > "$d/ready"
while :; do sleep 0.2; done
`)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type res struct {
		err error
		at  time.Time
	}
	done := make(chan res, 1)
	go func() {
		_, err := Compose{Run: run, Script: script}.Do(ctx, "admin-otp", "x")
		done <- res{err, time.Now()}
	}()
	waitFor(t, filepath.Join(dir, "ready"))
	start := time.Now()
	cancel()
	select {
	case r := <-done:
		var ee *hostops.ExitError
		if !errors.As(r.err, &ee) || ee.Code != -1 {
			t.Fatalf("%v, want an ExitError with code -1", r.err)
		}
		if hostops.ExitCode(r.err) != -1 {
			t.Fatal("ExitCode does not read the killed script as -1")
		}
		if r.at.Sub(start) > 10*time.Second {
			t.Fatalf("returned after %v, the delay was 600 ms", r.at.Sub(start))
		}
	case <-time.After(15 * time.Second):
		t.Fatal("a script that ignores TERM kept the call for ever")
	}
	if _, err := os.Stat(filepath.Join(dir, "marker")); err != nil {
		t.Fatal("the script never got the TERM")
	}
	got, _ := os.ReadFile(filepath.Join(dir, "pgid"))
	if strings.TrimSpace(string(got)) != mine {
		t.Fatalf("the script ran in group %q, the caller's is %q: a group of its own was made", got, mine)
	}
}

// migrate-analytics is one of them for host-upgrade.sh alone, whose trap removes the container: host-backup.sh's verb of that name
// execs its client and keeps the default kill.
func TestCancelOfMigrateAnalyticsSendsTermToTheUpgradeScriptOnly(t *testing.T) {
	for name, term := range map[string]bool{"host-upgrade.sh": true, "host-backup.sh": false} {
		t.Run(name, func(t *testing.T) {
			run := Runner{termWaitDelay: 20 * time.Second}
			made, dir := stub(t, `d=$(dirname "$0")
trap 'kill $p 2>/dev/null; echo term > "$d/marker"; exit 143' TERM
sleep 30 >/dev/null 2>&1 &
p=$!
: > "$d/ready"
wait $p
`)
			script := filepath.Join(dir, name)
			if err := os.Rename(made, script); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := Compose{Run: run, Script: script}.Do(ctx, "migrate-analytics", "x")
				done <- err
			}()
			waitFor(t, filepath.Join(dir, "ready"))
			cancel()
			select {
			case err := <-done:
				want := -1
				if term {
					want = 143
				}
				if code := hostops.ExitCode(err); code != want {
					t.Fatalf("exit code %d (%v), want %d", code, err, want)
				}
			case <-time.After(15 * time.Second):
				t.Fatal("the call did not return after the cancel")
			}
		})
	}
}

// Any other verb, admin-reap among them, keeps the default: a cancel kills sh at once and no trap runs.
func TestCancelOfAnyOtherVerbKeepsTheDefaultKill(t *testing.T) {
	for _, verb := range []string{"admin-reap", "keytool-reap", "key-recreate", "key-verbs", "recreate", "admin"} {
		t.Run(verb, func(t *testing.T) {
			// A long delay for the verbs that trap, so that a verb wrongly given it is seen: its trap runs.
			run := Runner{termWaitDelay: 20 * time.Second}
			script, dir := stub(t, `d=$(dirname "$0")
trap 'echo term > "$d/marker"; exit 143' TERM
: > "$d/ready"
while :; do sleep 0.2; done
`)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := Compose{Run: run, Script: script}.Do(ctx, verb); done <- err }()
			waitFor(t, filepath.Join(dir, "ready"))
			cancel()
			select {
			case err := <-done:
				if hostops.ExitCode(err) != -1 {
					t.Fatalf("%v, want the kill of sh (code -1)", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the cancel did not kill sh")
			}
			if _, err := os.Stat(filepath.Join(dir, "marker")); err == nil {
				t.Fatal("a trap ran: this verb was given the TERM of the admin verbs")
			}
		})
	}
}
