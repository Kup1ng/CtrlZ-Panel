package lint_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The verb admin-otp of scripts/host-compose.sh (p7-admin-ops 10.10.3): `bootstrap`, `reset-password` and `reset-totp` in a one-off admin
// container. Install step 7 and `sudo ctrlz admin reset-*` run it. The admin container is read-only and its image has no /tmp and no rm,
// so the first version of the verb never made an admin (O10-r1-1, O10-r1-6); the second passed the password through the inbox, which the
// worker also mounts (O10-r1-7 of round 2). The verb now gives a one-off admin container a private directory of root's. These tests run
// the verb against a stub docker on the PATH, so no container is needed. The same harness runs the other verbs (hostcompose_adminverbs_test.go).

const (
	canaryPassword = "CANARY-PASSWORD"
	canaryStdin    = "CANARY-STDIN"
)

// scriptSpec is one run of scripts/host-compose.sh.
type scriptSpec struct {
	args []string // the verb and its arguments
	mode string   // the stub's FAKE_MODE: ok, exists, nosuch, fail, usage, nofile, link, extra, killed, out
	// The answers of the stub's `docker ps` and `docker rm` (admin-reap).
	psOut, psRC, rmRC string
	// psCli is what `docker ps` answers for the service admin-cli; psOut answers for every other listing.
	psCli string
	// noEnv leaves the compose environment file out (need_env must then refuse).
	noEnv bool
}

type scriptResult struct {
	code           int
	stdout, stderr string
	work           string
	runDir         string
	target         string // what the planted link points to
}

func (r scriptResult) read(name string) string {
	b, _ := os.ReadFile(filepath.Join(r.work, "fake", name))
	return string(b)
}

func (r scriptResult) has(name string) bool {
	_, err := os.Lstat(filepath.Join(r.work, "fake", name))
	return err == nil
}

// dockerStub answers like `docker`: `compose ... run` is a one-off container whose -v DIR:/out is mounted at /out; `ps` and `rm` are the
// calls of admin-reap. It records its argument list one word per line, its environment, and whatever it reads on standard input. The
// canary password is written only by a stub that plays a container that works.
const dockerStub = `#!/bin/sh
d=$FAKE_DIR
case "$1" in
  compose)
    shift
    : > "$d/ran"
    printf '%s\n' "$@" > "$d/args"
    env > "$d/envrec"
    cat > "$d/stdinrec"
    dir=
    prev=
    for a in "$@"; do
      [ "$prev" = "-v" ] && dir=${a%:/out}
      prev=$a
    done
    f=
    if [ -n "$dir" ]; then
      ls -ld "$dir" > "$d/seen"
      echo "$dir" >> "$d/seen"
      f="$dir/otp"
    fi
    case "$FAKE_MODE" in
      ok) [ -n "$f" ] && printf 'one-time password: CANARY-PASSWORD\n' > "$f"; echo "done" >&2 ;;
      out) echo "unlocked" ;;
      exists) exit 10 ;;
      nosuch) exit 11 ;;
      fail) exit 1 ;;
      usage) exit 2 ;;
      nofile) exit 0 ;;
      link) ln -s "$FAKE_TARGET" "$f" ;;
      extra) printf 'one-time password: CANARY-PASSWORD\n' > "$f"; printf x > "$dir/other" ;;
      killed)
        # What compose run does when it is stopped: trap TERM, say so, exit 143. The stub sends TERM to the script alone, as hostexec does,
        # and waits in the background so the trap runs at once (a foreground sleep would defer it to the end of the sleep).
        trap 'echo term > "$d/marker"; echo client-ended >> "$d/calls"; kill $p 2>/dev/null; exit 143' TERM
        # Its output is not the script's: a TERM that finds the child before its exec is lost, and a sleep left behind must not keep
        # the pipe of the test open for its 30 seconds.
        sleep 30 >/dev/null 2>&1 &
        p=$!
        kill -TERM $PPID
        wait $p
        ;;
    esac
    ;;
  ps)
    echo "$*" >> "$d/calls"
    case "$*" in *service=admin-cli*) printf '%s' "$FAKE_PS_OUT_CLI" ;; *) printf '%s' "$FAKE_PS_OUT" ;; esac
    exit ${FAKE_PS_RC:-0}
    ;;
  rm)
    echo "$*" >> "$d/calls"
    exit ${FAKE_RM_RC:-0}
    ;;
esac
exit 0
`

func runScript(t *testing.T, spec scriptSpec) scriptResult {
	t.Helper()
	sh := shellPath(t)
	bin := t.TempDir()
	work := t.TempDir()
	r := scriptResult{work: work, runDir: filepath.Join(work, "run"), target: filepath.Join(work, "root.json")}
	for _, d := range []string{r.runDir, filepath.Join(work, "fake")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(r.target, []byte("{\"trusted\":true}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	envFile := filepath.Join(work, "compose.env")
	if !spec.noEnv {
		if err := os.WriteFile(envFile, []byte("X=1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(dockerStub), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "scripts", "host-compose.sh"))
	cmd := exec.Command(sh, append([]string{script}, spec.args...)...)
	// LC_ALL=C is what hostexec sets: the byte rules of name_ok and hint_ok are judged under it.
	cmd.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "LC_ALL=C",
		"CTRLZ_COMPOSE_ENV="+filepath.ToSlash(envFile), "CTRLZ_RUN_DIR="+filepath.ToSlash(r.runDir), "CTRLZ_BOOTSTRAP_UID="+currentUID(t),
		"FAKE_MODE="+spec.mode, "FAKE_TARGET="+filepath.ToSlash(r.target), "FAKE_DIR="+filepath.ToSlash(filepath.Join(work, "fake")),
		"FAKE_PS_OUT="+spec.psOut, "FAKE_PS_OUT_CLI="+spec.psCli, "FAKE_PS_RC="+spec.psRC, "FAKE_RM_RC="+spec.rmRC)
	// The script is given a second canary on its own standard input: the stub must read nothing there (the </dev/null of run_oneoff).
	cmd.Stdin = strings.NewReader(canaryStdin + "\n")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// What is waited for is the end of the script; the limit only ends a script that hangs.
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	err, ok := testwait.TryReceive(ended, 90*time.Second)
	if !ok {
		_ = cmd.Process.Kill()
		t.Fatal("the script did not end")
	}
	if ee, ok := err.(*exec.ExitError); ok {
		r.code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	r.stdout, r.stderr = out.String(), errb.String()
	return r
}

// currentUID is the uid the verb hands the private directory to: the test is no root, so it is its own. Windows has no uid, and
// chown there changes nothing (the verb's modes are asserted on Linux only).
func currentUID(t *testing.T) string {
	t.Helper()
	if u := os.Getuid(); u >= 0 {
		return strconv.Itoa(u)
	}
	return "0"
}

// scriptNames is the one table of names that the script tests and the Valid walk read (10.10.4 item 1). A refusal by the script is exit 12.
var scriptNames = []struct {
	label, name string
	ok          bool
}{
	{"empty", "", false},
	{"a space", " ", false},
	{"a space inside", "a b", false},
	{"a tab", "a\tb", false},
	{"a newline", "a\nb", false},
	{"257 bytes", strings.Repeat("a", 257), false},
	{"leading dash", "-x", true},
	{"-ops", "-ops", true},
	{"a Persian name", "\u0646\u0627\u0645", true},
	{"an equals sign", "a=b", true},
	{"64 runes of U+1F600 (256 bytes)", strings.Repeat("\U0001F600", 64), true},
}

var otpCommands = []struct{ cmd, flag string }{{"bootstrap", "--username"}, {"reset-password", "--user"}, {"reset-totp", "--user"}}

// wantCode is what the script answers to the stub's mode.
var wantCode = map[string]int{"ok": 0, "exists": 10, "nosuch": 11, "fail": 1, "usage": 1, "nofile": 1, "link": 1, "extra": 1, "killed": 143}

// splitArgs cuts the recorded argument list at the service word: what compose gets before it, and what the container gets after it.
func splitComposeArgs(t *testing.T, rec string) (before, after []string) {
	t.Helper()
	words := strings.Split(strings.TrimSuffix(rec, "\n"), "\n")
	i := slices.Index(words, "admin-cli")
	if i < 0 {
		t.Fatalf("no service word in %q", words)
	}
	return words[:i], words[i+1:]
}

// checkBefore holds the words before the service: `run --rm --no-deps -T --name N`, the compose environment file once, and -v DIR:/out for
// admin-otp only. No -e, no --env, no other --env-file, no -i, no -t, no docker --user, no --privileged, no -p, no --read-only=false.
func checkBefore(t *testing.T, before []string, wantMount bool) {
	t.Helper()
	joined := " " + strings.Join(before, " ") + " "
	if !strings.Contains(joined, " run --rm --no-deps -T --name ctrlz-admin-run-") {
		t.Errorf("the flags before the service are not `run --rm --no-deps -T --name ...`: %q", before)
	}
	if n := strings.Count(joined, " --env-file "); n != 1 {
		t.Errorf("%d --env-file in %q", n, before)
	}
	mounts := 0
	for i, w := range before {
		switch {
		case w == "-v":
			mounts++
			if i+1 >= len(before) || !strings.HasSuffix(before[i+1], ":/out") {
				t.Errorf("the one mount is not DIR:/out: %q", before)
			}
		case w == "-e" || w == "--env" || w == "-i" || w == "-t" || w == "--user" || w == "-u" || w == "--privileged" || w == "-p" || w == "--publish" ||
			w == "--read-only=false" || w == "--entrypoint" || w == "--volume" || w == "--cap-add" || w == "--rm=false" || strings.HasPrefix(w, "--env="):
			t.Errorf("a flag a verb must never add: %q in %q", w, before)
		}
	}
	if wantMount != (mounts == 1) || mounts > 1 {
		t.Errorf("%d mounts, want a mount: %v, in %q", mounts, wantMount, before)
	}
}

func noCanary(t *testing.T, what, text string) {
	t.Helper()
	if strings.Contains(text, canaryPassword) {
		t.Errorf("the password canary is in %s", what)
	}
}

func TestAdminOTPMatrix(t *testing.T) {
	for _, c := range otpCommands {
		for mode, want := range wantCode {
			t.Run(c.cmd+"/"+mode, func(t *testing.T) {
				if mode == "killed" && runtime.GOOS == "windows" {
					t.Skip("signals need a Unix host")
				}
				if mode == "link" && runtime.GOOS == "windows" {
					t.Skip("links need a Unix host")
				}
				out := filepath.Join(t.TempDir(), "bootstrap-password")
				start := time.Now()
				r := runScript(t, scriptSpec{args: []string{"admin-otp", c.cmd, out, "labadmin"}, mode: mode})
				if r.code != want {
					t.Fatalf("exit %d, want %d\n%s%s", r.code, want, r.stdout, r.stderr)
				}
				if mode == "killed" {
					if time.Since(start) > 25*time.Second {
						t.Errorf("the script ended after %v, not within a few seconds of the TERM", time.Since(start))
					}
					if !r.has("marker") {
						t.Error("the TERM did not reach the container: on_signal did not pass it on")
					}
					if !strings.Contains(r.read("calls"), "rm -f ctrlz-admin-run-") {
						t.Errorf("on_signal did not remove the container by its name: %q", r.read("calls"))
					}
				}
				// A client that ended with a code the command inside does not answer with may have left its container running (ABS2-4): the
				// name is removed then, and only then or after a signal.
				removed := strings.Contains(r.read("calls"), "rm -f ctrlz-admin-run-")
				if want := mode == "fail" || mode == "usage" || mode == "killed"; removed != want {
					t.Errorf("mode %s: removal by name %v, want %v: %q", mode, removed, want, r.read("calls"))
				}
				// The password: in OUT for ok, never anywhere else.
				if mode == "ok" {
					if got := slurp(t, out); got != "one-time password: "+canaryPassword+"\n" {
						t.Errorf("OUT holds %q", got)
					}
					if runtime.GOOS != "windows" {
						if fi, err := os.Stat(out); err != nil || fi.Mode().Perm() != 0o600 {
							t.Errorf("OUT mode: %v, %v", fi, err)
						}
					}
					if !strings.Contains(r.stdout, filepath.Base(out)) {
						t.Errorf("the script did not print OUT: %q", r.stdout)
					}
				} else if _, err := os.Lstat(out); err == nil {
					t.Errorf("OUT was made in mode %s", mode)
				}
				for what, text := range map[string]string{"stdout": r.stdout, "stderr": r.stderr, "the argument record": r.read("args"), "the environment record": r.read("envrec"), "the stdin record": r.read("stdinrec")} {
					noCanary(t, what, text)
				}
				if strings.Contains(r.read("stdinrec"), canaryStdin) || r.read("stdinrec") != "" {
					t.Errorf("the container read %q on standard input: the </dev/null is missing", r.read("stdinrec"))
				}
				// The argument list, the two halves apart (a name may begin with -).
				before, after := splitComposeArgs(t, r.read("args"))
				checkBefore(t, before, true)
				if got, want := strings.Join(after, "\x00"), strings.Join([]string{"ctrlz-admin", c.cmd, c.flag + "=labadmin", "--out-file", "/out/otp"}, "\x00"); got != want {
					t.Errorf("the container's command is %q, want %q", after, want)
				}
				if ents, _ := os.ReadDir(r.runDir); len(ents) != 0 {
					t.Errorf("the run directory holds %d entries after the verb", len(ents))
				}
			})
		}
	}
}

// The password directory is made under the run directory with the name of the verb, closed to everyone else, and gone at the end.
func TestAdminOTPPrivateDirectory(t *testing.T) {
	out := filepath.Join(t.TempDir(), "bootstrap-password")
	r := runScript(t, scriptSpec{args: []string{"admin-otp", "bootstrap", out, "labadmin"}, mode: "ok"})
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	seen := strings.Split(strings.TrimSpace(r.read("seen")), "\n")
	if len(seen) != 2 {
		t.Fatalf("the stub saw %v", seen)
	}
	dir := seen[1]
	// (The paths are compared by their last names: Git Bash on Windows spells the same directory another way.)
	if !strings.HasPrefix(filepath.Base(dir), "ctrlz-otp.") || filepath.Base(filepath.Dir(dir)) != filepath.Base(r.runDir) {
		t.Errorf("the password directory %q is not made under the run directory %q", dir, r.runDir)
	}
	if runtime.GOOS != "windows" && !strings.HasPrefix(seen[0], "drwx------") {
		t.Errorf("the private directory is not 0700: %s", seen[0])
	}
	if _, err := os.Lstat(dir); err == nil {
		t.Error("the private directory was left behind")
	}
}

// A link the container planted, or an entry beside the file, must never be read through by the root script.
func TestAdminOTPRefusesALinkOrAStrangerInThePrivateDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need a Unix host")
	}
	for _, mode := range []string{"link", "extra"} {
		out := filepath.Join(t.TempDir(), "bootstrap-password")
		r := runScript(t, scriptSpec{args: []string{"admin-otp", "reset-password", out, "labadmin"}, mode: mode})
		if r.code != 1 {
			t.Fatalf("%s: exit %d\n%s", mode, r.code, r.stderr)
		}
		if _, err := os.Lstat(out); err == nil {
			t.Errorf("%s: OUT was made", mode)
		}
		if fi, err := os.Stat(r.target); err != nil || fi.Mode().Perm() != 0o644 {
			t.Errorf("%s: the target of the link was changed: %v, %v", mode, fi, err)
		}
	}
}

// The script refuses before the container: the count, the command, an OUT that exists, a name. Exit 12 and the stub never ran. A missing
// environment file is 1 and not 12 (need_env), and also never ran the stub.
func TestAdminOTPRefusalsAreExit12AndNeverStartTheContainer(t *testing.T) {
	dir := t.TempDir()
	exists := filepath.Join(dir, "exists")
	if err := os.WriteFile(exists, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh := func() string { return filepath.Join(t.TempDir(), "out") }
	cases := map[string][]string{
		"no arguments":       {"admin-otp"},
		"too few":            {"admin-otp", "reset-password", fresh()},
		"too many":           {"admin-otp", "reset-password", fresh(), "labadmin", "extra"},
		"an unknown command": {"admin-otp", "unlock", fresh(), "labadmin"},
		"OUT exists":         {"admin-otp", "reset-password", exists, "labadmin"},
	}
	for _, n := range scriptNames {
		if !n.ok {
			cases["name: "+n.label] = []string{"admin-otp", "reset-totp", fresh(), n.name}
		}
	}
	for label, args := range cases {
		t.Run(label, func(t *testing.T) {
			r := runScript(t, scriptSpec{args: args, mode: "ok"})
			if r.code != 12 {
				t.Fatalf("exit %d, want 12\n%s", r.code, r.stderr)
			}
			if r.has("ran") {
				t.Error("the container was started")
			}
			if strings.Contains(r.stderr+r.stdout, "labadmin") {
				t.Errorf("a refusal names the name: %q", r.stderr)
			}
		})
	}
	r := runScript(t, scriptSpec{args: []string{"admin-otp", "bootstrap", fresh(), "labadmin"}, mode: "ok", noEnv: true})
	if r.code != 1 || r.has("ran") {
		t.Errorf("a missing environment file: exit %d, ran %v", r.code, r.has("ran"))
	}
}

// Every name that the table accepts reaches the container as one word, whatever it begins with.
func TestAdminOTPAcceptsEveryNameOfTheTableAsOneWord(t *testing.T) {
	for _, n := range scriptNames {
		if !n.ok {
			continue
		}
		t.Run(n.label, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "out")
			r := runScript(t, scriptSpec{args: []string{"admin-otp", "reset-password", out, n.name}, mode: "ok"})
			if r.code != 0 {
				t.Fatalf("exit %d\n%s", r.code, r.stderr)
			}
			_, after := splitComposeArgs(t, r.read("args"))
			if len(after) != 5 || after[2] != "--user="+n.name {
				t.Errorf("the container got %q", after)
			}
		})
	}
}

// A signal can reach the script while the client's create is still on its way: the first removal by name finds no container (the stub's
// rm fails) and the container appears afterwards. So the script removes the name again after the client has ended (ABS1-1).
func TestScriptRemovesTheContainerAgainAfterTheClientEnded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("signals need a Unix host")
	}
	for _, args := range [][]string{{"admin-unlock", "labadmin"}, {"admin-sms", "discard", "sms_ir"}, {"admin-otp", "reset-password", filepath.Join(t.TempDir(), "out"), "labadmin"}} {
		r := runScript(t, scriptSpec{args: args, mode: "killed", rmRC: "1"})
		if r.code != 143 {
			t.Fatalf("%s: exit %d\n%s", args[0], r.code, r.stderr)
		}
		calls := strings.Split(strings.TrimSpace(r.read("calls")), "\n")
		if len(calls) != 3 || !strings.HasPrefix(calls[0], "rm -f ctrlz-admin-run-") || calls[1] != "client-ended" || calls[2] != calls[0] {
			t.Errorf("%s: want a removal by name, the end of the client and the removal again, got %q", args[0], calls)
		}
	}
}
