package lint_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
)

// scripts/domain-apply.sh --certs-only is what the daily timer runs (p6-ops 5.6). The faults it must never have: restarting
// caddy when nothing changed or when the Caddyfile was refused, recording a certificate that caddy does not serve, leaving the
// new files in place after caddy failed on them, touching the .env or the hosts, and running over a restore or a held lock.
// Like TestDomainApplyScript*, it runs a copy of the script in a scratch tree with a stand-in `docker` that answers by environment
// variable and records how it was called.

type certsRun struct {
	code    int
	out     string
	docker  []string // the docker calls, one a line
	env     string
	envFile string // the path the script was given, as the docker calls spell it
}

type certsStub struct {
	release    bool   // the tree is that of a release install
	psRC       string // the exit code of `ps`
	down       bool   // caddy is not running
	oneShot    string // what --certs-only prints
	oneShotRC  string // its exit code
	validateRC string
	restartRC  string
	upRC       string
	commitRC   string
	restoreRC  string
	pruneRC    string
	restoreDoc string // contents of restore.json, "" for none
	adoptDoc   string // adopt.json beside restore.json
	lockWait   string
	holdLock   bool
	args       []string
}

func (s certsStub) rc(v string) string {
	if v == "" {
		return "0"
	}
	return v
}

func runCertsScript(t *testing.T, s certsStub) certsRun {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		git := `C:\Program Files\Git\usr\bin\sh.exe`
		if _, statErr := os.Stat(git); statErr != nil {
			t.Skip("no sh on PATH")
		}
		sh = git
	}
	root := t.TempDir()
	comp := filepath.Join(root, "deploy", "compose")
	if err := os.MkdirAll(comp, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "domain-apply.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "scripts", "domain-apply.sh")
	if err := os.WriteFile(script, src, 0o755); err != nil {
		t.Fatal(err)
	}
	const envText = "CTRLZ_ENV_FORMAT_3=1\nCTRLZ_PANEL_HOST=panel.example.ir\n"
	envFile := applyEnvFile(t, root, s.release)
	if err := os.WriteFile(envFile, []byte(envText), 0o600); err != nil {
		t.Fatal(err)
	}
	restoreJSON := filepath.Join(root, "restore.json")
	if s.adoptDoc != "" {
		if err := os.WriteFile(filepath.Join(root, "adopt.json"), []byte(s.adoptDoc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if s.restoreDoc != "" {
		if err := os.WriteFile(restoreJSON, []byte(s.restoreDoc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bin := t.TempDir()
	logf := filepath.ToSlash(filepath.Join(t.TempDir(), "docker.log"))
	// The stand-in answers by the words of the call, and the exit codes come from its environment.
	stub := "#!/bin/sh\necho \"$@\" >> '" + logf + "'\n" +
		"case \" $* \" in\n" +
		"*\" ps \"*) [ \"$STUB_PS_RC\" = 0 ] || exit $STUB_PS_RC; [ \"$STUB_DOWN\" = 1 ] || echo caddy; exit 0 ;;\n" +
		"*\" --certs-only \"*|*\" --certs-only\") printf '%s\\n' \"$STUB_ONESHOT\"; exit $STUB_ONESHOT_RC ;;\n" +
		"*\" --certs-commit\"*) exit $STUB_COMMIT_RC ;;\n" +
		"*\" --certs-restore\"*) exit $STUB_RESTORE_RC ;;\n" +
		"*\" --prune\"*) printf '%s' \"$STUB_PRUNE_OUT\"; exit $STUB_PRUNE_RC ;;\n" +
		// What a real Docker does with a one-off of caddy: the service has a fixed address, and the running caddy holds it.
		"*\" run \"*\" caddy \"*) echo 'Error response from daemon: Address already in use' >&2; exit 1 ;;\n" +
		"*\" exec -T caddy caddy validate \"*) [ \"$STUB_VALIDATE_RC\" = 0 ] || echo 'stand-in: adapting config: unrecognized directive' >&2; exit $STUB_VALIDATE_RC ;;\n" +
		"*\" restart \"*) exit $STUB_RESTART_RC ;;\n" +
		"*\" up \"*) exit $STUB_UP_RC ;;\n" +
		"esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	lock := filepath.ToSlash(filepath.Join(root, "host.lock"))
	if s.holdLock {
		if _, err := exec.LookPath("flock"); err != nil {
			t.Skip("no flock")
		}
		holder := exec.Command(sh, "-c", "exec 8>>'"+lock+"'; flock 8; echo 'ctrlz-host install' > '"+lock+"'; sleep 20")
		if err := holder.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = holder.Process.Kill(); _ = holder.Wait() })
		for i := 0; i < 50; i++ { // the holder takes the lock before the script runs
			if b, _ := os.ReadFile(lock); strings.Contains(string(b), "install") {
				break
			}
			exec.Command(sh, "-c", "sleep 0.1").Run()
		}
	}
	args := s.args
	if args == nil {
		args = []string{"--certs-only"}
	}
	cmd := exec.Command(sh, append([]string{filepath.ToSlash(script)}, args...)...)
	wait := s.lockWait
	if wait == "" {
		wait = "10"
	}
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"CTRLZ_HOST_LOCK="+lock, "CTRLZ_RESTORE_JSON="+filepath.ToSlash(restoreJSON), "CTRLZ_LOCK_WAIT="+wait,
		"STUB_DOWN="+map[bool]string{true: "1", false: "0"}[s.down], "STUB_ONESHOT="+s.oneShot, "STUB_ONESHOT_RC="+s.rc(s.oneShotRC),
		"STUB_VALIDATE_RC="+s.rc(s.validateRC), "STUB_RESTART_RC="+s.rc(s.restartRC), "STUB_UP_RC="+s.rc(s.upRC),
		"CTRLZ_COMPOSE_ENV="+filepath.ToSlash(envFile), "STUB_PS_RC="+s.rc(s.psRC), "STUB_COMMIT_RC="+s.rc(s.commitRC), "STUB_RESTORE_RC="+s.rc(s.restoreRC), "STUB_PRUNE_RC="+s.rc(s.pruneRC))
	out, err := cmd.CombinedOutput()
	r := certsRun{out: string(out), envFile: filepath.ToSlash(envFile)}
	if ee, ok := err.(*exec.ExitError); ok {
		r.code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(logf); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if l != "" {
				r.docker = append(r.docker, l)
			}
		}
	}
	b, _ := os.ReadFile(envFile)
	r.env = string(b)
	if r.env != envText {
		t.Errorf("the .env was touched: %q", r.env)
	}
	return r
}

// calls returns the docker calls that contain word, in order.
func (r certsRun) calls(word string) []string {
	var out []string
	for _, l := range r.docker {
		if strings.Contains(l, word) {
			out = append(out, l)
		}
	}
	return out
}

// index is the position of the first call containing word, or -1.
func (r certsRun) index(word string) int {
	for i, l := range r.docker {
		if strings.Contains(l, word) {
			return i
		}
	}
	return -1
}

func TestCertsScriptUnchangedRecordsAndRestartsNothing(t *testing.T) {
	r := runCertsScript(t, certsStub{oneShot: "unchanged"})
	if r.code != 0 {
		t.Fatalf("code %d: %s", r.code, r.out)
	}
	for _, w := range []string{"restart", "validate", " up ", "--certs-restore", "recreate"} {
		if len(r.calls(w)) != 0 {
			t.Errorf("an unchanged run called %q: %v", w, r.docker)
		}
	}
	if len(r.calls("--certs-commit")) != 1 {
		t.Errorf("the commit must still run, so a lagging applied id is recorded: %v", r.docker)
	}
}

// Mutations: validate with `compose run` again (Docker refuses the one-off its fixed address, so every renewal is taken back);
// move the validate after the restart; drop the wait, the commit or the prune.
func TestCertsScriptChangedValidatesRestartsWaitsThenRecords(t *testing.T) {
	r := runCertsScript(t, certsStub{oneShot: "changed"})
	if r.code != 0 {
		t.Fatalf("code %d: %s", r.code, r.out)
	}
	order := []string{"--certs-only", "exec -T caddy caddy validate --config /etc/caddy/Caddyfile", "restart caddy", "up -d --wait --wait-timeout 30", "--certs-commit", "--prune"}
	last := -1
	for _, w := range order {
		i := r.index(w)
		if i < 0 || i < last {
			t.Fatalf("%q is missing or out of order in %v", w, r.docker)
		}
		last = i
	}
	if len(r.calls("--force-recreate")) != 0 || len(r.calls("--certs-restore")) != 0 {
		t.Errorf("a good run recreated services or restored files: %v", r.docker)
	}
}

func TestCertsScriptValidateRefusedTakesTheFilesBackAndNeverRestarts(t *testing.T) {
	r := runCertsScript(t, certsStub{oneShot: "changed", validateRC: "1"})
	if r.code == 0 {
		t.Fatal("a refused Caddyfile was reported as done")
	}
	if len(r.calls("restart")) != 0 || len(r.calls("--certs-commit")) != 0 {
		t.Errorf("caddy was restarted or the ids recorded after a refusal: %v", r.docker)
	}
	if len(r.calls("--certs-restore")) != 1 {
		t.Errorf("the kept snippets were not put back: %v", r.docker)
	}
	// Mutation: send the standard error of the validate to /dev/null again, and a refused Caddyfile reads like a Docker that
	// could not run it.
	if !strings.Contains(r.out, "unrecognized directive") {
		t.Errorf("what the validate said did not reach the journal: %q", r.out)
	}
}

func TestCertsScriptCaddyThatDoesNotComeBackIsRestartedOnTheOldFiles(t *testing.T) {
	r := runCertsScript(t, certsStub{oneShot: "changed", upRC: "1"})
	if r.code == 0 {
		t.Fatal("a caddy that did not come back was reported as done")
	}
	if len(r.calls("--certs-commit")) != 0 {
		t.Errorf("the ids were recorded for files caddy does not serve: %v", r.docker)
	}
	// restart (new files), then restore, then restart again (old files).
	if len(r.calls("restart caddy")) != 2 || r.index("--certs-restore") < 0 || r.index("--certs-restore") < r.index("restart caddy") {
		t.Errorf("caddy was not restarted on the old files after the restore: %v", r.docker)
	}
}

func TestCertsScriptRestartFailureIsTreatedTheSame(t *testing.T) {
	r := runCertsScript(t, certsStub{oneShot: "changed", restartRC: "1"})
	if r.code == 0 || len(r.calls("--certs-commit")) != 0 || len(r.calls("--certs-restore")) != 1 {
		t.Errorf("code %d, calls %v", r.code, r.docker)
	}
}

func TestCertsScriptCommitFailureKeepsTheFilesAndIsAskedTwice(t *testing.T) {
	r := runCertsScript(t, certsStub{oneShot: "changed", commitRC: "1"})
	if r.code == 0 {
		t.Fatal("a commit that failed was reported as done")
	}
	if len(r.calls("--certs-commit")) != 2 {
		t.Errorf("the commit is asked once more: %v", r.docker)
	}
	if len(r.calls("--certs-restore")) != 0 {
		t.Errorf("caddy serves the new files, so they stay for the next run: %v", r.docker)
	}
	if len(r.calls("--prune")) != 0 {
		t.Errorf("the old pair was removed although the ids were not recorded: %v", r.docker)
	}
}

func TestCertsScriptOneShotFailureRecordsNothing(t *testing.T) {
	r := runCertsScript(t, certsStub{oneShot: "", oneShotRC: "1"})
	if r.code == 0 || len(r.calls("--certs-commit")) != 0 || len(r.calls("restart")) != 0 {
		t.Errorf("code %d, calls %v", r.code, r.docker)
	}
	r = runCertsScript(t, certsStub{oneShot: "gibberish"})
	if r.code == 0 || len(r.calls("--certs-commit")) != 0 || len(r.calls("restart")) != 0 {
		t.Errorf("an unexpected word: code %d, calls %v", r.code, r.docker)
	}
}

// Exit 4 of the one-shot is "the hosts are not applied": the timer ends clean, and no file or column is touched.
func TestCertsScriptNotAppliedEndsCleanAndTouchesNothing(t *testing.T) {
	r := runCertsScript(t, certsStub{oneShotRC: "4"})
	if r.code != 0 {
		t.Fatalf("code %d: %s", r.code, r.out)
	}
	for _, w := range []string{"--certs-commit", "restart", "validate", "--certs-restore"} {
		if len(r.calls(w)) != 0 {
			t.Errorf("called %q: %v", w, r.docker)
		}
	}
}

// With caddy not running (an upgrade, a stop) the timer does nothing: a restart would fight whoever stopped it.
func TestCertsScriptCaddyDownDoesNothing(t *testing.T) {
	r := runCertsScript(t, certsStub{down: true, oneShot: "changed"})
	if r.code != 0 || len(r.calls("--certs-only")) != 0 || len(r.calls("restart")) != 0 {
		t.Errorf("code %d, calls %v", r.code, r.docker)
	}
}

// A restore that is open or crashed (no finished_at) owns the host. One that finished does not.
func TestCertsScriptWaitsOutAnOpenRestore(t *testing.T) {
	r := runCertsScript(t, certsStub{oneShot: "changed", restoreDoc: `{"started_at":"2026-12-04T03:00:00Z"}`})
	if r.code != 0 || len(r.calls("--certs-only")) != 0 || len(r.calls("restart")) != 0 {
		t.Errorf("an open restore: code %d, calls %v", r.code, r.docker)
	}
	r = runCertsScript(t, certsStub{oneShot: "unchanged", restoreDoc: `{"started_at":"2026-12-04T03:00:00Z","finished_at":"2026-12-04T03:10:00Z"}`})
	if r.code != 0 || len(r.calls("--certs-only")) != 1 {
		t.Errorf("a finished restore must not stop the run: code %d, calls %v", r.code, r.docker)
	}
}

// A typed full run is refused over an open restore with the word the other host commands use.
func TestFullScriptIsRefusedOverAnOpenRestore(t *testing.T) {
	r := runCertsScript(t, certsStub{args: []string{}, restoreDoc: `{"started_at":"x"}`})
	if r.code == 0 || !strings.Contains(r.out, "restore_open") || len(r.calls("run")) != 0 {
		t.Errorf("code %d, out %q, calls %v", r.code, r.out, r.docker)
	}
}

// The host lock: held by another command, the run ends with the holder's name and does nothing.
func TestCertsScriptEndsWithTheHoldersNameWhenTheLockIsHeld(t *testing.T) {
	r := runCertsScript(t, certsStub{oneShot: "changed", holdLock: true, lockWait: "1"})
	if r.code == 0 || !strings.Contains(r.out, "ctrlz-host install") {
		t.Fatalf("code %d, out %q", r.code, r.out)
	}
	if len(r.calls("--certs-only")) != 0 {
		t.Errorf("the one-shot ran without the lock: %v", r.docker)
	}
}

func TestDomainApplyScriptRefusesUnknownArguments(t *testing.T) {
	r := runCertsScript(t, certsStub{args: []string{"--certs-bogus"}})
	if r.code != 2 || len(r.docker) != 0 {
		t.Errorf("code %d, calls %v", r.code, r.docker)
	}
}

// O6-r1-14: the shell check follows the rule of hostlock.RestoreOpen. A restore that writes finished_at as null or empty from its
// start is open, and so is a file that is not a JSON object.
func TestCertsScriptReadsFinishedAtLikeHostlock(t *testing.T) {
	for name, doc := range map[string]string{
		"null":          `{"started_at":"2026-12-04T03:00:00Z","finished_at":null}`,
		"empty":         `{"started_at":"2026-12-04T03:00:00Z","finished_at":""}`,
		"not an object": `finished_at":"2026-12-04T03:10:00Z"`,
	} {
		r := runCertsScript(t, certsStub{oneShot: "changed", restoreDoc: doc})
		if r.code != 0 || len(r.calls("--certs-only")) != 0 || len(r.calls("restart")) != 0 {
			t.Errorf("%s: an open restore: code %d, calls %v", name, r.code, r.docker)
		}
	}
	r := runCertsScript(t, certsStub{oneShot: "unchanged", restoreDoc: "{\n  \"started_at\": \"x\",\n  \"finished_at\": \"2026-12-04T03:10:00Z\"\n}\n"})
	if r.code != 0 || len(r.calls("--certs-only")) != 1 {
		t.Errorf("a finished pretty-printed restore must not stop the run: code %d, calls %v", r.code, r.docker)
	}
}

// The timer's unit gives its lock wait as an argument (a unit sets no environment), and the argument wins over the variable.
func TestCertsScriptTakesTheLockWaitFromItsArgument(t *testing.T) {
	r := runCertsScript(t, certsStub{args: []string{"--certs-only", "--lock-wait=abc"}})
	if r.code != 2 || len(r.docker) != 0 {
		t.Errorf("a non-numeric wait: code %d, calls %v", r.code, r.docker)
	}
	start := time.Now()
	r = runCertsScript(t, certsStub{oneShot: "changed", holdLock: true, lockWait: "30", args: []string{"--certs-only", "--lock-wait=1"}})
	if r.code == 0 || !strings.Contains(r.out, "ctrlz-host install") || time.Since(start) > 20*time.Second {
		t.Errorf("code %d, out %q, after %v", r.code, r.out, time.Since(start))
	}
}

// The daily unit on a release install (deploy/host/units/ctrlz-cert-apply.service runs the script of /opt/ctrlz/current): every Compose
// command has release.yml and /etc/ctrlz/compose.env, or a renewed certificate never reaches Caddy.
//
// Mutations: require deploy/compose/.env again; leave one call on plain `docker compose`.
func TestCertsScriptOnAReleaseInstall(t *testing.T) {
	r := runCertsScript(t, certsStub{release: true, oneShot: "changed"})
	if r.code != 0 {
		t.Fatalf("code %d: %s", r.code, r.out)
	}
	prefix := "compose -f docker-compose.yml -f release.yml --env-file " + r.envFile + " "
	for _, l := range r.docker {
		if !strings.HasPrefix(l, prefix) {
			t.Errorf("a Compose call without the release files or the environment file: %s", l)
		}
	}
	for _, w := range []string{" ps ", "--certs-only", "caddy validate", "restart caddy", "--certs-commit", "--prune"} {
		if len(r.calls(w)) != 1 {
			t.Errorf("%q: %v", w, r.docker)
		}
	}
}

// A Compose that cannot answer `ps` is not a stopped caddy: the run fails, so `systemctl --failed` shows it. It used to end 0 with "caddy is
// not running", which is how a release install would have hidden a timer that applies nothing.
//
// Mutation: read the output of `ps` in a pipeline again, without its exit code.
func TestCertsScriptFailsWhenComposeCannotListServices(t *testing.T) {
	r := runCertsScript(t, certsStub{oneShot: "changed", psRC: "1"})
	if r.code == 0 || len(r.calls("--certs-only")) != 0 || strings.Contains(r.out, "caddy is not running") {
		t.Errorf("code %d, out %q, calls %v", r.code, r.out, r.docker)
	}
}

// An adopt run owns the host until it says which side runs (P7 panel conversion 6.4): the timer's run ends without a change and a
// typed one is refused. The script's rule may be stricter than hostlock's and never looser. Mutations: not reading adopt.json;
// taking a result without its time, or a time without a result, for a finished run.
func TestCertsScriptWaitsOutAnOpenAdoptRun(t *testing.T) {
	const at = `"2026-12-24T01:30:00Z"`
	for name, c := range map[string]struct {
		doc  string
		open bool
	}{
		"a run that goes on":           {`{"run":"r","step":4,"result":""}`, true},
		"no result":                    {`{"run":"r","finished_at":` + at + `}`, true},
		"a result with no time":        {`{"run":"r","result":"reverted"}`, true},
		"a finished time that is none": {`{"run":"r","result":"adopted","finished_at":"pending"}`, true},
		"a result no tool writes":      {`{"run":"r","result":"done","finished_at":` + at + `}`, true},
		"not an object":                {`"result":"adopted","finished_at":` + at, true},
		"adopted, on many lines":       {"{\n  \"result\": \"adopted\",\n  \"finished_at\": " + at + "\n}\n", false},
		"reverted and finished":        {`{"result":"reverted","finished_at":` + at + `}`, false},
	} {
		if _, finished, _ := hostlock.AdoptStanding([]byte(c.doc)); finished && c.open {
			t.Fatalf("%s: hostlock calls it finished, so this case asks the script for another rule", name)
		} else if !finished && !c.open {
			t.Fatalf("%s: hostlock calls it open", name)
		}
		r := runCertsScript(t, certsStub{oneShot: "unchanged", adoptDoc: c.doc})
		ran := len(r.calls("--certs-only")) == 1
		if r.code != 0 || ran == c.open || strings.Contains(r.out, "adopt run is open") != c.open {
			t.Errorf("%s: code %d, ran %v, out %q", name, r.code, ran, r.out)
		}
	}
	r := runCertsScript(t, certsStub{args: []string{}, adoptDoc: `{"result":""}`})
	if r.code == 0 || !strings.Contains(r.out, "adopt_open") || len(r.calls("run")) != 0 {
		t.Errorf("a typed run over an open adopt run: code %d, out %q, calls %v", r.code, r.out, r.docker)
	}
}
