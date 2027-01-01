package lint_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/upgradescript"
)

// The verbs of host-upgrade.sh (p7-admin-ops 10.9 item 6), run against a stub docker: each takes a release directory below the releases
// directory and nothing else, runs the compose calls of the design in order, and refuses a directory or a tag that could carry anything
// but a name. The script is embedded in the host tool and written before use, so this is the one place its text is judged.
func TestHostUpgradeScriptVerbs(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	bin, work := t.TempDir(), t.TempDir()
	releases := filepath.Join(work, "releases")
	rel := filepath.Join(releases, "26.11.0")
	if err := os.MkdirAll(filepath.Join(rel, "deploy", "compose"), 0o755); err != nil {
		t.Fatal(err)
	}
	dockerLog := filepath.Join(work, "docker.log")
	envFile := filepath.Join(work, "compose.env")
	if err := os.WriteFile(envFile, []byte("X=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stub := "#!/bin/sh\necho \"ARGS: $*\"\necho \"$*\" >> " + filepath.ToSlash(dockerLog) + "\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "internal", "hostops", "upgradescript", "host-upgrade.sh"))
	run := func(args ...string) (int, string) {
		cmd := exec.Command(sh, append([]string{script}, args...)...)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"CTRLZ_COMPOSE_ENV="+filepath.ToSlash(envFile), "CTRLZ_RELEASES="+filepath.ToSlash(releases))
		b, err := cmd.CombinedOutput()
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(b)
		} else if err != nil {
			t.Fatal(err)
		}
		return 0, string(b)
	}
	r := filepath.ToSlash(rel)
	base := "compose -f docker-compose.yml -f release.yml --env-file " + filepath.ToSlash(envFile)
	for verb, want := range map[string][]string{
		// Mutation: leaving migrate-analytics out of the stop, or not removing it before a one-off of it, leaves its fixed address taken.
		"stop-apps":         {base + " stop hub worker admin api migrate-analytics"},
		"data":              {base + " up -d --no-deps --force-recreate --wait --wait-timeout 300 postgres clickhouse valkey-api valkey-admin"},
		"bootstrap-repair":  {base + " exec -T postgres gosu postgres sh /ctrlz-bootstrap/repair.sh"},
		"migrate":           {base + " rm -sf migrate-analytics", base + " run --rm migrate", base + " run --rm migrate-analytics"},
		"migrate-analytics": {base + " rm -sf migrate-analytics", base + " run --rm --no-deps -T --name ctrlz-migrate-analytics-run-"},
		// Mutation: dropping --scale lets `up --wait` see the exited migrate-analytics and fail the step of a healthy stack.
		"apps": {base + " up -d --wait --wait-timeout 300 --remove-orphans --scale migrate-analytics=0"},
		"ready": {base + " exec -T api /usr/local/bin/ctrlz healthcheck http://127.0.0.1:8080/readyz",
			base + " exec -T admin /usr/local/bin/ctrlz healthcheck http://127.0.0.1:8081/readyz"},
	} {
		code, out := run(verb, r)
		if code != 0 {
			t.Errorf("%s: exit %d, %q", verb, code, out)
			continue
		}
		last := -1
		for _, w := range want {
			i := strings.Index(out, w)
			if i < 0 || i < last {
				t.Errorf("%s: %q is missing or out of order in %q", verb, w, out)
			}
			last = i
		}
	}
	// A directory that is not a release below the releases directory, a missing verb, an unknown verb.
	for _, bad := range [][]string{
		{"data"}, {"data", "26.11.0"}, {"data", releases}, {"data", releases + "/"}, {"data", rel + "/../26.11.0"}, {"data", work},
		{"data", releases + "/x26.11.0"}, {"data", releases + "/26.11.0;reboot"}, {"nope", r}, {},
	} {
		if code, out := run(bad...); code != 2 || strings.Contains(out, "ARGS") {
			t.Errorf("%v: exit %d, %q", bad, code, out)
		}
	}
	// image-rm sends docker's own words to /dev/null (a tag in use is not an error), so the stub's log file is what shows the call.
	logged, _ := os.ReadFile(dockerLog)
	before := len(logged)
	if code, out := run("image-rm", r, "ctrlz/panel:26.10.0"); code != 0 {
		t.Errorf("image-rm: exit %d, %q", code, out)
	}
	logged, _ = os.ReadFile(dockerLog)
	if !strings.Contains(string(logged[before:]), "image rm ctrlz/panel:26.10.0") {
		t.Errorf("image-rm did not call docker image rm: %q", logged[before:])
	}
	for _, tag := range []string{"nginx:1", "ctrlz/panel:1;reboot", "ctrlz/x", "ctrlz/panel:$(id)"} {
		if code, out := run("image-rm", r, tag); code != 2 || strings.Contains(out, "ARGS") {
			t.Errorf("image-rm %q: exit %d, %q", tag, code, out)
		}
	}
}

// The verb migrate-analytics is ended by a signal of the host tool (the bound of a rollback's retry, a cancel): the client is told and
// the container is removed by its name before the script returns, so nothing is still changing the views when the older release's apps
// start (J46-host1-1). The stub's `run` is a client that outlives the deadline: it signals the script and then waits to be told. A client
// that fails by itself leaves no container either.
//
// Mutation: the client in the foreground, a trap that is missing, or no removal of the container, leaves "left" in the log or no `rm -f`.
func TestHostUpgradeMigrateAnalyticsEndsItsContainer(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "internal", "hostops", "upgradescript", "host-upgrade.sh"))
	for _, c := range []struct {
		name string
		code int
	}{{"HUP", 129}, {"INT", 130}, {"TERM", 143}, {"fails", 1}} {
		run := "exit 1"
		if c.name != "fails" {
			// A shell cannot trap a signal that was ignored when it started (see TestHostComposeUpPassesASignalToTheClient).
			if err := exec.Command(sh, "-c", "trap 'exit 0' "+c.name+"; kill -"+c.name+" $$; exit 1").Run(); err != nil {
				t.Logf("%s is ignored in this process: not asked (%v)", c.name, err)
				continue
			}
			run = "trap 'kill $s 2>/dev/null; echo told >> $log; exit 0' TERM\n" +
				"sleep 10 >/dev/null 2>&1 &\ns=$!\nkill -" + c.name + " $PPID\nwait $s\necho left >> $log"
		}
		bin, work := t.TempDir(), t.TempDir()
		releases := filepath.Join(work, "releases")
		rel := filepath.Join(releases, "26.12.0")
		if err := os.MkdirAll(filepath.Join(rel, "deploy", "compose"), 0o755); err != nil {
			t.Fatal(err)
		}
		envFile, log := filepath.Join(work, "compose.env"), filepath.Join(work, "log")
		if err := os.WriteFile(envFile, []byte("X=1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		stub := "#!/bin/sh\nlog=" + filepath.ToSlash(log) + "\necho \"$*\" >> $log\ncase \"$*\" in\n*' run '*)\n" + run + "\n;;\nesac\n"
		if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(sh, script, "migrate-analytics", filepath.ToSlash(rel))
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"CTRLZ_COMPOSE_ENV="+filepath.ToSlash(envFile), "CTRLZ_RELEASES="+filepath.ToSlash(releases))
		b, err := cmd.CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		got := slurp(t, log)
		name := regexp.MustCompile(`--name (ctrlz-migrate-analytics-run-[0-9]+) migrate-analytics`).FindStringSubmatch(got)
		if code != c.code || name == nil || !strings.Contains(got, "\nrm -f "+name[1]+"\n") {
			t.Errorf("%s: exit %d, %q, log %q, want exit %d and the container of the run removed", c.name, code, b, got, c.code)
		}
		if c.name != "fails" && (!strings.Contains(got, "told") || strings.Contains(got, "left")) {
			t.Errorf("%s: the client was not told to stop: %q", c.name, got)
		}
	}
}

// A HUP, INT or TERM to `host-compose.sh up` reaches the compose client, which would else go on starting services after the host tool
// has let the host lock go, and no second call is made. The stub sends the signal to the script itself, once its own trap is set, and then
// waits to be told to stop; "left" in its log is a client that was never told.
//
// Mutation: a client in the foreground, a trap that is missing, or one that does not send the TERM on, leaves "left" in the log.
func TestHostComposeUpPassesASignalToTheClient(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "scripts", "host-compose.sh"))
	for _, c := range []struct {
		name string
		code int
	}{{"HUP", 129}, {"INT", 130}, {"TERM", 143}} {
		// A shell cannot trap a signal that was ignored when it started, and a test run in the background of a job has some ignored. A
		// shell that sends the signal to itself tells: its trap ends it, or the line after the kill is reached.
		if err := exec.Command(sh, "-c", "trap 'exit 0' "+c.name+"; kill -"+c.name+" $$; exit 1").Run(); err != nil {
			t.Logf("%s is ignored in this process: not asked (%v)", c.name, err)
			continue
		}
		bin, work := t.TempDir(), t.TempDir()
		envFile, log := filepath.Join(work, "compose.env"), filepath.Join(work, "log")
		if err := os.WriteFile(envFile, []byte("X=1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		stub := "#!/bin/sh\nlog=" + filepath.ToSlash(log) + "\necho call >> $log\n" +
			"trap 'kill $s 2>/dev/null; echo told >> $log; exit 0' TERM\n" +
			"sleep 10 >/dev/null 2>&1 &\ns=$!\nkill -" + c.name + " $PPID\nwait $s\necho left >> $log\n"
		if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(sh, script, "up", "300")
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "CTRLZ_COMPOSE_ENV="+filepath.ToSlash(envFile))
		b, err := cmd.CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		got := strings.Fields(slurp(t, log))
		if code != c.code || !slices.Equal(got, []string{"call", "told"}) {
			t.Errorf("%s: exit %d, %q, log %q, want exit %d and one client that was told to stop", c.name, code, b, got, c.code)
		}
	}
}

// `host-compose.sh up` is install step 5, the start of ctrlz-panel.service at every boot and step 10 of a restore (p6-ops 9.3, p7-admin-ops
// 9.6). `up --wait` counts the one-shot migrate-analytics as a failure when it has already exited, with 0 too, so it stays outside the
// waited set and is started afterwards, also when the wait failed. The stub ends the waiting call with STUB_WAIT and the other with
// STUB_ONE. What a real Docker makes of the two calls is asked by scripts/compose-upgrade-smoke.sh.
//
// Mutation: one `up --wait` over the whole stack, waiting for the one-shot, not starting it, or starting it only after a good wait, or
// ending with 0 although one of the two calls failed, each fails a case.
func TestHostComposeUpStartsTheAnalyticsOneShotApart(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	bin, work := t.TempDir(), t.TempDir()
	envFile := filepath.Join(work, "compose.env")
	if err := os.WriteFile(envFile, []byte("X=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stub := "#!/bin/sh\necho \"ARGS: $*\"\ncase \"$*\" in *--wait*) exit ${STUB_WAIT:-0} ;; *) exit ${STUB_ONE:-0} ;; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "scripts", "host-compose.sh"))
	base := "ARGS: compose -f docker-compose.yml -f release.yml --env-file " + filepath.ToSlash(envFile)
	for _, c := range []struct {
		args      []string
		wait, one string
		seconds   string
		code      int
	}{
		{[]string{"up"}, "0", "0", "300", 0},
		{[]string{"up", "600"}, "0", "0", "600", 0},
		{[]string{"up", "300"}, "7", "0", "300", 7},
		{[]string{"up", "300"}, "0", "3", "300", 1},
		{[]string{"up", "300"}, "7", "3", "300", 7},
	} {
		cmd := exec.Command(sh, append([]string{script}, c.args...)...)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"CTRLZ_COMPOSE_ENV="+filepath.ToSlash(envFile), "STUB_WAIT="+c.wait, "STUB_ONE="+c.one)
		b, err := cmd.CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		want := []string{base + " up -d --wait --wait-timeout " + c.seconds + " --scale migrate-analytics=0", base + " up -d --no-deps migrate-analytics"}
		got := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(b), "\r\n", "\n")), "\n")
		if code != c.code || !slices.Equal(got, want) {
			t.Errorf("%v with wait %s and start %s: exit %d, calls %q, want exit %d, %q", c.args, c.wait, c.one, code, got, c.code, want)
		}
	}
}

// The verb migrate tells an end before the ClickHouse half apart by its code (upgradescript.ExitBeforeAnalytics), and the rollback retries
// that half only for another one (J46-host3-1). Mutations: a failed PostgreSQL migrate ends with the client's own code; a failed
// migrate-analytics ends with the code that says it never started.
func TestHostUpgradeMigrateSaysWhetherClickHouseWasReached(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	bin, work := t.TempDir(), t.TempDir()
	releases := filepath.Join(work, "releases")
	rel := filepath.Join(releases, "26.11.0")
	if err := os.MkdirAll(filepath.Join(rel, "deploy", "compose"), 0o755); err != nil {
		t.Fatal(err)
	}
	envFile := filepath.Join(work, "compose.env")
	if err := os.WriteFile(envFile, []byte("X=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The stub fails the one call whose arguments end with STUB_FAIL.
	stub := "#!/bin/sh\ncase \"$*\" in *\"$STUB_FAIL\") exit 1 ;; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "internal", "hostops", "upgradescript", "host-upgrade.sh"))
	for _, c := range []struct {
		fail string
		code int
	}{
		{"rm -sf migrate-analytics", upgradescript.ExitBeforeAnalytics},
		{"run --rm migrate", upgradescript.ExitBeforeAnalytics},
		{"run --rm migrate-analytics", 1},
		{"nothing of this", 0},
	} {
		cmd := exec.Command(sh, script, "migrate", filepath.ToSlash(rel))
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "STUB_FAIL="+c.fail,
			"CTRLZ_COMPOSE_ENV="+filepath.ToSlash(envFile), "CTRLZ_RELEASES="+filepath.ToSlash(releases))
		b, err := cmd.CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		if code != c.code {
			t.Errorf("with %q failing: exit %d, %q, want %d", c.fail, code, b, c.code)
		}
	}
}

// `settle` waits for the containers of migrate and migrate-analytics that an earlier try left running, removes the one-off ones, and
// judges nothing (p7-admin-ops 10.11.5). Of migrate the service container counts too while it lives, since the start of the panel runs a
// release's migrations in it; the one of migrate-analytics restarts on failure and is not waited for. The stub answers that a container is
// live twice, and names another one among those that have ended. With `cut`, for a run that goes back, it removes both at once and only
// asks that none is left alive.
//
// Mutations: removing a container without waiting for it, a filter that misses the one-off containers or the project, the service
// container of migrate left out or an ended one of it removed by a wait, or going on after docker did not answer; with `cut`, waiting all
// the same, or going on beside a container that could not be stopped.
func TestHostUpgradeScriptSettle(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	bin, work := t.TempDir(), t.TempDir()
	releases := filepath.Join(work, "releases")
	rel := filepath.Join(releases, "26.11.0")
	if err := os.MkdirAll(filepath.Join(rel, "deploy", "compose"), 0o755); err != nil {
		t.Fatal(err)
	}
	dockerLog, count, envFile := filepath.Join(work, "docker.log"), filepath.Join(work, "count"), filepath.Join(work, "compose.env")
	if err := os.WriteFile(envFile, []byte("X=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stub := "#!/bin/sh\necho \"$*\" >> '" + filepath.ToSlash(dockerLog) + "'\ncase \"$*\" in\n" +
		"*\"$STUB_FAIL\"*) exit 1 ;;\n" +
		"\"ps -q \"*) n=$(cat '" + filepath.ToSlash(count) + "' 2>/dev/null || echo 0); echo $((n + 1)) > '" + filepath.ToSlash(count) + "'; [ \"$n\" -ge \"${STUB_LIVE:-2}\" ] || echo abc ;;\n" +
		"\"ps -aq \"*) echo def ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "internal", "hostops", "upgradescript", "host-upgrade.sh"))
	run := func(fail, live string, mode ...string) (int, string, []string) {
		_ = os.Remove(dockerLog)
		_ = os.Remove(count)
		cmd := exec.Command(sh, append([]string{script, "settle", filepath.ToSlash(rel)}, mode...)...)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "STUB_FAIL="+fail, "STUB_LIVE="+live, "COMPOSE_PROJECT_NAME=",
			"CTRLZ_COMPOSE_ENV="+filepath.ToSlash(envFile), "CTRLZ_RELEASES="+filepath.ToSlash(releases))
		b, err := cmd.CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		logged, _ := os.ReadFile(dockerLog)
		return code, string(b), strings.Split(strings.TrimSpace(string(logged)), "\n")
	}
	const oneoff = " --filter label=com.docker.compose.oneoff=True"
	const live = " --filter status=running --filter status=restarting --filter status=paused"
	const ended = " --filter status=created --filter status=exited --filter status=dead"
	of := func(s string) string {
		f := "--filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=" + s
		if s != "migrate" {
			f += oneoff
		}
		return f
	}
	code, out, calls := run("nothing of this", "")
	want := []string{
		"ps -q " + of("migrate") + live, "ps -q " + of("migrate") + live, "ps -q " + of("migrate") + live, "ps -aq " + of("migrate") + oneoff, "rm def",
		"ps -q " + of("migrate-analytics") + live, "ps -aq " + of("migrate-analytics") + oneoff, "rm def",
	}
	if code != 0 || !slices.Equal(calls, want) || !strings.Contains(out, "waiting for the migrate ") {
		t.Errorf("exit %d, %q\n%s", code, out, strings.Join(calls, "\n"))
	}
	if code, out, calls := run("ps -q ", ""); code != 1 || len(calls) != 1 {
		t.Errorf("docker does not answer: exit %d, %q, %v", code, out, calls)
	}
	want = nil
	for _, s := range []string{"migrate", "migrate-analytics"} {
		want = append(want, "ps -q "+of(s)+live, "ps -aq "+of(s)+oneoff+ended, "rm -f def", "ps -q "+of(s)+live)
	}
	if code, out, calls := run("nothing of this", "0", upgradescript.SettleCut); code != 0 || !slices.Equal(calls, want) || strings.Contains(out, "waiting") {
		t.Errorf("cut: exit %d, %q\n%s", code, out, strings.Join(calls, "\n"))
	}
	// A live container of migrate is stopped with the ended ones, and one that stays alive ends the verb with a failure.
	want = []string{"ps -q " + of("migrate") + live, "ps -aq " + of("migrate") + oneoff + ended, "rm -f abc", "rm -f def", "ps -q " + of("migrate") + live}
	if code, out, calls := run("nothing of this", "99", upgradescript.SettleCut); code != 1 || !slices.Equal(calls, want) {
		t.Errorf("cut beside a container that does not stop: exit %d, %q, %v", code, out, calls)
	}
	if code, out, calls := run("nothing of this", "0", "now"); code != 2 || calls[0] != "" {
		t.Errorf("another word: exit %d, %q, %v", code, out, calls)
	}
}
