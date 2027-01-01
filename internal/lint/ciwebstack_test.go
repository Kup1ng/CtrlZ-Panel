package lint_test

// Step 10 of scripts/ci-web.sh runs two ways: in order on a machine with Docker (CTRLZ_WEB_STACK=1) and as recorded
// sub-steps in the GitHub webstack jobs (CTRLZ_WEB_STACK_GITHUB, docs/specs/p1-frontend.md 16.3). Which parts run, after
// which failure, and what the end says is decided by the shell of the script, so it is run here with stand-ins for docker,
// pnpm, node and the two scripts it calls. What Docker and the browsers do with it is for the jobs to prove.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The stand-ins log one line per call. STUB_FAIL is a shell pattern over that line: the call that matches it fails. For pnpm, STUB_CUT is a
// pattern too: the call that matches it sends the script the TERM of the job's time bound.
const ciWebDockerStandIn = `#!/bin/sh
line="docker $*"
echo "$line" >> "$STUB_LOG"
case "$line" in ${STUB_FAIL:-}) echo "stand-in: failing: $line"; exit 1 ;; esac
# As Compose does: a wait over the whole stack fails when the one-shot that no service waits for has ended before its first look.
case "$line" in
*e2e-stack.yml*" up -d --wait"*)
  case "$line" in
  *" --scale migrate-analytics=0"*|*" web-panel"*) ;;
  *) echo 'stand-in: container ctrlz-e2e-migrate-analytics-1 exited (0)'; exit 1 ;;
  esac ;;
esac
case "$line" in
"docker wait "*) echo 0 ;;
# The one-shot is still running at the first look and has ended at the second; STUB_ANALYTICS is what every look sees instead.
"docker inspect "*State.ExitCode*)
  if [ -n "${STUB_ANALYTICS:-}" ]; then echo "$STUB_ANALYTICS"
  elif [ -e "$STUB_LOG.looked" ]; then echo 'exited 0'
  else : > "$STUB_LOG.looked"; echo 'running 0'; fi ;;
"docker inspect "*) echo "${STUB_HEALTH:-unhealthy}" ;;
*" ps -a -q migrate-analytics") echo c3 ;;
*" exec -T caddy wget "*) exit 1 ;;
*" ps -aq offline-cut") echo c1 ;;
*" ps -q web-panel") echo c2 ;;
*" ps -a --format "*) echo 'api|running|unhealthy|0'; echo 'migrate|exited||0'; echo 'caddy|running|healthy|0'; echo 'migrate-analytics|running||0' ;;
*" logs "*) echo 'ready AAAABBBBCCCCDDDDEEEE2345' ;;
esac
exit 0
`

const ciWebPnpmStandIn = `#!/bin/sh
line="$(basename "$PWD") pnpm ${E2E_MODE:+$E2E_MODE }$*"
echo "$line" >> "$STUB_LOG"
case "$line" in ${STUB_CUT:-}) kill -TERM "$(cat "$STUB_PIDFILE")"; exit 1 ;; esac
case "$line" in ${STUB_FAIL:-}) exit 1 ;; esac
exit 0
`

const ciWebNodeStandIn = `#!/bin/sh
line="node $*"
echo "$line" >> "$STUB_LOG"
case "$line" in ${STUB_FAIL:-}) exit 1 ;; esac
case "$1" in
scripts/ctrlz-version.mjs) echo v-test ;;
-e) printf x ;;
scripts/ci-web-leak-patterns.mjs) echo NOT-IN-ANY-LOG > "$4"; : > "$5" ;;
esac
exit 0
`

// ciWebTree is a tree that holds the real scripts/ci-web.sh and stand-ins for everything that it starts.
type ciWebTree struct {
	root, bin, log, runner string
}

func newCiWebTree(t *testing.T) ciWebTree {
	t.Helper()
	tree := ciWebTree{root: t.TempDir(), bin: t.TempDir(), log: filepath.Join(t.TempDir(), "calls.log"), runner: t.TempDir()}
	script, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "ci-web.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]string{
		"scripts/ci-web.sh":                 string(script),
		"scripts/gen-secrets.sh":            "#!/bin/sh\necho \"gen-secrets\" >> \"$STUB_LOG\"\nmkdir -p \"$1\"\n",
		"scripts/compose-host-dirs.sh":      "echo compose-host-dirs >> \"$STUB_LOG\"\n",
		"scripts/web-deps-stamp.sh":         "echo web-deps-stamp >> \"$STUB_LOG\"\n",
		"deploy/compose/.env.example":       "A=1\n",
		"deploy/compose/profiles/small.env": "B=2\n",
		"deploy/docker/web.Dockerfile":      "FROM scratch\n",
		"apps/panel/.keep":                  "",
		"apps/admin/.keep":                  "",
		"tools/web-lint/.keep":              "",
	} {
		full := filepath.Join(tree.root, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// sleep returns at once, so that a wait that runs into its bound does not take minutes here.
	for name, content := range map[string]string{"docker": ciWebDockerStandIn, "pnpm": ciWebPnpmStandIn, "node": ciWebNodeStandIn, "sleep": "#!/bin/sh\nexit 0\n"} {
		if err := os.WriteFile(filepath.Join(tree.bin, name), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(tree.runner, "ctrlz-web"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree.runner, "ctrlz-web", "installed"), []byte("by the test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return tree
}

// run starts the script with a clean set of the switches it reads (a developer machine or a GitHub job may have any of them),
// and returns its status, its output and the calls of this run.
func (tree ciWebTree) run(t *testing.T, env ...string) (int, string, []string) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		git := `C:\Program Files\Git\usr\bin\sh.exe`
		if _, statErr := os.Stat(git); statErr != nil {
			t.Skip("no sh on PATH")
		}
		sh = git
	}
	if err := os.WriteFile(tree.log, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(tree.log + ".looked"); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	// The script's own process id, for the stand-in that signals it: `exec` keeps the id of the shell that wrote it.
	cmd := exec.Command(sh, "-c", `echo $$ > "$STUB_PIDFILE"; exec sh "$0"`, filepath.ToSlash(filepath.Join(tree.root, "scripts", "ci-web.sh")))
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		upper := strings.ToUpper(name)
		if strings.HasPrefix(upper, "CTRLZ_") || strings.HasPrefix(upper, "E2E_") || strings.HasPrefix(upper, "STUB_") ||
			upper == "GITHUB_ACTIONS" || upper == "RUNNER_TEMP" || upper == "HEROUI_AUTH_TOKEN" || upper == "PATH" {
			continue
		}
		cmd.Env = append(cmd.Env, kv)
	}
	cmd.Env = append(cmd.Env, "PATH="+tree.bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"STUB_LOG="+filepath.ToSlash(tree.log), "STUB_PIDFILE="+filepath.ToSlash(tree.log)+".pid", "RUNNER_TEMP="+filepath.ToSlash(tree.runner))
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(tree.log)
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	if s := strings.TrimSpace(string(b)); s != "" {
		calls = strings.Split(s, "\n")
	}
	return code, strings.ReplaceAll(string(out), "\r\n", "\n"), calls
}

func (tree ciWebTree) job(t *testing.T, part string, env ...string) (int, string, []string) {
	t.Helper()
	return tree.run(t, append([]string{"GITHUB_ACTIONS=true", "CTRLZ_WEB_STACK_GITHUB=" + part}, env...)...)
}

// ciWebInOrder wants a call that matches each pattern, each after the one before it.
func ciWebInOrder(t *testing.T, calls []string, patterns ...string) {
	t.Helper()
	at := 0
	for _, p := range patterns {
		re := regexp.MustCompile(p)
		for at < len(calls) && !re.MatchString(calls[at]) {
			at++
		}
		if at == len(calls) {
			t.Fatalf("no call matches %q after the calls before it in the list:\n%s", p, strings.Join(calls, "\n"))
		}
		at++
	}
}

func ciWebCalled(calls []string, pattern string) bool {
	re := regexp.MustCompile(pattern)
	for _, c := range calls {
		if re.MatchString(c) {
			return true
		}
	}
	return false
}

// The parts of step 10, as the calls that they make. Both ways of running them are held to the same list.
var (
	ciWebImages = []string{
		`^docker build -f deploy/docker/web\.Dockerfile --build-arg APP=panel --build-arg CTRLZ_VERSION=v-test --build-arg DEPS_STAGE=ctrlz/web-deps:ci -t ctrlz/web-panel:e2e \.$`,
		`^docker build -f deploy/docker/web\.Dockerfile --build-arg APP=admin .* -t ctrlz/web-admin:e2e \.$`,
		`^gen-secrets$`,
	}
	ciWebOffline = []string{
		`e2e-offline\.yml .* up -d --wait caddy-init caddy web-panel web-admin$`,
		`^panel pnpm exec playwright test --project=w1280-fa-light$`,
		`e2e-offline\.yml .* down -v --remove-orphans$`,
	}
	ciWebUp = []string{
		`e2e-stack\.yml .* create caddy-init$`,
		`^compose-host-dirs$`,
		`e2e-stack\.yml .* up -d --wait --scale migrate-analytics=0$`,
		`e2e-stack\.yml .* up -d --no-deps migrate-analytics$`,
		`e2e-stack\.yml .* ps -a -q migrate-analytics$`,
		// Two looks: the first sees it running, and only the second sees it ended.
		`^docker inspect -f \{\{\.State\.Status\}\} \{\{\.State\.ExitCode\}\} c3$`,
		`^docker inspect -f \{\{\.State\.Status\}\} \{\{\.State\.ExitCode\}\} c3$`,
	}
	ciWebAfterTheRun = []string{
		` logs --no-color --no-log-prefix web-panel web-admin$`,
		`^panel pnpm exec playwright test headers\.spec\.ts --project=functional -g never finished$`,
		`^admin pnpm exec playwright test headers\.spec\.ts --project=functional -g never finished$`,
		` stop web-panel web-admin$`,
		`^panel pnpm exec playwright test headers\.spec\.ts --project=functional -g own 502 or 504$`,
		`^admin pnpm exec playwright test headers\.spec\.ts --project=functional -g own 502 or 504$`,
		` up -d --wait web-panel web-admin$`,
		` up -d --force-recreate --no-deps web-panel$`,
		`^docker inspect `,
		` up -d --wait --force-recreate --no-deps web-panel$`,
		`^node scripts/e2e-seed\.mjs `,
		`^panel pnpm stack exec playwright test$`,
		`^admin pnpm stack exec playwright test$`,
		`^node scripts/ci-web-leak-patterns\.mjs .* deploy/compose/e2e-out/invite-tokens\.txt deploy/compose/e2e-out/bearer-tokens\.txt deploy/compose/e2e-out/admin-secrets\.txt$`,
		` logs --no-color --no-log-prefix caddy$`,
		` logs --no-color --no-log-prefix web-panel$`,
		` logs --no-color --no-log-prefix web-admin$`,
		`e2e-stack\.yml .* down -v --remove-orphans$`,
	}
)

// The join of the lists of the parts, in the order of one run.
func ciWebParts(parts ...[]string) []string {
	var all []string
	for _, p := range parts {
		all = append(all, p...)
	}
	return all
}

// The switch of the webstack jobs cannot be used to make another run look like theirs, and theirs takes no switch that
// would make it say it ran what it did not, or give a build the install token. Nothing may be started by a refused run.
// Catches: a dropped condition of the block that reads CTRLZ_WEB_STACK_GITHUB, or of the marker check of step 1.
func TestCiWebStackSwitchIsRefused(t *testing.T) {
	tree := newCiWebTree(t)
	actions := "GITHUB_ACTIONS=true"
	flows := "CTRLZ_WEB_STACK_GITHUB=flows"
	// The name apart from the value: the repository's secret scan refuses a literal assignment of the install token.
	token := "HEROUI_AUTH_TOKEN"
	for _, tc := range []struct {
		name, says string
		env        []string
	}{
		{"outside GitHub Actions", "for the GitHub webstack jobs only", []string{flows}},
		{"an unknown part", "is flows or functional", []string{actions, "CTRLZ_WEB_STACK_GITHUB=all"}},
		{"with the local stack switch", "goes with neither", []string{actions, flows, "CTRLZ_WEB_STACK=1"}},
		{"with the web job switch", "goes with neither", []string{actions, flows, "CTRLZ_WEB_GITHUB=1"}},
		{"with a skipped install", "takes no CTRLZ_WEB_SKIP_", []string{actions, flows, "CTRLZ_WEB_SKIP_INSTALL=1"}},
		{"with skipped Playwright", "takes no CTRLZ_WEB_SKIP_", []string{actions, flows, "CTRLZ_WEB_SKIP_E2E=1"}},
		{"with a skipped deps stage", "takes no CTRLZ_WEB_SKIP_", []string{actions, flows, "CTRLZ_WEB_SKIP_DEPS=1"}},
		{"with chosen projects", "CTRLZ_WEB_PROJECTS", []string{actions, flows, "CTRLZ_WEB_PROJECTS=functional"}},
		{"with a chosen deps image", "CTRLZ_WEB_DEPS_IMAGE", []string{actions, flows, "CTRLZ_WEB_DEPS_IMAGE=other"}},
		{"with the install token", "HEROUI_AUTH_TOKEN is in the environment", []string{actions, flows, token + "=stand-in-value"}},
		{"with an empty install token", "HEROUI_AUTH_TOKEN is in the environment", []string{actions, flows, token + "="}},
		{"without the marker of the HeroUI step", "did not finish", []string{actions, flows, "RUNNER_TEMP=" + filepath.ToSlash(t.TempDir())}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, calls := tree.run(t, tc.env...)
			if code == 0 || !strings.Contains(out, tc.says) {
				t.Errorf("status %d, want a refusal that says %q:\n%s", code, tc.says, out)
			}
			if len(calls) != 0 {
				t.Errorf("a refused run started something:\n%s", strings.Join(calls, "\n"))
			}
			if strings.Contains(out, "stand-in-value") {
				t.Error("the value of the token is in the output")
			}
		})
	}
}

// Catches: a part of step 10 dropped from the flows job or moved before its ground, a step of 2 to 9 run there, a build
// that takes the token or a secret, an image that is sent somewhere, the one-shot migrate-analytics back inside the waited
// set (the stand-in fails that wait), and specs that did not wait for its end.
func TestCiWebStackFlowsRunsEveryPart(t *testing.T) {
	code, out, calls := newCiWebTree(t).job(t, "flows")
	if code != 0 {
		t.Fatalf("status %d:\n%s", code, out)
	}
	ciWebInOrder(t, calls, ciWebParts(
		[]string{`^docker image inspect ctrlz/panel:dev$`, `^docker build -f deploy/docker/web-deps\.Dockerfile -t ctrlz/web-deps:ci \.$`},
		ciWebImages, ciWebOffline, ciWebUp,
		[]string{
			` cp web-panel:/app/apps/panel/\.next/server/functions-config-manifest\.json apps/panel/\.next/server/$`,
			`^panel pnpm exec playwright test headers\.spec\.ts --project=functional$`,
			` cp web-admin:/app/apps/admin/\.next/server/functions-config-manifest\.json apps/admin/\.next/server/$`,
			`^admin pnpm exec playwright test headers\.spec\.ts --project=functional$`,
		},
		ciWebAfterTheRun,
	)...)
	for _, never := range []string{`--secret`, `--target`, `^docker (login|push|save|export)`, `vitest`, `-r (test|exec|gen)`} {
		if ciWebCalled(calls, never) {
			t.Errorf("a call matches %q:\n%s", never, strings.Join(calls, "\n"))
		}
	}
	if want := "steps 2 to 9 were NOT run here (the web jobs of the same run have their verdict)\n"; !strings.HasSuffix(out, want) {
		t.Errorf("the run does not end by saying what it did not run:\n%s", out)
	}
}

// Catches: the functional job running a part that belongs to the flows job (twice the time), or not the whole project.
func TestCiWebStackFunctionalRunsTheWholeFunctionalProject(t *testing.T) {
	code, out, calls := newCiWebTree(t).job(t, "functional")
	if code != 0 {
		t.Fatalf("status %d:\n%s", code, out)
	}
	ciWebInOrder(t, calls, ciWebParts(ciWebImages, ciWebUp, []string{
		` cp web-panel:/app/apps/panel/\.next/server/functions-config-manifest\.json apps/panel/\.next/server/$`,
		`^panel pnpm exec playwright test --project=functional$`,
		` cp web-admin:/app/apps/admin/\.next/server/functions-config-manifest\.json apps/admin/\.next/server/$`,
		`^admin pnpm exec playwright test --project=functional$`,
		` logs --no-color --no-log-prefix web-panel web-admin$`,
		`e2e-stack\.yml .* down -v --remove-orphans$`,
	})...)
	for _, never := range []string{`e2e-offline`, `headers\.spec\.ts`, `e2e-seed`, `pnpm stack `, ` stop `, `--force-recreate`} {
		if ciWebCalled(calls, never) {
			t.Errorf("a call matches %q:\n%s", never, strings.Join(calls, "\n"))
		}
	}
}

// One run of a job shows every failure it can, since the next one costs a push and hours of wait.
// Catches: set -e left on around a sub-step (the run stops at the first failure), a sub-step that forgets its ground (it
// then runs against a stack that is not there), a failed one missing from the list at the end, and containers left stopped
// or broken for the sub-steps after 10d2 and 10d3.
func TestCiWebStackGoesOnAfterAFailure(t *testing.T) {
	tree := newCiWebTree(t)
	// listed wants each name in the list at the end, and returns the list.
	listed := func(t *testing.T, code int, out string, names ...string) string {
		t.Helper()
		_, list, found := strings.Cut(out, "ci-web: FAILED")
		if code == 0 || !found {
			t.Fatalf("status %d, want a failed run with its list:\n%s", code, out)
		}
		for _, name := range names {
			if !strings.Contains(list, "ci-web:   "+name) {
				t.Errorf("the list at the end does not name %q:\n%s", name, list)
			}
		}
		return list
	}

	t.Run("one spec run fails", func(t *testing.T) {
		code, out, calls := tree.job(t, "flows", "STUB_FAIL=panel pnpm exec playwright test headers.spec.ts --project=functional")
		list := listed(t, code, out, "10d-headers-panel\n")
		if strings.Contains(list, "not run") || strings.Contains(list, "10d-headers-admin") {
			t.Errorf("more than the one failure is listed:\n%s", list)
		}
		ciWebInOrder(t, calls, ciWebParts([]string{`^admin pnpm exec playwright test headers\.spec\.ts --project=functional$`}, ciWebAfterTheRun)...)
	})

	t.Run("the case with the upstream stopped fails", func(t *testing.T) {
		code, out, calls := tree.job(t, "flows", "STUB_FAIL=panel pnpm exec playwright test headers.spec.ts --project=functional -g own 502 or 504")
		listed(t, code, out, "10d2-panel\n")
		ciWebInOrder(t, calls, ` stop web-panel web-admin$`, `^admin pnpm .* own 502 or 504$`, ` up -d --wait web-panel web-admin$`,
			`^panel pnpm stack exec playwright test$`)
	})

	t.Run("a broken web container reports healthy", func(t *testing.T) {
		code, out, calls := tree.job(t, "flows", "STUB_HEALTH=healthy")
		listed(t, code, out, "10d3\n")
		ciWebInOrder(t, calls, ` up -d --force-recreate --no-deps web-panel$`, ` up -d --wait --force-recreate --no-deps web-panel$`,
			`^panel pnpm stack exec playwright test$`)
	})

	t.Run("the deps image is not built", func(t *testing.T) {
		code, out, calls := tree.job(t, "flows", "STUB_FAIL=*web-deps.Dockerfile*")
		listed(t, code, out, "10a\n", "10b-panel: not run, it needs 10a\n", "10e: not run, it needs 10b-panel\n",
			"10d-up: not run, it needs 10b-panel\n", "10f-panel: not run, it needs 10f-seed\n")
		if !ciWebCalled(calls, `^gen-secrets$`) {
			t.Error("10c needs only the Panel image and did not run")
		}
		if ciWebCalled(calls, `playwright|web\.Dockerfile| up -d`) {
			t.Errorf("something ran without its image:\n%s", strings.Join(calls, "\n"))
		}
	})

	// Catches: the end of migrate-analytics not asked for or its status not read (the specs would run with no analytics
	// tables), a wait with no bound, and a report that leaves out the log of the one-shot that is still retrying.
	// One state has the status that a success has and not its code, the other the code and not the status.
	for _, state := range []string{"exited 1", "running 0"} {
		t.Run("migrate-analytics stays "+state, func(t *testing.T) {
			code, out, calls := tree.job(t, "flows", "STUB_ANALYTICS="+state)
			listed(t, code, out, "10d-up\n", "10f-seed: not run, it needs 10d-up\n")
			if ciWebCalled(calls, `headers\.spec\.ts|e2e-seed`) {
				t.Errorf("something ran without the analytics tables:\n%s", strings.Join(calls, "\n"))
			}
			if !strings.Contains(out, "  migrate-analytics: ready <masked>") {
				t.Errorf("want the masked log of migrate-analytics:\n%s", out)
			}
		})
	}

	// Catches: a start of the one-shot that failed and was walked past.
	t.Run("migrate-analytics does not start", func(t *testing.T) {
		code, out, calls := tree.job(t, "flows", "STUB_FAIL=*up -d --no-deps migrate-analytics")
		listed(t, code, out, "10d-up\n")
		if ciWebCalled(calls, `headers\.spec\.ts|e2e-seed| ps -a -q migrate-analytics$`) {
			t.Errorf("the run went on past the failed start:\n%s", strings.Join(calls, "\n"))
		}
	})

	t.Run("the stack does not come up", func(t *testing.T) {
		code, out, calls := tree.job(t, "flows", "STUB_FAIL=*e2e-stack.yml*up -d --wait --scale*")
		listed(t, code, out, "10d-up\n", "10d1: not run, it needs 10d-up\n", "10d-matcher-panel: not run, it needs 10d-up\n",
			"10d-headers-panel: not run, it needs 10d-matcher-panel\n",
			"10f-seed: not run, it needs 10d-up\n", "10f1: not run, it needs 10f-seed\n")
		ciWebInOrder(t, calls, ciWebOffline...)
		if ciWebCalled(calls, `headers\.spec\.ts|e2e-seed|--no-deps migrate-analytics`) {
			t.Errorf("something ran against a stack that did not come up:\n%s", strings.Join(calls, "\n"))
		}
		// The log is public: the services that are not well are shown, the healthy and the finished ones are not, and what
		// has the shape of a one-time password is masked.
		if !strings.Contains(out, "  api: ready <masked>") || strings.Contains(out, "AAAABBBBCCCCDDDDEEEE2345") {
			t.Errorf("want the masked log of the unhealthy service:\n%s", out)
		}
		if strings.Contains(out, "  caddy: ready") || strings.Contains(out, "  migrate: ready") {
			t.Errorf("the log of a service that is well is shown:\n%s", out)
		}
	})
}

// The job bounds the script under its own timeout and ends it with TERM (.github/ci/web.sh): a job that GitHub ends at timeout-minutes is
// "cancelled" and names nothing. Catches: no trap for TERM (the run ends with no word of where it was, and dash does not run the EXIT trap
// on a signal, so the stack stays up), and a trap after which the run goes on.
func TestCiWebStackTimeBoundNamesTheSubStep(t *testing.T) {
	code, out, calls := newCiWebTree(t).job(t, "flows", "STUB_CUT=admin pnpm exec playwright test headers.spec.ts --project=functional")
	if code == 0 {
		t.Fatalf("a cut run passed:\n%s", out)
	}
	for _, want := range []string{"ci-web: FAILED: the time bound of the job was reached during sub-step 10d-headers-admin\n", " 10d-up 10d-matcher-panel 10d-headers-panel 10d-matcher-admin \n"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not hold %q:\n%s", want, out)
		}
	}
	if ciWebCalled(calls, ` stop web-panel web-admin$|e2e-seed`) {
		t.Errorf("the run went on after the bound:\n%s", strings.Join(calls, "\n"))
	}
	ciWebInOrder(t, calls, `^admin pnpm exec playwright test headers\.spec\.ts --project=functional$`, `e2e-stack\.yml .* down -v --remove-orphans$`)
}

// The local run keeps its order through the same functions, and still stops at the first failure.
// Catches: a part dropped from stack_local by the split into functions, and a failure that it walks past.
func TestCiWebLocalStackRunsInOrderAndStops(t *testing.T) {
	tree := newCiWebTree(t)
	local := []string{"CTRLZ_WEB_STACK=1", "CTRLZ_WEB_SKIP_INSTALL=1", "CTRLZ_WEB_SKIP_E2E=1", "CTRLZ_WEB_SKIP_DEPS=1"}

	code, out, calls := tree.run(t, local...)
	if code != 0 || !strings.HasSuffix(out, "step(s) 1 9 10a were SKIPPED: this is not a gate run\n") {
		t.Fatalf("status %d:\n%s", code, out)
	}
	ciWebInOrder(t, calls, ciWebParts(
		[]string{`^docker image inspect ctrlz/panel:dev$`, `^docker image inspect ctrlz/web-deps:ci$`, `^web-deps-stamp$`},
		ciWebImages, ciWebOffline, ciWebUp,
		[]string{`^panel pnpm exec playwright test$`, `^admin pnpm exec playwright test$`},
		ciWebAfterTheRun,
	)...)

	code, out, calls = tree.run(t, append(local, "STUB_FAIL=*e2e-stack.yml*up -d --wait --scale*")...)
	if code == 0 || strings.Contains(out, "ci-web: sub-step") {
		t.Errorf("status %d, want a run that stops at the stack that did not come up:\n%s", code, out)
	}
	if ciWebCalled(calls, `e2e-seed|headers\.spec\.ts| logs --no-color --no-log-prefix web-panel web-admin$`) {
		t.Errorf("the run went on:\n%s", strings.Join(calls, "\n"))
	}
	ciWebInOrder(t, calls, `e2e-stack\.yml .* up -d --wait --scale migrate-analytics=0$`, ` ps -a --format `, `e2e-stack\.yml .* down -v --remove-orphans$`)

	// The local run has the same wait for the one-shot, and stops there under set -e.
	code, out, calls = tree.run(t, append(local, "STUB_ANALYTICS=exited 1")...)
	if code == 0 || ciWebCalled(calls, `e2e-seed|headers\.spec\.ts`) {
		t.Errorf("status %d, want a run that stops at a migrate-analytics that failed:\n%s", code, out)
	}
}

// rootlessNofile is the hard limit of open files that a rootless daemon on the GitHub runner can hand to a container: its own, which
// is the runner's (actions/runner-images, configure-limits.sh). .github/ci/web.sh asks for this much before it builds anything.
const rootlessNofile = 65536

// ciWebUlimitProblems merges the ulimits of the compose files in the order that step 10 gives them and names every one that the
// webstack jobs could not apply. Only nofile has a rule: any other limit needs one written here before a service may ask for it.
func ciWebUlimitProblems(t *testing.T, files ...string) []string {
	t.Helper()
	limits := map[string]map[string]any{}
	for _, text := range files {
		var doc struct {
			Services map[string]struct {
				Ulimits map[string]any `yaml:"ulimits"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
			t.Fatal(err)
		}
		for name, service := range doc.Services {
			for limit, value := range service.Ulimits {
				if limits[name] == nil {
					limits[name] = map[string]any{}
				}
				limits[name][limit] = value
			}
		}
	}
	var problems []string
	for name, set := range limits {
		for limit, value := range set {
			hard := value // the short form is one number for both
			if long, ok := value.(map[string]any); ok {
				hard = long["hard"]
			}
			if n, ok := hard.(int); limit != "nofile" || !ok || n > rootlessNofile {
				problems = append(problems, fmt.Sprintf("%s asks for ulimit %s %v, which a rootless daemon on the runner cannot give", name, limit, value))
			}
		}
	}
	sort.Strings(problems)
	return problems
}

// Catches: a ulimit of the base file that no override of the e2e stack brings within reach of a rootless daemon (ClickHouse would
// fail with "error setting rlimit" and every sub-step after 10d-up would not run), and a merge that reads the base file alone.
func TestCiWebStackUlimitsFitARootlessDaemon(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "compose", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	base, web, stack := read("docker-compose.yml"), read("e2e.yml"), read("e2e-stack.yml")
	if problems := ciWebUlimitProblems(t, base, web, stack); len(problems) != 0 {
		t.Error(strings.Join(problems, "\n"))
	}
	// The controls: the base file alone is refused, and so are a short form over the limit and a limit with no rule.
	if problems := ciWebUlimitProblems(t, base); len(problems) != 1 || !strings.HasPrefix(problems[0], "clickhouse asks for ulimit nofile") {
		t.Errorf("the base file alone: %q", problems)
	}
	planted := "services:\n  a: {ulimits: {nofile: 65537}}\n  b: {ulimits: {nproc: 1}}\n  c: {ulimits: {nofile: 65536}}\n"
	if problems := ciWebUlimitProblems(t, planted); len(problems) != 2 {
		t.Errorf("want the two planted limits refused and the third accepted: %q", problems)
	}
}
