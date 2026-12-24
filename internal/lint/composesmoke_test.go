package lint_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// admin-r16-3. The IPv6 source-address check of the Compose smoke skipped itself on a host with no usable IPv6
// path and said so in one line, and a skip in CI reads as green: the check that a client's X-Forwarded-For
// cannot spoof the source address a rate class keys on proved nothing there, and it was the one check no job
// ran (the Windows host cannot, and the runner had no address to try). The address is an input now
// (CTRLZ_SMOKE_IPV6), and under CTRLZ_CI a missing or unusable address is a failure. This test runs the block
// of compose-smoke.sh between its two markers on its own, with stand-ins for the commands it calls, and
// requires each outcome: the skip only in a developer run, the pass, and the mismatch.

// smokeBlock is the part of compose-smoke.sh between the markers "# --- <name> begin" and "# --- <name> end".
func smokeBlock(t *testing.T, name string) string {
	t.Helper()
	s := scriptText(t, "compose-smoke.sh")
	i := strings.Index(s, "# --- "+name+" begin")
	j := strings.Index(s, "# --- "+name+" end")
	if i < 0 || j < i {
		t.Fatalf("compose-smoke.sh has no marked block %q: the test would run nothing", name)
	}
	return s[i:j]
}

// runSmokeShell runs a script with the host's sh and only PATH and env in its environment.
func runSmokeShell(t *testing.T, script string, env []string) (int, string) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	cmd := exec.Command(sh, "-c", script)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, env...)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, string(out)
}

// runIPv6Block runs the block with a stand-in for each command. curlOK is whether curl connects, seen is what
// the database says the admin saw, hostAddr is what `ip` finds on the host.
func runIPv6Block(t *testing.T, block string, env []string, curlOK bool, seen, hostAddr string) (int, string) {
	t.Helper()
	curl := "return 1"
	if curlOK {
		curl = "return 0"
	}
	prelude := `https_port=18443
fail() { echo "FAIL: $*" >&2; exit 1; }
curl() { ` + curl + `; }
db() { echo "` + seen + `"; }
ip() { echo "2: eth0    inet6 ` + hostAddr + `/64 scope global"; }
`
	return runSmokeShell(t, prelude+block+"\necho DONE", env)
}

func TestComposeSmokeIPv6CheckDoesNotSkipUnderCI(t *testing.T) {
	block := smokeBlock(t, "ipv6 check")
	const addr = "fd00:ffff::1"
	for _, tc := range []struct {
		name     string
		env      []string
		curlOK   bool
		seen     string
		hostAddr string
		wantCode int
		want     string // text the output must hold
		notWant  string // text it must not
	}{
		{"CI, an address, it works and is seen as itself", []string{"CTRLZ_CI=1", "CTRLZ_SMOKE_IPV6=" + addr}, true, addr, "", 0, "DONE", "SKIPPED"},
		{"CI, an address, the admin saw another source", []string{"CTRLZ_CI=1", "CTRLZ_SMOKE_IPV6=" + addr}, true, "172.18.0.1", "", 1, "reached the admin service as 172.18.0.1", "DONE"},
		{"CI, no address", []string{"CTRLZ_CI=1"}, true, addr, "", 1, "CTRLZ_SMOKE_IPV6", "DONE"},
		{"CI, no address, though the host has a global one (a guess is not an input)", []string{"CTRLZ_CI=1"}, true, "2001:db8::5", "2001:db8::5", 1, "CTRLZ_SMOKE_IPV6", "DONE"},
		{"CI, an address that cannot be reached", []string{"CTRLZ_CI=1", "CTRLZ_SMOKE_IPV6=" + addr}, false, "", "", 1, "not usable", "DONE"},
		{"developer, no address and none on the host: skipped and said so", nil, true, "", "", 0, "SKIPPED", ""},
		{"developer, an address that cannot be reached: skipped and said so", []string{"CTRLZ_SMOKE_IPV6=" + addr}, false, "", "", 0, "SKIPPED", ""},
		{"developer, the host's global address is tried", nil, true, "2001:db8::5", "2001:db8::5", 0, "DONE", "SKIPPED"},
		{"developer, the address is seen as another", []string{"CTRLZ_SMOKE_IPV6=" + addr}, true, "172.18.0.1", "", 1, "reached the admin service", "DONE"},
	} {
		code, out := runIPv6Block(t, block, tc.env, tc.curlOK, tc.seen, tc.hostAddr)
		if code != tc.wantCode || !strings.Contains(out, tc.want) || (tc.notWant != "" && strings.Contains(out, tc.notWant)) {
			t.Errorf("%s: exit %d, output %q; want exit %d, with %q and without %q", tc.name, code, out, tc.wantCode, tc.want, tc.notWant)
		}
	}
}

// TestCIScriptAsksForTheIPv6InputBeforeItExportsCTRLZ_CI (admin-r16-29). scripts/ci.sh exports CTRLZ_CI=1 for the
// whole run, so the "a developer may skip" branch of the smoke is unreachable through it, and a full run on a
// host with no IPv6 failed at the very end with a message that named an input the script never mentioned. The
// script now says what the smoke needs in its header and stops at once when a full run lacks it. The test holds
// the order: the check comes before the export, and the header names the input.
func TestCIScriptAsksForTheIPv6InputBeforeItExportsCTRLZ_CI(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "ci.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	export := strings.Index(s, "export CTRLZ_CI=1")
	smoke := strings.Index(s, "compose-smoke.sh\"")
	if export < 0 || smoke < 0 {
		t.Fatal("scripts/ci.sh no longer exports CTRLZ_CI or runs the Compose smoke: this test has nothing to hold")
	}
	check := strings.Index(s, `-z "${CTRLZ_SMOKE_IPV6:-}"`)
	if check < 0 || check > export {
		t.Error("scripts/ci.sh must stop on a missing CTRLZ_SMOKE_IPV6 before it exports CTRLZ_CI (the smoke cannot skip under it)")
	}
	header := s[:strings.Index(s, "\nset -eu")]
	if !strings.Contains(header, "CTRLZ_SMOKE_IPV6") {
		t.Error("the header of scripts/ci.sh does not name CTRLZ_SMOKE_IPV6")
	}
}

// The smoke is the one run that starts the whole stack with a profile's limits and settings on real services, and both of its
// callers name no profile: the profile mini then never met a real container, and a value of it that a service refuses would have
// shown first on the server that was to be rebuilt. Under CTRLZ_CI the run takes mini; small keeps its own real runs.
//
// Mutations: the default small under CTRLZ_CI too; a named profile overruled; compose-restore-e2e.sh or
// compose-upgrade-smoke.sh no longer starting small.
func TestComposeSmokeRunsMiniUnderCI(t *testing.T) {
	block := smokeBlock(t, "profile choice")
	for _, tc := range []struct {
		name string
		env  []string
		want string
	}{
		{"CI, no profile named", []string{"CTRLZ_CI=1"}, "mini"},
		{"a developer, no profile named", nil, "small"},
		{"CI, a named profile", []string{"CTRLZ_CI=1", "CTRLZ_SMOKE_PROFILE=small"}, "small"},
		{"a developer, a named profile", []string{"CTRLZ_SMOKE_PROFILE=standard"}, "standard"},
	} {
		code, out := runSmokeShell(t, "set -eu\n"+block+"\necho \"$profile\"", tc.env)
		if code != 0 || strings.TrimSpace(out) != tc.want {
			t.Errorf("%s: exit %d, profile %q, want %q", tc.name, code, strings.TrimSpace(out), tc.want)
		}
	}
	for _, f := range []string{"compose-restore-e2e.sh", "compose-upgrade-smoke.sh"} {
		if !strings.Contains(scriptText(t, f), "deploy/compose/profiles/small.env") {
			t.Errorf("%s no longer starts small: nothing runs small on real services while the smoke takes mini under CI", f)
		}
	}
}

// A service that is killed at its memory limit starts again (restart: unless-stopped), and its State.OOMKilled then reads false:
// a check of the final state passes in the main failure case. The smoke listens to the container events from before the stack
// starts and fails for any oom of its project, and for a listener that saw nothing.
//
// Mutations: the oom lines not read; the listener not started before the stack; a listener that stopped or saw nothing taken as
// a quiet one; the state of the containers no longer asked.
func TestComposeSmokeFailsForAKillAtAMemoryLimit(t *testing.T) {
	smoke := scriptText(t, "compose-smoke.sh")
	listen := strings.Index(smoke, "docker events --since")
	up := strings.Index(smoke, "\ndc up -d ")
	if listen < 0 || up < 0 || listen > up {
		t.Fatal("compose-smoke.sh does not listen to the container events from before the stack starts")
	}
	command, _, _ := strings.Cut(smoke[listen:], "\nevents_pid=$!")
	for _, w := range []string{"--filter event=oom", "--filter event=start", "label=com.docker.compose.project=$project", "{{.Action}} ", "&"} {
		if !strings.Contains(command, w) {
			t.Errorf("the listener lacks %q: %s", w, command)
		}
	}

	block := smokeBlock(t, "oom check")
	const started = "start ctrlzsmoke-api-1\nstart ctrlzsmoke-web-panel-1\n"
	for _, tc := range []struct {
		name            string
		events          string
		alive, oomState string
		wantCode        int
		want            string
	}{
		{"nothing was killed", started, "0", "false", 0, "DONE"},
		{"killed and started again: the state says nothing", started + "oom ctrlzsmoke-web-panel-1\nstart ctrlzsmoke-web-panel-1\n", "0", "false", 1, "ctrlzsmoke-web-panel-1"},
		{"killed and still dead", started, "0", "true", 1, "killed at its memory limit"},
		{"the listener saw nothing", "", "0", "false", 1, "saw no container start"},
		{"the listener stopped", started, "1", "false", 1, "listener for container events stopped"},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "events"), []byte(tc.events), 0o600); err != nil {
			t.Fatal(err)
		}
		prelude := `set -eu
work="` + filepath.ToSlash(dir) + `"
events_pid=4711
fail() { echo "FAIL: $*" >&2; exit 1; }
kill() { if [ "$1" = -0 ]; then return ` + tc.alive + `; fi; }
sleep() { :; }
dc() { echo cid1; }
docker() { case "$*" in *OOMKilled*) echo ` + tc.oomState + ` ;; *) echo /ctrlzsmoke-api-1 ;; esac; }
`
		code, out := runSmokeShell(t, prelude+block+"\necho DONE", nil)
		if code != tc.wantCode || !strings.Contains(out, tc.want) || (tc.wantCode != 0 && strings.Contains(out, "DONE")) {
			t.Errorf("%s: exit %d, output %q; want exit %d with %q", tc.name, code, out, tc.wantCode, tc.want)
		}
	}
}
