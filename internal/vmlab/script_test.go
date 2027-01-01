package vmlab

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"gopkg.in/yaml.v3"
)

// These tests hold the lab script to what the judge and the spec rely on. They run bash on the script's refusing paths, which
// start no machine and change nothing on the host, and they read its text for the contract with the judge. They never skip:
// the job that runs them has bash, and a machine that has none must fail them.

func scriptDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.Abs(filepath.Join("..", "..", "scripts", "vmlab"))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func runScript(t *testing.T, env map[string]string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	sh := bashPath(t)
	cmd := exec.Command(sh, append([]string{filepath.ToSlash(filepath.Join(scriptDir(t), "vmlab.sh"))}, args...)...)
	cmd.Env = append(os.Environ(), "VMLAB_SUDO=")
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("bash cannot be run: %v", err)
		}
		code = ee.ExitCode()
	}
	return o.String(), e.String(), code
}

// O0's probe: without /dev/kvm the script says so and does nothing else (11.6).
func TestScriptStopsWithoutKVMAndDoesNothingElse(t *testing.T) {
	tmp := t.TempDir()
	env := map[string]string{
		"VMLAB_KVM_DEV": filepath.ToSlash(filepath.Join(tmp, "no-kvm")),
		"VMLAB_OUT":     filepath.ToSlash(filepath.Join(tmp, "out")),
		"VMLAB_WORK":    filepath.ToSlash(filepath.Join(tmp, "work")),
	}
	so, se, code := runScript(t, env, "probe")
	if code != 0 || !strings.Contains(so, "kvm=no") || !strings.Contains(se, "no /dev/kvm") || !strings.Contains(se, "O18") {
		t.Fatalf("probe without kvm: code %d, stdout %q, stderr %q", code, so, se)
	}
	_, se, code = runScript(t, env, "run")
	if code != 3 || !strings.Contains(se, "no /dev/kvm") || !strings.Contains(se, "Nothing else was done") {
		t.Fatalf("run without kvm: code %d, stderr %q", code, se)
	}
	for _, d := range []string{"out", "work"} {
		if _, err := os.Stat(filepath.Join(tmp, d)); err == nil {
			t.Fatalf("the script made %s although the runner has no kvm", d)
		}
	}
	// With a device present, the probe says yes.
	env["VMLAB_KVM_DEV"] = "/dev/null"
	if so, _, _ := runScript(t, env, "probe"); !strings.Contains(so, "kvm=yes") {
		t.Fatalf("probe with a device: %q", so)
	}
}

const datedImage = "https://cloud-images.ubuntu.com/releases/noble/release-20261201/ubuntu-24.04-server-cloudimg-amd64.img"

// The image is held to the hash the job passes in, before the script changes anything on the host.
func TestScriptHoldsTheImageToItsHash(t *testing.T) {
	tmp := t.TempDir()
	img := filepath.Join(tmp, "image")
	if err := os.WriteFile(img, []byte("not really an image"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("not really an image"))
	good := hex.EncodeToString(sum[:])
	base := func(sha, url string) map[string]string {
		return map[string]string{
			"VMLAB_KVM_DEV": "/dev/null", "VMLAB_OUT": filepath.ToSlash(filepath.Join(tmp, "out")),
			"VMLAB_WORK": filepath.ToSlash(filepath.Join(tmp, "work")), "VMLAB_IMAGE_FILE": filepath.ToSlash(img),
			"VMLAB_IMAGE_SHA256": sha, "VMLAB_IMAGE_URL": url, "RELEASE_ANNOUNCED": announcedCloudImage(t, tmp, "2020-01-01"),
		}
	}
	for _, tc := range []struct {
		name, sha, url, want string
	}{
		{"a placeholder instead of the hash", "<sha256>", datedImage, "not 64 lower-case hex"},
		{"an empty hash", "", datedImage, "not 64 lower-case hex"},
		{"an upper-case hash", strings.ToUpper(good), datedImage, "not 64 lower-case hex"},
		{"a wrong hash", strings.Repeat("0", 64), datedImage, "sha256 does not match"},
		{"the current path instead of a dated one", good, "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img", "dated release path"},
		{"another host", good, "https://example.org/releases/noble/release-20261201/ubuntu-24.04-server-cloudimg-amd64.img", "dated release path"},
		{"plain http", good, strings.Replace(datedImage, "https", "http", 1), "dated release path"},
		{"a placeholder date", good, strings.Replace(datedImage, "20261201", "<release-date>", 1), "dated release path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, se, code := runScript(t, base(tc.sha, tc.url), "image")
			if code == 0 || !strings.Contains(se, tc.want) {
				t.Fatalf("code %d, stderr %q, want a refusal naming %q", code, se, tc.want)
			}
			if _, err := os.Stat(filepath.Join(tmp, "work", "base.img")); err == nil {
				t.Fatal("a refused image was left in the work directory as base.img")
			}
		})
	}
	so, se, code := runScript(t, base(good, datedImage), "image")
	if code != 0 || !strings.Contains(so, "image ok") {
		t.Fatalf("the image with its right hash was refused: code %d, %q %q", code, so, se)
	}
}

// Every .sh of the lab parses, and so do the words of a night, which the lab copies to its machines and the night's kit takes.
func TestLabScriptsParse(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(scriptDir(t), "*.sh"))
	if len(files) < 5 {
		t.Fatalf("only %d scripts found in scripts/vmlab", len(files))
	}
	night, _ := filepath.Glob(filepath.Join(scriptDir(t), "..", "night", "*.sh"))
	if len(night) == 0 {
		t.Fatal("no words of a night found in scripts/night")
	}
	files = append(files, night...)
	sh := bashPath(t)
	for _, f := range files {
		out, err := exec.Command(sh, "-n", filepath.ToSlash(f)).CombinedOutput()
		if err != nil {
			t.Errorf("%s does not parse: %v\n%s", filepath.Base(f), err, out)
		}
	}
}

func readScript(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(scriptDir(t), name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var reRunStep = regexp.MustCompile(`(?m)^\s*run_step (\S+) (crit|soft) (\S+)$`)

// code is a script without the lines that are only a comment: a file named in a comment is not a file written.
func code(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// judgeStepFile holds the step file of a scenario to its registration: own is the file that defines scenario_WORD (steps.sh
// for base), shared is what every run sources (lib.sh, infra.sh, steps.sh). A step renamed, dropped or moved on one side, or a
// required file no line writes, would otherwise show only in a real run, hours in.
func judgeStepFile(s scenario, own, shared string) []string {
	var p problems
	own, shared = code(own), code(shared)
	body := regexp.MustCompile(`(?ms)^scenario_` + regexp.QuoteMeta(s.Word) + `\(\) \{$(.*?)^\}$`).FindStringSubmatch(own)
	if body == nil {
		p.add("steps", "%s: no function scenario_%s", s.Word, s.Word)
		return p
	}
	defines := func(text, fn string) bool {
		return regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(fn) + `\(\) \{`).MatchString(text)
	}
	var names, lines []string
	for _, m := range reRunStep.FindAllStringSubmatch(body[1], -1) {
		names = append(names, m[1])
		lines = append(lines, m[1]+" "+m[2]+" "+m[3])
		if !defines(own, m[3]) && !defines(shared, m[3]) {
			p.add("steps", "%s: run_step names %s and no file defines it", s.Word, m[3])
		}
	}
	if !slices.Equal(names, s.Steps) {
		p.add("steps", "%s: the script runs %v and the judge requires %v", s.Word, names, s.Steps)
	}
	if n := len(reRunStep.FindAllString(own, -1)); n != len(names) {
		p.add("steps", "%s: %d run_step lines stand outside scenario_%s", s.Word, n-len(names), s.Word)
	}
	for _, f := range s.files() {
		text := f.Written
		if text == "" {
			text = f.Path
		}
		if !strings.Contains(own+"\n"+shared, text) {
			p.add("steps", "%s: no script writes %s, which the judge requires", s.Word, f.Path)
		}
	}
	if s.Word == scenarioBase {
		return p
	}
	// A further scenario begins and ends as the run of 11.6 does: the canaries and the install are not its to leave out.
	frame := []string{"boot crit step_boot", "canary-start soft step_canary_start", "install-panel crit step_install_panel", "install-nodes crit step_install_nodes"}
	// A scenario that starts from the hand-made panel installs that one, with functions of its own under the same step names.
	if s.OldPanel {
		frame[2], frame[3] = "install-panel crit step_old_panel", "install-nodes crit step_old_nodes"
	}
	if s.PanelOnly {
		frame = frame[:3]
	}
	if len(lines) < len(frame)+1 || !slices.Equal(lines[:len(frame)], frame) || lines[len(lines)-1] != "canary-end soft step_canary_end" {
		p.add("steps", "%s: it must begin with %v and end with the canary-end step, and runs %v", s.Word, frame, lines)
	}
	for _, m := range regexp.MustCompile(`(?m)^([a-z_0-9]+)\(\) \{`).FindAllStringSubmatch(own, -1) {
		if defines(shared, m[1]) {
			p.add("steps", "%s: its step file defines %s again, over the shared one", s.Word, m[1])
		}
	}
	if m := regexp.MustCompile(`(?m)^SC_NODES="([^"]*)"$`).FindStringSubmatch(own); m == nil || m[1] != strings.Join(s.Nodes, " ") {
		p.add("steps", "%s: the step file must set SC_NODES=%q", s.Word, strings.Join(s.Nodes, " "))
	}
	if free := regexp.MustCompile(`(?m)^SC_FREE=1$`).MatchString(own); free != s.Free {
		p.add("steps", "%s: SC_FREE=1 in the step file is %v, the registration says %v", s.Word, free, s.Free)
	}
	return p
}

// sharedScripts is what every run sources: lib.sh, infra.sh, and steps.sh with the libraries it sources.
func sharedScripts(t *testing.T) string {
	return readScript(t, "lib.sh") + "\n" + readScript(t, "infra.sh") + "\n" + stepFile(t, scenarioBase)
}

// reSourced is how a step file sources the functions it shares with other scenarios: by the directory of the file itself, so
// that the tests source the same file.
var reSourced = regexp.MustCompile(`(?m)^\. "\$\(dirname "\$\{BASH_SOURCE\[0\]\}"\)/([a-z]+\.sh)"$`)

// stepFile is a step file and the libraries of scripts/vmlab it sources: together they are what its scenario adds to the
// shared scripts.
func stepFile(t *testing.T, word string) string {
	t.Helper()
	own := readScript(t, stepFileOf(word))
	for _, m := range reSourced.FindAllStringSubmatch(own, -1) {
		own += "\n" + readScript(t, m[1])
	}
	return own
}

func stepFileOf(word string) string {
	if word == scenarioBase {
		return "steps.sh"
	}
	return "steps-" + word + ".sh"
}

// The steps the script runs are the steps the judge requires, in the same order, for every scenario: each step file has its
// registration and each registration its step file.
func TestScriptRunsExactlyTheStepsTheJudgeNames(t *testing.T) {
	shared := sharedScripts(t)
	for w, s := range scenarios {
		for _, p := range judgeStepFile(s, stepFile(t, w), shared) {
			t.Error(p)
		}
	}
	files, _ := filepath.Glob(filepath.Join(scriptDir(t), "steps-*.sh"))
	for _, f := range files {
		word := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "steps-"), ".sh")
		if _, ok := scenarios[word]; !ok || word == scenarioBase {
			t.Errorf("%s has no registered scenario, so nothing would judge a run of it", filepath.Base(f))
		}
	}
	if len(reRunStep.FindAllString(readScript(t, "infra.sh"), -1)) != 0 {
		t.Error("infra.sh runs a step of its own: every step belongs to a scenario's function")
	}
}

// The check of the step files can fail, on a made-up further scenario: the registered ones alone would not prove it.
func TestStepFileCheckRefusesEachBreak(t *testing.T) {
	s := demoScenario()
	good := `SC_NODES="node1 node2 node3"
SC_FREE=1
# fault/rate.tsv is written below.
scenario_demo() {
  run_step boot crit step_boot
  run_step canary-start soft step_canary_start
  run_step install-panel crit step_install_panel
  run_step install-nodes crit step_install_nodes
  run_step kill-primary soft step_kill_primary
  run_step canary-end soft step_canary_end
}
step_kill_primary() {
  echo 1 | out_put fault/rate.tsv
  faulttool --series "$OUT/fault/series/"
}
`
	shared := sharedScripts(t)
	if p := judgeStepFile(s, good, shared); len(p) != 0 {
		t.Fatalf("a step file that matches was refused:\n%s", strings.Join(p, "\n"))
	}
	for name, edit := range map[string][2]string{
		"no scenario function":      {"scenario_demo() {", "scenario_other() {"},
		"a step left out":           {"  run_step kill-primary soft step_kill_primary\n", ""},
		"steps out of order":        {"  run_step boot crit step_boot\n  run_step canary-start soft step_canary_start\n", "  run_step canary-start soft step_canary_start\n  run_step boot crit step_boot\n"},
		"a function nobody defines": {"step_kill_primary() {", "step_kill() {"},
		"a step outside":            {"SC_FREE=1\n", "SC_FREE=1\nrun_step extra soft step_boot\n"},
		"two nodes":                 {"node2 node3", "node2"},
		"no FREE_IP":                {"SC_FREE=1\n", ""},
		"no canary at the end":      {"  run_step canary-end soft step_canary_end\n", ""},
		"a soft install":            {"install-panel crit", "install-panel soft"},
		"another canary function":   {"canary-end soft step_canary_end", "canary-end soft step_kill_primary"},
		"a shared step replaced":    {"step_kill_primary() {", "step_canary_end() { :; }\nstep_kill_primary() {"},
		"a file only a comment has": {"  echo 1 | out_put fault/rate.tsv\n", ""},
		"no series written":         {"  faulttool --series \"$OUT/fault/series/\"\n", "  :\n"},
	} {
		if !strings.Contains(good, edit[0]) {
			t.Fatalf("%s: the edit finds nothing", name)
		}
		if len(judgeStepFile(s, strings.Replace(good, edit[0], edit[1], 1), shared)) == 0 {
			t.Errorf("%s passed", name)
		}
	}
}

// The files of the log directory that the judge reads are the files the script writes, and the drop rule carries the mark the
// judge looks for.
func TestScriptWritesEveryFileTheJudgeReads(t *testing.T) {
	shared := sharedScripts(t)
	for w, s := range scenarios {
		own := ""
		if w != scenarioBase {
			own = stepFile(t, w)
		}
		for _, f := range s.files() {
			want := f.Written
			if want == "" {
				want = f.Path
			}
			if !strings.Contains(code(shared+"\n"+own), want) {
				t.Errorf("%s: no script writes %s, which the judge reads", w, f.Path)
			}
		}
	}
	// The helpers that write the evidence of every further scenario.
	for _, f := range []string{fileMarks, fileFacts} {
		if !strings.Contains(code(readScript(t, "lib.sh")), f) {
			t.Errorf("lib.sh writes no %s", f)
		}
	}
	if !regexp.MustCompile(`log prefix "` + reDropMark.String() + ` "`).MatchString(shared) {
		t.Error("the nft rule of the outside link does not carry the mark the judge looks for")
	}
}

// The judge's own secrets: nothing in the script prints a variable that holds one.
func TestScriptNeverPrintsASecretVariable(t *testing.T) {
	text := stepFile(t, scenarioBase) + readScript(t, "steps-upgrade.sh") + readScript(t, "steps-osupgrade.sh") + readScript(t, "lib.sh") +
		readScript(t, "steps-firstcat.sh") + readScript(t, "firstcatlib.sh") + readScript(t, "../night/firstcat.sh") + readScript(t, "steps-blockpage.sh") +
		readScript(t, "steps-standard.sh")
	for _, bad := range []string{`echo "$token"`, `echo "$pw"`, `echo "$otp"`, `echo "$secret"`, `echo "$code"`, `set -x`, `bash -x`} {
		if strings.Contains(text, bad) {
			t.Errorf("the lab script contains %q", bad)
		}
	}
}

// ---- behaviour of the pieces of the script that a first real run would otherwise be the first to try ------------------------

// bashPath is the host shell, found with LookPath: internal/lint's dockerexec_test.go lists this file in execFromVariable. A
// machine with no bash fails these tests, as the head of this file says.
func bashPath(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("bash is needed to run the lab script's tests: %v", err)
	}
	return p
}

// runBash runs a script text with the lab's directories in its environment: WORK and OUT are fresh temporary directories and
// LABDIR is scripts/vmlab. It returns the combined output and the two directories.
func runBash(t *testing.T, script string, extra ...string) (out, work, outDir string) {
	t.Helper()
	tmp := t.TempDir()
	work, outDir = filepath.ToSlash(filepath.Join(tmp, "work")), filepath.ToSlash(filepath.Join(tmp, "out"))
	for _, d := range []string{work, outDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sh := bashPath(t)
	// A file and not `-c`: a long argument from a Windows parent is cut short for bash, and a script cut inside a comment
	// still ends with 0, so its last lines would never run.
	file := filepath.ToSlash(filepath.Join(tmp, "test.sh"))
	if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sh, file)
	cmd.Env = append(os.Environ(), "WORK="+work, "OUT="+outDir, "LABDIR="+filepath.ToSlash(scriptDir(t)), "VMLAB_SUDO=")
	cmd.Env = append(cmd.Env, extra...)
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the script failed: %v\n%s", err, b)
	}
	return string(b), work, outDir
}

// run_step must record a step as failed when a command in its middle fails, and a crit step must stop the later ones. Bash
// ignores errexit in everything that runs inside an `if` condition, so the first version of run_step ran each step to its end
// and took the status of its last command (P6O15-r1-1).
func TestRunStepRecordsAStepWithAFailingMiddleCommandAsFailed(t *testing.T) {
	_, _, outDir := runBash(t, `set -Eeuo pipefail
. "$LABDIR/lib.sh"
mid() { echo before; false; echo after; }
good() { echo fine; }
ends_true() { false; true; }
run_step mid soft mid
run_step good soft good
run_step ends-true soft ends_true
run_step first-crit crit mid
run_step later soft good
`)
	b, err := os.ReadFile(filepath.Join(outDir, "steps.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range tsvRows(string(b)) {
		got[r[0]] = r[1]
	}
	want := map[string]string{"mid": "fail", "good": "ok", "ends-true": "fail", "first-crit": "fail", "later": "skip"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("the step %s was recorded %q, want %q (steps.tsv: %q)", k, got[k], v, string(b))
		}
	}
	log, err := os.ReadFile(filepath.Join(outDir, "steps", "mid.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), "before") || strings.Contains(string(log), "after") {
		t.Errorf("the step went on after its failing command: %q", log)
	}
}

// The zone's CA is the last certificate of the chain the node sends, and never the leaf that `s_client` repeats in its "Server
// certificate" section (P6O15-r1-6).
func TestFetchZoneCATakesTheChainAndNotTheRepeatedLeaf(t *testing.T) {
	bin := t.TempDir()
	cert := func(name string) string {
		return "-----BEGIN CERTIFICATE-----\n" + name + "\n-----END CERTIFICATE-----\n"
	}
	sclient := "CONNECTED(00000003)\n---\nCertificate chain\n 0 s:CN = dns.lab.test\n" + cert("LEAF") + " 1 s:CN = lab CA\n" + cert("CA") +
		"---\nServer certificate\n" + cert("LEAF") + "subject=CN = dns.lab.test\n---\nSSL handshake has read 2000 bytes\n"
	single := "CONNECTED(00000003)\n---\nCertificate chain\n 0 s:CN = dns.lab.test\n" + cert("ONLY") + "---\nServer certificate\n" + cert("ONLY") + "---\n"
	for name, tc := range map[string]struct{ text, want, not string }{
		"a leaf and a CA": {sclient, "CA", "LEAF"},
		"a lone leaf":     {single, "ONLY", ""},
	} {
		t.Run(name, func(t *testing.T) {
			stub := "#!/bin/sh\ncat <<'EOT'\n" + tc.text + "EOT\n"
			if err := os.WriteFile(filepath.Join(bin, "openssl"), []byte(stub), 0o755); err != nil {
				t.Fatal(err)
			}
			rd := filepath.ToSlash(t.TempDir())
			// A longer chain left by an earlier call must not be taken for this one.
			if err := os.WriteFile(filepath.Join(rd, "chain9.pem"), []byte(cert("STALE")), 0o644); err != nil {
				t.Fatal(err)
			}
			script := `set -Eeuo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/steps.sh"
RD="` + rd + `"
vm() { shift; bash -c "$1"; }
fetch_zone_ca
cat "$RD/zone-ca.pem"
`
			out, _, _ := runBash(t, script, "PATH="+filepath.ToSlash(bin)+string(os.PathListSeparator)+os.Getenv("PATH"))
			// One certificate and nothing else, as ctrlz-linux.sh wants it: the "---" openssl prints after the chain stays out.
			if strings.ReplaceAll(out, "\r", "") != cert(tc.want) || (tc.not != "" && strings.Contains(out, tc.not)) {
				t.Fatalf("zone-ca.pem is %q, want the certificate %s and not %s", out, tc.want, tc.not)
			}
		})
	}
}

// A run starts from nothing: what an earlier run left in the work and log directories is gone, and what the script does not own is
// not touched (P6O15-r1-8).
func TestResetRunStateClearsTheFilesOfAnEarlierRun(t *testing.T) {
	_, work, outDir := runBash(t, `set -Eeuo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
mkdir -p "$OUT/install" "$OUT/power" "$OUT/fault/series"
echo old >"$OUT/fault/marks.tsv"; echo old >"$OUT/fault/series/kill.tsv"
echo ready >"$WORK/state/admin_ready"; echo old >"$WORK/state/admin_password"
echo "panel	0" >"$OUT/install/first.tsv"; echo old >"$OUT/ipv6.tsv"; echo old >"$OUT/steps.tsv"; echo old >"$OUT/power/primary.f1"
echo image >"$WORK/base.img"; echo mine >"$OUT/notes.bin"
reset_run_state
`)
	for _, gone := range []string{"state/admin_ready", "state/admin_password"} {
		if _, err := os.Stat(filepath.Join(work, filepath.FromSlash(gone))); err == nil {
			t.Errorf("%s of the earlier run is still there", gone)
		}
	}
	for _, gone := range []string{"install/first.tsv", "ipv6.tsv", "steps.tsv", "power/primary.f1", "fault/marks.tsv", "fault/series/kill.tsv"} {
		if _, err := os.Stat(filepath.Join(outDir, filepath.FromSlash(gone))); err == nil {
			t.Errorf("%s of the earlier run is still there", gone)
		}
	}
	for _, kept := range []string{filepath.Join(work, "base.img"), filepath.Join(outDir, "notes.bin")} {
		if _, err := os.Stat(kept); err != nil {
			t.Errorf("a file the script does not own was removed: %v", err)
		}
	}
	if st, err := os.Stat(filepath.Join(work, "state")); err != nil || !st.IsDir() {
		t.Error("the state directory is not there for the run")
	}
}

// On a server that stays, a run that was killed leaves the host's forwarding and bridge settings at 0. The values of before must
// outlive the reset of the next run, and that run must put them back.
//
// Mutations caught: keep the values in $WORK/state (the reset forgets them); record again over an older record (0 becomes the value
// to go back to); leave the forwarding settings out; remove the record of a value that could not be written back.
func TestScriptKeepsTheHostSettingsAcrossAKilledRun(t *testing.T) {
	keys := []string{"net/ipv4/ip_forward", "net/ipv6/conf/all/forwarding", "net/bridge/bridge-nf-call-iptables", "net/bridge/bridge-nf-call-ip6tables"}
	proc := filepath.ToSlash(t.TempDir())
	for _, k := range keys {
		writeExec(t, proc+"/"+k, "1\n")
	}
	out, _, _ := runBash(t, `set -Eeuo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
sysctl() { local kv=$2; local k=${kv%%=*}; [ -z "${REFUSE:-}" ] || return 1; printf '%s\n' "${kv#*=}" >"$VMLAB_PROC_SYS/${k//.//}"; }
reset_run_state
host_sysctls_off            # a run that is then killed
reset_run_state
host_sysctls_off            # the next one
echo "during $(cat "$VMLAB_PROC_SYS/net/ipv4/ip_forward") $(cat "$VMLAB_PROC_SYS/net/bridge/bridge-nf-call-iptables")"
REFUSE=1 host_sysctls_restore
echo "refused $(ls "$WORK" | grep -c '^sysctl\.')"
host_sysctls_restore
echo "kept $(ls "$WORK" | grep -c '^sysctl\.' || true)"
`, "VMLAB_PROC_SYS="+proc)
	for _, want := range []string{"during 0 0", "refused 4", "kept 0"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in %q", want, out)
		}
	}
	for _, k := range keys {
		if got := strings.TrimSpace(mustRead(t, proc+"/"+k)); got != "1" {
			t.Errorf("%s is %q after the run, was 1 before the first", k, got)
		}
	}
}

// A reserved kind counts as refused only when the worker said kind_refused. A call of the script that failed before the panel saw
// the file keeps its own state and code, and import_file names the call (P6O15-r1-3).
func TestImportRecordsARefusalOnlyWhenThePanelMadeIt(t *testing.T) {
	out, _, outDir := runBash(t, `set -Eeuo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/steps.sh"
REL="$WORK/rel"; mkdir -p "$REL/bundles" "$OUT"
echo x >"$REL/bundles/reserved-certs.ctrlz"; echo x >"$REL/bundles/reserved-images.ctrlz"
import_file() { case $2 in certs) printf '0\tfailed\tkind_refused\n' ;; *) printf '0\tnone\tstart_000\n' ;; esac; }
step_import_kinds
cat "$OUT/import.tsv"
# and the real import_file, against a panel that answers 500 to the first call
admin_fresh() { :; }
bundle_top() { printf '0\tnone\t-\n'; }
api() { printf 500 >"$WORK/api.code"; echo '{}'; }
jq() { :; }
unset -f import_file
. "$LABDIR/steps.sh"
echo "real:$(import_file "$REL/bundles/reserved-certs.ctrlz" certs 5)"
`)
	_ = outDir
	for _, want := range []string{"certs\t0\trefused\tkind_refused", "images\t0\tnone\tstart_000", "real:0\tnone\tstart_500"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
}

// A file above the page's limit goes by the host command: the upload route answers it 413, which is how the os_debs set was
// never imported. A file at the limit still takes the page route.
func TestImportOfALargeFileTakesTheHostCommand(t *testing.T) {
	out, _, _ := runBash(t, `set -Eeuo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/steps.sh"
echo "limit:$IMPORT_PAGE_MAX"
IMPORT_PAGE_MAX=4
printf 12345 >"$WORK/big.ctrlz"; printf 1234 >"$WORK/small.ctrlz"
bundle_top() { if [ -e "$WORK/imported" ]; then printf '7\tstaged\t-\n'; else printf '0\tnone\t-\n'; fi; }
vm_put() { echo "put:$(basename "$2")" >&2; }
vms() { cat >"$WORK/remote.sh"; : >"$WORK/imported"; }
admin_fresh() { :; }
api() { printf 413 >"$WORK/api.code"; echo '{}'; }
jq() { :; }
echo "big:$(import_file "$WORK/big.ctrlz" os_debs 30)"
cat "$WORK/remote.sh"
rm "$WORK/imported"
echo "small:$(import_file "$WORK/small.ctrlz" os_debs 30)"
vms() { cat >/dev/null; return 1; }
echo "refused:$(import_file "$WORK/big.ctrlz" os_debs 30)"
`)
	for _, want := range []string{"limit:268435456", "big:7\tstaged\t-", "put:big.ctrlz", `typed_run /usr/local/sbin/ctrlz bundle import "$1"`,
		"small:0\tnone\tstart_413", "refused:0\tnone\thost_1"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
}

// A forced failure whose import was refused ran nothing on the node: the row says so, and the version that did not move is no
// evidence (P6O15-r1-2).
func TestUnboundRowOfAnImportThatNeverHappenedShowsNothingWasTried(t *testing.T) {
	out, _, _ := runBash(t, `set -Eeuo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/steps.sh"
import_file() { printf '0\tnone\tstart_000\n'; }
unbound_version() { echo 7; }
echo "row:$(fetch_unbound /nonexistent 7)"
`)
	if !strings.Contains(out, "row:0\t0\t0\t-\t0\t7") {
		t.Fatalf("the row of an unreached node is %q, want imported 0, accepted 0, fetched 0, no exit code, not rolled, version 7", out)
	}
	rows := judgeUnbound([][]string{{"rollback", "-", "7", "7", "1", "0", "0", "0", "0"}, {"upgrade", "0", "6", "7", "1", "1", "1", "1", "0"}})
	if !strings.Contains(strings.Join(rows, "\n"), "rollback: the upgrade command did not run") {
		t.Fatalf("the judge accepted a rollback that was never tried: %v", rows)
	}
}

// The KVM probe asks whether root can open the device when the user cannot, because qemu runs under $SUDO (P6O15-r1-7).
func TestKVMProbeAcceptsADeviceOnlyRootCanWrite(t *testing.T) {
	s := readScript(t, "vmlab.sh")
	if !strings.Contains(s, `$SUDO -n test -w "$KVM_DEV"`) {
		t.Error("have_kvm does not ask root whether it can write the device")
	}
	if strings.Contains(s, `[ -c "$KVM_DEV" ] && [ -w "$KVM_DEV" ]`) {
		t.Error("have_kvm requires the invoking user to write the device")
	}
}

// have_kvm is run itself, with the user's write test shadowed so that a character device is "not writable for the user" on any
// machine, and with a function for sudo. The text match above passed a have_kvm whose logic was broken (P6O15-r2-3).
func TestKVMProbeLogicWithAStubbedSudo(t *testing.T) {
	const prelude = `
eval "$(sed -n '/^SUDO=/,/^no_kvm_message/p' "$LABDIR/vmlab.sh" | sed '$d')"
stubsudo() { echo "$*" >>"$WORK/sudo.calls"; return "${STUB_RC:-0}"; }
if [ "${USER_CANNOT_WRITE:-0}" = 1 ]; then
  function [ { if [[ $1 == -w ]]; then return 1; fi; builtin [ "$@"; }
fi
if have_kvm; then echo kvm=yes; else echo kvm=no; fi
if [ -e "$WORK/sudo.calls" ]; then echo "sudo: $(cat "$WORK/sudo.calls")"; else echo "sudo: never"; fi
`
	tmp := t.TempDir()
	regular := filepath.ToSlash(filepath.Join(tmp, "not-a-device"))
	if err := os.WriteFile(regular, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		env     []string
		want    string
		wantSud string
	}{
		{"device the user writes: yes, and sudo is not asked", []string{"VMLAB_KVM_DEV=/dev/null", "VMLAB_SUDO=stubsudo"}, "kvm=yes", "sudo: never"},
		{"device only root writes, root can: yes", []string{"VMLAB_KVM_DEV=/dev/null", "VMLAB_SUDO=stubsudo", "USER_CANNOT_WRITE=1", "STUB_RC=0"}, "kvm=yes", "sudo: -n test -w /dev/null"},
		{"device only root writes, root cannot: no", []string{"VMLAB_KVM_DEV=/dev/null", "VMLAB_SUDO=stubsudo", "USER_CANNOT_WRITE=1", "STUB_RC=1"}, "kvm=no", "sudo: -n test -w /dev/null"},
		{"device the user cannot write and no sudo: no", []string{"VMLAB_KVM_DEV=/dev/null", "VMLAB_SUDO=", "USER_CANNOT_WRITE=1"}, "kvm=no", "sudo: never"},
		{"a regular file is no device, even when root could write it", []string{"VMLAB_KVM_DEV=" + regular, "VMLAB_SUDO=stubsudo", "USER_CANNOT_WRITE=1", "STUB_RC=0"}, "kvm=no", "sudo: never"},
		{"no device at all", []string{"VMLAB_KVM_DEV=" + filepath.ToSlash(filepath.Join(tmp, "absent")), "VMLAB_SUDO=stubsudo"}, "kvm=no", "sudo: never"},
	} {
		out, _, _ := runBash(t, prelude, append(c.env, "KVM_DEV="+envValue(c.env, "VMLAB_KVM_DEV"))...)
		if !strings.Contains(out, c.want+"\n") || !strings.Contains(out, c.wantSud) {
			t.Errorf("%s: got %q, want %s and %q", c.name, out, c.want, c.wantSud)
		}
	}
}

func envValue(env []string, key string) string {
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, key+"="); ok {
			return v
		}
	}
	return ""
}

// A jq program is a string of its own language: only a doubled backslash, \", \/, \b, \f, \n, \r, \t, \uXXXX and \( are
// escapes, so a regex written with one backslash before a dot does not compile. Every jq call of the lab ends in a fallback that hides a compile error as a
// default value, and the soak's heartbeat rows were all 0 for that reason (P6O15-r2-1). jq is not on every machine that runs
// this test, so the literals are checked for the escape set.
func TestJqProgramsOfTheLabUseOnlyJqEscapes(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(scriptDir(t), "*.sh"))
	seen := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for n, line := range strings.Split(string(b), "\n") {
			i := strings.Index(line, "jq ")
			if i < 0 || strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			rest := line[i:]
			for {
				a := strings.IndexByte(rest, '\'')
				if a < 0 {
					break
				}
				e := strings.IndexByte(rest[a+1:], '\'')
				if e < 0 {
					break
				}
				prog := rest[a+1 : a+1+e]
				rest = rest[a+e+2:]
				seen++
				for k := 0; k < len(prog); k++ {
					if prog[k] != '\\' {
						continue
					}
					if k+1 >= len(prog) || !strings.ContainsRune(`\"/bfnrtu(`, rune(prog[k+1])) {
						t.Errorf("%s:%d: a jq program holds a backslash escape jq does not know (write two backslashes for a regex dot): %.80s", filepath.Base(f), n+1, prog)
						break
					}
					k++
				}
			}
		}
	}
	if seen < 5 {
		t.Fatalf("only %d jq programs found in the lab scripts; the scan no longer reads them", seen)
	}
}

// announcedCloudImage writes an announced.tsv of its own with the one row vmlab.sh reads, so a test never depends on the day the
// orchestrator has written (or not yet) in tools/release/announced.tsv. An empty day is an announcement that was never made.
func announcedCloudImage(t *testing.T, dir, day string) string {
	t.Helper()
	p := filepath.Join(dir, "announced-"+strings.NewReplacer(":", "_", "/", "_").Replace(t.Name())+day+".tsv")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("cloud-image\twhat\tsource\t600 MB\t"+day+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return filepath.ToSlash(p)
}

// `vmlab.sh image` and `run` stop with 70 until the cloud image's row has a day, and before any byte is fetched (fixed rule 4).
// An image already on disk (VMLAB_IMAGE_FILE, or base.img in the work directory) downloads nothing, so it is held to its hash only
// (LAB-r1-3). Only `image` runs on the disk cases: `run` would go on to start the lab.
func TestScriptStopsAtTheCloudImageAnnouncement(t *testing.T) {
	tmp := t.TempDir()
	img := filepath.Join(tmp, "image")
	if err := os.WriteFile(img, []byte("not really an image"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("not really an image"))
	good := hex.EncodeToString(sum[:])
	future := time.Now().UTC().AddDate(0, 0, 3).Format("2006-01-02")
	for _, tc := range []struct {
		name, day, file string
		cmds            []string
		want70          bool
	}{
		{"no day, from the network", "", "", []string{"image", "run"}, true},
		{"a day in the future, from the network", future, "", []string{"image", "run"}, true},
		{"no day, image file on disk", "", filepath.ToSlash(img), []string{"image"}, false},
		{"a day in the future, image file on disk", future, filepath.ToSlash(img), []string{"image"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			env := map[string]string{
				"VMLAB_KVM_DEV": "/dev/null", "VMLAB_OUT": filepath.ToSlash(filepath.Join(work, "out")),
				"VMLAB_WORK": filepath.ToSlash(filepath.Join(work, "work")), "VMLAB_IMAGE_FILE": tc.file,
				"VMLAB_IMAGE_SHA256": good, "VMLAB_IMAGE_URL": datedImage, "VMLAB_RELEASE_DIR": filepath.ToSlash(tmp),
				"RELEASE_ANNOUNCED": announcedCloudImage(t, tmp, tc.day),
				// A curl that fails the test loudly if the script reaches the network before the announcement.
				"PATH": stubCurlDir(t, tmp) + string(os.PathListSeparator) + os.Getenv("PATH"),
			}
			for _, cmd := range tc.cmds {
				so, se, code := runScript(t, env, cmd)
				if tc.want70 {
					if code != 70 || !strings.Contains(se, "cloud-image") {
						t.Fatalf("%s: code %d, stderr %q, want exit 70 naming cloud-image", cmd, code, se)
					}
					if _, err := os.Stat(filepath.Join(work, "work", "base.img")); err == nil {
						t.Fatalf("%s: an image was placed in the work directory before the announcement", cmd)
					}
				} else if code != 0 || !strings.Contains(so, "image ok") {
					t.Fatalf("%s: an image already on disk was refused: code %d, %q %q", cmd, code, so, se)
				}
			}
			if !tc.want70 {
				// The second run finds base.img in the work directory: still no download, so still no announcement needed.
				env["VMLAB_IMAGE_FILE"] = ""
				if so, se, code := runScript(t, env, "image"); code != 0 || !strings.Contains(so, "image ok") {
					t.Fatalf("the image already in the work directory was refused: code %d, %q %q", code, so, se)
				}
			}
		})
	}
}

func stubCurlDir(t *testing.T, tmp string) string {
	t.Helper()
	d := filepath.Join(tmp, "stubbin")
	writeExec(t, filepath.Join(d, "curl"), "#!/bin/sh\necho 'curl was called before the announcement' >&2\nexit 99\n")
	return filepath.ToSlash(d)
}

// LAB-r1-5: the FIRST-RUN fixes of steps.sh were made by reading the code, and only a real four-VM run would show a regression. These
// tests source steps.sh over stubs for ssh and the API and check what the steps write and ask.
const stepsPrelude = `set -Eeuo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/steps.sh"
log() { :; }
`

// The expectation table the listener scan is judged against lists, for each node, its five DNS listeners and both TCP ports of the
// proxy (80 and 443), each row of exactly four tab-separated fields (a literal newline inside a printf format once split a row).
func TestListenerExpectationsHoldBothProxyPorts(t *testing.T) {
	_, _, outDir := runBash(t, stepsPrelude+`
mkdir -p "$OUT/listeners"
vms() { cat >/dev/null; }
vm() { :; }
step_listeners
`)
	b, err := os.ReadFile(filepath.Join(outDir, "listeners", "expect.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, r := range tsvRows(string(b)) {
		if len(r) != 4 {
			t.Fatalf("a row of expect.tsv has %d fields, want 4: %q", len(r), r)
		}
		have[strings.Join(r, "|")] = true
	}
	for _, n := range []string{"node1", "node2"} {
		ip := map[string]string{"node1": "10.77.0.211", "node2": "10.77.0.212"}[n]
		for _, p := range []string{"80", "443"} {
			if !have[n+"|tcp|"+ip+"|"+p] {
				t.Errorf("expect.tsv has no row for %s tcp %s:%s (rows: %q)", n, ip, p, string(b))
			}
		}
	}
	if len(have) != 2*(4+3+2) {
		t.Errorf("expect.tsv holds %d rows, want 18: %q", len(have), string(b))
	}
}

// The node has no ctrlz-node unit: after a reboot its long-running units are ctrlz-agent, ctrlz-dns and ctrlz-proxy.
func TestRebootChecksTheUnitsANodeRuns(t *testing.T) {
	out, _, outDir := runBash(t, stepsPrelude+`
BOOTS=0
vm() {
  local r=$1; shift
  case "$*" in
    "cat /proc/sys/kernel/random/boot_id") BOOTS=$((BOOTS+1)); echo "boot-$r-$BOOTS" ;;
    *systemctl\ is-active*) echo "UNITS $r: $*" >&2 ;;
  esac
  return 0
}
sleep() { :; }
wait_ssh() { :; }
panel_healthy() { echo 1; }
admin_session() { :; }
put_client_tools() { :; }
fetch_zone_ca() { :; }
probe_one() { :; }
step_reboot
cat "$OUT/reboot.tsv"
`)
	if !strings.Contains(out, "UNITS node1:") || !strings.Contains(out, "ctrlz-agent ctrlz-dns ctrlz-proxy") {
		t.Errorf("the node check does not ask for ctrlz-agent, ctrlz-dns and ctrlz-proxy: %q", out)
	}
	if strings.Contains(out, "ctrlz-node") {
		t.Errorf("the node check asks for a ctrlz-node unit, which does not exist: %q", out)
	}
	rows := tsvRows(mustRead(t, filepath.Join(outDir, "reboot.tsv")))
	if len(rows) != 4 {
		t.Fatalf("reboot.tsv has %d rows, want 4", len(rows))
	}
	for _, r := range rows {
		if len(r) != 5 || r[4] != "1" {
			t.Errorf("the row of %v is not a success with five fields", r)
		}
	}
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// root.json is protojson, so its uint64 version is a JSON string: the panel's read goes through python3 int() and the node's through
// jq tonumber. A plain `.version` print would hand the rotation step a string it cannot compare.
func TestRootVersionIsReadAsANumberFromAStringVersion(t *testing.T) {
	steps := mustRead(t, filepath.Join(scriptDir(t), "steps.sh"))
	i := strings.Index(steps, "root_version_of() {")
	j := strings.Index(steps, "step_root_rotation() {")
	if i < 0 || j < i {
		t.Fatal("root_version_of is not where the test looks for it")
	}
	body := steps[i:j]
	for _, want := range []string{"python3", "int(json.load", "tonumber"} {
		if !strings.Contains(body, want) {
			t.Errorf("root_version_of does not hold %q", want)
		}
	}
	// With jq on the machine the node branch is run as well, over the string the panel's API returns.
	if _, err := exec.LookPath("jq"); err != nil {
		t.Logf("jq is not installed here; the node branch was checked by its text only")
		return
	}
	out, _, _ := runBash(t, stepsPrelude+`
api() { echo '{"root_version":"2"}'; }
state_get() { echo nid; }
echo "v=$(root_version_of node1)"
`)
	if !strings.Contains(out, "v=2") {
		t.Errorf("a root version \"2\" was read as %q", out)
	}
}

// The enrolment fingerprint is the field key_fingerprint of NodeEnrollmentRow, not fingerprint, and it is set by the node's first
// Enroll, which comes after server.sh has returned: the lab polls for it (LAB-r1-1). The stub answers the record without the field
// for the first two reads (a counter in a file, since api_ok runs in a command substitution).
func TestEnrolmentWaitsForKeyFingerprint(t *testing.T) {
	cases := []struct {
		name, secs, want string
		code             string
	}{
		{"set on the third read", "30", "ab:cd", "0"},
		{"never set, time is out", "0", "", "1"},
	}
	_, jqErr := exec.LookPath("jq")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if jqErr != nil {
				t.Skip("jq is not installed here; the text of the wait is checked below, the behaviour on the runner")
			}
			cnt := filepath.ToSlash(filepath.Join(t.TempDir(), "n"))
			set := "ab:cd"
			if tc.want == "" {
				set = ""
			}
			out, _, _ := runBash(t, stepsPrelude+`
ENROL_POLL=0
api_ok() {
  n=$(cat "`+cnt+`" 2>/dev/null || echo 0); n=$((n+1)); echo $n >"`+cnt+`"
  fp=""; [ $n -ge 3 ] && fp="`+set+`"
  printf '{"items":[{"id":"other","key_fingerprint":"zz"},{"id":"e1","key_fingerprint":"%s"}]}' "$fp"
}
rc=0; got=$(wait_fingerprint e1 `+tc.secs+`) || rc=$?
echo "rc=$rc got=$got reads=$(cat "`+cnt+`")"
`)
			want := "rc=" + tc.code + " got=" + tc.want
			if !strings.HasPrefix(strings.TrimSpace(out), want) {
				t.Fatalf("wait_fingerprint gave %q, want it to start with %q", out, want)
			}
		})
	}
	steps := mustRead(t, filepath.Join(scriptDir(t), "steps.sh"))
	if !strings.Contains(steps, "select(.id==$id) | .key_fingerprint // empty") {
		t.Error("the enrolment wait does not read key_fingerprint of the enrolment record")
	}
	if !strings.Contains(steps, "wait_fingerprint \"$id\"") {
		t.Error("enrol_node does not wait for the fingerprint")
	}
}

// PROBE-r1-1: the QUIC rows come from ctrlz-probe, which exits 1 with "FAIL<TAB>-" when no answer came. A row must stay one line:
// the first version ran `test -x probe && probe || printf NOPROBE`, so that exit 1 added a second line to a row the probe had
// already written. NOPROBE is only the answer of a client that has no probe binary.
func TestProbeOneKeepsOneRowForTheQUICProbe(t *testing.T) {
	cases := []struct {
		name, probe, want string
	}{
		{"no answer, exit 1", "printf 'FAIL\t-\n'; exit 1", "doq\tFAIL\t-\n"},
		{"an answer", "printf 'NOERROR\t192.0.2.80\n'; exit 0", "doq\tNOERROR\t192.0.2.80\n"},
		{"an answer of another rcode", "printf 'NXDOMAIN\t-\n'; exit 0", "doq\tNXDOMAIN\t-\n"},
		{"bad usage, exit 2, empty output", "exit 2", "doq\tFAIL\t-\n"},
		{"no probe binary", "", "doq\tNOPROBE\t-\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rd := filepath.ToSlash(t.TempDir())
			if tc.probe != "" {
				// The stub records its arguments, so the test also holds the command line the lab runs.
				writeExec(t, rd+"/ctrlz-probe", "#!/bin/sh\necho \"$*\" >"+rd+"/args\n"+tc.probe+"\n")
			}
			out, _, _ := runBash(t, stepsPrelude+`
RD="`+rd+`"; ZONE=lab.test; PROBE_NAME=ns1.lab.test
vm() { shift; bash -c "$1"; }
probe_one doq 10.77.0.111
`)
			if out != tc.want {
				t.Fatalf("probe_one doq printed %q, want %q", out, tc.want)
			}
			if tc.probe != "" {
				args := mustRead(t, rd+"/args")
				for _, w := range []string{"--proto doq", "--server 10.77.0.111", "--sni lab.test", "--ca " + rd + "/zone-ca.pem", "--name ns1.lab.test"} {
					if !strings.Contains(args, w) {
						t.Errorf("the probe was run with %q, which lacks %q", strings.TrimSpace(args), w)
					}
				}
			}
		})
	}
}

// The record of image requests is the only evidence that nothing was pulled, so the script's own filter runs here over lines in the
// text format of Docker 29's debug middleware. It reaches the panel the way the step sends it: the function travels with the
// command, and only method and path come back.
//
// Mutations caught: match `Calling POST` again (nothing is recorded); require quotes, or refuse them; count the error line of a
// request a second time; print the whole line (a body of another request reaches the runner); drop `declare -f` (the panel does
// not know the function).
func TestScriptRecordsTheImageRequestsOfDocker29(t *testing.T) {
	journal := `time="2026-12-23T10:00:00.1Z" level=info msg="Daemon has completed initialization"
time="2026-12-23T10:00:01.1Z" level=debug msg="handling POST request" method=POST module=api request-url=/v1.51/images/load vars="map[version:1.51]"
time="2026-12-23T10:00:02.1Z" level=debug msg="handling POST request" method=POST module=api request-url="/v1.51/images/load?quiet=1" vars="map[version:1.51]"
time="2026-12-23T10:00:03.1Z" level=debug msg="error response for POST request" error="x" method=POST module=api request-url=/v1.51/images/load status=500
time="2026-12-23T10:00:04.1Z" level=debug msg="handling GET request" method=GET module=api request-url=/v1.51/images/json vars="map[version:1.51]"
time="2026-12-23T10:00:05.1Z" level=debug msg="handling POST request" form-data="{\"Env\":[\"PASSWORD=not-for-the-runner\"]}" method=POST module=api request-url=/v1.51/containers/create vars="map[version:1.51]"
time="2026-12-23T10:00:06.1Z" level=debug msg="handling POST request" method=POST module=api request-url="/v1.51/images/create?fromImage=alpine&tag=latest" vars="map[version:1.51]"
time="2026-12-23T10:00:07.1Z" level=debug msg="handling POST request" method=POST module=api request-url="/images/create?fromImage=alpine"
`
	_, _, outDir := runBash(t, `set -euo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/steps.sh"
journalctl() { printf '%s' "$JOURNAL"; }
export JOURNAL
vms() { { declare -f journalctl; cat; } | bash -s; }
mkdir -p "$OUT/install"
record_image_requests
`, "JOURNAL="+journal)
	got := strings.ReplaceAll(mustRead(t, filepath.Join(outDir, filepath.FromSlash(fileImagesAPI))), "\r\n", "\n")
	want := "POST /v1.51/images/load\nPOST /v1.51/images/load\nPOST /v1.51/images/create\nPOST /images/create\n"
	if got != want {
		t.Fatalf("the filter records\n%q\nwant\n%q", got, want)
	}
	// What the filter writes is what the judge reads.
	held := [][]string{{"before", "1+vmlab1"}, {"after", "1+vmlab1"}}
	certs := [][]string{{"ctrlz-cert-apply", "0", "0", "1"}}
	if p := judgeReleaseHost(got, held, certs); len(p) != 2 {
		t.Errorf("two images/create of the sample give %d findings: %v", len(p), p)
	}
}

// The lab's certificate step gives its CA to the release.yml of the installed panel. The text is the one ctrlz-release writes, made
// here from the real Compose file, so the step and the generator cannot drift apart.
//
// Mutations caught: leave domain-apply out (the unit's pick refuses the lab's certificate, and nothing changes); leave admin out
// (the upload is refused); match the service or its environment at another indent; give the file to every service of the panel image.
func TestScriptGivesTheLabRootToTheTwoServicesThatJudgeACertificate(t *testing.T) {
	compose, err := os.ReadFile(filepath.Join(scriptDir(t), "..", "..", "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := release.ImagePlan(compose)
	if err != nil {
		t.Fatal(err)
	}
	yml, err := release.RenderReleaseYML(plan, "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	in := filepath.ToSlash(filepath.Join(t.TempDir(), "release.yml"))
	writeExec(t, in, string(yml))
	_, _, outDir := runBash(t, `set -euo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/steps.sh"
lab_roots_yml <"$YML" >"$OUT/release.yml"
`, "YML="+in)
	type service struct {
		Image       string            `yaml:"image"`
		Environment map[string]string `yaml:"environment"`
		Volumes     []string          `yaml:"volumes"`
	}
	var before, after struct {
		Services map[string]service `yaml:"services"`
	}
	if err := yaml.Unmarshal(yml, &before); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal([]byte(mustRead(t, filepath.Join(outDir, "release.yml"))), &after); err != nil {
		t.Fatal(err)
	}
	if len(after.Services) != len(before.Services) || len(before.Services) == 0 {
		t.Fatalf("%d services before, %d after", len(before.Services), len(after.Services))
	}
	for name, s := range after.Services {
		judges := name == "admin" || name == "domain-apply"
		if got := s.Environment["CTRLZ_LAB_ROOTS_FILE"]; (got == "/lab-roots.pem") != judges || !judges && got != "" {
			t.Errorf("%s: CTRLZ_LAB_ROOTS_FILE is %q", name, got)
		}
		if mounted := slices.Contains(s.Volumes, "/etc/ctrlz/lab-roots.pem:/lab-roots.pem:ro"); mounted != judges {
			t.Errorf("%s: volumes %v", name, s.Volumes)
		}
		if s.Image != before.Services[name].Image || s.Environment["CTRLZ_VERSION"] != before.Services[name].Environment["CTRLZ_VERSION"] {
			t.Errorf("%s: the release's own lines changed", name)
		}
	}
	for _, name := range []string{"admin", "domain-apply"} {
		if _, ok := after.Services[name]; !ok {
			t.Errorf("release.yml has no service %s", name)
		}
	}
}

// The certificate unit ends 0 both when it applies and when it finds the hosts not applied, so the step records which of the two
// happened. The two journal lines are the script's own, read from it, so the step cannot look for words that are never printed.
//
// Mutations: look for other words than the script's (the applied run records 0); count the "not applied" line as an end (the idle run
// records 1); record only the exit code and the Caddy line again (the row has three fields, and the judge says the unit was not run).
func TestScriptRecordsWhetherTheCertificateUnitGotThrough(t *testing.T) {
	apply, err := os.ReadFile(filepath.Join(scriptDir(t), "..", "domain-apply.sh"))
	if err != nil {
		t.Fatal(err)
	}
	said := func(part string) string {
		m := regexp.MustCompile(`echo "(domain-apply: [^"]*` + regexp.QuoteMeta(part) + `[^"]*)"`).FindSubmatch(apply)
		if m == nil {
			t.Fatalf("domain-apply.sh says nothing about %q", part)
		}
		return string(m[1])
	}
	for name, c := range map[string]struct{ journal, want string }{
		"it applied":     {said("certificates applied"), "ctrlz-cert-apply\t0\t0\t1\n"},
		"it did nothing": {said("not applied yet"), "ctrlz-cert-apply\t0\t0\t0\n"},
	} {
		_, _, outDir := runBash(t, stepsPrelude+`
export JOURNAL
systemctl() { :; }
journalctl() { printf '%s\n' "$JOURNAL"; }
vms() { { declare -f systemctl journalctl; cat; } | bash -s; }
mkdir -p "$OUT/install"
record_cert_apply
`, "JOURNAL="+c.journal)
		if got := strings.ReplaceAll(mustRead(t, filepath.Join(outDir, filepath.FromSlash(fileCertApply))), "\r\n", "\n"); got != c.want {
			t.Errorf("%s: the row is %q, want %q", name, got, c.want)
		}
	}
}

// The lab asks systemd about every backup timer the release must carry, and the judge reads what the step writes.
//
// Mutations: drop a run from the loop of the step; ask is-enabled alone (a timer enabled and never started passes); add a backup
// timer to release.RequiredUnits and not to the lab.
func TestScriptRecordsTheBackupTimersOfTheRelease(t *testing.T) {
	_, _, outDir := runBash(t, stepsPrelude+`
systemctl() { case $1 in is-enabled) echo enabled ;; is-active) echo active ;; esac; }
vms() { { declare -f systemctl; cat; } | bash -s; }
record_backup_timers
`)
	rows := tsvRows(mustRead(t, filepath.Join(outDir, filepath.FromSlash(fileTimers))))
	var asked, want []string
	for _, r := range rows {
		asked = append(asked, r[0])
	}
	for _, u := range release.RequiredUnits() {
		if strings.HasPrefix(u, "ctrlz-backup-") && strings.HasSuffix(u, ".timer") {
			want = append(want, u)
		}
	}
	slices.Sort(asked)
	slices.Sort(want)
	if len(want) == 0 || !slices.Equal(asked, want) {
		t.Errorf("the step asks about %v, and the release carries the backup timers %v", asked, want)
	}
	if p := judgeBackupTimers(rows); len(p) != 0 {
		t.Errorf("a panel with all four timers enabled and active: %v", p)
	}
}

// The certificate timer may hold the host lock before `backup init` (5.6), and the first base after it is the timer's: the step
// types `init` and its backup runs again while they end 31, the code of a busy lock, and at no other exit. The panel is a stand-in
// that is busy a given number of times for `init` and for each kind of run.
//
// Mutations: type `init` or a run once; type it again on any failure; drop the limit; go on after a command that never got the lock.
func TestScriptUpgradeBackupWaitsForTheHostLock(t *testing.T) {
	for name, c := range map[string]struct {
		initBusy, busy   string // tries of `init` and of each kind of run that end 31
		initOther, other string // the exit of the ones after them
		rc               string // the exit of upgrade_backup
		init, wal, base  int    // the commands typed
	}{
		"free at the third try": {initBusy: "2", busy: "2", initOther: "0", other: "0", rc: "0", init: 3, wal: 4, base: 3},
		"init never free":       {initBusy: "1000", busy: "0", initOther: "0", other: "0", rc: "31", init: 31},
		"runs never free":       {initBusy: "0", busy: "1000", initOther: "0", other: "0", rc: "31", init: 1, wal: 31},
		"init fails":            {initBusy: "0", busy: "0", initOther: "1", other: "0", rc: "1", init: 1},
		"a run fails":           {initBusy: "0", busy: "0", initOther: "0", other: "1", rc: "1", init: 1, wal: 1},
	} {
		_, _, outDir := runBash(t, stepsPrelude+`
RD=/run/rd
put_tools() { :; }; vm() { :; }; vm_get() { :; }; vm_put() { :; }
panel_stubs() {
  cat <<'STUB'
sleep() { :; }
ctrlz() {
  echo "$*" >>"$CALLS"
  if [ "$2" = init ]; then
    [ "$(grep -c '^backup init ' "$CALLS")" -gt "$INIT_BUSY" ] || return 31
    return "$INIT_OTHER"
  fi
  [ "$(grep -c "^backup run $3\$" "$CALLS")" -gt "$BUSY" ] || return 31
  return "$OTHER"
}
STUB
}
vms() { shift; { panel_stubs; sed 's#/usr/local/sbin/ctrlz#ctrlz#g'; } | CALLS="$OUT/calls" bash -s -- "$@"; }
rc=0
upgrade_backup || rc=$?
echo "$rc" >"$OUT/rc"
`, "INIT_BUSY="+c.initBusy, "BUSY="+c.busy, "INIT_OTHER="+c.initOther, "OTHER="+c.other)
		calls := mustRead(t, filepath.Join(outDir, "calls"))
		inits := strings.Count(calls, "backup init")
		wal, base := strings.Count(calls, "backup run wal"), strings.Count(calls, "backup run base")
		if rc := strings.TrimSpace(mustRead(t, filepath.Join(outDir, "rc"))); rc != c.rc || inits != c.init || wal != c.wal || base != c.base {
			t.Errorf("%s: exit %s with %d init, %d wal and %d base, want %s with %d, %d and %d", name, rc, inits, wal, base, c.rc, c.init, c.wal, c.base)
		}
	}
}

// The certificate timer may hold the host lock at any time after the install (5.6), so the installs repeated over a killed run
// and over a stopped service, and both root installs of the rotation, are typed again at that exit. The panel here holds the lock
// at the first try of every script it is sent.
//
// Mutations: type either repeated install or either `root install` without typed_run.
func TestScriptInstallAndRootRunsWaitForTheHostLock(t *testing.T) {
	rel := t.TempDir()
	writeExec(t, filepath.Join(rel, "release-set", "ctrlz-root"), "#!/bin/sh\necho 'at least one --key FILE are required'\nexit 2\n")
	_, _, outDir := runBash(t, stepsPrelude+`
RD=/run/rd
panel_stubs() {
  cat <<'STUB'
n=0
lock_free() { n=$((n + 1)); [ "$n" -gt 1 ]; }
sleep() { wait; }
kill() { :; }
pkill() { :; }
docker() { [ "$1" != ps ] || echo ctrlz-worker-1; }
sh() { lock_free || return 31; }
ctrlz_host() {
  lock_free || return 31
  case "$*" in *root-nohostkey*) echo "lacks the public half of this host's"; return 1 ;; esac
  touch "$OUT/rotated"
}
STUB
}
vms() { shift; { panel_stubs; sed 's#/var/tmp/vmlab/ctrlz-host#ctrlz_host#g'; } | bash -s -- "$@"; }
vm_put() { :; }; host_sha() { echo sha; }; state_get() { echo hash; }; admin_relogin() { :; }; panel_healthy() { echo 1; }
hold_newer_package() { :; }; record_held_package() { :; }; record_cert_apply() { :; }; record_backup_timers() { :; }
record_image_requests() { :; }; trust_hash() { echo same; }
root_version_of() { if [ -e "$OUT/rotated" ]; then echo 2; else echo 1; fi; }
mkdir -p "$OUT/install"
step_install_repeat
step_root_rotation
`, "REL="+filepath.ToSlash(rel))
	lf := func(f string) string {
		return strings.ReplaceAll(mustRead(t, filepath.Join(outDir, filepath.FromSlash(f))), "\r\n", "\n")
	}
	if got, want := lf(fileRepeat), "killed-run\t0\t1\nstopped-service\t0\t1\n"; got != want {
		t.Errorf("the repeated installs are recorded as %q, want %q", got, want)
	}
	if got, want := lf(fileRotRefusals), "rotate-missing-option\t2\t0\t1\ninstall-without-host-key\t1\t0\t1\n"; got != want {
		t.Errorf("the refusals are recorded as %q, want %q", got, want)
	}
	if got, want := lf(fileRotation), "panel\t1\t2\nnode1\t1\t2\nnode2\t1\t2\n"; got != want {
		t.Errorf("the rotation is recorded as %q, want %q", got, want)
	}
}

// The upgrade and the rollback are host commands an operator types, so a backup timer that holds the host lock ends them 31
// (p6-ops 9.7): they are typed again at that exit and at no other, like the backup runs of the step.
//
// Mutations: type the command once; type it again on any failure; drop the limit.
func TestScriptUpgradeRunWaitsForTheHostLock(t *testing.T) {
	for name, c := range map[string]struct {
		busy, other, rc string // the tries that end 31, the exit of the ones after them, and the exit of upgrade_run
		typed           int
	}{
		"free at the third try": {busy: "2", other: "6", rc: "6", typed: 3},
		"free at once":          {busy: "0", other: "8", rc: "8", typed: 1},
		"never free":            {busy: "1000", other: "0", rc: "31", typed: 31},
	} {
		_, _, outDir := runBash(t, upgradePrelude+panelStubs+`
ctrlz_stub='ctrlz() { echo "$*" >>"$CALLS"; [ "$(grep -c . "$CALLS")" -gt "$BUSY" ] || return 31; return "$OTHER"; }'
upgrade_run rollback --yes >"$OUT/rc"
`, "BUSY="+c.busy, "OTHER="+c.other)
		calls := mustRead(t, filepath.Join(outDir, "calls"))
		typed := strings.Count(calls, "rollback --yes")
		if rc := strings.TrimSpace(mustRead(t, filepath.Join(outDir, "rc"))); rc != c.rc || typed != c.typed {
			t.Errorf("%s: exit %s after %d tries, want %s after %d", name, rc, typed, c.rc, c.typed)
		}
	}
}

// Every host command the upgrade step types itself waits out a busy lock: the panel here holds it at each first try.
//
// Mutations: type the `backup run wal` between the two upgrades, or an upgrade, without typed_run.
func TestScriptPanelUpgradeTypesEveryHostCommandAgain(t *testing.T) {
	rel := t.TempDir()
	for _, f := range []string{"NODE.next", "VERSION", "VERSION.next"} {
		if err := os.WriteFile(filepath.Join(rel, f), []byte("v\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, _, outDir := runBash(t, upgradePrelude+panelStubs+`
ctrlz_stub='ctrlz() { echo "$*" >>"$CALLS"; [ $(( $(grep -c . "$CALLS") % 2 )) = 0 ] || return 31; }'
RD=/run/rd; mkdir -p "$OUT/upgrade"
put_client_tools() { :; }; upgrade_backup() { :; }; vm_put() { :; }; upgrade_probes() { :; }; admin_relogin() { :; }
upgrade_row() { printf '%s\t%s\n' "$1" "$2" >>"$OUT/rows"; }
step_panel_upgrade
`, "REL="+filepath.ToSlash(rel))
	calls := strings.ReplaceAll(mustRead(t, filepath.Join(outDir, "calls")), "\r\n", "\n")
	upgrade := "upgrade /run/rd/panel-next.ctrlz --yes\n"
	want := strings.Repeat(upgrade, 2) + strings.Repeat("backup run wal\n", 2) + strings.Repeat(upgrade, 2) + strings.Repeat("rollback --yes\n", 2)
	if calls != want {
		t.Errorf("the step typed\n%swant\n%s", calls, want)
	}
	rows := strings.ReplaceAll(mustRead(t, filepath.Join(outDir, "rows")), "\r\n", "\n")
	if rows != "before\t-\nfail\t0\ngo\t0\nrollback\t0\n" {
		t.Errorf("the exit codes recorded are %q", rows)
	}
}

// A panel that does not come back fails the reboot step, and the nodes' answers are written all the same.
//
// Mutation: log the admin in before the probes.
func TestRebootKeepsTheNodesAnswersWhenThePanelIsDead(t *testing.T) {
	_, _, outDir := runBash(t, stepsPrelude+`
vm() { case "$*" in *boot_id) echo "boot-$RANDOM" ;; esac; }
sleep() { :; }; wait_ssh() { :; }; put_client_tools() { :; }; fetch_zone_ca() { :; }
panel_healthy() { echo 0; }
panel_healthy_soon() { panel_healthy; }
panel_dump() { echo "$1" >>"$OUT/dumps"; }
admin_session() { return 1; }
probe_one() { printf '%s\tNOERROR\t198.51.100.1\n' "$1"; }
run_step reboot soft step_reboot
`)
	if rows := tsvRows(mustRead(t, filepath.Join(outDir, "reboot.tsv"))); len(rows) != 4 {
		t.Errorf("reboot.tsv has %d rows, want 4", len(rows))
	}
	if rows := tsvRows(mustRead(t, filepath.Join(outDir, "reboot-after.tsv"))); len(rows) != 5 {
		t.Errorf("reboot-after.tsv has %d rows, want the five protocols", len(rows))
	}
	if steps := mustRead(t, filepath.Join(outDir, "steps.tsv")); !strings.Contains(steps, "reboot\tfail\t") {
		t.Errorf("the step did not fail: %q", steps)
	}
	// The panel's containers are written down where the check failed, and again as the state the step ended in.
	if dumps := strings.Fields(mustRead(t, filepath.Join(outDir, "dumps"))); !slices.Equal(dumps, []string{"reboot-panel", "reboot"}) {
		t.Errorf("the dumps are %v", dumps)
	}
}

// The dump holds the containers that are not healthy and no line with a secret of the run or the password of a URL.
//
// Mutations: dump every container; keep the line with the secret; keep the password.
func TestPanelDumpHoldsTheUnhealthyContainersWithoutSecrets(t *testing.T) {
	_, _, outDir := runBash(t, stepsPrelude+`
secret_add SECRETVALUE123456
panel_docker='docker() {
  case "$1 $2" in
    "ps -a") echo "ctrlz-postgres-1 Restarting" ;;
    "ps -aq") echo pg; echo api; echo migrate ;;
    "inspect -f") case $4 in
        pg) echo "/ctrlz-postgres-1 restarting exit=1 restarts=7 health=unhealthy" ;;
        api) echo "/ctrlz-api-1 running exit=0 restarts=0 health=healthy" ;;
        migrate) echo "/ctrlz-migrate-1 exited exit=0 restarts=0 health=none" ;;
      esac ;;
    "logs --tail") printf "%s\n" "tail $3 of $4" "token SECRETVALUE123456" "dsn postgres://ctrlz:hunter2hunter2@postgres:5432/x" ;;
  esac
}'
vms() { { printf '%s\n' "$panel_docker"; cat; } | bash -s; }
panel_dump power-off-panel
`)
	got := mustRead(t, filepath.Join(outDir, "health", "power-off-panel.txt"))
	for _, want := range []string{"ctrlz-postgres-1 Restarting", "== /ctrlz-postgres-1 restarting", "tail 80 of pg", "postgres://ctrlz:***@postgres:5432/x"} {
		if !strings.Contains(got, want) {
			t.Errorf("the dump lacks %q:\n%s", want, got)
		}
	}
	for _, not := range []string{"SECRETVALUE123456", "hunter2", "of api", "of migrate"} {
		if strings.Contains(got, not) {
			t.Errorf("the dump holds %q:\n%s", not, got)
		}
	}
}

// A run that had to succeed and did not ends the panel upgrade with the tool's words and the nodes' listing in the step's log. A
// cut case whose upgrade was refused before the switch ends at once and not after its 20 minutes, and one whose run never reaches
// step stack fails the step after them; both leave the listing too.
//
// Mutations: go on after a refused upgrade or rollback; no listing of the nodes; wait on for the stack of a session that has
// returned; go on after a wait for step stack that failed (the step would end ok, as run 8 of the lab did).
func TestScriptUpgradeStepsFailOnARefusedRun(t *testing.T) {
	rel := t.TempDir()
	for _, f := range []string{"NODE.next", "VERSION", "VERSION.next"} {
		if err := os.WriteFile(filepath.Join(rel, f), []byte("v\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const listing = "LISTING-OF-THE-NODES"
	for refused, want := range map[string]string{"upgrade": "before,fail,go,", "rollback": "before,fail,go,rollback,"} {
		out, _, outDir := runBash(t, upgradePrelude+panelStubs+`
log() { echo "$*" >&2; }
panel_healthy() { echo 1; }
ctrlz_stub='sh() { [ "$*" = "/opt/ctrlz/current/scripts/host-compose.sh admin nodes" ] && echo `+listing+`; }
ctrlz() { echo "$*" >>"$CALLS"; case $1 in `+refused+`) echo "`+refused+`: the database is not reachable"; return 1 ;; esac; }'
RD=/run/rd; mkdir -p "$OUT/upgrade"
put_client_tools() { :; }; upgrade_backup() { :; }; vm_put() { :; }; upgrade_probes() { :; }; admin_relogin() { :; }
upgrade_row() { printf '%s,' "$1" >>"$OUT/rows"; }
run_step panel-upgrade soft step_panel_upgrade
cat "$OUT/steps.tsv" "$OUT/steps/panel-upgrade.log"
`, "REL="+filepath.ToSlash(rel))
		if rows := mustRead(t, filepath.Join(outDir, "rows")); rows != want {
			t.Errorf("a refused %s: the rows are %q, want %q", refused, rows, want)
		}
		for _, w := range []string{"panel-upgrade\tfail\t", "ended with 1", refused + ": the database is not reachable",
			"ctrlz " + refused + " ended with 1; ctrlz-admin nodes:", listing} {
			if !strings.Contains(out, w) {
				t.Errorf("a refused %s: the output lacks %q:\n%s", refused, w, out)
			}
		}
	}
	for name, c := range map[string]struct{ alive, want string }{
		"the session ended":            {"false", "ended before step stack"},
		"step stack was never reached": {"true", "never reached step stack"},
	} {
		out, _, outDir := runBash(t, upgradePrelude+`
log() { echo "$*" >&2; }
panel_healthy() { echo 1; }
put_client_tools() { :; }; upgrade_probes() { :; }; admin_relogin() { :; }; sleep() { :; }
vms() { cat >/dev/null; echo `+listing+`; }
cut_start() { CUT_SSH=999999999; printf 'upgrade: refused, the database is down\r\n' >"$WORK/cut.out"; }
session_alive() { `+c.alive+`; }
cut_state() { :; }
cut_follow() { echo followed >>"$OUT/after"; }
vm_kill() { echo killed >>"$OUT/after"; }
# A wait that never notices the end of the session ends here and not after 20 minutes.
now() { echo . >>"$WORK/clock"; echo $(( $(grep -c . "$WORK/clock") * 600 )); }
RD=$WORK/rd; mkdir -p "$OUT/upgrade"
run_step upgrade-cut soft step_upgrade_cut
cat "$OUT/steps.tsv" "$OUT/steps/upgrade-cut.log"
`)
		for _, w := range []string{"upgrade-cut\tfail\t", c.want, "ctrlz-admin nodes:", listing} {
			if !strings.Contains(out, w) {
				t.Errorf("%s: the output lacks %q:\n%s", name, w, out)
			}
		}
		if c.alive == "false" && !strings.Contains(out, "upgrade: refused, the database is down") {
			t.Errorf("%s: the output lacks what the session said:\n%s", name, out)
		}
		if _, err := os.Stat(filepath.Join(outDir, "after")); err == nil {
			t.Errorf("%s: the step went on: %q", name, mustRead(t, filepath.Join(outDir, "after")))
		}
	}
}

// A run that moved the panel and did not end with 0 (4: an audit note is waiting) does not end the step: the rollback is typed and
// measured, and the admin logs in again. The row keeps the code, which the judge refuses.
//
// Mutations: end the step at every exit but 0; write 0 in the row.
func TestScriptPanelUpgradeGoesOnAfterAWaitingNote(t *testing.T) {
	rel := t.TempDir()
	for f, v := range map[string]string{"NODE.next": "n2", "VERSION": "v1", "VERSION.next": "v2"} {
		if err := os.WriteFile(filepath.Join(rel, f), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The stand-in of the link: the second upgrade moves the panel (the first one stops at a node), the rollback moves it back.
	for name, c := range map[string]struct{ up, back, rows string }{
		"the upgrade":  {up: "4", back: "0", rows: "before\t-\nfail\t6\ngo\t4\nrollback\t0\n"},
		"the rollback": {up: "0", back: "4", rows: "before\t-\nfail\t6\ngo\t0\nrollback\t4\n"},
	} {
		out, _, outDir := runBash(t, upgradePrelude+panelStubs+`
log() { echo "$*" >&2; }
ctrlz_stub='readlink() { cat "${CALLS%calls}link" 2>/dev/null || echo releases/v1; }
ctrlz() {
  case $1 in
    upgrade) echo upgrade >>"$CALLS"; [ "$(grep -c upgrade "$CALLS")" -gt 1 ] || return 6
             echo releases/v2 >"${CALLS%calls}link"; return "$UP" ;;
    rollback) echo releases/v1 >"${CALLS%calls}link"; return "$BACK" ;;
  esac
}'
RD=/run/rd; mkdir -p "$OUT/upgrade"
put_client_tools() { :; }; upgrade_backup() { :; }; vm_put() { :; }; upgrade_probes() { :; }
admin_relogin() { echo relogin >>"$OUT/after"; }
upgrade_row() { printf '%s\t%s\n' "$1" "$2" >>"$OUT/rows"; }
run_step panel-upgrade soft step_panel_upgrade
cat "$OUT/steps.tsv" "$OUT/steps/panel-upgrade.log"
`, "REL="+filepath.ToSlash(rel), "UP="+c.up, "BACK="+c.back)
		if rows := strings.ReplaceAll(mustRead(t, filepath.Join(outDir, "rows")), "\r\n", "\n"); rows != c.rows {
			t.Errorf("%s ends 4: the rows are %q, want %q", name, rows, c.rows)
		}
		if !strings.Contains(out, "panel-upgrade\tok\t") || !strings.Contains(out, "ended with 4") {
			t.Errorf("%s ends 4: the step did not go on and say so:\n%s", name, out)
		}
		if _, err := os.Stat(filepath.Join(outDir, "after")); err != nil {
			t.Errorf("%s ends 4: the admin was not logged in again", name)
		}
	}
}

// panelStubs makes `vms panel` run the script it is given here, with $ctrlz_stub as the panel's host tool. The calls it records
// are in $OUT/calls; a script for a node is read and dropped.
const panelStubs = `
vms() {
  local role=$1; shift
  if [ "$role" != panel ]; then cat >/dev/null; return 0; fi
  { printf 'sleep() { :; }\n%s\n' "$ctrlz_stub"; sed 's#/usr/local/sbin/ctrlz#ctrlz#g'; } | CALLS="$OUT/calls" bash -s -- "$@"
}
`

// The stopped reset runs after `backup init`, when a timer may hold the host lock. It runs in the background to be stopped and
// so is not typed again: the lock is waited for first. The stand-in of flock is the wait for the holder to end.
//
// Mutations: start the reset without the wait; wait on another file than the host lock.
func TestScriptStoppedResetWaitsForTheHostLock(t *testing.T) {
	_, _, outDir := runBash(t, stepsPrelude+`
ADMIN_USER=labadmin
: >"$OUT/busy"
panel_stubs() {
  cat <<'STUB'
docker() { :; }
flock() { [ "$3" != /run/ctrlz-host.lock ] || rm -f "$BUSY"; }
ctrlz() { [ ! -e "$BUSY" ] || return 31; return 1; }
STUB
}
vms() { shift; { panel_stubs; sed 's#/usr/local/sbin/ctrlz#ctrlz#g'; } | BUSY="$OUT/busy" bash -s -- "$@"; }
step_admin_term
`)
	rows := tsvRows(mustRead(t, filepath.Join(outDir, fileAdminTerm)))
	if len(rows) != 1 || len(rows[0]) != 6 || rows[0][2] != "1" {
		t.Errorf("the row is %q, want the exit 1 of a reset that got the lock", rows)
	}
}

// The step stops a reset once its one-off container is up, so it must look for the service that host-compose.sh runs it in: under
// another name it sees none, the reset ends by itself, and a container that stays behind would not be counted either.
func TestStoppedResetLooksForTheServiceOfTheOneOff(t *testing.T) {
	host, err := os.ReadFile(filepath.Join(scriptDir(t), "..", "host-compose.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`run_oneoff -v "\$tmp:/out" (\S+) ctrlz-admin`).FindSubmatch(host)
	if m == nil {
		t.Fatal("host-compose.sh runs no one-off with the directory of a one-time password")
	}
	step := readScript(t, "steps.sh")
	step = step[strings.Index(step, "\nstep_admin_term() {"):]
	step = step[:strings.Index(step, "\nEOF\n")]
	if !strings.Contains(step, `$2 == "`+string(m[1])+`"`) {
		t.Errorf("step_admin_term does not look for the one-offs of the service %s", m[1])
	}
}

// The verify row of the DoT step is the answer to a fresh verify name, an address of one of the two nodes (p6-ops 9.9).
// resolvectl ends 1 for a timeout, SERVFAIL, NXDOMAIN and a refusal alike, so no exit code of it stands for an answer. The stand-in
// answers, as a node does, only a verify name of 26 characters [a-z2-7]; any other one is malformed to the node (NXDOMAIN).
//
// Mutations: pass on any exit code of the query; pass on any answer; ask a shorter label, as `x$RANDOM` was.
func TestScriptVerifyRowWantsTheAnswerOfANode(t *testing.T) {
	for name, c := range map[string]struct{ answer, want string }{
		"the first node":  {"10.77.0.111", "ok"},
		"the second node": {"10.77.0.112", "ok"},
		"another address": {"10.77.0.10", "fail"},
		"no answer":       {"", "fail"},
	} {
		_, _, outDir := runBash(t, stepsPrelude+`
RD=/run/rd; REL=/run/rel
vm_put() { :; }; fetch_zone_ca() { :; }; jq() { echo '{}'; }
vm() {
  case $2 in
    *'resolvectl query'*)
      { echo 'resolvectl() { [[ $3 =~ ^[a-z2-7]{26}[.]verify[.] ]] && [ -n "$ANSWER" ] || return 1; echo "$3: $ANSWER -- link: eth0"; }'; echo "$2"; } | ANSWER="$ANSWER" bash ;;
    # The step pipes the setup code into this call. A stub that ends without reading it can kill the writer with SIGPIPE, which
    # pipefail turns into status 141 of the whole step on a busy machine.
    *'cat >'*) cat >/dev/null ;;
  esac
}
step_linux_dot
`, "ANSWER="+c.answer)
		got := ""
		for _, r := range tsvRows(mustRead(t, filepath.Join(outDir, fileLinuxDoT))) {
			if len(r) == 2 && r[0] == "verify" {
				got = r[1]
			}
		}
		if got != c.want {
			t.Errorf("%s: the verify row is %q, want %q", name, got, c.want)
		}
	}
}

// ---- the seam of the scenarios (p6-ops 11.6.1) -------------------------------------------------------------------------

// A word with no step file, a word of the wrong shape and a second argument stop with 2 before anything is done: no image is
// read and no directory made. Catches: a mistyped word that runs `base`, or that costs the image fetch first.
func TestScriptRefusesAnUnknownScenario(t *testing.T) {
	tmp := t.TempDir()
	env := map[string]string{
		"VMLAB_KVM_DEV": "/dev/null", "VMLAB_OUT": filepath.ToSlash(filepath.Join(tmp, "out")),
		"VMLAB_WORK": filepath.ToSlash(filepath.Join(tmp, "work")), "VMLAB_IMAGE_SHA256": "nothing",
	}
	for _, args := range [][]string{
		{"run", "nothing"}, {"run", ""}, {"run", "Base"}, {"run", "ab"}, {"run", "../steps"}, {"run", "base", "extra"},
	} {
		_, se, code := runScript(t, env, args...)
		if code != 2 {
			t.Errorf("%q: exit %d, stderr %q, want 2", args, code, se)
		}
	}
	for _, d := range []string{"out", "work"} {
		if _, err := os.Stat(filepath.Join(tmp, d)); err == nil {
			t.Errorf("a refused word made %s", d)
		}
	}
	// base, named or not, goes on to the next check.
	for _, args := range [][]string{{"run"}, {"run", "base"}} {
		if _, se, code := runScript(t, env, args...); code != 1 || !strings.Contains(se, "VMLAB_RELEASE_DIR") {
			t.Errorf("%q: exit %d, stderr %q", args, code, se)
		}
	}
}

// labStubs replaces what would need root, KVM or a machine, so that lab_main runs on any host. vms_start_all leaves a file
// behind, which tells whether a machine would have been started.
const labStubs = `set -Eeuo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
. "$LABDIR/steps.sh"
die() { echo "die: $*"; exit 1; }
say() { echo "$*"; }
prepare_host() { :; }
make_ssh_key() { :; }
net_up() { :; }
capture_start() { :; }
vms_start_all() { : >"$WORK/started"; }
collect_finish() { :; }
lab_cleanup() { :; }
SCENARIO=demo
SOAK_MINUTES=60
REL="$WORK/rel"; mkdir -p "$REL"
printf '%040d\n' 7 >"$REL/NODE_COMMIT"
printf 'MemTotal: 99 kB\nMemAvailable:   %s kB\n' "${AVAILABLE_KB:-32000000}" >"$WORK/meminfo"
VMLAB_MEMINFO="$WORK/meminfo"
`

const demoStepFile = `
SC_NODES="node1 node2 node3"
SC_FREE=1
scenario_demo() {
  run_step boot crit step_demo
}
step_demo() { echo "roles: $ROLES"; }
`

// lab_main runs the function of the scenario's step file on its machines, and writes into meta.env what the judge holds the
// run to. Mutations caught: the step list of base run for another word, the third node left out of the roles or the addresses,
// no SCENARIO or NODE_COMMIT line.
// The step that cuts the run (T-569): the session is ended and the unit's process is killed, then the panel loses its power, each only
// once the run is in step stack, and from the cut on the step looks until the run has ended and types no upgrade.
//
// Mutations: stop looking at the first 31 of the status; kill or cut before the run is in step stack; type the upgrade again after a
// cut; lose the session by ending its input instead of its client.
func TestScriptUpgradeCutOnlyLooksAfterTheCut(t *testing.T) {
	_, work, outDir := runBash(t, upgradePrelude+`
remote_stub='
ctrlz() {
  echo "ctrlz $*" >>"$CALLS"
  case "$*" in *--status*) [ $(( $(grep -c -- --status "$CALLS") % 2 )) = 0 ] || return 31 ;; esac
}
systemctl() { case $1 in is-enabled) echo disabled; return 1 ;; *) echo 4242 ;; esac; }
kill() { echo "unit-kill $*" >>"$CALLS"; }
readlink() { echo /opt/ctrlz/releases/0.1.2; }
'
vms() {
  local role=$1; shift
  { printf 'sleep() { :; }\n%s\n' "$remote_stub"; sed 's#/usr/local/sbin/ctrlz#ctrlz#g'; } | CALLS="$OUT/calls" bash -s -- "$@"
}
sleep() { :; }
kill() { echo kill-session >>"$OUT/calls"; }
session_alive() { :; }
ssh() { echo ssh >>"$OUT/ssh"; }
vm_kill() { echo "vm_kill $1" >>"$OUT/calls"; }
vm_start() { echo "vm_start $1" >>"$OUT/calls"; }
wait_ssh() { :; }
panel_healthy() { echo 1; }
put_client_tools() { :; }; upgrade_probes() { :; }; admin_relogin() { :; }
cut_state() {
  case $1 in
    *tries*) echo 2 ;;
    *) echo asked >>"$OUT/asked"; if [ $(( $(grep -c . "$OUT/asked") % 3 )) = 0 ]; then echo running; echo running >>"$OUT/calls"; fi ;;
  esac
}
RD=$WORK/rd; mkdir -p "$RD" "$OUT/upgrade"
step_upgrade_cut
`)
	calls := strings.ReplaceAll(mustRead(t, filepath.Join(outDir, "calls")), "\r\n", "\n")
	look := "ctrlz upgrade --status\nctrlz upgrade --status\n"
	want := "ctrlz backup run wal\nrunning\nkill-session\nunit-kill -9 4242\n" + look + "ctrlz rollback --yes\n" +
		"ctrlz backup run wal\nrunning\nvm_kill panel\nkill-session\nvm_start panel\n" + look + "ctrlz rollback --yes\n"
	if calls != want {
		t.Errorf("the step did\n%swant\n%s", calls, want)
	}
	rows := strings.ReplaceAll(mustRead(t, filepath.Join(outDir, "upgrade", "cut.tsv")), "\r\n", "\n")
	wantRows := "kill\t0\t0.1.2\t2\tdisabled\t1\nkill-back\t0\t0.1.2\t-\tdisabled\t1\npower\t0\t0.1.2\t2\tdisabled\t1\npower-back\t0\t0.1.2\t-\tdisabled\t1\n"
	if rows != wantRows {
		t.Errorf("the rows are %q, want %q", rows, wantRows)
	}
	// Each session got its own script, which types the upgrade and waits for a busy lock.
	typed := strings.ReplaceAll(mustRead(t, filepath.Join(work, "rd", "cut.sh")), "\r\n", "\n")
	if !strings.HasPrefix(typed, "typed_run () ") || !strings.HasSuffix(typed, "typed_run ctrlz upgrade "+work+"/rd/panel-next.ctrlz --yes\n") {
		t.Errorf("the session runs %q", typed)
	}
	if n := strings.Count(mustRead(t, filepath.Join(outDir, "ssh")), "ssh"); n != 2 {
		t.Errorf("%d sessions were started, want 2", n)
	}
}

func TestLabMainRunsTheScenarioOnItsMachines(t *testing.T) {
	_, _, outDir := runBash(t, labStubs+demoStepFile+"lab_main\n")
	m, p := parseMeta(mustRead(t, filepath.Join(outDir, "meta.env")))
	if len(p) != 0 {
		t.Fatal(p)
	}
	for k, want := range map[string]string{
		"SCENARIO": "demo", "NODE_COMMIT": strings.Repeat("0", 39) + "7",
		"ADDR_node3":   "10.77.0.13,10.77.0.113,10.77.0.213,10.77.0.223,fd77:7a62:1::13",
		"ADDR_panel":   "10.77.0.10,fd77:7a62:1::10",
		"DNS_IP_node3": "10.77.0.113", "FREE_IP_node1": "10.77.0.221", "FREE_IP_node3": "10.77.0.223",
		"EXPECT_ANSWER": "10.77.0.111",
	} {
		if m[k] != want {
			t.Errorf("%s is %q, want %q", k, m[k], want)
		}
	}
	// The judge of a scenario of these machines accepts exactly this meta.env.
	s := demoScenario()
	if p := judgeScenarioMeta(m, s); len(p) != 0 {
		t.Errorf("the judge refuses what the script wrote: %v", p)
	}
	steps := tsvRows(mustRead(t, filepath.Join(outDir, "steps.tsv")))
	if len(steps) != 1 || steps[0][0] != "boot" || steps[0][1] != "ok" {
		t.Errorf("the steps of the run: %v", steps)
	}
	if got := mustRead(t, filepath.Join(outDir, "steps", "boot.log")); !strings.Contains(got, "roles: panel node1 node2 node3 client") {
		t.Errorf("the machines of the run: %q", got)
	}
}

// Two nodes by default, and no FREE_IP line when the scenario has none.
func TestLabMainOfTwoNodesHasNoFreeIP(t *testing.T) {
	_, _, outDir := runBash(t, labStubs+`
scenario_demo() { :; }
lab_main
`)
	got := mustRead(t, filepath.Join(outDir, "meta.env"))
	if strings.Contains(got, "node3") || strings.Contains(got, "FREE_IP") || !strings.Contains(got, "ADDR_node2=10.77.0.12,10.77.0.112,10.77.0.212,fd77:7a62:1::12") {
		t.Errorf("meta.env of two nodes:\n%s", got)
	}
}

// A run that does not fit the host, one with no scenario function and one whose machines the lab does not know stop before a
// machine starts. 13 GiB holds two nodes (8192 + 2*1536 + 1024, and 1 GiB), and three with the panel of 6 GiB; 12 GiB holds neither.
func TestLabMainStopsBeforeTheFirstMachine(t *testing.T) {
	for _, tc := range []struct{ name, script, kb, want string }{
		{"three nodes on a host of 12 GiB", demoStepFile, "12582912", "need 12800 MiB"},
		{"a host that says nothing", demoStepFile + "\nVMLAB_MEMINFO=/nowhere", "32000000", "MiB of memory available"},
		{"no scenario function", "", "32000000", "defines no scenario_demo"},
		{"nodes the lab does not have", demoStepFile + "\nSC_NODES=\"node1\"", "32000000", "SC_NODES"},
	} {
		out, _, _ := runBash(t, `AVAILABLE_KB=`+tc.kb+"\n"+labStubs+tc.script+"\n(lab_main) || echo \"status $?\"\n"+`[ ! -e "$WORK/started" ] || echo STARTED`)
		if !strings.Contains(out, "status 1") || !strings.Contains(out, tc.want) || strings.Contains(out, "STARTED") {
			t.Errorf("%s: %q", tc.name, out)
		}
	}
	// 13 GiB runs two nodes on a panel of the profile small and three on one of the profile mini.
	for name, tc := range map[string]struct{ script, profile string }{
		"two nodes":   {"scenario_demo() { echo \"profile $PANEL_PROFILE\"; }", "profile small"},
		"three nodes": {"SC_NODES=\"node1 node2 node3\"\nscenario_demo() { echo \"profile $PANEL_PROFILE\"; }", "profile mini"},
	} {
		out, _, _ := runBash(t, "AVAILABLE_KB=13631488\n"+labStubs+tc.script+"\nlab_main\n[ ! -e \"$WORK/started\" ] || echo STARTED")
		if !strings.Contains(out, "STARTED") || !strings.Contains(out, tc.profile) {
			t.Errorf("%s on a host of 13 GiB: %q", name, out)
		}
	}
}

// The install step enrols, waits for and records every node of the scenario; node1 and node2 alone are the pair. A node with a
// FREE_IP is enrolled with both of its addresses (SC 5.2b), and its interface has it.
func TestScriptInstallsEveryNodeOfTheScenario(t *testing.T) {
	out, work, outDir := runBash(t, stepsPrelude+`
. "$LABDIR/infra.sh"
SC_NODES="node1 node2 node3"; SC_FREE=1; lab_roles
admin_session() { :; }
admin_fresh() { :; }
sleep() { :; }
enrol_node() { echo "enrol $1" >&2; state_set "node_id_$1" "id-$1"; }
wait_heartbeat() { echo "beat $1" >&2; }
api_ok() { [ "$2" != /pairs ] || echo "pair $3" >&2; }
jq() { printf '%s ' "$@"; }
wait_published() { echo ok; }
dashboard_status() { echo 200; }
step_install_nodes
echo "body $(enrol_body node3 10.77.0.13)"
SC_FREE=0; echo "plain $(enrol_body node3 10.77.0.13)"; SC_FREE=1
mkdir -p "$WORK/seedlog"
cloud-localds() { :; }
echo key >"$WORK/id_lab.pub"
state_set run_id 1
make_seed node3
cat "$WORK/seed-node3/network-config"
`)
	for _, want := range []string{"enrol node1", "enrol node2", "enrol node3", "beat node3", "id-node1", "id-node2", "10.77.0.113/24", "10.77.0.213/24", "10.77.0.223/24", "52:54:00:77:00:13"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in %q", want, out)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, "pair ") && strings.Contains(line, "id-node3"):
			t.Errorf("node3 joined the pair: %q", line)
		case strings.HasPrefix(line, "body ") && (!strings.Contains(line, "--arg f 10.77.0.223") || !strings.Contains(line, "free_bind_ip:$f")):
			t.Errorf("the enrolment of a node with a FREE_IP: %q", line)
		case strings.HasPrefix(line, "plain ") && !strings.Contains(line, "--arg f  "):
			t.Errorf("the enrolment of a node without one passes an address: %q", line)
		}
	}
	if got := mustRead(t, filepath.Join(outDir, "positive.tsv")); !strings.Contains(got, "publish-node3\tok") {
		t.Errorf("the publish of node3 is not recorded: %q", got)
	}
	if _, err := os.Stat(filepath.Join(work, "seed-node3", "network-config")); err != nil {
		t.Error(err)
	}
}

// What the script writes as evidence is what the judge reads: a mark, a fact, a reading that failed and a clock offset.
// Mutations caught: a column left out or moved, an empty reading written as empty, a value with a tab that splits its row, and
// a machine that answers nothing recorded as a clock in step.
func TestScriptWritesTheEvidenceTheJudgeReads(t *testing.T) {
	_, _, outDir := runBash(t, `set -Eeuo pipefail
. "$LABDIR/lib.sh"
ev_mark kill 2 kill
ev_fact kill 2 pid "$(printf '41\t42\n43')"
ev_fact kill 2 alert ""
vm() { shift; bash -c "$1"; }
ev_offset kill 2 node1
vm() { return 255; }
ev_offset kill 2 node2
vm() { echo nonsense; }
ev_offset kill 2 node3
`)
	marks, p := parseMarks(mustRead(t, filepath.Join(outDir, "fault", "marks.tsv")))
	if len(p) != 0 || marks[evidenceKey{"kill", 2}]["kill"] == 0 {
		t.Fatalf("the mark: %v %v", marks, p)
	}
	facts, p := parseFacts(mustRead(t, filepath.Join(outDir, "fault", "facts.tsv")))
	if len(p) != 0 {
		t.Fatal(p)
	}
	got := facts[evidenceKey{"kill", 2}]
	value := func(f string) string {
		if len(got[f]) != 1 {
			t.Fatalf("%s: %d readings", f, len(got[f]))
		}
		return got[f][0].Value
	}
	if v := value("pid"); v != "41 42 43" {
		t.Errorf("a value of several lines: %q", v)
	}
	for _, f := range []string{"alert", "offset_node2", "offset_node3"} {
		if v := value(f); v != unread {
			t.Errorf("%s: %q, want unread", f, v)
		}
	}
	// The same host's clock: the offset is within what the judge allows.
	c := evidenceCase{Name: "kill", Machines: []string{"node1"}}
	if p := judgeOffsets("kill run 2", c, got); len(p) != 0 {
		t.Errorf("the offset of the host from itself: %v", p)
	}
}

// The offset is that of the shortest of five round trips: on a loaded runner one question can take most of a second, and the
// midpoint of it is wrong by up to half of that. The host's clock here is a list of readings, two for each trip.
// Mutations caught: the first trip kept, the last kept, and a trip over one second taken.
func TestScriptOffsetIsThatOfTheShortestRoundTrip(t *testing.T) {
	for _, c := range []struct{ host, machine, want string }{
		// trips of 900, 800, 20, 600 and 700 ms: the third says the machine is 250 ms behind.
		{"10.0 10.9 20.0 20.8 30.0 30.02 40.0 40.6 50.0 50.7", "10.9 20.9 29.76 40.9 50.9", "-0.250"},
		{"10.0 11.5 20.0 21.5 30.0 31.5 40.0 41.5 50.0 51.5", "10.9 20.9 30.9 40.9 50.9", unread},
	} {
		_, _, outDir := runBash(t, `set -Eeuo pipefail
. "$LABDIR/lib.sh"
printf '%s\n' `+c.host+` >"$WORK/host"
date() { local l; l=$(head -n 1 "$WORK/host"); [ -n "$l" ] || { command date "$@"; return; }; sed -i 1d "$WORK/host"; echo "$l"; }
vm() { echo go; local r; for r in `+c.machine+`; do read -r _ || return 0; echo "$r"; done; }
ev_offset drift 1 node1
`)
		facts, p := parseFacts(mustRead(t, filepath.Join(outDir, "fault", "facts.tsv")))
		rs := facts[evidenceKey{"drift", 1}]["offset_node1"]
		if len(p) != 0 || len(rs) != 1 || rs[0].Value != c.want {
			t.Errorf("the offset of the trips %q was read as %v, want %s", c.host, rs, c.want)
		}
	}
}

// The work directory holds the admin's password and TOTP seed and the panel's answers, and the lab also runs on the owner's
// servers, where other users may exist. The run here stops at the memory check, before anything of the host is changed.
// Catches: a work directory left readable by every user, as mkdir makes it under the usual umask.
func TestScriptKeepsTheWorkDirectoryToItsOwner(t *testing.T) {
	l := newLabRelease(t)
	for _, f := range []string{"ctrlz-host", "l13tool", "ctrlz-probe", "faulttool"} {
		writeExec(t, l.rel+"/"+f, "x")
	}
	writeExec(t, l.rel+"/NODE_COMMIT", strings.Repeat("9c", 20)+"\n")
	tmp := t.TempDir()
	at := func(name string) string { return filepath.ToSlash(filepath.Join(tmp, name)) }
	img := []byte("not really an image")
	sum := sha256.Sum256(img)
	writeExec(t, at("image.img"), string(img))
	writeExec(t, at("meminfo"), "MemAvailable:   1000 kB\n")
	// As an earlier run of an older script left it.
	if err := os.Mkdir(at("work"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, se, code := runScript(t, map[string]string{
		"VMLAB_KVM_DEV": "/dev/null", "VMLAB_OUT": at("out"), "VMLAB_WORK": at("work"),
		"VMLAB_IMAGE_FILE": at("image.img"), "VMLAB_IMAGE_SHA256": hex.EncodeToString(sum[:]), "VMLAB_IMAGE_URL": datedImage,
		"VMLAB_RELEASE_DIR": l.rel, "VMLAB_INPUTS": l.inputs, "VMLAB_MEMINFO": at("meminfo"),
	}, "run")
	if code != 1 || !strings.Contains(se, "MiB of memory available") {
		t.Fatalf("the run did not stop at the memory check: exit %d, stderr %q", code, se)
	}
	info, err := os.Stat(at("work"))
	if err != nil {
		t.Fatal(err)
	}
	// Windows keeps no such mode; the job that gives the verdict runs on Linux.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Errorf("the work directory is %v, want 0700", info.Mode().Perm())
	}
}

// A node answers a DoH request with no token 404 (SC 3.3), so DoH and DoH3 are asked on the URL of the l13 step's Endpoint, and
// its host and path, secrets of the run, reach the client on standard input. DoQ needs no identity and stays on the zone.
//
// Mutations caught: ask /dns-query on the zone again; put the URL on the command sent to the client.
func TestProbeOneAsksDoHOnTheEndpointsURL(t *testing.T) {
	rd := filepath.ToSlash(t.TempDir())
	writeExec(t, rd+"/ctrlz-probe", "#!/bin/sh\necho \"$*\" >>"+rd+"/args\nprintf 'NOERROR\\t192.0.2.80\\n'\n")
	out, _, _ := runBash(t, stepsPrelude+`
RD="`+rd+`"; ZONE=lab.test; PROBE_NAME=ns1.lab.test
state_get() { case $1 in doh_host) echo rid.lab.test ;; doh_path) echo /probetoken ;; esac; }
vm() { shift; printf '%s\n' "$1" >>"$RD/sent"; bash -c "$1"; }
export RD
python3() { echo "$*" >>"$RD/args"; printf 'NOERROR\t192.0.2.80\n'; }
export -f python3
for p in doh doh3 doq; do probe_one $p 10.77.0.111; done
`)
	if want := "doh\tNOERROR\t192.0.2.80\ndoh3\tNOERROR\t192.0.2.80\ndoq\tNOERROR\t192.0.2.80\n"; strings.ReplaceAll(out, "\r", "") != want {
		t.Fatalf("the probes printed %q, want %q", out, want)
	}
	args := strings.Split(strings.TrimSpace(strings.ReplaceAll(mustRead(t, rd+"/args"), "\r", "")), "\n")
	for i, want := range [][]string{{"--sni rid.lab.test", "--path /probetoken"}, {"--sni rid.lab.test", "--path /probetoken"}, {"--sni lab.test"}} {
		for _, w := range want {
			if len(args) != 3 || !strings.Contains(args[i], w) {
				t.Errorf("probe %d was run with %q, which lacks %q", i, args, w)
			}
		}
	}
	if sent := mustRead(t, rd+"/sent"); strings.Contains(sent, "probetoken") || strings.Contains(sent, "rid.lab.test") {
		t.Errorf("the DoH URL is on the command sent to the client")
	}
}

// Healthy has to be asked of a path the stack serves from outside: a GET of the user API that needs no session. /healthz is
// served inside the containers only, so every row of a run said not healthy.
//
// Mutations caught: ask /api/v1/healthz again, or any path the user document does not serve to anybody.
func TestPanelHealthyAsksARouteAnybodyCanGet(t *testing.T) {
	rd := filepath.ToSlash(t.TempDir())
	out, _, _ := runBash(t, stepsPrelude+`
RD="`+rd+`"; PANEL_HOST=panel.lab.test
declare -A IP4=([panel]=10.77.0.10)
curl() { echo "$*" >>"$RD/args"; printf 200; }
vms() { cat >/dev/null; }
panel_healthy
`)
	if strings.TrimSpace(out) != "1" {
		t.Fatalf("a 200 gave %q", out)
	}
	m := regexp.MustCompile(`https://panel\.lab\.test/api/v1(/[a-z/-]+)`).FindStringSubmatch(mustRead(t, rd+"/args"))
	if m == nil {
		t.Fatalf("no URL of the user API was asked")
	}
	doc := strings.ReplaceAll(mustRead(t, "../../api/openapi.yaml"), "\r", "")
	_, block, found := strings.Cut(doc, "\n  "+m[1]+":\n")
	if i := regexp.MustCompile(`\n  /`).FindStringIndex(block); i != nil {
		block = block[:i[0]]
	}
	if !found || !strings.Contains(block, "    get:\n") || !strings.Contains(block, "x-ctrlz-auth: none") {
		t.Fatalf("%s is no GET the user API answers without a session", m[1])
	}
}

// The GET of panel_healthy is answered from a cache for up to ten minutes (internal/api/config_cache.go), so a 200 with a service
// that restarts, is unhealthy, still starts or is gone must not be healthy: the upgrade, reboot and install-again columns would
// pass on a dead panel. The script sent to the panel runs here against a `docker ps` that prints the case's rows.
//
// Mutations caught: take the GET alone; accept a service that is not running, is unhealthy, is still starting or is not listed;
// read a lost ssh as healthy.
func TestPanelHealthyWantsEveryServiceUp(t *testing.T) {
	var up []string
	for _, s := range longRunningServices(t) {
		up = append(up, s+"|running|Up 2 minutes (healthy)")
	}
	with := func(service, row string) []string {
		var out []string
		for _, l := range up {
			if strings.HasPrefix(l, service+"|") {
				if row == "" {
					continue
				}
				l = service + "|" + row
			}
			out = append(out, l)
		}
		return out
	}
	for name, tc := range map[string]struct {
		rows []string
		ssh  int
		want string
	}{
		"every service up":         {up, 0, "1"},
		"one without a check":      {with("caddy", "running|Up 2 minutes"), 0, "1"},
		"a one-shot that finished": {append([]string{"migrate|exited|Exited (0) 2 minutes ago"}, up...), 0, "1"},
		"postgres restarting":      {with("postgres", "restarting|Restarting (1) 4 seconds ago"), 0, "0"},
		"the worker unhealthy":     {with("worker", "running|Up 2 minutes (unhealthy)"), 0, "0"},
		"the hub still starting":   {with("hub", "running|Up 3 seconds (health: starting)"), 0, "0"},
		"the worker stopped":       {with("worker", "exited|Exited (137) 1 minute ago"), 0, "0"},
		"valkey-api not listed":    {with("valkey-api", ""), 0, "0"},
		"no answer over ssh":       {up, 255, "0"},
	} {
		t.Run(name, func(t *testing.T) {
			rd := filepath.ToSlash(t.TempDir())
			if err := os.WriteFile(filepath.Join(rd, "ps"), []byte(strings.Join(tc.rows, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			out, _, _ := runBash(t, stepsPrelude+`
export RD="`+rd+`"; PANEL_HOST=panel.lab.test
declare -A IP4=([panel]=10.77.0.10)
curl() { printf 200; }
vms() {
  shift
  [ "$SSH_RC" = 0 ] || return "$SSH_RC"
  { echo 'docker() { cat "$RD/ps"; }'; cat; } | bash -s -- "$@"
}
panel_healthy 2>/dev/null
`, "SSH_RC="+strconv.Itoa(tc.ssh))
			if got := strings.TrimSpace(out); got != tc.want {
				t.Errorf("panel_healthy said %q, want %q", got, tc.want)
			}
		})
	}
}

// PANEL_SERVICES of the script is what panel_healthy waits for: a long-running service added to the compose file and left out of
// it would be one that can be dead on a healthy panel.
func TestPanelServicesAreTheLongRunningOnesOfTheStack(t *testing.T) {
	out, _, _ := runBash(t, stepsPrelude+`printf '%s\n' $PANEL_SERVICES`)
	got := strings.Fields(out)
	sort.Strings(got)
	if want := longRunningServices(t); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("PANEL_SERVICES is %v, the compose file keeps %v running", got, want)
	}
}

// longRunningServices are the services of the panel's compose file that no profile holds back and that Docker keeps running.
func longRunningServices(t *testing.T) []string {
	t.Helper()
	var doc struct {
		Services map[string]struct {
			Restart  string   `yaml:"restart"`
			Profiles []string `yaml:"profiles"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(mustRead(t, "../../deploy/compose/docker-compose.yml")), &doc); err != nil {
		t.Fatal(err)
	}
	var out []string
	for name, s := range doc.Services {
		if s.Restart == "unless-stopped" && len(s.Profiles) == 0 {
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		t.Fatal("the compose file keeps no service running")
	}
	sort.Strings(out)
	return out
}

// The glue list is what lets a node's recursion past the root (11.5): the addresses of the names a delegation points at, and no
// other record of the zone. An address of a name that no NS record names must not be in it.
func TestScriptWritesTheGlueOfTheRootZone(t *testing.T) {
	out, _, _ := runBash(t, `set -Eeuo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
REL="$WORK/rel"; VMLAB_INPUTS=; mkdir -p "$REL/inputs/dnsroot"
printf '%s\n' '; a comment' \
  '.	518400	IN	NS	a.root-servers.net.' \
  'a.root-servers.net.	518400	IN	A	198.51.100.1' \
  'com.	172800	IN	NS	A.GTLD-SERVERS.NET.' \
  'com.	86400	IN	DS	19718 13 2 ABCD' \
  'a.gtld-servers.net.	172800	IN	A	192.0.2.30' \
  'a.gtld-servers.net.	172800	IN	AAAA	2001:db8:77::30' \
  'org.	172800	IN	NS	a.gtld-servers.net.' \
  'stray.example.	172800	IN	A	192.0.2.99' >"$REL/inputs/dnsroot/root.zone"
write_glue
cat "$OUT/outside/glue.tsv"
`)
	got := strings.Fields(out)
	slices.Sort(got)
	if want := []string{"192.0.2.30", "2001:db8:77::30"}; !slices.Equal(got, want) {
		t.Fatalf("the glue list is %v, want %v", got, want)
	}
}
