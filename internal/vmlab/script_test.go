package vmlab

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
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
	cmd := exec.Command("bash", append([]string{filepath.ToSlash(filepath.Join(scriptDir(t), "vmlab.sh"))}, args...)...)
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
			"VMLAB_IMAGE_SHA256": sha, "VMLAB_IMAGE_URL": url,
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

// Every .sh of the lab parses.
func TestLabScriptsParse(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(scriptDir(t), "*.sh"))
	if len(files) < 5 {
		t.Fatalf("only %d scripts found in scripts/vmlab", len(files))
	}
	for _, f := range files {
		out, err := exec.Command("bash", "-n", filepath.ToSlash(f)).CombinedOutput()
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

// The steps the script runs are the steps the judge requires, in the same order: a step renamed on one side would otherwise
// show only in the first real run.
func TestScriptRunsExactlyTheStepsTheJudgeNames(t *testing.T) {
	var got []string
	for _, m := range regexp.MustCompile(`(?m)^\s*run_step (\S+) (?:crit|soft) \S+$`).FindAllStringSubmatch(readScript(t, "infra.sh"), -1) {
		got = append(got, m[1])
	}
	if strings.Join(got, ",") != strings.Join(stepOrder, ",") {
		t.Fatalf("the script runs\n  %v\nthe judge requires\n  %v", got, stepOrder)
	}
	// Every step function the script names exists.
	steps := readScript(t, "steps.sh")
	for _, m := range regexp.MustCompile(`(?m)^\s*run_step \S+ (?:crit|soft) (\S+)$`).FindAllStringSubmatch(readScript(t, "infra.sh"), -1) {
		if !strings.Contains(steps, "\n"+m[1]+"() {") {
			t.Errorf("run_step names %s and steps.sh does not define it", m[1])
		}
	}
}

// The files of the log directory that the judge reads are the files the script writes.
func TestScriptWritesEveryFileTheJudgeReads(t *testing.T) {
	text := readScript(t, "steps.sh") + readScript(t, "infra.sh")
	for _, f := range []string{
		fileMeta, fileSteps, fileDrops, fileAllow, fileRootHints, fileInstall, fileRepeat, fileIPv6, fileL13, fileL13Flood,
		fileProtocols, fileExpectPorts, fileHostFilter, fileLinuxDoT, fileImport, fileRotation, fileRotRefusals, fileUnbound,
		fileReboot, fileRebootAfter, fileDoctorRC, fileDoctorOut, fileSoakProbes, fileSoakBeat,
		"check/$c.rc", "check/$c.out", "check/$c.before", "check/$c.after", "listeners/$n.ss", "listeners/scan-$n.tsv",
		"power/$name.series", "power/$name.marks",
	} {
		if !strings.Contains(text+readScript(t, "lib.sh"), f) {
			t.Errorf("no script writes %s, which the judge reads", f)
		}
	}
	if !regexp.MustCompile(`log prefix "` + reDropMark.String() + ` "`).MatchString(text) {
		t.Error("the nft rule of the outside link does not carry the mark the judge looks for")
	}
}

// The judge's own secrets: nothing in the script prints a variable that holds one.
func TestScriptNeverPrintsASecretVariable(t *testing.T) {
	text := readScript(t, "steps.sh") + readScript(t, "lib.sh")
	for _, bad := range []string{`echo "$token"`, `echo "$pw"`, `echo "$otp"`, `echo "$secret"`, `echo "$code"`, `set -x`, `bash -x`} {
		if strings.Contains(text, bad) {
			t.Errorf("the lab script contains %q", bad)
		}
	}
}
