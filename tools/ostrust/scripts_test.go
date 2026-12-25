package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Each script refuses before it runs anything, outside a GitHub-hosted runner. It is run with a PATH of stand-ins that
// only write down that they were called, so a broken guard cannot install anything here either. Linux only: on a Windows
// or macOS machine of a developer a broken guard would reach the real tools by their full paths.
//
// Mutations: the guard gone, one of its three tests gone, or a command (mktemp, go, sudo) moved above it.
func TestTheScriptsRefuseAnywhereButAGitHubHostedRunner(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("runs the scripts only on Linux")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal(err)
	}
	interpreters := map[string][]string{"linux.sh": {bash}, "macos.sh": {bash}}
	// PowerShell is on GitHub's Ubuntu image; a machine without it cannot judge the third script.
	if pwsh, err := exec.LookPath("pwsh"); err == nil {
		interpreters["windows.ps1"] = []string{pwsh, "-NoProfile", "-NonInteractive", "-File"}
	} else if os.Getenv("GITHUB_ACTIONS") == "true" {
		t.Error("no pwsh on a GitHub runner: windows.ps1 is not judged")
	}
	stubs := t.TempDir()
	calls := filepath.Join(t.TempDir(), "calls")
	for _, name := range []string{"sudo", "go", "mktemp", "dirname", "security", "certutil", "curl", "tee", "certutil.exe"} {
		if err := os.WriteFile(filepath.Join(stubs, name), []byte("#!/bin/sh\necho \"$0\" >>"+calls+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for script, interpreter := range interpreters {
		path, err := filepath.Abs(script)
		if err != nil {
			t.Fatal(err)
		}
		for what, vars := range notRunners() {
			// The name sh is what dockerexec_test.go looks for in a file of its execFromVariable.
			sh := interpreter[0]
			cmd := exec.Command(sh, append(interpreter[1:], path)...)
			cmd.Env = []string{"PATH=" + stubs, "HOME=" + t.TempDir(), "POWERSHELL_TELEMETRY_OPTOUT=1"}
			for k, v := range vars {
				cmd.Env = append(cmd.Env, k+"="+v)
			}
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != exitRefused || !strings.Contains(string(out), "refused") {
				t.Errorf("%s, %s: %v\n%s", script, what, err, out)
			}
			if b, err := os.ReadFile(calls); err == nil {
				t.Fatalf("%s, %s: it ran %s before it refused", script, what, b)
			}
		}
	}
}
