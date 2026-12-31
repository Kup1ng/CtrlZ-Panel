package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// runnerEnv is the environment of a job on a GitHub-hosted runner.
func runnerEnv() map[string]string {
	return map[string]string{"CI": "true", "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}
}

// notRunners are environments that are not a GitHub-hosted runner, each missing one thing.
func notRunners() map[string]map[string]string {
	return map[string]map[string]string{
		"nothing":            {},
		"a shell with CI":    {"CI": "true"},
		"no CI":              {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"},
		"no GITHUB_ACTIONS":  {"CI": "true", "RUNNER_ENVIRONMENT": "github-hosted"},
		"a self-hosted one":  {"CI": "true", "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "self-hosted"},
		"no kind of runner":  {"CI": "true", "GITHUB_ACTIONS": "true"},
		"another spelling":   {"CI": "1", "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"},
		"a claim in capital": {"CI": "TRUE", "GITHUB_ACTIONS": "TRUE", "RUNNER_ENVIRONMENT": "github-hosted"},
	}
}

func testEnv(vars map[string]string) (env, *bytes.Buffer) {
	var out bytes.Buffer
	return env{getenv: func(k string) string { return vars[k] }, stdout: &out, stderr: &out, now: time.Now}, &out
}

// Mutations: one of the three variables not asked for, the tests of them joined by "&&" instead of "||", and the guard
// moved after the command (serve would then make the directory).
func TestEveryCommandRefusesAnywhereButAGitHubHostedRunner(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	commands := [][]string{
		{"serve", "-dir", dir, "-max", "1ms"}, {"mark", "-dir", dir}, {"record", "-dir", dir, "-client", "curl", "-case", "after-install"},
		{"verdict", "-dir", dir, "-os", "linux"}, {"guide", "-screen", "x", "-what", "linux-add"}, {"clean", "-dir", dir}, {}, {"nonsense"},
	}
	for what, vars := range notRunners() {
		for _, c := range commands {
			e, out := testEnv(vars)
			if got := run(c, e); got != exitRefused {
				t.Errorf("%s: %v ended %d, not refused: %s", what, c, got, out)
			}
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("%s: a refused command made the directory", what)
		}
	}
	// The guard lets a runner through, or every check above would pass with a guard that refuses everybody.
	e, out := testEnv(runnerEnv())
	if got := run([]string{"nonsense"}, e); got != exitUsage {
		t.Errorf("on a runner an unknown command ended %d, not as a usage error: %s", got, out)
	}
}

// Mutation: clean removing any directory it is given.
func TestCleanRemovesOnlyTheDirectoryOfARun(t *testing.T) {
	dir := t.TempDir()
	keep := filepath.Join(dir, "somebody's file")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	e, out := testEnv(runnerEnv())
	if got := run([]string{"clean", "-dir", dir}, e); got != exitFail {
		t.Errorf("clean of a directory with no marker ended %d: %s", got, out)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("the file is gone: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, markerFile), []byte("ostrust\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := run([]string{"clean", "-dir", dir}, e); got != exitOK {
		t.Errorf("clean of a run ended %d: %s", got, out)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Error("the directory of the run is still there")
	}
}
