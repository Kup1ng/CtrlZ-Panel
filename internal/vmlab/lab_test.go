package vmlab

import (
	"os"
	"strings"
	"testing"
)

// TestVMLab is p6-ops 11.5, 11.6 and 11.6.1: it judges the log directory that scripts/vmlab/vmlab.sh collected from KVM
// machines on a network with no route out, by the judge of the scenario CTRLZ_VMLAB_SCENARIO names (`base`, the run of 11.6,
// when unset; scenario_test.go). A log of another scenario is refused. It is the one test of this
// package that reads the real world; every other test here proves a verdict on made-up text and must run everywhere.
//
// It runs only in the vmlab job: CTRLZ_VMLAB=1 turns it on and CTRLZ_VMLAB_LOGS names the directory (CTRLZ_VMLAB_PRIVATE, the
// folder beside it that holds the dashboards' pages, is read by `base`, baseparts_judge_test.go). The shard runner
// accepts exactly this skip while CTRLZ_VMLAB is off (ci/ rule: package internal/vmlab, test TestVMLab). With the switch
// on, a missing directory is a failure and not a skip, because a green that judged nothing is worse than a red.
func TestVMLab(t *testing.T) {
	if os.Getenv("CTRLZ_VMLAB") != "1" {
		t.Skip("CTRLZ_VMLAB is not 1: this test judges the logs of a vmlab run on KVM machines, which only the vmlab job (or the owner's servers, O18) makes")
	}
	dir := os.Getenv("CTRLZ_VMLAB_LOGS")
	if dir == "" {
		t.Fatal("CTRLZ_VMLAB=1 but CTRLZ_VMLAB_LOGS, the directory the lab script collected its logs in, is not set")
	}
	word := os.Getenv("CTRLZ_VMLAB_SCENARIO")
	if word == "" {
		word = scenarioBase
	}
	secrets := readSecretList(t, os.Getenv("CTRLZ_VMLAB_SECRETS"))
	// The words the vmlab job looks for: a run that did not start passes, and must not read as a run that proved something.
	if why, skipped := notRunWord(dir, scenarios[word]); skipped {
		t.Log("vmlab: NOT RUN: " + why)
	}
	for _, p := range judgeScenario(dir, word, secrets) {
		t.Error(p)
	}
}

// readSecretList reads the file of secret values (one per line) the script kept outside the log directory.
func readSecretList(t *testing.T, path string) []string {
	t.Helper()
	if path == "" {
		t.Fatal("CTRLZ_VMLAB_SECRETS, the file of secret values the script knew, is not set: without it the scan for secrets in the logs cannot run")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the list of secret values cannot be read: %v", err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// markTimes reads power/<name>.marks rows (off|on, epoch).
func markTimes(rows [][]string) (off, on int64) {
	for _, r := range rows {
		if len(r) != 2 {
			continue
		}
		var v int64
		for _, c := range r[1] {
			if c < '0' || c > '9' {
				v = 0
				break
			}
			v = v*10 + int64(c-'0')
		}
		switch r[0] {
		case "off":
			off = v
		case "on":
			on = v
		}
	}
	return off, on
}
