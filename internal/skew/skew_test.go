// Package skew_test is the version skew test of P7 13.5. `ctrlz upgrade` moves the nodes first and the panel last, and `ctrlz rollback`
// puts the previous release's code back under the newer host tool and schema (10.1, 10.5), so each of these pairs has to work: a node of
// release N-1 with a panel of N and the reverse, the host tool of N with release N-1, and the services of N-1 on the schema of N.
//
// The checkout that CI runs has no history, so what release N-1 was is recorded in testdata/previous, taken from git at the commit
// meta.json names, and the tests compare this tree with it. There is no code of N-1 to run: each test instead compares what N-1's own
// code produced or judged (seed messages and its verdicts on their mutants, golden vector cases, SQL statements, script verbs, JSON
// shapes) with what this tree does with the same input.
//
// What this does not show: a whole node of N-1 against a whole panel of N (the Node is another repository), and the images of N-1 running
// their smoke checks, which is the rollback step of the lab.
//
// Recording is done once for each release, on a checkout of the release commit:
//
//	CTRLZ_SKEW_RECORD=<commit> go test -count=1 -run '^$' ./internal/skew
//
// It reads every source file from <commit> with git, and refuses when shared/ of the working tree is not the one of <commit>, because the
// message verdicts and the wire schema come from the code compiled into the test. A release that breaks one of these pairs on purpose does
// not record again to hide it: it adds the finding to declared, with the reason the old side lives with it and the digest the failure prints.
//
// Nothing is released yet, so the record stands in for release N-1 with a commit of the branch the first release is cut from (P7 13.5: the
// first release runs against itself). Until then no host runs the recorded code, and a change that a test reports is answered by recording
// again. It is also made again at every join that changes shared/, migrations or the host scripts, or the record would report every lane that
// landed since. From the first release on neither holds: the record moves only when a release is cut.
package skew_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// declared are the changes against release N-1 that a person looked at, by the finding's key. A key that no test finds any more fails, so the
// list is emptied at each recording and never becomes a free pass.
var declared = map[string]declaration{
	// A repeated install that replaced a file under a bind mount makes those containers again (p6-ops 9.3).
	"verb:host-backup.sh recover-last-commit": {why: "a script without the verb fails the call, and the restore then says nothing of the newest change that came back; nothing stops or waits on it (RealHost.lastCommit)", seen: "ca676a76"},
	"verb:host-compose.sh remount":            {why: "install step 5 asks only the script of the release it has just put in place, and a script without the verb gets the whole stack stopped and started instead (installRun.remount); no other command names it", seen: "ca676a76"},
	// The state of an upgrade that a systemd unit finishes (T-569, p7-admin-ops 10.11). UpgradeStateStore.Read ignores what it does not know, so the tool of
	// N-1 reads the file of the newer one too.
	"json:upgrade.json.backup_at":       {why: "empty is a time that can not be told, which counts as an old backup: a run that N-1 left open makes its backup again before the panel moves", seen: "11541bb2"},
	"json:upgrade.json.started_by_unit": {why: "a run that release N-1 left open reads as a run of a terminal: the unit leaves it alone, and a person takes it up by typing the same command again, as before", seen: "11541bb2"},
	"json:upgrade.json.tries":           {why: "no try is counted for a run the unit does not take up", seen: "11541bb2"},
	"json:upgrade.json.boot_id":         {why: "an empty boot marks nothing, which is what N-1 did", seen: "11541bb2"},
	"json:upgrade.json.stack_down":      {why: "false is what N-1 knew: the status does not say the panel may be down, and the command typed again starts the stack whatever it says", seen: "11541bb2"},
	"json:upgrade.json.step_at":         {why: "the status line leaves the time out", seen: "11541bb2"},
	"json:upgrade.json.unverified":      {why: "empty: no directory was found not to match its manifest, and each try checks the files again", seen: "11541bb2"},
	"json:upgrade.json.end_tries":       {why: "the record of an ended run is sent as if for the first time", seen: "11541bb2"},
	"json:upgrade.json.exit":            {why: "0 leaves failCode to say the code, which reads the fields that N-1 writes", seen: "11541bb2"},
	"json:upgrade.json.closed":          {why: "N-1 closes a run without one, and nothing is owed for it", seen: "11541bb2"},
	"json:admin nodes.resolves":         {why: "absent is nil and not false: a node that is not isolated then resolves and none counts as silent, which is N-1's own rule, so no healthy fleet is refused; only a new dns that says nothing under a cut passes its step, where N-1 shipped nothing at all (10.12.1)", seen: "11541bb2"},
	"json:upgrade.json.in_step":         {why: "none asks nothing about a node of an earlier run, and a node at the version is done, which is what N-1 did", seen: "11541bb2"},
	"json:upgrade.json.raised_before":   {why: "false: the run says its closing line only for a node it raised itself, as N-1 did", seen: "11541bb2"},
	"json:upgrade.json.no_witness":      {why: "empty names no node, and a run that N-1 left open is taken up without --no-witness, as N-1 started it", seen: "11541bb2"},
}

// declaration is one reviewed change. A key often names only the thing that changed (a policy, a field, a limit), and the record stays for a
// whole release cycle, so the line is bound to what was found then: a later change of the same thing is a new finding, not a covered one.
type declaration struct {
	// why the pair of releases still works.
	why string
	// seen is the digest of the finding's text, as the failure prints it.
	seen string
}

// digest names a finding's text in few enough characters to copy into declared.
func digest(finding string) string {
	sum := sha256.Sum256([]byte(finding))
	return hex.EncodeToString(sum[:4])
}

const (
	previousDir = "testdata/previous"
	repoRoot    = "../.."
)

var cluster *testpg.Cluster

func TestMain(m *testing.M) {
	if commit := os.Getenv("CTRLZ_SKEW_RECORD"); commit != "" {
		if err := record(commit); err != nil {
			fmt.Fprintln(os.Stderr, "skew: record:", err)
			os.Exit(1)
		}
		fmt.Println("skew: recorded", commit)
		os.Exit(0)
	}
	os.Exit(testpg.RunMain(m, func(c *testpg.Cluster) { cluster = c }))
}

type metaRecord struct {
	// Commit is the commit of release N-1 the record was read from.
	Commit string `json:"commit"`
	// Code is the highest Postgres migration of that commit: the schema release N-1 was built for.
	Code int64 `json:"code"`
}

// loadPrevious reads one file of the record. A missing or unreadable record is a failure and never a skip: a skew test with nothing to
// compare against would pass for ever.
func loadPrevious(t *testing.T, name string, into any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(previousDir, name))
	if err != nil {
		t.Fatalf("the record of the previous release is missing: %v", err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// judge fails for every finding that declared does not cover, and for every declared key of this kind that nothing found.
func judge(t *testing.T, kind string, findings map[string]string) {
	t.Helper()
	for _, failure := range unreviewed(declared, kind, findings) {
		t.Error(failure)
	}
}

// unreviewed is the judgement of judge: one line for every failure, in the order of the keys.
func unreviewed(reviewed map[string]declaration, kind string, findings map[string]string) []string {
	var out []string
	for k, found := range findings {
		d, ok := reviewed[kind+":"+k]
		switch {
		case !ok:
			out = append(out, fmt.Sprintf("%s:%s: %s (seen %q)", kind, k, found, digest(found)))
		case d.seen != digest(found):
			out = append(out, fmt.Sprintf("%s:%s: changed again since it was declared: %s (seen %q)", kind, k, found, digest(found)))
		}
	}
	for k := range reviewed {
		if rest, ok := strings.CutPrefix(k, kind+":"); ok {
			if _, found := findings[rest]; !found {
				out = append(out, fmt.Sprintf("declared %q is found no more: remove the line", k))
			}
		}
	}
	sort.Strings(out)
	return out
}

// Catches: a declaration that covers whatever its key finds later (a policy widened after a reviewed edit of it), a finding that passes
// without one, and a line that stays after its finding went.
func TestDeclarationsCoverOnlyWhatWasReviewed(t *testing.T) {
	reviewed := map[string]declaration{"schema:policy t.p": {why: "a test", seen: digest("changed to (a)")}, "other:x": {seen: digest("x")}}
	for name, c := range map[string]struct {
		findings map[string]string
		failures int
	}{
		"as reviewed":              {map[string]string{"policy t.p": "changed to (a)"}, 0},
		"changed again":            {map[string]string{"policy t.p": "changed to (true)"}, 1},
		"not declared":             {map[string]string{"policy t.p": "changed to (a)", "policy t.q": "new"}, 1},
		"the declared one is gone": {nil, 1},
	} {
		if got := unreviewed(reviewed, "schema", c.findings); len(got) != c.failures {
			t.Errorf("%s: %d failures, want %d: %q", name, len(got), c.failures, got)
		}
	}
}
