package vmlab

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The judge of the scenario `upgrade` against made-up logs, and the shell guards of steps-upgrade.sh against stubs.

// writeUpgradeLab writes the log directory of a run of `upgrade` that behaved.
func writeUpgradeLab(t *testing.T) string {
	t.Helper()
	s := scenarios["upgrade"]
	dir := writeScenarioLab(t, s)
	put := func(rel, text string) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// writeScenarioLab gives each step 100 s, in order.
	start := func(step string) int64 { return demoStart + int64(slices.Index(s.Steps, step))*100 }
	put(fileUpReleases, "release\t0.1.1\nnext\t0.1.2\nnode\t202612171202\n")
	put(fileUpPanel, "before\t-\t0.1.1\t202612171201\t202612171201\t1\n"+
		"fail\t6\t0.1.1\t202612171201\t202612171202\t1\n"+
		"go\t0\t0.1.2\t202612171202\t202612171202\t1\n"+
		"rollback\t0\t0.1.1\t202612171202\t202612171202\t1\n")
	var up, cut strings.Builder
	for i := 0; i < 40; i++ {
		second := "NOERROR"
		if i == 7 {
			second = "FAIL" // a node that restarts may miss a sample while the other one answers
		}
		fmt.Fprintf(&up, "%d\tNOERROR\t%s\n", start("panel-upgrade")+int64(i)*2, second)
		fmt.Fprintf(&cut, "%d\tNOERROR\tNOERROR\n", start("upgrade-cut")+int64(i)*2)
	}
	put(fileUpProbes, up.String())
	put(fileUpCut, "kill\t0\t0.1.2\t2\tdisabled\t1\n"+
		"kill-back\t0\t0.1.1\t-\tdisabled\t1\n"+
		"power\t0\t0.1.2\t2\tdisabled\t1\n"+
		"power-back\t0\t0.1.1\t-\tdisabled\t1\n")
	put(fileUpCutProbes, cut.String())
	put(fileAlerts, "backup_no_offsite\t1\ncatalog_filter_unavailable\t1\nroot_zone_refused\t2\nupdate_stale\t1\nzone_ca_reissued\t1\n")
	put(fileUpPairMoves, "# kind\tnode\topened\tclosed\n") // a run in which nothing moved
	return dir
}

var upgradeSecrets = []string{"a-secret-of-the-run"}

func TestJudgeUpgradeAcceptsAGoodRun(t *testing.T) {
	d := &labDir{root: writeUpgradeLab(t)}
	s := scenarios["upgrade"]
	if p := judgeRun(d, s, upgradeSecrets); len(p) != 0 {
		t.Fatalf("a run that behaved was refused:\n%s", strings.Join(p, "\n"))
	}
	// The list of required files is the list of what the judge reads.
	listed := map[string]bool{}
	for _, f := range s.files() {
		listed[f.Path] = true
		if !d.reads[f.Path] {
			t.Errorf("%s is required and no verdict reads it", f.Path)
		}
	}
	for f := range d.reads {
		if !listed[f] {
			t.Errorf("%s is read by a verdict and not required", f)
		}
	}
}

func TestJudgeUpgradeRefusesEachBreak(t *testing.T) {
	cases := []struct {
		name string
		mut  mutation
		want string
	}{
		{"the nodes never became fit", mutation{fileSteps, "nodes-ready\tok", "nodes-ready\tfail"}, "the step nodes-ready ended"},
		{"the logs of base", mutation{fileMeta, "SCENARIO=upgrade", "SCENARIO=base"}, `SCENARIO is "base"`},

		{"a failing node did not stop the upgrade", mutation{fileUpPanel, "fail\t6\t", "fail\t0\t"}, "fail: the exit code is 0"},
		{"the upgrade was refused at the preflight", mutation{fileUpPanel, "fail\t6\t", "fail\t9\t"}, "fail: the exit code is 9"},
		{"the panel moved past a failing node", mutation{fileUpPanel, "fail\t6\t0.1.1", "fail\t6\t0.1.2"}, "fail: the release is 0.1.2"},
		{"the rerun did not switch the panel", mutation{fileUpPanel, "go\t0\t0.1.2", "go\t0\t0.1.1"}, "go: the release is 0.1.1"},
		{"the rollback did not go back", mutation{fileUpPanel, "rollback\t0\t0.1.1", "rollback\t0\t0.1.2"}, "rollback: the release is 0.1.2"},
		{"the rollback was not run", mutation{fileUpPanel, "rollback\t0\t0.1.1\t202612171202\t202612171202\t1\n", ""}, "the case rollback was not run"},
		{"both nodes were silent at once", mutation{fileUpProbes, "\tNOERROR\tFAIL\n", "\tFAIL\tFAIL\n"}, "no node answered"},

		{"a killed run stayed open", mutation{fileUpCut, "kill\t0\t", "kill\t31\t"}, "kill: the exit code is 31"},
		{"a killed run was not finished", mutation{fileUpCut, "kill\t0\t0.1.2", "kill\t0\t0.1.1"}, "kill: the release is 0.1.1"},
		{"the run was over before the kill", mutation{fileUpCut, "kill\t0\t0.1.2\t2", "kill\t0\t0.1.2\t1"}, "kill: the unit took the run up 1 times"},
		{"the panel stayed down after the power cut", mutation{fileUpCut, "power\t0\t0.1.2\t2\tdisabled\t1", "power\t0\t0.1.2\t2\tdisabled\t0"}, "power: the panel does not answer"},
		{"the unit stayed enabled after its run", mutation{fileUpCut, "kill\t0\t0.1.2\t2\tdisabled", "kill\t0\t0.1.2\t2\tenabled"}, "kill: the unit of the run is enabled"},
		{"nothing took the run up after the boot", mutation{fileUpCut, "power\t0\t0.1.2\t2", "power\t0\t0.1.2\t0"}, "power: the unit took the run up 0 times"},
		{"the way back after a cut run was closed", mutation{fileUpCut, "power-back\t0\t", "power-back\t8\t"}, "power-back: the exit code is 8"},
		{"the power was never cut", mutation{fileUpCut, "power\t0\t0.1.2\t2\tdisabled\t1\n", ""}, "the case power was not run"},
		{"the pair was silent while the panel was off", mutation{fileUpCutProbes, "\tNOERROR\tNOERROR\n", "\tFAIL\tFAIL\n"}, "no node answered"},

		{"one node took a root zone it cannot check", mutation{fileAlerts, "root_zone_refused\t2", "root_zone_refused\t1"}, "1 alert(s) of the kind root_zone_refused"},
		{"a third root zone refusal", mutation{fileAlerts, "root_zone_refused\t2", "root_zone_refused\t3"}, "3 alert(s) of the kind root_zone_refused"},
		{"a node still cannot resolve", mutation{fileAlerts, "", "node_cannot_resolve\t1\n"}, "of the kind node_cannot_resolve are open"},
		{"a name is still moved", mutation{fileAlerts, "", "failover_withdrawal\t1\n"}, "of the kind failover_withdrawal are open"},
		{"the upgrade moved a name and moved it back", mutation{fileUpPairMoves, "", "failover_failback\tn1\t2026-12-25T01:00:00Z\t2026-12-25T01:00:00Z\n"}, "the pair moved during the upgrades: failover_failback"},
		{"a withdrawal was over before the end", mutation{fileUpPairMoves, "", "failover_withdrawal\tn1\t2026-12-25T01:00:00Z\t2026-12-25T01:05:00Z\n"}, "the pair moved during the upgrades: failover_withdrawal"},
		{"a failed run stayed the newest", mutation{fileAlerts, "", "upgrade_failed\t1\n"}, "of the kind upgrade_failed are open"},
		{"the backup init did not reach the status", mutation{fileAlerts, "backup_no_offsite", "backup_no_recipient"}, "of the kind backup_no_recipient are open"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := writeUpgradeLab(t)
			c.mut.apply(t, dir)
			got := strings.Join(judgeScenario(dir, "upgrade", upgradeSecrets), "\n")
			if !strings.Contains(got, c.want) {
				t.Errorf("want %q in the findings, got:\n%s", c.want, got)
			}
		})
	}
}

// upgradePrelude is stepsPrelude with the functions of the scenario `upgrade`.
const upgradePrelude = stepsPrelude + `. "$LABDIR/steps-upgrade.sh"
`

// needJQ skips a test whose shell guard is a jq filter. The runner of the publisher and the lab host have jq.
func needJQ(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq is not installed here; the filter is run where it is")
	}
}

// The first upgrade waits for what its preflight asks of the nodes (hostops NodePreflight), and a wait that ends without it
// fails the step with the nodes' listing in the log. The head of the first read is the goal, so a log that goes on does not
// hold the step back.
//
// Mutations: take an isolated, a withdrawn, a silent or a lagging node; take one node alone; ask for the head of the latest
// read; fail without the listing.
func TestScriptNodesReadyWaitsForWhatTheUpgradeAsks(t *testing.T) {
	needJQ(t)
	node := func(status, age string, isolated bool, applied, head int) string {
		return fmt.Sprintf(`{"status":%q,"heartbeat_age_s":%s,"isolated":%v,"applied_seq":%d,"head":%d,"dns_withdrawn":false}`, status, age, isolated, applied, head)
	}
	list := func(n ...string) string { return "[" + strings.Join(n, ",") + "]" }
	good := node("active", "5", false, 9, 9)
	for name, c := range map[string]struct {
		reads []string // the listings in order; the last one repeats
		want  string
	}{
		"ready":                   {[]string{list(good, good)}, "ok"},
		"a removed node besides":  {[]string{list(good, good, node("revoked", "null", true, 0, 9))}, "ok"},
		"ready at the third read": {[]string{list(good, node("active", "5", true, 9, 9)), "", list(good, good)}, "ok"},
		"the log went on":         {[]string{list(good, node("active", "5", false, 8, 9)), list(node("active", "5", false, 9, 10), node("active", "5", false, 9, 10))}, "ok"},
		"isolated":                {[]string{list(good, node("active", "5", true, 9, 9))}, "fail"},
		"withdrawn":               {[]string{list(good, strings.Replace(good, `"dns_withdrawn":false`, `"dns_withdrawn":true`, 1))}, "fail"},
		"back from a withdrawal":  {[]string{list(good, strings.Replace(good, `"dns_withdrawn":false`, `"dns_withdrawn":true`, 1)), list(good, good)}, "ok"},
		"silent":                  {[]string{list(good, node("active", "61", false, 9, 9))}, "fail"},
		"never heard":             {[]string{list(good, node("active", "null", false, 9, 9))}, "fail"},
		"behind":                  {[]string{list(good, node("active", "5", false, 8, 9))}, "fail"},
		"ahead of the log":        {[]string{list(good, node("active", "5", false, 10, 9))}, "fail"},
		"one node":                {[]string{list(good)}, "fail"},
		"no listing":              {[]string{""}, "fail"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for i, r := range c.reads {
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprint(i+1)), []byte(r), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, _, outDir := runBash(t, upgradePrelude+`
log() { echo "$*" >&2; }
sleep() { :; }
now() { echo . >>"$WORK/clock"; echo $(( $(grep -c . "$WORK/clock") * 400 )); }
vms() {
  case $(cat) in "sh /opt/ctrlz/current/scripts/host-compose.sh admin nodes") ;; *) return 2 ;; esac
  echo . >>"$WORK/reads"
  local n; n=$(grep -c . "$WORK/reads")
  [ "$n" -le "$LAST" ] || n=$LAST
  cat "$READS/$n"
}
api_ok() { echo '{"items":[]}'; }
run_step nodes-ready soft step_nodes_ready
`, "READS="+filepath.ToSlash(dir), "LAST="+fmt.Sprint(len(c.reads)))
			log := mustRead(t, filepath.Join(outDir, "steps", "nodes-ready.log"))
			if steps := mustRead(t, filepath.Join(outDir, "steps.tsv")); !strings.Contains(steps, "nodes-ready\t"+c.want+"\t") {
				t.Fatalf("the step is not %s: %q\n%s", c.want, steps, log)
			}
			last := c.reads[len(c.reads)-1]
			if c.want == "fail" && (!strings.Contains(log, "ctrlz-admin nodes:") || !strings.Contains(log, last)) {
				t.Errorf("the log lacks the listing %q:\n%s", last, log)
			}
		})
	}
}

// A run whose status does not end with 0 leaves the nodes' listing in the step's log.
//
// Mutation: log the listing after the upgrade and the rollback only.
func TestScriptCutFollowLogsTheNodesOfAFailedRun(t *testing.T) {
	_, _, outDir := runBash(t, upgradePrelude+`
log() { echo "$*" >&2; }
vms() {
  case $(cat) in
    *"host-compose.sh admin nodes"*) echo LISTING-OF-THE-NODES ;;
    *"upgrade --status"*) return 8 ;;
  esac
}
cut_end() { :; }; cut_state() { :; }
cut_follow kill 2>"$OUT/err"
`)
	got := mustRead(t, filepath.Join(outDir, "err"))
	for _, w := range []string{"--status ended with 8", "LISTING-OF-THE-NODES"} {
		if !strings.Contains(got, w) {
			t.Errorf("the log lacks %q:\n%s", w, got)
		}
	}
}

// The alerts are read once what a restart opens for a moment has closed, and after a bounded wait they are recorded as they
// are, for the judge to refuse.
//
// Mutations: record at once; wait for ever; record nothing when the wait ran out; end the step at a read that failed, or take
// it to say that nothing is open.
func TestScriptUpgradeAlertsWaitForWhatClosesByItself(t *testing.T) {
	needJQ(t)
	for name, c := range map[string]struct{ open, bad, want string }{
		"closed after two reads": {"2", "0", "backup_no_offsite\t1\n"},
		"the first read failed":  {"2", "1", "backup_no_offsite\t1\n"},
		"a read failed midway":   {"3", "2", "backup_no_offsite\t1\n"},
		"never closed":           {"1000", "0", "backup_no_offsite\t1\nnode_cannot_resolve\t1\n"},
	} {
		_, work, outDir := runBash(t, upgradePrelude+`
sleep() { :; }; admin_relogin() { :; }
now() { echo . >>"$WORK/clock"; echo $(( $(grep -c . "$WORK/clock") * 100 )); }
api_ok() {
  echo . >>"$WORK/reads"
  local at='"2026-12-25T00:00:00Z"'
  [ "$(grep -c . "$WORK/reads")" -ne "$BAD" ] || { echo "<html>"; return 1; }
  [ "$(grep -c . "$WORK/reads")" -gt "$OPEN" ] || at=null
  printf '{"items":[{"kind":"node_cannot_resolve","resolved_at":%s},{"kind":"backup_no_offsite","resolved_at":null}]}\n' "$at"
}
: >"$WORK/pair-before"
step_upgrade_alerts
`, "OPEN="+c.open, "BAD="+c.bad)
		if got := strings.ReplaceAll(mustRead(t, filepath.Join(outDir, fileAlerts)), "\r\n", "\n"); got != c.want {
			t.Errorf("%s: alerts.tsv is %q, want %q", name, got, c.want)
		}
		if n := strings.Count(mustRead(t, filepath.Join(work, "reads")), "."); n < 4 || n > 12 {
			t.Errorf("%s: the alerts were read %d times", name, n)
		}
	}
}

// The movements recorded at the end are those that are closed and came after nodes-ready, from every page of the list: an
// alert that was there then is not one, an open one is in alerts.tsv, and a membership change moves no name by itself.
//
// Mutations: read the first page alone; record what was there before; record another kind; record an open one.
func TestScriptPairMovesRecordsWhatCameBack(t *testing.T) {
	needJQ(t)
	_, _, outDir := runBash(t, upgradePrelude+`
sleep() { :; }
row() { printf '{"id":"%s","kind":"%s","params":{"node":"n1"},"created_at":"t1","resolved_at":%s}' "$1" "$2" "$3"; }
api_ok() {
  case $2 in
    "/alerts?limit=100") printf '{"items":[%s,%s],"next_cursor":"p2"}\n' "$(row a failover_withdrawal null)" "$(row b node_cannot_resolve '"t2"')" ;;
    "/alerts?limit=100&cursor=p2") printf '{"items":[%s%s]}\n' "$(row c failover_failback '"t1"')" "$LATER" ;;
    *) return 1 ;;
  esac
}
LATER=
pair_moves_into "$WORK/pair-before"
LATER=",$(row d failover_failback '"t3"'),$(row e failover_withdrawal_resolve '"t4"'),$(row f failover_membership '"t5"'),$(row g failover_withdrawal null)"
record_pair_moves
`)
	got := strings.ReplaceAll(mustRead(t, filepath.Join(outDir, filepath.FromSlash(fileUpPairMoves))), "\r\n", "\n")
	if want := "# kind\tnode\topened\tclosed\nfailover_failback\tn1\tt1\tt3\nfailover_withdrawal_resolve\tn1\tt1\tt4\n"; got != want {
		t.Errorf("pair-moves.tsv is %q, want %q", got, want)
	}
}
