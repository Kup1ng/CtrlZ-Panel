package vmlab

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Xray on the lab's nodes (faultlib.sh fault_xray). A fresh node has none, so a step that kills a slot or waits for a probe
// through an exit has to put it there first. The first real runs of `faults` and `secrecy` did not.

// xrayStubs answer for the panel and the nodes around fault_xray. ROW is the node's row of the xray bundle as the filter of
// the script gives it. $WORK/slots holds "SLOT PID" for each reading of the active slot, "-" for a unit that is not active,
// and its last line repeats. The reading itself is the script's own, over a state file and a systemctl made from that line.
const xrayStubs = `set -Eeuo pipefail
SCENARIO=faults
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
. "$LABDIR/steps.sh"
. "$LABDIR/faultlib.sh"
FAULT_XRAY_FETCH_SECONDS=40 FAULT_XRAY_START_SECONDS=60
state_set node_id_node1 n1
state_set node_id_node2 n2
CLOCK=1800000000 # a shell variable: a file would cost a process for each look at the clock
now() { echo "$CLOCK"; }
sleep() { CLOCK=$((CLOCK + $1)); }
admin_relogin() { :; }
admin_fresh() { :; }
bundle_top() { printf '202612171200\tstaged\t-\n'; }
api_ok() { echo "post $2 $3" >>"$WORK/calls"; }
api() { echo "get $2" >>"$WORK/calls"; printf '%s\n' "$ROW"; }
jq() { if [ "$1" = -cn ]; then printf '{"kind":"xray","version":%s}\n' "$4"; else cat; fi; }
ROW=$'ready\t202612171200\t-\tv26.11.9'
vm() { echo "vm $*" >>"$WORK/calls"; }
vms() {
  local role=$1 script n line slot pid
  shift
  script=$(cat)
  case $script in
    *'upgrade xray'*) echo "upgrade $role $1" >>"$WORK/calls"; return "${UPGRADE_RC:-0}" ;;
  esac
  n=$(( $(cat "$WORK/reading" 2>/dev/null || echo 0) + 1 ))
  echo "$n" >"$WORK/reading"
  line=$(sed -n "${n}p" "$WORK/slots")
  [ -n "$line" ] || line=$(tail -n 1 "$WORK/slots")
  read -r slot pid <<<"$line"
  echo "slot $role $line" >>"$WORK/calls"
  # The other slot is in the record of a drain: only the first "slot" of the state is the active one.
  printf '{"slot":"%s","version":"v26.11.9","drain":{"slot":"a","version":"v26.11.9"}}' "$slot" >"$WORK/state.json"
  { printf 'systemctl() { case $1 in is-active) [ %s != - ] ;; show) echo %s ;; esac; }\n' "${pid:--}" "${pid:--}"
    printf '%s\n' "$script"; } | bash -s -- "$WORK/state.json"
}
`

func readCalls(work string) []string {
	b, _ := os.ReadFile(filepath.Join(work, "calls"))
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// Catches: a node that is not asked to fetch, an install before the node holds the bundle, and a slot taken for running on
// one reading of an active unit while the agent is still moving from one slot to the other.
func TestScriptXrayIsFetchedInstalledAndWaitedFor(t *testing.T) {
	out, work, _ := runBash(t, xrayStubs+`printf '%s\n' 'a -' 'a 10' 'b 12' >"$WORK/slots"
fault_xray node1 node2
`)
	for _, want := range []string{"node1 runs Xray v26.11.9 in ctrlz-xray@b.service", "node2 runs Xray v26.11.9 in ctrlz-xray@b.service"} {
		if !strings.Contains(out, want) {
			t.Errorf("the log does not say %q:\n%s", want, out)
		}
	}
	calls := readCalls(work)
	var order []string
	for _, c := range calls {
		if !strings.HasPrefix(c, "slot ") {
			order = append(order, c)
		}
	}
	want := []string{
		`post /nodes/n1/bundles:fetch {"kind":"xray","version":202612171200}`, "get /nodes/n1/bundles", "upgrade node1 v26.11.9",
		`post /nodes/n2/bundles:fetch {"kind":"xray","version":202612171200}`, "get /nodes/n2/bundles", "upgrade node2 v26.11.9",
	}
	if !slices.Equal(order, want) {
		t.Errorf("the requests and installs were\n%q\nwant\n%q", order, want)
	}
	// node1: nothing, the first slot, the second, and the second twice more.
	if i := slices.Index(calls, "upgrade node2 v26.11.9"); i < 0 || strings.Count(strings.Join(calls[:i], "\n"), "slot node1") != 5 {
		t.Errorf("node1's slot was not read until it stayed the same: %q", calls)
	}
}

// Each way it can fail has its own line in the log, and nothing is installed from a bundle the node does not hold. Catches:
// a failure that passes, an older bundle the node already held taken for the one asked for, and two failures that read alike.
func TestScriptXraySaysHowItFailed(t *testing.T) {
	for _, c := range []struct {
		name, stubs, want string
		installs          bool
	}{
		{"no bundle", `bundle_top() { printf '0\tnone\t-\n'; }`, "the panel holds no xray bundle to ask for: version 0, state none", false},
		{"the request refused", `api_ok() { return 1; }`, "the panel did not ask node1 for the xray bundle 202612171200", false},
		{"the fetch failed", `ROW=$'failed\t0\tbad_signature\tv26.11.9'`, "node1 could not fetch the xray bundle 202612171200: bad_signature", false},
		{"the fetch never ends", `ROW=$'fetching\t0\t-\tv26.11.9'`, "did not fetch the xray bundle 202612171200 in 40 s: state fetching", false},
		{"an older bundle is held", `ROW=$'ready\t202612170000\t-\tv26.11.9'`, "did not fetch the xray bundle 202612171200 in 40 s: state ready", false},
		{"no tag", `ROW=$'ready\t202612171200\t-\t-'`, "the panel names no release tag for the xray bundle 202612171200", false},
		{"the install fails", `UPGRADE_RC=1`, "upgrade xray v26.11.9 failed on node1", true},
		{"no slot comes up", `echo 'a -' >"$WORK/slots"`, "no Xray slot of node1 stayed up in 60 s after upgrade xray v26.11.9", true},
		{"the slot never settles", `printf 'a %s\n' $(seq 1 30) >"$WORK/slots"`, "no Xray slot of node1 stayed up in 60 s", true},
	} {
		out, work, _ := runBash(t, xrayStubs+`echo 'a 10' >"$WORK/slots"
`+c.stubs+`
fault_xray node1 && echo passed || echo refused
`)
		if !strings.Contains(out, "refused") || !strings.Contains(out, c.want) {
			t.Errorf("%s: the log does not say %q:\n%s", c.name, c.want, out)
		}
		if got := slices.Contains(readCalls(work), "upgrade node1 v26.11.9"); got != c.installs {
			t.Errorf("%s: installed %v, want %v", c.name, got, c.installs)
		}
	}
}

// secExitStubs run step_sec_exit: EXITS is what the lab's exit server counted on port 80.
const secExitStubs = `set -Eeuo pipefail
SCENARIO=secrecy
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
. "$LABDIR/steps.sh"
. "$LABDIR/steps-secrecy.sh"
state_set node_id_node1 n1
state_set node_id_node2 n2
state_set fault_profile_1 p1
state_set sec_r canary-r
state_set sec_s canary-s
CLOCK=1800000000 # a shell variable: a file would cost a process for each look at the clock
now() { echo "$CLOCK"; }
sleep() { CLOCK=$((CLOCK + $1)); }
admin_relogin() { :; }
fault_xray() { echo "fault_xray $*" >>"$WORK/calls"; }
api_ok() { echo "$1 $2" >>"$WORK/calls"; }
api() { echo "read [${API_HOST-}|${API_JAR-}] $2" >>"$WORK/calls"; }
jq() { case "$*" in -cn*) echo '{}' ;; *locations*) cat >/dev/null; echo loc1 ;; *) cat >/dev/null ;; esac; }
vm() { case "$*" in *"grep -c"*) echo "$EXITS" ;; *) echo "vm $*" >>"$WORK/calls" ;; esac; }
`

// Catches: an exit nobody can reach because no node has Xray, and a failed step that says nothing of the node's configs,
// units and probes, or reads them with the customer's session the step ends in, which the admin's host refuses.
func TestScriptSecExitInstallsXrayAndSaysWhatItSaw(t *testing.T) {
	_, work, _ := runBash(t, secExitStubs+`EXITS=2
step_sec_exit
`)
	calls := readCalls(work)
	at := slices.Index(calls, "fault_xray node1 node2")
	if at < 0 || at > slices.Index(calls, "POST /nodes/n1/xray-configs") {
		t.Errorf("Xray was not put on both nodes before their configs: %q", calls)
	}

	out, work, _ := runBash(t, secExitStubs+`EXITS=0
sleep() { CLOCK=$((CLOCK + 30 * $1)); } # the two waits of 10 minutes, in two looks each
step_sec_exit && echo passed || echo refused
`)
	if !strings.Contains(out, "the nodes never probed the lab's exit") || !strings.Contains(out, "refused") {
		t.Errorf("an exit that was never probed passes:\n%s", out)
	}
	calls = readCalls(work)
	for _, want := range []string{"read [|] /nodes/n1/xray-configs", "read [|] /nodes/n2/xray-configs"} {
		if !slices.Contains(calls, want) {
			t.Errorf("the failed step did not do %q: %q", want, calls)
		}
	}
	all := strings.Join(calls, "\n")
	for _, want := range []string{"list-units 'ctrlz-xray*'", "exit.count | uniq -c"} {
		if !strings.Contains(all, want) {
			t.Errorf("the failed step did not ask for %q:\n%s", want, all)
		}
	}
}
