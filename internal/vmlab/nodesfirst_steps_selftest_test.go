package vmlab

// The steps of `nodesfirst` run here with every machine stubbed, for what a run on machines pays an hour to show: a command
// run as another user from a directory it cannot stand in, an old node that was never made to read the allow list again, and
// a run that stops, or goes on, on the wrong sign.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const nfSource = `set -Eeuo pipefail
SCENARIO=nodesfirst
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
. "$LABDIR/steps.sh"
. "$LABDIR/steps-nodesfirst.sh"
`

// Catches: a script of the scenario that runs a command as another user where the ssh user's home is the working directory,
// which fails `find` (run 3, upgrade-node2).
func TestNodesFirstLeavesTheHomeBeforeAnotherUsersCommand(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(scriptDir(t), "steps-nodesfirst.sh"))
	if err != nil {
		t.Fatal(err)
	}
	inScript, inUnit, left, seen := false, false, false, 0
	for i, line := range strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n") {
		switch {
		case !inScript:
			inScript, left = strings.HasSuffix(line, "<<'SH'") || strings.Contains(line, "<<'SH' "), false
		case line == "SH":
			inScript = false
		case inUnit:
			// The text of a script that systemd-run starts, in /.
			inUnit = line != "IN"
		case strings.HasSuffix(line, "<<'IN'"):
			inUnit = true
		case line == "cd /":
			left = true
		case strings.HasPrefix(strings.TrimSpace(line), "runuser "):
			seen++
			if !left {
				t.Errorf("steps-nodesfirst.sh:%d runs as another user with no `cd /` before it: %s", i+1, line)
			}
		}
	}
	if seen < 2 {
		t.Errorf("the check saw %d commands run as another user, want the two it knows: it reads the script wrongly", seen)
	}
}

// Catches: a run that ends although node2 is new, one that goes on with node2 old or unread, and a gate that lifts an
// earlier stop.
func TestNodesFirstGoesOnOnlyWithANewNode2(t *testing.T) {
	out, _, _ := runBash(t, nfSource+`
vms() { cat >/dev/null; [ "$runs" != unread ] || return 1; printf '%s' "$runs"; }
state_set nf_v1 202600000002
for c in 0:202600000002 0:202600000001 0:unread 1:202600000002; do
  ABORT=${c%:*} runs=${c#*:}
  nf_gate node2 nf_v1 2>/dev/null
  echo "case=$c abort=$ABORT"
done
`)
	for _, want := range []string{
		"case=0:202600000002 abort=0", "case=0:202600000001 abort=1", "case=0:unread abort=1", "case=1:202600000002 abort=1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
}

// Catches: the configs stored while bundle 5's ctrlz-xrayctl still holds the allow list of before the fetch (D197), a failed
// restart passed over, and a wait that gives up with nothing written of what it saw.
func TestNodesFirstMakesTheOldXrayctlReadTheAllowList(t *testing.T) {
	out, _, _ := runBash(t, nfSource+fakeClockStubs+`
SC_NODES="node1 node2" # the clock stubs come with the step file of the three-node scenario
RD="$WORK"; REL="$WORK"; mkdir -p "$WORK/bundles"; : >"$WORK/bundles/xray-1.ctrlz"
PROBES=2
vm() {
  case "$2" in
    *'grep -c'*) echo "$PROBES" ;;
    *'restart ctrlz-xrayctl'*) echo "restart $1" >>"$WORK/calls"; [ "$1" != "$broken" ] ;;
    *) : ;;
  esac
}
ag() { :; }; import_file() { printf 'x\tstaged\n'; }; fault_xray() { echo "fetch $*" >>"$WORK/calls"; }
admin_relogin() { :; }; adopt_session_before() { :; }; secret_add() { :; }
api_ok() { echo "$1 ${2##*/}" >>"$WORK/calls"; }
nf_customer() { case $1 in GET) echo '{}' ;; esac; }
jq() { case $1 in -cn) echo '{}' ;; *) cat >/dev/null; echo L ;; esac; }
nf_exit_state() { echo 'what the run saw' >>"$WORK/calls"; }
for c in none:2 node2:2 none:0; do
  broken=${c%:*} PROBES=${c#*:}; : >"$WORK/calls"
  if ( step_nf_location ) >/dev/null 2>&1; then r=done; else r=stopped; fi
  echo "case=$c $r $(tr '\n' ';' <"$WORK/calls")"
done
`)
	for _, want := range []string{
		"case=none:2 done fetch node1 node2;restart node1;restart node2;POST xray-configs;POST xray-configs;",
		"case=node2:2 stopped fetch node1 node2;restart node1;restart node2;\n",
		"case=none:0 stopped fetch node1 node2;restart node1;restart node2;POST xray-configs;POST xray-configs;what the run saw;",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
}
