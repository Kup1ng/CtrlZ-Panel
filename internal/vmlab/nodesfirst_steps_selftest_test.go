package vmlab

// The steps of `nodesfirst` run here with every machine stubbed, for what a run on machines pays an hour to show: a command
// run as another user from a directory it cannot stand in, an old node that was never made to read the allow list again, and
// a run that stops, or goes on, on the wrong sign.

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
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
nf_policy() { echo marker >>"$WORK/calls"; }; nf_loc() { echo "loc $1" >>"$WORK/calls"; }
for c in none:2 node2:2 none:0; do
  broken=${c%:*} PROBES=${c#*:}; : >"$WORK/calls"
  if ( step_nf_location ) >/dev/null 2>&1; then r=done; else r=stopped; fi
  echo "case=$c $r $(tr '\n' ';' <"$WORK/calls")"
done
`)
	for _, want := range []string{
		"case=none:2 done fetch node1 node2;restart node1;restart node2;POST xray-configs;POST xray-configs;marker;loc node1;loc node2;\n",
		"case=node2:2 stopped fetch node1 node2;restart node1;restart node2;\n",
		"case=none:0 stopped fetch node1 node2;restart node1;restart node2;POST xray-configs;POST xray-configs;what the run saw;",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
}

// Catches: a way back that runs the verifier where `ctrlz-node upgrade` left it, 0600 (run 4, rollback-2: Permission denied),
// that changes a kept copy for it, or that leaves its own copy behind.
func TestNodesFirstRunsACopyOfTheKeptVerifier(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(scriptDir(t), "steps-nodesfirst.sh"))
	if err != nil {
		t.Fatal(err)
	}
	_, after, found := strings.Cut(strings.ReplaceAll(string(b), "\r", ""), "cat >/run/nf-rollback.sh <<'IN'\n")
	body, _, closed := strings.Cut(after, "\nIN\n")
	const keep = "K=/var/lib/ctrlz-upgrade/node\n"
	if !found || !closed || !strings.Contains(body, keep) {
		t.Fatal("the script of the way back was not found in steps-nodesfirst.sh")
	}
	body = strings.Replace(body, keep, "K=\"$WORK/keep\"\n", 1)
	out, work, _ := runBash(t, `set -eu
export CALLS="$WORK/calls"
for v in 100 201; do
  mkdir -p "$WORK/keep/$v/bin" "$WORK/keep/$v/packaging/install"
  printf '#!/bin/sh\nprintf "verify %%s %%s\\n" "$0" "$*" >>"$CALLS"\n' >"$WORK/keep/$v/bin/ctrlz-verify"
  chmod 0600 "$WORK/keep/$v/bin/ctrlz-verify"
  echo 'echo "apply $*" >>"$CALLS"' >"$WORK/keep/$v/packaging/install/apply.sh"
  : >"$WORK/keep/$v/chrony.conf.prev"
done
(cd "$WORK/keep" && find . | sort) >"$WORK/before"
cat >"$WORK/back.sh" <<'BACK'
systemctl() { :; }
runuser() { :; }
mktemp() { mkdir -p "$WORK/t"; echo "$WORK/t"; }
`+body+`
BACK
export WORK
sh "$WORK/back.sh" 100 201 'ctrlz-agent ctrlz-dns'
cat "$CALLS"
[ ! -e "$WORK/t" ] && echo copy=removed
(cd "$WORK/keep" && find . | sort) | diff "$WORK/before" - || true
`)
	for _, want := range []string{
		"verify " + work + "/t/verify kept --dir " + work + "/keep/100 --version 100\n",
		"verify " + work + "/t/verify kept --dir " + work + "/keep/201 --version 201\n",
		"apply rollback --stage " + work + "/keep/100 --version 100 --leaving 201\n",
		"copy=removed\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
	// Only the kit's own removal of the chrony scratch files may show.
	for _, line := range strings.Split(out, "\n") {
		if (strings.HasPrefix(line, "< ") || strings.HasPrefix(line, "> ")) && !strings.HasSuffix(line, "/chrony.conf.prev") {
			t.Errorf("a kept copy changed: %s", line)
		}
	}
}

// Catches: the end of an alert, `alert_clear code=X`, counted as the alert (run 4, every upgrade), and a raised one that the
// filter drops with it.
func TestNodesFirstCountsRaisedAlertsOnly(t *testing.T) {
	out, _, _ := runBash(t, nfSource+`
cat >"$WORK/stubs" <<'STUBS'
ss() { :; }
nft() { :; }
find() { :; }
sleep() { :; }
chronyc() { case "$*" in *sources*) echo '^,*,10.77.0.10' ;; *) echo '10.77.0.10,NTS' ;; esac; }
journalctl() {
  [ "$RAISED" = 0 ] || echo 'T n ctrlz-node[1]: ctrlz-agent alert code=catalog_dns_refused detail=x'
  echo 'T n ctrlz-node[1]: ctrlz-agent alert_clear code=catalog_dns_refused'
  echo 'T n ctrlz-node[1]: ctrlz-agent alert_clear code=catalog_refused'
}
STUBS
vms() { shift; { echo "RAISED=$RAISED"; cat "$WORK/stubs" -; } | bash -s -- "$@"; }
: >"$WORK/secrets.list"
for RAISED in 0 1; do
  ADOPT_CASE=raised-$RAISED
  mkdir -p "$OUT/adopt/$ADOPT_CASE"
  nf_env node2 after 100
  sed "s/^/$RAISED: /" "$OUT/adopt/$ADOPT_CASE/env.tsv"
done
`)
	for _, want := range []string{"0: node2\tafter\tjournal\t0 0 0\n", "1: node2\tafter\tjournal\t0 1 0\n", "1: node2\tafter\tjline\t"} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "alert_clear") || strings.Contains(out, "0: node2\tafter\tjline") {
		t.Errorf("the end of an alert is kept as a hit:\n%s", out)
	}
}

// Catches: a view of a node taken before the old hub has written its row again, which reads a rule added just before as one
// entry behind (run 4, reboot), and a wait that hides a node that never catches up or never ends.
func TestNodesFirstWaitsForTheRowOfANodeToCatchUp(t *testing.T) {
	out, _, _ := runBash(t, nfSource+fakeClockStubs+`
ADOPT_CASE=view; mkdir -p "$OUT/adopt/view"
fault_field() {
  local n lag=0
  n=$(cat "$WORK/n"); echo $((n + 1)) >"$WORK/n"
  [ "$n" -ge "$BEHIND" ] || lag=1
  echo "2027-01-15T08:00:00Z $lag 100 26.1 0 false"
}
for BEHIND in 3 1000; do
  echo 0 >"$WORK/n"; : >"$OUT/adopt/view/facts.txt"; CLOCK=1800000000
  nf_view node1
  echo "behind=$BEHIND waited=$((CLOCK - 1800000000)) $(grep -E '_(lag|hb_age)=' "$OUT/adopt/view/facts.txt" | tr '\n' ' ')"
done
`)
	for _, want := range []string{
		"behind=3 waited=15 node1_hb_age=15 node1_lag=0 ", "behind=1000 waited=60 node1_hb_age=60 node1_lag=1 ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
}

// Catches: the client sent to an address of the answer: with no list of the names never proxied that is the site's own, outside
// the lab's routes (run 4, 66 packets of egress).
func TestNodesFirstAsksTheRedirectedNameAndConnectsNowhere(t *testing.T) {
	out, _, _ := runBash(t, nfSource+`
FAULT_SUFFIX=vmlab-faults.com; ADOPT_SOURCE=11.77.0.31
declare -A DNS_IP=([node1]=10.77.0.11)
ADOPT_CASE=loc; mkdir -p "$OUT/adopt/loc"
jq() { printf '%s\n' "$*" >"$WORK/plan"; echo '{}'; }
vm() { cat >/dev/null; printf '1\tNOERROR\t11.78.0.1\t1\t-\t-\t0\n'; }
nf_loc node1
echo "plan: $(cat "$WORK/plan")"
cat "$OUT/adopt/loc/loc.tsv"
`)
	if !strings.Contains(out, "node1\t1\tNOERROR\t11.78.0.1\t1\t-\t-\t0\n") || !strings.Contains(out, "plan: ") {
		t.Fatalf("the name was not asked and written down:\n%s", out)
	}
	for _, word := range []string{"listed", "connect", "tls", "http"} {
		if strings.Contains(out, word+":") {
			t.Errorf("the plan says %q, and through then connects:\n%s", word, out)
		}
	}
}

// Catches: a reboot case that ends before the restarted node had time to answer free questions again, or that does not write
// down when the panel was started and when it had settled, which the judge measures the refusals from.
func TestNodesFirstHoldsTheRebootCaseUntilFreeDNSIsBack(t *testing.T) {
	out, _, _ := runBash(t, nfSource+fakeClockStubs+`
SC_NODES="node1 node2"
nf_begin() { nf_case "$1"; }
nf_end() { adopt_fact to "$(now)"; }
nf_client_time() { now; }
vm() { :; }; hub_port() { echo closed; }; adopt_settle() { sleep 100; }
nf_reboot() { sleep 20; }; nf_serving() { :; }; nf_loc() { :; }; nf_free() { :; }; nf_state() { :; }
adopt_session_before() { :; }; fault_heartbeat() { :; }; nf_policy() { :; }; nf_views() { :; }; adopt_analytics() { :; }
admin_relogin() { :; }
step_nf_reboot_node
f="$OUT/adopt/reboot/facts.txt"
v() { sed -n "s/^$1=//p" "$f"; }
echo "stopped=$(( $(v hub_up_at) - $(v node_back) )) settled=$(( $(v hub_back_at) - $(v hub_up_at) )) after=$(( $(v to) - $(v hub_back_at) ))"
`)
	m := regexp.MustCompile(`stopped=(\d+) settled=(\d+) after=(\d+)`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("the facts of the panel's start are not there:\n%s", out)
	}
	stopped, _ := strconv.Atoi(m[1])
	settled, _ := strconv.Atoi(m[2])
	after, _ := strconv.Atoi(m[3])
	// The judge wants refusals from nfSettled after the node is back until the panel is started, and right answers from
	// nfFreeBack after it has settled.
	if float64(stopped) <= nfSettled || settled != 100 || float64(after) <= nfFreeBack {
		t.Errorf("want more than %.0f s with the panel stopped and more than %.0f s after it settled:\n%s", nfSettled, nfFreeBack, out)
	}
}
