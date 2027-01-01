package vmlab

// The steps of `nodesfirst` run here with every machine stubbed, for what a run on machines pays an hour to show: a command
// run as another user from a directory it cannot stand in, an old node that was never made to read the allow list again, and
// a run that stops, or goes on, on the wrong sign.

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	// The ship of a bundle is in nodeslib.sh, which the scenario firstcat shares.
	b := readScript(t, "steps-nodesfirst.sh") + "\n" + readScript(t, "nodeslib.sh")
	inScript, inUnit, left, seen := false, false, false, 0
	for i, line := range strings.Split(strings.ReplaceAll(b, "\r", ""), "\n") {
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
				t.Errorf("line %d of the two scripts runs as another user with no `cd /` before it: %s", i+1, line)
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
// restart passed over, a wait that gives up with nothing written of what it saw, and Xray installed after the first upgrade,
// which the live nodes had before it.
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
  if ( step_nf_xray && step_nf_location ) >/dev/null 2>&1; then r=done; else r=stopped; fi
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
	steps := scenarios["nodesfirst"].Steps
	if at, first := slices.Index(steps, "xray"), slices.Index(steps, "bare-upgrade-node2"); at < 0 || at > first {
		t.Errorf("want Xray installed before the first upgrade: %v", steps)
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

// Catches: a reboot case that ends before the restarted node had time to answer free questions again, that does not write
// down when the panel was started and when it had settled, which the judge measures the refusals from, or that reboots node2
// before reading what its units did with both nodes new.
func TestNodesFirstHoldsTheRebootCaseUntilFreeDNSIsBack(t *testing.T) {
	out, _, _ := runBash(t, nfSource+fakeClockStubs+`
SC_NODES="node1 node2"
nf_begin() { nf_case "$1"; }
nf_end() { adopt_fact to "$(now)"; }
nf_client_time() { now; }
vm() { :; }; hub_port() { echo closed; }; adopt_settle() { sleep 100; }
nf_reboot() { echo "reboot $1" >>"$WORK/calls"; sleep 20; }; nf_serving() { :; }; nf_loc() { :; }; nf_free() { :; }
nf_state() { echo "state $1 $2" >>"$WORK/calls"; }
adopt_session_before() { :; }; fault_heartbeat() { :; }; nf_policy() { :; }; nf_views() { :; }; adopt_analytics() { :; }
admin_relogin() { :; }
step_nf_reboot_node
echo "calls=$(tr '\n' ';' <"$WORK/calls")"
f="$OUT/adopt/reboot/facts.txt"
v() { sed -n "s/^$1=//p" "$f"; }
echo "stopped=$(( $(v hub_up_at) - $(v node_back) )) settled=$(( $(v hub_back_at) - $(v hub_up_at) )) after=$(( $(v to) - $(v hub_back_at) ))"
`)
	if want := "calls=state node2 before;reboot node2;"; !strings.Contains(out, want) {
		t.Errorf("want %q in:\n%s", want, out)
	}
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

// nfRemote is the script a function of the scenario sends to a machine: the body of the here-document opened by open.
func nfRemote(t *testing.T, function, open string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(scriptDir(t), "steps-nodesfirst.sh"))
	if err != nil {
		t.Fatal(err)
	}
	_, after, found := strings.Cut(strings.ReplaceAll(string(b), "\r", ""), "\n"+function+"() {")
	_, after, opened := strings.Cut(after, "<<'SH'"+open+"\n")
	body, _, closed := strings.Cut(after, "\nSH\n")
	if !found || !opened || !closed {
		t.Fatalf("the script of %s was not found in steps-nodesfirst.sh", function)
	}
	return body
}

// Catches: a way back held to less than the night's kit holds it to (b6-nodechk.sh): the table, the Unbound settings, the
// limits of the units, the Xray slots or the upgrade units not written down, and a table that never stands still passed as one.
func TestNodesFirstWritesWhatTheKitHoldsAWayBackTo(t *testing.T) {
	out, _, _ := runBash(t, nfSource+`
cat >"$WORK/stubs" <<'STUBS'
ss() { :; }
find() { :; }
journalctl() { :; }
stat() { case "$3" in */node) echo '700 root:root' ;; */xray/*) echo '600 ctrlz-agent:ctrlz' ;; *) echo '710 root:ctrlz' ;; esac; }
ls() { printf '100\n201\n'; }
verify_stub() { case "$3" in */201) return 1 ;; esac; }
sha256sum() { echo abcd; }
dpkg-query() { echo 1.2; }
id() { echo "uid=1($1)"; }
chronyc() { case "$*" in *sources*) echo '^,*,10.77.0.10' ;; *) echo '10.77.0.10,NTS' ;; esac; }
sleep() { SECONDS=$((SECONDS + $1)); }
nft() {
  case "$*" in
    *-a*) n=$(cat "$NFT" 2>/dev/null || echo 0); [ "$MOVING" = 0 ] || { n=$((n + 1)); echo "$n" >"$NFT"; }; echo "handle $n" ;;
  esac
}
systemctl() {
  case "$1" in
    show) case "$*" in *MemoryMax*) echo infinity ;; *Environment*) echo 'GOTRACEBACK=none GOMEMLIMIT=5MiB' ;; *) echo 0 ;; esac ;;
    is-enabled) echo disabled; return 1 ;;
    is-active) case "$2" in ctrlz-xray@a) echo active ;; *) echo inactive; return 3 ;; esac ;;
  esac
}
STUBS
# The verifier is named by its path, which no function can stand for.
vms() { shift; { echo "MOVING=$MOVING NFT=$WORK/handle"; cat "$WORK/stubs"; sed 's#/usr/local/sbin/ctrlz-verify kept#verify_stub kept#'; } | bash -s -- "$@"; }
: >"$WORK/secrets.list"
for MOVING in 0 1; do
  ADOPT_CASE=moving-$MOVING
  mkdir -p "$OUT/adopt/$ADOPT_CASE"
  nf_env node2 after
  sed "s/^/$MOVING: /" "$OUT/adopt/$ADOPT_CASE/env.tsv"
done
`)
	for _, row := range []string{
		"table\tsteady", "unbound\tidentified -", "unbound\tfree -", "unit\tctrlz-dns infinity 0", "unit\tchrony infinity 0",
		"unit\tctrlz-xray@b infinity 0", "slot\tctrlz-xray@a active", "slot\tctrlz-xray@b inactive",
		"upgrade\tctrlz-upgrade.path disabled inactive", "upgrade\tctrlz-upgrade.service disabled inactive",
		"upgradedir\t710 root:ctrlz", "keepdir\t700 root:root", "kept\t100 ok", "kept\t201 refused", "pending\tno no",
		"xfile\tstate.json 600 ctrlz-agent:ctrlz", "xfile\twanted.json 600 ctrlz-agent:ctrlz", "restore\t-", "xallow\tabcd",
		"pkg\tunbound 1.2", "pkg\tpolkitd 1.2", "user\tuid=1(ctrlz-xray)", "corrupt\t0", "spoolbad\t0",
		"dnsenv\tGOTRACEBACK=none GOMEMLIMIT=5MiB",
	} {
		if want := "0: node2\tafter\t" + row + "\n"; !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
	if want := "1: node2\tafter\ttable\tmoving\n"; !strings.Contains(out, want) {
		t.Errorf("want %q in:\n%s", want, out)
	}
}

// Catches: a node read without its verifier's hash or the version its binary says, and a unit that ended badly read as fine.
func TestNodesFirstReadsTheVerifierAndTheVersionOfANode(t *testing.T) {
	out, _, _ := runBash(t, nfSource+`
vms() {
  shift
  { cat <<'STUBS'
sed() { case "$*" in *node.running*) ;; *versions/node*) echo 100 ;; *) command sed "$@" ;; esac; }
sha256sum() { case "$1" in *verify) printf '%-64s  %s\n' vvvv "$1" ;; *) printf '%-64s  %s\n' aaaa "$1" ;; esac; }
systemctl() {
  case "$*" in
    is-active*) [ "$2" != ctrlz-block ] || { echo inactive; return 3; }; echo active ;;
    *Result*) [ "${!#}" != ctrlz-proxy ] || { echo signal; return 0; }; echo success ;;
    *) echo 0 ;;
  esac
}
STUBS
    cat; } | bash -s -- "$@"
}
ADOPT_CASE=state; mkdir -p "$OUT/adopt/state"
nf_state node2 cut
cat "$OUT/adopt/state/facts.txt"
`)
	for _, want := range []string{
		"node2_cut_floor=100\n", "node2_cut_running=100\n", "node2_cut_sha=aaaa\n", "node2_cut_verify=vvvv\n",
		"node2_cut_down=ctrlz-proxy:result,ctrlz-block,\n", "node2_cut_restarts=0\n", "node2_cut_says=",
		// No node.running: the floor stands in for what runs, and the file's own word is nothing.
		"node2_cut_named=-\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
}

// Catches: a stand-in cut that leaves its drop-in or its held unit behind, kills nothing, or says it cut a start that never
// came.
func TestNodesFirstCutsTheUpgradeAtTheStartOfItsUnitsAndCleansUp(t *testing.T) {
	const dir = "d=/etc/systemd/system/ctrlz-block.service.d\n"
	body := nfRemote(t, "nf_run_cut", ` 2>&1 | out_redact >"$OUT/adopt/$ADOPT_CASE/upgrade.out" || rc=$?`)
	if !strings.Contains(body, dir) {
		t.Fatalf("the script of the cut does not set %q", dir)
	}
	body = strings.Replace(body, dir, "d=\"$WORK/d\"\n", 1)
	out, _, _ := runBash(t, `set -eu
export WORK
cat >"$WORK/cut.sh" <<'CUT'
systemd-run() { cat "$WORK/d/99-lab-cut.conf" >>"$WORK/calls"; command sleep "$LASTS"; return "$ENDS"; }
systemctl() { case "$1" in show) echo "$STATE" ;; *) echo "$*" >>"$WORK/calls" ;; esac; }
journalctl() { :; }
sleep() { :; }
`+body+`
CUT
for c in start-pre:3:137 dead:0:0; do
  IFS=: read -r STATE LASTS ENDS <<<"$c"
  export STATE LASTS ENDS
  : >"$WORK/calls"
  r=0
  bash "$WORK/cut.sh" 202 >"$WORK/printed" || r=$?
  echo "case=$STATE rc=$r $(tr '\n' ';' <"$WORK/printed") calls=$(tr '\n' ';' <"$WORK/calls")"
  [ ! -e "$WORK/d" ] && echo "removed=$STATE"
done
`)
	for _, want := range []string{
		"case=start-pre rc=137 reached=yes;", "ExecStartPre=+/bin/sleep 600;",
		"kill --signal=SIGKILL ctrlz-upgrade-202.service;daemon-reload;stop ctrlz-block.service;reset-failed ctrlz-block.service;",
		"removed=start-pre\n", "case=dead rc=0 reached=no;", "removed=dead\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
}

// Catches: a way back that hides that the release's upgrade units stayed enabled.
func TestNodesFirstSaysWhenAnUpgradeUnitIsNotDisabled(t *testing.T) {
	body := nfRemote(t, "nf_run_rollback", ` 2>&1 | out_redact >"$OUT/adopt/$ADOPT_CASE/rollback.out" || rc=$?`)
	_, body, found := strings.Cut(body, "\n# As the kit does (old_release_units)")
	body, _, closed := strings.Cut(body, "\nrunuser ")
	if !found || !closed {
		t.Fatal("the lines that disable the upgrade units were not found")
	}
	out, _, _ := runBash(t, `set -eu
systemctl() { return 1; }
#`+body+`
echo went-on
`)
	for _, want := range []string{"ctrlz-upgrade.path could not be disabled\n", "ctrlz-upgrade.service could not be disabled\n", "went-on\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
}

// Catches: a case that does not ask or record what the judge holds it to: the way back from a cut asked before (ctrlz-block
// is down then), an address learned from a source used before, the cut upgrade without its own facts, a reboot of the node
// that was taken back with nothing read after it, and the exit's count not taken on both sides of the last case.
func TestNodesFirstCasesAskAndRecordWhatTheJudgeReads(t *testing.T) {
	out, _, _ := runBash(t, nfSource+`
SC_NODES="node1 node2"
log() { :; }; sleep() { :; }; admin_relogin() { :; }; adopt_session_before() { :; }; fault_heartbeat() { :; }
nf_begin() { nf_case "$1"; }; nf_end() { :; }; adopt_analytics() { :; }
nf_client_time() { echo 5; }; nf_serving() { :; }; nf_free() { :; }; nf_views() { :; }; nf_policy() { :; }
nf_counters_start() { :; }; nf_count_queries() { :; }; nf_counters() { :; }; nf_loc() { :; }; nf_peer() { :; }; nf_hold() { :; }
call() { echo "$*" >>"$WORK/calls"; }
nf_state() { call state "$@"; }; nf_asks() { call asks "$1"; }; nf_learn() { call learn "$@"; }; nf_env() { call env "$1" "$2"; }
nf_reboot() { call reboot "$1"; }; nf_put() { call put "$1" "$2"; }
nf_third_bundle() { echo /x/node-202.ctrlz; }
nf_run_rollback() { call rollback "$@"; printf 0; }
nf_run_cut() { echo reached=yes >"$OUT/adopt/$ADOPT_CASE/upgrade.out"; printf 137; }
vm() {
  case "$*" in
    *'grep -c'*) c=$(cat "$WORK/probes" 2>/dev/null || echo 40); echo $((c + 3)) >"$WORK/probes"; echo "$c" ;;
    *) echo 1 ;;
  esac
}
state_set adopt_node_version 100; state_set nf_bare 200; state_set nf_v1 201
for c in bare_rollback:bare-rollback cut_upgrade:cut-upgrade cut_rollback:cut-rollback reboot_rolled_back:reboot-back both_new:both-new; do
  : >"$WORK/calls"
  "step_nf_${c%:*}"
  echo "${c#*:} calls=$(tr '\n' ';' <"$WORK/calls")"
  sed "s/^/${c#*:} /" "$OUT/adopt/${c#*:}/facts.txt"
done
`)
	for _, want := range []string{
		"bare-rollback calls=state node1 before;state node2 before;asks before;rollback node2 100 200 ctrlz",
		";state node1 after;state node2 after;learn node2 52;asks after;env node2 after;\n",
		"cut-upgrade calls=state node1 before;state node2 before;env node2 before;put node2 202;state node1 after;state node2 cut;\n",
		"cut-upgrade version=202\n", "cut-upgrade upgrade_exit=137\n", "cut-upgrade cut=yes\n",
		"cut-rollback calls=state node1 before;state node2 before;rollback node2 100 202 ctrlz",
		";state node1 after;state node2 after;learn node2 53;asks after;env node2 after;\n",
		"reboot-back calls=reboot node2;state node1 after;state node2 after;env node2 after;\n",
		"reboot-back reboot_at=5\n", "reboot-back node_back=5\n",
		"both-new exit_before=40\n", "both-new exit_after=43\n",
	} {
		// nf_run_rollback runs in a subshell, so its line is the call and no more.
		want = strings.TrimSuffix(want, " ctrlz")
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
}

// Catches: the three releases of node2 taken from the wrong places of the lab's release, so that a number goes on a node
// twice, which the floor refuses; and a limit of the block page that the script and the judge hold differently.
func TestNodesFirstTakesThreeNumbersOfTheReleaseAndTheJudgesPageLimit(t *testing.T) {
	out, _, _ := runBash(t, nfSource+`
cd "$WORK"
WORK=w REL=rel
mkdir -p rel/bundles w
: >node-7.ctrlz; : >rel/bundles/node-8.ctrlz; : >node-9.ctrlz
tar -cf rel/panel.ctrlz node-7.ctrlz
tar -cf rel/panel-next.ctrlz node-9.ctrlz
for f in nf_first_bundle nf_second_bundle nf_third_bundle; do p=$("$f"); echo "$f=$(nf_version_of "$p")"; done
echo "limit=$NF_PAGE_LIMIT_MS"
`)
	for _, want := range []string{"nf_first_bundle=7\n", "nf_second_bundle=8\n", "nf_third_bundle=9\n", "limit=" + strconv.Itoa(nfPageLimit) + "\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
}
