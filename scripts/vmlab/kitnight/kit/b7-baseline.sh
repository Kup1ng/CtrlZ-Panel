#!/bin/bash
# b7-baseline.sh prep ANCHOR | N ANCHOR: the srvtest baseline (s01, s02) around the bundle 7 upgrade, one node at a time. ANCHOR is the sha256 of
# srvtest-b7/SHA256SUMS from the Plan.md row, never from a file of this kit. It reads the servers; the only thing it may do TO a server is
# `b7-node.sh rollback`, when an upgraded node does not pass, and only while that is still part of the night (may_act): run later, as a check, it only reports.
#
#   prep   once, before the first run: the readings of the last night's baseline step lie in srvtest-b7/state (copied with the kit from srvtest-b6; one that is
#          missing is copied from ../bundle6, which is history and is not written). A plain run must then be clean: nothing explains a line before anything is done.
#   N      after `b7-node.sh run N` (or after a rollback of node N): first a PLAIN run that may differ only in the release and the five process ids of node N
#          (bundle 7 changes no nftables code, so the firewall hash must be equal). Then node N's wanted release and s01 lines are written, the files from
#          before are kept, and a plain run must be clean. An upgraded node that fails on a line of its own goes back; node1 failing takes node2 with it. Panel
#          lines and a reading that stays incomplete are repeated, then reported: going back repairs neither.
set -u
export LC_ALL=C
umask 077
HERE=$(cd "$(dirname "$0")" && pwd)
# the output is copied into the repository as evidence: our own addresses are replaced by names on the way out (the same filter as b7-node.sh)
mask() { sed -u -E -e 's/__LAB_PANEL_RE__/<panel>/g' -e 's/__LAB_N1_RE__/<node1>/g' -e 's/__LAB_N2_RE__/<node2>/g' -e 's/__LAB_NET_RE__\.[0-9]+/<our-ip>/g' -e 's/192\.168\.[0-9]+\.[0-9]+/<private-ip>/g' -e 's/__LAB_V6_RE__[0-9A-Fa-f:]*/<ip6>/g'; }
# "Already filtered" is said by a private first argument and never by the environment (b7-node.sh)
if [ "${1:-}" != --b7-masked ]; then
  bash "$0" --b7-masked "$@" 2>&1 | ( trap '' HUP INT TERM; mask )
  exit "${PIPESTATUS[0]}"
fi
shift
trap '' PIPE
USAGE='usage: b7-baseline.sh prep ANCHOR | b7-baseline.sh 1|2 ANCHOR'
CMD=${1:-}; ANCH=${2:-}
case $CMD in prep|1|2) ;; *) echo "$USAGE"; exit 2;; esac
if [ "${B7_PROOF:-0}" = 1 ]; then
  [ -e "$HERE/.b7-proof-world" ] || { echo 'B7_PROOF_NOT_ALLOWED this directory is not a proof world'; exit 1; }
else
  # the driver's own list (b7-node.sh), so that the two cannot drift apart
  HOOKS=$(sed -n "s/^HOOKS='\([A-Z0-9_ ]*\)'\$/\1/p" "$HERE/b7-node.sh" 2> /dev/null | head -1)
  case " $HOOKS " in *' SSH_BIN '*) ;; *) echo 'SCRIPT_NOT_PINNED b7-node.sh holds no list of test hooks'; exit 1;; esac
  for v in $HOOKS; do
    [ -z "${!v:-}" ] || { echo "B7_TEST_HOOK_SET $v is set in the environment"; exit 1; }
  done
fi
S=$HERE/srvtest-b7; ST=$S/state; MARK=$HERE/state
printf '%s' "$ANCH" | grep -q -E '^[0-9a-f]{64}$' || { echo "$USAGE"; exit 2; }
( cd "$S" && bash check.sh "$ANCH" | grep -q '^CHECK_OK' ) || { echo 'SRVTEST_NOT_PINNED srvtest-b7 does not match its anchor'; exit 1; }
# this script can start a rollback on a live node: the pins it reads are held to the driver's anchor, and it is itself one of the pinned scripts
PINS=$HERE/pins-b7.env
PANCH=$(sed -n 's/^ANCHOR=\([0-9a-f]\{64\}\)$/\1/p' "$HERE/b7-node.sh" 2> /dev/null | head -1)
if [ "${B7_PROOF:-0}" = 1 ]; then PINS=${B7_PINS_FILE:-$PINS}; PANCH=${B7_ANCHOR:-$PANCH}; fi
[ -n "$PANCH" ] && [ "$(grep -v -E '^(#|$)' "$PINS" 2> /dev/null | sha256sum | cut -c1-64)" = "$PANCH" ] || { echo PINS_FILE_CHANGED; exit 1; }
pin() { sed -n "s/^$1=\([0-9a-f.]*\)\$/\1/p" "$PINS" | head -1; }
[ "$(sha256sum "$HERE/b7-baseline.sh" 2> /dev/null | cut -c1-64)" = "$(pin SH_B7_BASELINE)" ] || { echo 'SCRIPT_NOT_PINNED b7-baseline.sh'; exit 1; }
mkdir -p "$ST" "$MARK" || exit 1
now() { if [ -n "${B7_CLOCK:-}" ]; then cat "$B7_CLOCK"; else date +%s; fi; }
dsleep() { if [ -n "${B7_CLOCK:-}" ]; then echo $(( $(cat "$B7_CLOCK") + $1 )) > "$B7_CLOCK"; sleep "${B7_REALSLEEP:-0.02}"; else sleep "$1"; fi; }
# every call of this script's own: nobody is there to end it, and a path that starts to drop packets after the connect must end the call, not hang the step
# (ConnectTimeout covers only the connect). The same options as the driver's.
SSHO=(-o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=3)
bssh() { timeout 30 "${SSH_BIN:-ssh}" "${SSHO[@]}" "$@" < /dev/null 2> /dev/null; }
stamp() { date -u +%Y%m%dT%H%M%S; }
run_s() { ( cd "$S" && bash "$@" 2>&1 ); }
bads() { printf '%s\n' "$1" | grep '^  BAD  ' || true; }
# a script judged: it printed its own verdict word, and a FAIL has BAD lines to judge (TOO_FEW_CHECKS and fail_now have none)
judged() { printf '%s\n' "$1" | grep -q "^$2_OK\$" || { printf '%s\n' "$1" | grep -q "^$2_FAIL:" && ! printf '%s\n' "$1" | grep -q -E "^$2_FAIL:(TOO_FEW|[A-Z_]+\$)" && [ -n "$(bads "$1")" ]; }; }
plain() { # plain: P1, P2 (the two outputs)
  P1=$(run_s s01-baseline.sh); P2=$(run_s s02-static-reads.sh)
  printf '%s\n' "$P1" "$P2" | mask > "$MARK/baseline-last.txt"
}
all_ok() { printf '%s\n' "$P1" | grep -q '^BASELINE_OK$' && printf '%s\n' "$P2" | grep -q '^STATIC_OK$'; }

# =================================================================================================================== prep
if [ "$CMD" = prep ]; then
  H=$HERE/../bundle6/srvtest-b6/state
  for f in baseline.env nft-n1.first.sha nft-n2.first.sha node-release-want.env ca-zoneA-n1.pem ca-zoneA-n2.pem xray-kept-n1.env xray-kept-n2.env agent-pid-n1.env agent-pid-n2.env v6-gap-known; do
    if [ -e "$ST/$f" ]; then echo "KEPT $f"; elif [ -e "$H/$f" ]; then cp -p "$H/$f" "$ST/$f" && echo "COPIED $f"; fi
  done
  for f in baseline.env nft-n1.first.sha nft-n2.first.sha node-release-want.env ca-zoneA-n1.pem ca-zoneA-n2.pem; do [ -s "$ST/$f" ] || { echo "PREP_FAILED $f is missing"; exit 1; }; done
  plain; printf '%s\n' "$P1" "$P2" | grep -E '^(  BAD|BASELINE_|STATIC_)'
  all_ok || { echo 'PREP_FAILED the servers are not as the last baseline step left them: read the lines; nothing was changed'; exit 1; }
  echo PREP_OK
  exit 0
fi

# =================================================================================================================== one node
N=$CMD
# the change of the firewall table that would be explained for bundle 7. There is none (b7-step2.sh and proof/nft-render.sh): the diff of internal/agent/nft from
# a7a5d8d is empty, and the two files that feed it only add the panel's addresses to Xray's deny set, which holds them already. A later commit that does change the
# table needs this gate and the exact nft compare decided again; a script that tolerated this line without an explanation would hide a real change.
NFT_CHANGE_EXPLAINED=0
BV=$(pin BV); TREE=$(pin B7_TREE)
[ -n "$BV" ] && [ -n "$TREE" ] || { echo 'NOT_BUILT pins-b7.env has no BV and B7_TREE'; exit 1; }
rm -f "$MARK/baseline-n$N.ok"
OTHER=$((3 - N))
lines_of() { echo "^  BAD  n$1 node [0-9.]+ bundle [0-9]+\$|^  BAD  n$1 ctrlz-(agent|dns|proxy|block|xrayctl) has the pid of the first baseline\$"; }
# the other node's release and pid lines are tolerated only while its own baseline step is due (the driver wrote state/due-nK before it changed that node): after
# both nodes went back, the first of the two steps must not fail on the second node
OTHER_ALLOW='^$'; [ ! -e "$MARK/due-n$OTHER" ] || OTHER_ALLOW=$(lines_of "$OTHER")

# what the node runs is read from the node itself, not from a marker: its couple timer may have taken it back since it was accepted
RUNS=''
for i in 1 2 3 4 5 6; do
  r=$(bssh "ctrlz-node$N" 'cat /etc/ctrlz/versions/node.running 2>/dev/null || cat /etc/ctrlz/versions/node' | tr -d ' \r\n')
  case $r in 5|7) RUNS=$r; break;; esac
  dsleep 15
done
ACCEPTED=0; [ ! -e "$MARK/accepted-n$N" ] || ACCEPTED=1
# CHANGED: this kit changed the node's processes since its last baseline step, so its release and pid lines are explained
CHANGED=0; [ ! -e "$MARK/due-n$N" ] || CHANGED=1
if [ "$ACCEPTED" = 1 ] && [ "$RUNS" = 5 ]; then
  echo "NODE${N}_IS_NOT_ON_BUNDLE7 it went back by itself; the accepted word is dropped"
  rm -f "$MARK/accepted-n$N"; ACCEPTED=0; CHANGED=1
fi
EXPECT=${RUNS:-unread}; [ "$RUNS" != 7 ] || CHANGED=1

ALLOW=$OTHER_ALLOW
[ "$CHANGED" != 1 ] || ALLOW="$ALLOW|$(lines_of "$N")"
[ "$NFT_CHANGE_EXPLAINED" != 1 ] || ALLOW="$ALLOW|^  BAD  n$N the nft table hash equals the FIRST reading"
unexpected() { bads "$P1
$P2" | grep -v -E "$ALLOW" || true; }
left() { bads "$P1
$P2" | grep -v -E "$OTHER_ALLOW" || true; }

panel_only() { [ -n "$1" ] && ! printf '%s\n' "$1" | grep -q -v '^  BAD  panel '; }
# What going back cannot repair: the panel, and the OTHER node. Sending node N back for a line of the untouched node would repair nothing there and would use up
# this bundle number on node N. Lines of node N, and the lines of the pair as a whole ('both nodes answer ns1'), name neither and are acted on.
elsewhere_only() { [ -n "$1" ] && ! printf '%s\n' "$1" | grep -q -v -E "^  BAD  (panel|n$OTHER) "; }
panel_hhmm() { local v i; for i in 1 2 3; do v=$(bssh ctrlz-panel 'date -u +%H%M' | tr -d ' \r\n'); case $v in [0-2][0-9][0-5][0-9]) echo "$v"; return 0;; esac; dsleep 5; done; }
# the panel clock at the start of this step, for may_act
STARTED=$(panel_hhmm)
# dns_state K [HOST]: answers, silent or unread, for node K, asked on HOST: the panel, as the driver asks (b7-node.sh dns_answers), or node K itself (dig is there:
# s05 asks with it). ROLLBACK_DONE and the unit states are read on the node and do not show a resolver that no longer answers. dig ends with 0 when a reply came
# and 9 when none did; anything else, or no word at all, says nothing about the node.
dns_state() {
  local ip=__LAB_N1__ host=${2:-ctrlz-panel} o i
  [ "$1" = 1 ] || ip=__LAB_N2__
  for i in 1 2 3; do
    o=$(bssh "$host" "dig +time=2 +tries=3 +short ns1.__LAB_ZONE__ A @$ip; echo DIG_RC=\$?" | tr -d '\r')
    case $o in *DIG_RC=0*|*DIG_RC=9*) break;; esac
    o=''; [ "$i" = 3 ] || dsleep 5
  done
  [ -n "$o" ] || { echo unread; return; }
  if printf '%s\n' "$o" | grep -q -E '^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+$'; then echo answers; else echo silent; fi
}
# may_restart K: the way back restarts DNS on node K. It is started only while the other node answers, or while K itself does not (then there is nothing to lose).
# A node that is silent from the panel is the very thing the lines of the pair report, and the other one may be the only resolver left. When the panel hears
# NEITHER node, its own path to them is as likely the fault as two dead resolvers, and clients may be served all along: "K does not answer" then needs K's own word.
may_restart() {
  local k=$1 o=$(( 3 - $1 )) so
  so=$(dns_state "$o")
  [ "$so" != answers ] || return 0
  [ "$so" != unread ] || { WHY="the panel could not be asked whether node$o answers DNS"; return 1; }
  [ "$(dns_state "$k")" = silent ] || { WHY="node$o does not answer DNS, so node$k is not restarted"; return 1; }
  case $(dns_state "$k" "ctrlz-node$k") in
  silent) return 0;;
  answers) WHY="the panel hears neither node, yet node$k answers on its own address: the panel's path to the nodes is in doubt";;
  *) WHY="the panel hears neither node and node$k could not be asked itself";;
  esac
  return 1
}
# A rollback is the end of this bundle number on a node. It is started only as part of the night that upgraded it: the accepted word is of this build and no older
# than 6 h, the panel's clock is inside the window, and node2 never goes back alone once node1 is accepted (node1 has no timer to follow it). The window has a
# second end for a step that was started inside it: node1 may be upgraded late and judged later still, and by then no timer is left on either node, so a step that
# could no longer act at (time) would leave a node it has just judged bad with nobody watching. STARTED is the panel clock at the start of this step.
may_act() {
  local e v last
  e=$(sed -n 's/^epoch=//p' "$MARK/accepted-n$N" 2> /dev/null)
  case $e in ''|*[!0-9]*) e=0;; esac
  grep -q -x "tree=$TREE" "$MARK/accepted-n$N" 2> /dev/null && [ $(( $(now) - e )) -le 21600 ] || { WHY='the accepted word is not of this build or is older than 6 h'; return 1; }
  v=$(panel_hhmm)
  last=300; [ -z "$STARTED" ] || [ $((10#$STARTED)) -lt 100 ] || [ $((10#$STARTED)) -gt 310 ] || last=340
  [ -n "$v" ] && [ $((10#$v)) -ge 100 ] && [ $((10#$v)) -le "$last" ] || { WHY="the panel clock (${v:-unread}) is not inside 01:00 to 03:00Z, nor is this a step started by 03:10Z and not past 03:40Z"; return 1; }
  [ "$N" = 1 ] || ! grep -q -x "tree=$TREE" "$MARK/accepted-n1" 2> /dev/null || { WHY='node1 is accepted and node2 does not go back alone'; return 1; }
}
# an upgraded node that does not pass goes back. Node1 takes node2 with it, but only after node1 is back; then the baseline of what did go back is taken.
fail_back() { # fail_back WORD LINES
  echo "BASELINE_UNEXPECTED n$N $1"; [ -z "${2:-}" ] || printf '%s\n' "$2"
  [ "$ACCEPTED" = 1 ] || exit 1
  case $1 in UNREAD|NODE_UNREAD) echo "BASELINE_NOT_ACTED n$N: the reading stayed incomplete. Nothing was changed; the step may be repeated"; exit 1;; esac
  if panel_only "${2:-}"; then echo "BASELINE_NOT_ACTED n$N: only panel lines differ, and going back would not repair a panel. Nothing was changed; read the panel, the step may be repeated"; exit 1; fi
  if elsewhere_only "${2:-}"; then echo "BASELINE_NOT_ACTED n$N: only lines of the panel or of node$OTHER differ, and sending node$N back would repair neither. Nothing was changed; read node$OTHER, the step may be repeated"; exit 1; fi
  may_act || { echo "BASELINE_NOT_ACTED n$N: $WHY. Nothing was changed; read the node"; exit 1; }
  local n o back='' list=$N; [ "$N" = 1 ] && list='1 2'
  for n in $list; do
    # asked before EACH way back: node1 may be silent after its own, and then node2 is the only resolver
    may_restart "$n" || { echo "BASELINE_NOT_ACTED n$N: $WHY. Node$n was left as it is; read both nodes"; break; }
    o=$(bash "$HERE/b7-node.sh" rollback "$n" 2>&1)
    printf '%s\n' "$o"
    if printf '%s\n' "$o" | grep -q -E "^ROLLBACK_DONE node$n( |\$)"; then back="$back $n"; continue; fi
    echo "ROLLBACK_OF_NODE${n}_DID_NOT_FINISH"
    if [ "$N" = 1 ] && [ "$n" = 1 ]; then echo 'NODE2_STAYS_ON_BUNDLE7 node1 did not come back on bundle 5: read both nodes'; fi
    break
  done
  # only for a node that did go back: a rollback that did nothing would leave the same finding, and this step would call itself without end
  for n in $back; do bash "$HERE/b7-baseline.sh" "$n" "$ANCH" || echo "BASELINE_AFTER_ROLLBACK_FAILED n$n"; done
  exit 1
}
[ -n "$RUNS" ] || fail_back NODE_UNREAD
[ "$EXPECT" != 7 ] || [ "$ACCEPTED" = 1 ] || { echo "BASELINE_UNEXPECTED n$N runs bundle 7 without an accepted word: its rollback is pending or has failed; read the node"; exit 1; }

# judge FILTER: a plain run that is complete and clean under FILTER. A restarted panel container or a lost read lasts longer than one pause and says nothing about
# the node, so those two are read again for longer.
judge() {
  local i
  for i in 0 1 2 3; do
    [ "$i" = 0 ] || dsleep $(( i == 1 ? 90 : 120 ))
    plain
    if judged "$P1" BASELINE && judged "$P2" STATIC; then
      [ -n "$($1)" ] || return 0
      [ "$i" = 0 ] || elsewhere_only "$($1)" || return 1
    else
      [ "$i" != 3 ] || return 1
    fi
  done
  return 1
}
judge unexpected || {
  if judged "$P1" BASELINE && judged "$P2" STATIC; then fail_back DIFFERENCES "$(unexpected)"; fi
  fail_back UNREAD "$(unexpected)"
}
printf '%s\n' "$P1" "$P2" | grep -E '^(  BAD|BASELINE_|STATIC_)'

# node N's wanted release and its lines of the first baseline
REL=1.14.0/5; [ "$EXPECT" != 7 ] || REL=$BV/7
W=$ST/node-release-want.env
cp "$W" "$W.before-b7-n$N-$(stamp)"
{ grep -v "^want_n$N=" "$W"; echo "want_n$N=$REL"; } > "$W.new" && mv "$W.new" "$W"
R=$(run_s s01-baseline.sh --rebase "n$N")
printf '%s\n' "$R" | grep -q "n$N lines of the first baseline replaced" || fail_back REBASE_REFUSED "$(bads "$R")"
if [ "$NFT_CHANGE_EXPLAINED" = 1 ] && [ "$EXPECT" = 7 ]; then run_s s02-static-reads.sh --rebase "n$N" > "$MARK/baseline-nft-rebase.txt"; fi
judge left || { if judged "$P1" BASELINE && judged "$P2" STATIC; then fail_back AFTER_REBASE "$(left)"; fi; fail_back UNREAD "$(left)"; }
rm -f "$MARK/due-n$N"
[ "$EXPECT" != 7 ] || printf 'tree=%s\nepoch=%s\n' "$TREE" "$(now)" > "$MARK/baseline-n$N.ok"
echo "BASELINE_NODE_OK n$N release=$REL"
