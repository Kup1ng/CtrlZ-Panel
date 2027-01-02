#!/bin/bash
# b7-node.sh run N SRVTEST_ANCHOR | rollback N: the bundle-7 install driver for ONE node. It runs on the orchestrator's machine, from bundle7/, and reaches the
# node and the panel by the ssh aliases ctrlz-node1, ctrlz-node2 and ctrlz-panel. Node2 first (run 2), then b7-baseline.sh 2, then node1 (run 1).
#
# How it ends, and why it is stricter than bundle 5: nobody is there at night, so no run ends in a hold. NODE_B7_ACCEPTED, or the node goes back to bundle 5:
# a P rolls back at once, an A or E after every gate has been collected. The pair:
#   - run 2 that is accepted leaves a "couple timer" on node2 (to (time)): node2 goes back by itself unless run 1 accepts node1 first;
#   - run 1 refuses without node2's accepted word and baseline (node1 untouched);
#   - node2 goes back with node1 only when node1 ran bundle 7 (or node2 itself was read bad) AND node1 is read healthy on bundle 5 again. Otherwise node2 stays on
#     bundle 7 and serves (couple_decide): the resolver known to be good is never restarted while the other one is not known to be good. A night with only node2
#     on bundle 7 is a state Plan.md D203 (3) accepts.
# `rollback N` is the way back after an accepted word.
#
# No secret is printed: what comes back from a node or the panel goes through redact(), and a last filter replaces our own addresses by names. The only tools run
# on a node are the staged scripts whose sha256 is checked against pins-b7.env before every use (pinned()).
set -u
export LC_ALL=C
umask 077
HERE=$(cd "$(dirname "$0")" && pwd)
# What this prints is copied into the repository as evidence. redact() keeps our own addresses (the gates compare them), so they are replaced on the way out. The
# run must go on when the terminal is gone: PIPE is ignored, and the filter ignores the signals that end a run, so that the way back can still write.
mask() { sed -u -E -e 's/__LAB_PANEL_RE__/<panel>/g' -e 's/__LAB_N1_RE__/<node1>/g' -e 's/__LAB_N2_RE__/<node2>/g' -e 's/__LAB_NET_RE__\.[0-9]+/<our-ip>/g' -e 's/192\.168\.[0-9]+\.[0-9]+/<private-ip>/g' -e 's/__LAB_V6_RE__[0-9A-Fa-f:]*/<ip6>/g'; }
# "Already filtered" is said by a private first argument and never by the environment: a variable left in the shell would turn the filter off without a word
if [ "${1:-}" != --b7-masked ]; then
  bash "$0" --b7-masked "$@" 2>&1 | ( trap '' HUP INT TERM; mask )
  exit "${PIPESTATUS[0]}"
fi
shift
trap '' PIPE
# every name that only a proof world may set. b7-baseline.sh reads this line too, as it reads ANCHOR=: one list, so that neither script lets through a name the
# other refuses. The SRV_ names and S01_ALLOW_XRAY are the srvtest-b7 scripts' own hooks: they move where those write as root and loosen a check.
HOOKS='SSH_BIN SCP_BIN B7_CLOCK B7_REALSLEEP B7_ROOT B7_STAGE B7_CGROUP_FILE B7_OLD_NODE B7_OLD_VERIFY B7_NEW_NODE B7_NEW_VERIFY B7_PINS_FILE B7_ANCHOR B7_STATE B7_OVERRIDES B7_D01_STATE SRV_STATE SRV_LOGDIR SRV_REMOTE_DIR S01_ALLOW_XRAY'
MODE=${1:-}; N=${2:-}; SRVA=${3:-}
USAGE='usage: b7-node.sh run 1|2 SRVTEST_ANCHOR | b7-node.sh rollback 1|2'
case $MODE in run|rollback) ;; *) echo "$USAGE"; exit 2;; esac
case $N in 1|2) ;; *) echo "$USAGE"; exit 2;; esac
# the proof hooks are honoured only in a proof world: this machine holds root ssh keys, so a shell left over from a proof run must not point a real run at stubs
if [ "${B7_PROOF:-0}" = 1 ]; then
  [ -e "$HERE/.b7-proof-world" ] || { echo 'B7_PROOF_NOT_ALLOWED this directory is not a proof world'; exit 1; }
else
  for v in $HOOKS; do
    [ -z "${!v:-}" ] || { echo "B7_TEST_HOOK_SET $v is set in the environment: a proof shell must not drive the real install"; exit 1; }
  done
fi
# the srvtest anchor comes from OUTSIDE (the Plan.md row), never from a file of this kit
if [ "$MODE" = run ]; then printf '%s' "$SRVA" | grep -q -E '^[0-9a-f]{64}$' || { echo "$USAGE"; exit 2; }; fi

# ---- the pins. The anchor is the sha256 of every pins line that is not a comment; check.sh checks the same file from outside, against SHA256SUMS.
PROOF=${B7_PROOF:-0}
PINS=$HERE/pins-b7.env
ANCHOR=none
STATE=$HERE/state
if [ "$PROOF" = 1 ]; then PINS=${B7_PINS_FILE:-$PINS}; ANCHOR=${B7_ANCHOR:-$ANCHOR}; STATE=${B7_STATE:-$STATE}; fi
# the pins file is READ, never sourced: only KEY=<hex or dots> lines, each key once (the same function is in b7-ship.sh)
load_pins() {
  local l k v seen=' '
  while IFS= read -r l || [ -n "$l" ]; do
    case $l in ''|'#'*) continue;; esac
    printf '%s' "$l" | grep -q -E '^(SH_[A-Z0-9_]+|SLOT_N[12]|NODE_COMMIT|BV|NEW_NODE|NEW_VERIFY|B7_FILES|B7_TAR_SHA256|B7_TREE)=[0-9a-f.]*$' || { echo 'PINS_FILE_BAD_LINE'; return 1; }
    k=${l%%=*}; v=${l#*=}
    case $seen in *" $k "*) echo 'PINS_FILE_DUPLICATE_KEY'; return 1;; esac
    seen="$seen$k "
    printf -v "$k" '%s' "$v"
  done < "$1"
}
[ "$(grep -v -E '^(#|$)' "$PINS" 2> /dev/null | sha256sum | cut -c1-64)" = "$ANCHOR" ] || { echo PINS_FILE_CHANGED; exit 1; }
load_pins "$PINS" || exit 1
[ "$(sha256sum "$HERE/b7-lib.sh" 2> /dev/null | cut -c1-64)" = "${SH_B7_LIB:-x}" ] || { echo 'SCRIPT_NOT_PINNED b7-lib.sh'; exit 1; }
. "$HERE/b7-lib.sh"
printf '%s' "${NEW_NODE:-}" | grep -q -E '^[0-9a-f]{64}$' && [ "$NEW_NODE" = "$B7_NEW_NODE" ] && [ "${NEW_VERIFY:-}" = "$B7_NEW_VERIFY" ] && [ -n "${BV:-}" ] && [ -n "${B7_TREE:-}" ] \
  || { echo 'NOT_BUILT pins-b7.env and b7-lib.sh do not carry one built and signed bundle 7'; exit 1; }
[ -r "$HERE/srvtest-b7/lib.sh" ] || { echo 'REDACT_MISSING: srvtest-b7/lib.sh is not there'; exit 1; }
mkdir -p "$STATE" || exit 1
# One run at a time: a second `run 1` beside a first one would refuse on node1 and take node2 back in the middle of it. run.pid holds the pid AND the start time
# of that process, and the run removes it when it ends: a pid alone is given out again, and a stale one that names somebody else's process would refuse run 1
# before it takes over node2's couple timer, so a healthy node2 would go back at (time).
proc_start() { sed 's/^.*) //' "/proc/$1/stat" 2> /dev/null | awk '{print $20}'; }
unlock() { [ "$(cut -d' ' -f1 "$STATE/run.pid" 2> /dev/null)" != "$$" ] || rm -f "$STATE/run.pid"; }
if [ "$MODE" = run ]; then
  if [ -s "$STATE/run.pid" ]; then
    opid=''; ostart=''; read -r opid ostart < "$STATE/run.pid"
    if kill -0 "$opid" 2> /dev/null && [ "$(proc_start "$opid")" = "$ostart" ]; then echo 'DRIVER_ALREADY_RUNNING nothing was done'; exit 1; fi
  fi
  printf '%s %s\n' "$$" "$(proc_start $$)" > "$STATE/run.pid"
  trap unlock EXIT      # replaced below by on_exit, which removes it last
fi

if [ "$N" = 2 ]; then THIS=__LAB_N2__; OTHER=__LAB_N1__; else THIS=__LAB_N1__; OTHER=__LAB_N2__; fi
TN=$N                                   # the node the ssh calls go to; the couple steps of run 1 set TN=2 for one call
NODEFILES='b7-lib.sh b7-timers.sh b7-rollback.sh b7-nodechk.sh b7-upgrade.sh b7-verify.sh'

now() { if [ -n "${B7_CLOCK:-}" ]; then cat "$B7_CLOCK"; else date +%s; fi; }
dsleep() { if [ -n "${B7_CLOCK:-}" ]; then echo $(( $(cat "$B7_CLOCK") + ${1%.*} )) > "$B7_CLOCK"; sleep "${B7_REALSLEEP:-0.02}"; else sleep "$1"; fi; }
SSHO=(-o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=3)
nssh() { timeout "${NT:-180}" "${SSH_BIN:-ssh}" "${SSHO[@]}" "ctrlz-node$TN" "$@"; }
pssh() { timeout "${PT:-180}" "${SSH_BIN:-ssh}" "${SSHO[@]}" ctrlz-panel "$@"; }
# redaction: rd() runs srvtest-b7/lib.sh's redact only after that file was verified against the anchor; otherwise the built-in copy of the same rules
redact_builtin() {
  ALLOW_RE='^(__LAB_NET__.(__LAB_HOSTS__)|192.168.[0-9]+.[0-9]+|10.[0-9]+.[0-9]+.[0-9]+|100.64.[0-9]+.[0-9]+|169.254.[0-9]+.[0-9]+|172.(1[6-9]|2[0-9]|3[01]).[0-9]+.[0-9]+|203.0.113.[0-9]+|127.[0-9]+.[0-9]+.[0-9]+|0.0.0.0|224.0.0.0)$' \
  ALLOW6_RE='^(__LAB_V6__|[Ff][Dd]00:|[Ff][Ee]80:|::1$|::$|::ffff:)' \
  awk 'BEGIN { allow = ENVIRON["ALLOW_RE"]; allow6 = ENVIRON["ALLOW6_RE"] } {
    out = ""; s = $0
    while (match(s, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) {
      ip = substr(s, RSTART, RLENGTH); pre = substr(s, 1, RSTART - 1)
      rep = (ip ~ allow) ? ip : "x.x.x.x"
      out = out pre rep; s = substr(s, RSTART + RLENGTH)
    }
    s = out s; out = ""
    while (match(s, /[0-9A-Fa-f:]+/)) {
      run = substr(s, RSTART, RLENGTH); pre = substr(s, 1, RSTART - 1)
      n = gsub(/:/, ":", run); v6 = (n == 7 || (index(run, "::") > 0 && n <= 7)) && n >= 2
      rep = run
      if (v6 && run !~ allow6) rep = "x:x::x"
      out = out pre rep; s = substr(s, RSTART + RLENGTH)
    }
    print out s }' |
    sed -E 's/([Bb]earer|[Aa]uthorization:?) +[A-Za-z0-9._~+\/=-]+/\1 <redacted>/g; s/[A-Za-z0-9+\/_=-]{40,}/<long>/g'
}
REDACT_PINNED=0
rd() { if [ "$REDACT_PINNED" = 1 ]; then ( . "$HERE/srvtest-b7/lib.sh" > /dev/null 2>&1; redact ); else redact_builtin; fi; }
srv_pin_ok() {
  [ -n "${SRVTEST_ANCHOR:-}" ] || return 1
  [ "$(sha256sum "$HERE/srvtest-b7/SHA256SUMS" 2> /dev/null | cut -c1-64)" = "$SRVTEST_ANCHOR" ] || return 1
  grep -q -E '^[0-9a-f]{64} [ *]lib[.]sh$' "$HERE/srvtest-b7/SHA256SUMS" || return 1
  ( cd "$HERE/srvtest-b7" && sha256sum -c --quiet --strict SHA256SUMS > /dev/null 2>&1 )
}
SRVTEST_ANCHOR=''
if [ "$MODE" = run ]; then
  SRVTEST_ANCHOR=$SRVA
  srv_pin_ok || { echo 'SRVTEST_NOT_PINNED srvtest-b7 does not match its anchor'; exit 1; }
  REDACT_PINNED=1
fi
say() { printf '%s\n' "$*" | rd; }
pin_of() { case $1 in
  b7-lib.sh) echo "$SH_B7_LIB";; b7-timers.sh) echo "$SH_B7_TIMERS";; b7-rollback.sh) echo "$SH_B7_ROLLBACK";; b7-nodechk.sh) echo "$SH_B7_NODECHK";; b7-upgrade.sh) echo "$SH_B7_UPGRADE";;
  b7-verify.sh) echo "$SH_B7_VERIFY";; esac; }
CHECKLIST=''; for f in $NODEFILES; do CHECKLIST="$CHECKLIST '$(pin_of $f)  /root/stage/$f'"; done
HELP="printf '%s\\n' '$SH_P4B  /root/stage/p4b.sh' '$SH_D82  /root/stage/d82.sh' '$SH_PAIRGATE  /root/stage/p4b-pairgate.sh' '$SH_PROBECOUNT  /root/stage/p4b-probecount.sh' '$SH_PROBE  /root/stage/p4b-probe.sh' | sha256sum -c --quiet --strict - && "

# pinned SCRIPT ARGS...: check the hash of every staged script on the node, then run one. Sets POUT (redacted) and PRC (255 and 124 are ssh or timeout losses).
pinned() {
  local s=$1 raw a=''; shift
  [ "$#" = 0 ] || a=$(printf ' %q' "$@")
  raw=$(nssh "printf '%s\\n'$CHECKLIST | sha256sum -c --quiet --strict - && bash /root/stage/$s$a" < /dev/null 2>&1; echo "@@rc=$?")
  PRC=${raw##*@@rc=}; POUT=$(printf '%s' "${raw%@@rc=*}" | rd)
  [ -z "$POUT" ] || printf '%s\n' "$POUT"
  return 0
}
reach() { local end=$(( $(now) + 300 )); while :; do nssh true < /dev/null > /dev/null 2>&1 && return 0; [ "$(now)" -lt "$end" ] || return 1; dsleep 5; done; }

# ---- findings and the end of the run
FIND=$STATE/b7-n$N-findings.txt
RANK=0; WORDS=''; POST9=0; ARMED=0; FINISHED=0; E=0; T9=-; DAY0=0; COUPLED=0; ACCEPTED=0; UPG_STARTED=0; NODE2_BAD=0
rec() { # rec CLASS WORD text: write the finding; a P after the upgrade started rolls the node back at once
  local c=$1 w=$2; shift 2
  echo "GATE_FAIL $c $w: $*" | rd; printf '%s %s %s\n' "$c" "$w" "$*" | rd | mask >> "$FIND"
  case $c in P) [ "$RANK" -ge 3 ] || RANK=3;; A) [ "$RANK" -ge 2 ] || RANK=2;; E) [ "$RANK" -ge 1 ] || RANK=1;; esac
  [ "$c" = N ] || WORDS="$WORDS $w"
  if [ "$c" = P ] && [ "$POST9" = 1 ]; then do_rollback "$w"; fi
}
ingest() {
  local l c w t
  while IFS= read -r l; do
    case $l in GATE_FAIL\ *) c=$(printf '%s' "$l" | awk '{print $2}'); w=$(printf '%s' "$l" | awk '{print $3}'); w=${w%:}; t=${l#GATE_FAIL $c $w}; rec "$c" "$w" "${t#:}";; esac
  done <<EOF
$1
EOF
}
ssh_lost() { rec A SSH_LOST "ssh returned $PRC in step $1"; reach || { FIN_RC=1; finish 'NODE_UNREACHABLE after an ssh loss; the timer on the node takes it back'; }; }
# A lost ssh says nothing about the node. A step that only reads is asked again: one dropped connection on a healthy node must not cost the node and the bundle.
# again SCRIPT ARGS: pinned(), repeated while the connection is what failed.
again() {
  local i
  for i in 1 2 3; do
    pinned "$@"
    case $PRC in 255|124) ;; *) return 0;; esac
    [ "$i" = 3 ] || { reach || return 0; dsleep 10; }
  done
  return 0
}
# reread STEP SCRIPT ARGS: again() for a gate of the collect phase. A repeat that answers is a note; only a gate that stays unread is a finding (never the P or E
# of the gate). Returns 1 when unread.
reread() {
  local step=$1 i; shift
  for i in 1 2 3; do
    pinned "$@"
    case $PRC in
    255|124) ;;
    *) [ "$i" = 1 ] || rec N SSH_LOST "ssh was lost in step $step and the read was repeated"; return 0;;
    esac
    [ "$i" = 3 ] || { reach || break; dsleep 10; }
  done
  ssh_lost "$step"; return 1
}
# pretry COMMAND: one read on the panel, up to three times; prints what it answered
pretry() {
  local i out
  for i in 1 2 3; do
    out=$(PT=${PT:-30} pssh "$1" < /dev/null 2> /dev/null) && { printf '%s\n' "$out"; return 0; }
    [ "$i" = 3 ] || dsleep 5
  done
  printf '%s\n' "$out"; return 1
}
finish() { FINISHED=1; say "$*"; exit "${FIN_RC:-1}"; }
# probe_start LINES FILE: the panel's probe in the background; its marker FILE.done gets the token PTOKEN when it has written its last line. Only the probe goes
# to the background, inside a group: `HELP && nohup ... &` would keep sshd's pipes open for the whole probe. One lost ssh call must not cost the node, so the
# call is made up to three times with ONE token: FILE.start says that the probe of this token was launched, and a repeat that finds it does nothing, so FILE and
# the marker never have a second writer. Returns 1 when no call answered; the probe may be running all the same, which only its marker can tell.
probe_start() {
  local i
  PTOKEN=$(now)-$$-$1
  for i in 1 2 3; do
    PSINCE=$(now)
    PT=30 pssh "${HELP}{ [ \"\$(cat $2.start 2>/dev/null)\" = $PTOKEN ] || { rm -f $2 $2.done $2.start; nohup bash -c 'bash /root/stage/p4b-probe.sh $1 5 $2; echo $PTOKEN > $2.done' > /dev/null 2>&1 < /dev/null & echo $PTOKEN > $2.start; }; }" < /dev/null > /dev/null 2>&1 && return 0
    [ "$i" = 3 ] || dsleep 5
  done
  return 1
}
# probe_wait LINES FILE: until the probe of probe_start has ended. A line is one dig to each node (2 s, one try) and 5 s of pause, 9 s at worst, so LINES * 10 + 30 s
# after the last start call it has ended even when every query timed out. Past that bound the file is read as it stands and the reader calls it incomplete. A marker
# with another token is of an older probe of the same file.
probe_wait() {
  local bound=$(( $1 * 10 + 30 )) end r
  end=$(( PSINCE + bound ))
  while :; do
    r=$(PT=20 pssh "head -c 100 $2.done" < /dev/null 2> /dev/null | tr -d ' \r\n')
    [ "$r" != "$PTOKEN" ] || return 0
    [ "$(now)" -lt "$end" ] || break
    dsleep 10
  done
  say "PROBE_NOT_ENDED lines=$1: no marker $bound s after its start"
  return 1
}
node_truth() { local i; for i in 1 2 3; do NT=30 pinned b7-timers.sh truth > /dev/null; case $PRC in 255|124) [ "$i" = 3 ] || dsleep 5;; *) break;; esac; done; TRUTH=$(printf '%s\n' "$POUT" | grep '^NODE_TRUTH ' | tail -1); TRUTH_OK=0; [ "$PRC" = 0 ] && [ -n "$TRUTH" ] && TRUTH_OK=1; return 0; }
tf() { printf '%s\n' "$TRUTH" | tr ' ' '\n' | sed -n "s/^$1=//p" | head -1; }
truth_timer() { local t; t=$(tf timers); { [ -z "$t" ] || [ "$t" = none ]; } && return 1; printf '%s' "${t%%,*}"; }

# ---- the timers
rearm() { # rearm MINUTES: arm the next timer and stop every other one; a cut ssh is reached again and the call repeated
  local m=$1 tries=0
  while [ "$tries" -lt 3 ]; do
    tries=$((tries + 1)); pinned b7-timers.sh rearm "$m"
    if [ "$PRC" = 0 ] && printf '%s\n' "$POUT" | grep -q '^REARMED '; then return 0; fi
    if printf '%s\n' "$POUT" | grep -q '^ROLLBACK_STARTED_DURING_RUN'; then auto_fired; fi
    case $PRC in 255|124) reach || break;; *) break;; esac
  done
  say "REARM_FAILED node$TN rc=$PRC"; return 1
}
auto_fired() {
  local end=$(( $(now) + 600 ))
  while :; do node_truth; [ "$TRUTH_OK" = 1 ] && [ "$(tf rbsvc)" = none ] && break; [ "$(now)" -lt "$end" ] || break; dsleep 10; done
  say "B7_AUTO_ROLLBACK_FIRED node$TN $TRUTH"; FIN_RC=1; FINISHED=1; exit 1
}
# a disarm whose answer was lost is asked again (it is idempotent): taken as failed, it would send back a node that in fact has no timer left
try_disarm() {
  local try
  for try in 1 2 3; do
    pinned b7-timers.sh disarm
    printf '%s\n' "$POUT" | grep -q '^ROLLBACK_TIMER_DISARMED' && return 0
    case $PRC in 255|124) reach || break;; *) break;; esac
  done
  return 1
}
# the manual rollback as its own bounded systemd unit, never inside the ssh session; its three hashes are checked inside the unit
do_rollback() {
  local why=$1 inner rc n log end ns
  say "ROLLBACK_UNIT_START node$TN $why"
  inner="printf '%s\\n' '$SH_B7_ROLLBACK  /root/stage/b7-rollback.sh' '$SH_B7_LIB  /root/stage/b7-lib.sh' '$SH_B7_NODECHK  /root/stage/b7-nodechk.sh' | sha256sum -c --quiet --strict - && exec /bin/bash /root/stage/b7-rollback.sh manual"
  reach || { FIN_RC=1; finish 'NODE_UNREACHABLE before the rollback; the timer on the node takes it back'; }
  ns=$(nssh 'date +%s' < /dev/null 2> /dev/null | tr -d ' \r\n'); case $ns in ''|*[!0-9]*) ns=0;; esac
  NT=2700 nssh "systemd-run --unit=ctrlz-b7-rollback-manual --wait --collect --property=Type=oneshot --property=TimeoutStartSec=40min --property=TimeoutStopSec=120 /bin/bash -c \"$inner\"" < /dev/null > /dev/null 2>&1
  rc=$?
  case $rc in 255|124) reach || { FIN_RC=1; finish 'NODE_UNREACHABLE during the rollback; the unit runs on, read the node'; }
    end=$(( $(now) + 2700 )); while :; do node_truth; [ "$TRUTH_OK" = 1 ] && [ "$(tf rbsvc)" = none ] && break; [ "$(now)" -lt "$end" ] || break; dsleep 10; done;; esac
  # the result is read from the log of THIS manual run on the node
  log=$(nssh 's='"$ns"'; for f in $(ls -t /root/stage/b7-rollback.*.log 2>/dev/null); do e=${f##*b7-rollback.}; e=${e%.log}; [ "$e" -ge "$s" ] 2>/dev/null || continue; grep -q "^ROLLBACK_START mode=manual" "$f" || continue; tail -n 60 "$f"; break; done' < /dev/null 2> /dev/null | rd)
  [ -z "$log" ] || printf '%s\n' "$log"
  rc=$(printf '%s\n' "$log" | sed -n 's/^ROLLBACK_EXIT rc=//p' | tail -1); [ -n "$rc" ] || rc=unknown
  n=$(printf '%s\n' "$log" | grep -c '^ROLLBACK_NOTE ' || true)
  end=$(( $(now) + 600 )); while :; do node_truth; [ "$TRUTH_OK" = 1 ] && [ "$(tf rbsvc)" = none ] && break; [ "$(now)" -lt "$end" ] || break; dsleep 10; done
  if [ "$rc" = 0 ] && [ "$TRUTH_OK" = 1 ] && [ "$(tf pair)" = 5/old ] && [ "$(tf units)" = none ] && [ "$(tf rbsvc)" = none ] && ! printf '%s' "$(tf markers)" | grep -q restoring; then
    ARMED=0; FIN_RC=1; [ "$MODE" != rollback ] || FIN_RC=0; finish "ROLLBACK_DONE node$TN notes=$n $TRUTH"
  fi
  FIN_RC=1; finish "ROLLBACK_FAILED node$TN rc=$rc ${TRUTH:-NODE_TRUTH unread}"
}
# ---- node2 after a run 1 that did not end in NODE_B7_ACCEPTED (see the header)
dns_answers() { # dns_answers IP: asked from the panel; units that are active do not yet mean a resolver that answers
  local o
  o=$(pretry "dig +time=2 +tries=3 +short ns1.__LAB_ZONE__ A @$1")
  printf '%s\n' "$o" | grep -q -E '^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+'
}
# node1 is healthy: it answers, and if its processes changed in this run it is also read on bundle 5, every unit up, no rollback running or half done
node1_settled() {
  TN=1
  if [ "$UPG_STARTED" = 1 ]; then
    reach || return 1
    node_truth
    [ "$TRUTH_OK" = 1 ] && [ "$(tf pair)" = 5/old ] && [ "$(tf units)" = none ] && [ "$(tf rbsvc)" = none ] || return 1
    ! printf '%s' "$(tf markers)" | grep -q -E 'restoring|PIN-MISMATCH|GAVE-UP|NO-BACKUP' || return 1
  fi
  dns_answers "$THIS"
}
# what the node said about its own timers, never what is assumed about them
timer_read() {
  local t g=''
  [ "$TRUTH_OK" = 1 ] || { echo 'its timers could not be read'; return; }
  # the boot guard is not a timer and is not in the pending list, but a node that still has it may go back at its next boot
  [ "$(tf guard)" != on ] || g=' and its boot guard is still ON: it may go back at its next boot'
  if t=$(truth_timer); then echo "pending timer ${t%%:*} in ${t#*:}$g"; else echo "no pending timer$g"; fi
}
couple_back() {
  say 'NODE2_GOES_BACK_TOO node1 is healthy on bundle 5: both nodes run one release'
  if bash "$HERE/b7-node.sh" rollback 2; then say NODE2_ROLLED_BACK; return; fi
  TN=2; node_truth; say "NODE2_ROLLBACK_FAILED read node2 before anything else: $(timer_read). $TRUTH"; TN=1
}
keep_node2() { # keep_node2 WHY: node2 stays on bundle 7; its timer is removed only when it is read healthy, else left as it is
  TN=2; node_truth
  if [ "$TRUTH_OK" != 1 ]; then say "NODE2_STAYS_ON_BUNDLE7 $1. NODE2_UNREAD: its couple timer, if it still has one, is left as it is"
  elif [ "$(tf pair)" = 5/old ]; then say "NODE2_IS_ON_BUNDLE5 $1. $TRUTH"
  elif [ "$(tf pair)" != 7/b7 ] || [ "$(tf units)" != none ] || [ "$(tf rbsvc)" != none ]; then say "NODE2_NOT_HEALTHY $1. Its couple timer is left as it is; read node2: $TRUTH"
  elif try_disarm; then say "NODE2_STAYS_ON_BUNDLE7 $1. NODE2_TIMER_DISARMED: the pair may be mixed (Plan.md D203 (3)); read node1"
  else node_truth; say "NODE2_COUPLE_TIMER_NOT_DISARMED $1. $(timer_read): node2 may go back by itself"; fi
  TN=1
}
couple_decide() {
  COUPLED=0; TN=1
  if [ "$POST9" != 1 ] && [ "$NODE2_BAD" != 1 ]; then keep_node2 'node1 did not run bundle 7 to a judgement'; return; fi
  if node1_settled; then couple_back; return; fi
  keep_node2 'node1 is not read as healthy'
}
on_exit() {
  local rc=$? t
  trap '' HUP INT TERM
  if [ "$FINISHED" != 1 ]; then
    [ "$POST9" != 1 ] || say "GATE_FAIL A DRIVER_SCRIPT_ERROR: the driver ended with rc $rc before its decision"
    if [ "$ARMED" = 1 ]; then
      TN=$N; node_truth
      if [ "$TRUTH_OK" = 0 ]; then say 'STOP_TIMER_UNKNOWN DRIVER_EXIT the node could not be read; its timer takes it back'
      elif t=$(truth_timer); then say "STOP_TIMER_ARMED DRIVER_EXIT ${t%%:*} ${t#*:} $TRUTH"
      else say "STOP_NO_TIMER DRIVER_EXIT $TRUTH"; fi
    fi
  fi
  if [ "$COUPLED" = 1 ] && [ "$ACCEPTED" != 1 ]; then couple_decide; fi
  [ "$MODE" != run ] || unlock      # after couple_decide: no second run may start while node2 is being decided about
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 1' HUP INT TERM

# stage the node scripts. An armed timer checks the hashes of these files before it runs them and does not try again, so a file is never written in place: nothing is
# written when the node already holds them, and else each one is written beside its name, checked there and moved over, whole or not at all.
stage_once() {
  local f
  nssh 'mkdir -p /root/stage && chmod 700 /root/stage' < /dev/null > /dev/null 2>&1 || return 1
  nssh "printf '%s\\n'$CHECKLIST | sha256sum -c --quiet --strict -" < /dev/null > /dev/null 2>&1 && return 0
  for f in $NODEFILES; do
    nssh "cat > /root/stage/.new.$f && chmod 600 /root/stage/.new.$f && printf '%s  %s\\n' '$(pin_of $f)' /root/stage/.new.$f | sha256sum -c --quiet --strict - && mv -f /root/stage/.new.$f /root/stage/$f" < "$HERE/$f" > /dev/null 2>&1 || return 1
  done
  nssh "printf '%s\\n'$CHECKLIST | sha256sum -c --quiet --strict -" < /dev/null > /dev/null 2>&1
}
stage() { local i; for i in 1 2 3; do stage_once && return 0; [ "$i" = 3 ] || dsleep 10; done; return 1; }
timer_pin() { again b7-timers.sh pin "$SH_B7_ROLLBACK" "$SH_B7_LIB" "$SH_B7_NODECHK"; printf '%s\n' "$POUT" | grep -q '^PIN_WRITTEN'; }
check_local_scripts() {
  local f want
  for f in $NODEFILES b7-probe.sh b7-ship.sh b7-enc.sh b7-baseline.sh; do
    case $f in b7-probe.sh) want=$SH_B7_PROBE;; b7-ship.sh) want=$SH_B7_SHIP;; b7-enc.sh) want=$SH_B7_ENC;; b7-baseline.sh) want=${SH_B7_BASELINE:-x};; *) want=$(pin_of $f);; esac
    [ "$(sha256sum "$HERE/$f" | cut -c1-64)" = "$want" ] || { FIN_RC=1; finish "SCRIPT_NOT_PINNED $f"; }
  done
}

# =====================================================================================================================================================
# rollback N: the way back after an accepted word
# =====================================================================================================================================================
if [ "$MODE" = rollback ]; then
  check_local_scripts
  other=$((3 - N)); [ ! -e "$STATE/accepted-n$other" ] || say "NODE${other}_IS_ON_BUNDLE7 run b7-node.sh rollback $other too, so that both nodes run one release"
  reach || { FIN_RC=1; finish 'NODE_UNREACHABLE nothing was done'; }
  stage || { FIN_RC=1; finish 'STAGE_FAILED the node scripts could not be staged or their hashes differ'; }
  # only from here: a node that could not be reached keeps its accepted word
  rm -f "$STATE/accepted-n$N" "$STATE/baseline-n$N.ok"
  : > "$STATE/due-n$N"        # this node's processes change: its baseline step is due (b7-baseline.sh tolerates its lines in the other node's step until then)
  timer_pin || say 'ROLLBACK_PIN_NOT_WRITTEN the dead-man retry cannot be armed; the rollback goes on'
  do_rollback ROLLBACK_ASKED
fi

# =====================================================================================================================================================
# run N
# =====================================================================================================================================================
: > "$FIND"
stop0() { FIN_RC=1; finish "$*"; }                                  # before anything on this node is touched
# from the ship to the upgrade nothing of the node changed but the store: the rollback decides "not needed", removes it, checks the node and stops the timers
untouched_stop() { say "UNTOUCHED $1"; do_rollback "$1"; }

# ---- node1 only after node2: its accepted word of this build, and a baseline step of this night, which reads what node2 runs now. The accepted word has no age of
# its own: after a night that ended with only node2 on bundle 7, node1 follows later on the same word and a fresh baseline step.
marker_ok() { [ "$(sed -n 's/^tree=//p' "$1" 2> /dev/null)" = "$B7_TREE" ] && e=$(sed -n 's/^epoch=//p' "$1") && case $e in ''|*[!0-9]*) false;; *) [ $(( $(now) - e )) -le 21600 ];; esac; }
if [ "$N" = 1 ]; then
  # asked again after node1 was accepted: nothing is done, and node2 in particular stays where it is
  ! grep -q -x "tree=$B7_TREE" "$STATE/accepted-n1" 2> /dev/null || stop0 'NODE1_ALREADY_ACCEPTED nothing was done'
  grep -q -x "tree=$B7_TREE" "$STATE/accepted-n2" 2> /dev/null || stop0 'NODE2_NOT_ACCEPTED node2 has no accepted word of this build: node1 is not touched'
  marker_ok "$STATE/baseline-n2.ok" || stop0 'NODE2_BASELINE_NOT_DONE run b7-baseline.sh 2 first: node1 is not touched'
fi

check_local_scripts
# the hub's slot numbers decide whose row and whose pair slot are judged, so they are pins and not a state file
SLOT_N1=${SLOT_N1:-}; SLOT_N2=${SLOT_N2:-}
[ -n "$SLOT_N1" ] && [ -n "$SLOT_N2" ] || stop0 'NO_SLOTS pins-b7.env holds no SLOT_N1 and SLOT_N2'
slot=$SLOT_N1; oslot=$SLOT_N2; [ "$N" = 2 ] && { slot=$SLOT_N2; oslot=$SLOT_N1; }
D01STATE=$HERE/srvtest-b7/state; [ "$PROOF" = 1 ] && D01STATE=${B7_D01_STATE:-$D01STATE}
for k in 1 2; do [ -s "$D01STATE/ca-zoneA-n$k.pem" ] || stop0 "NO_ZONEA_CA srvtest-b7/state/ca-zoneA-n$k.pem is missing (b7-baseline.sh prep copies it)"; done
srvtest_check() { srv_pin_ok && ( cd "$HERE/srvtest-b7" && bash check.sh "$SRVTEST_ANCHOR" 2> /dev/null | grep -q '^CHECK_OK' ); }
[ "$PROOF" = 1 ] && [ -n "${B7_OVERRIDES:-}" ] && . "$B7_OVERRIDES"
srvtest_check || stop0 SRVTEST_NOT_PINNED
# from here the kit is the reviewed one, and an end of run 1 decides about node2 (couple_decide). Before this line nothing is done to either node.
[ "$N" != 1 ] || COUPLED=1

# The panel's clock. Each run has two limits (UTC): the latest start, and the latest moment its upgrade may begin. About three minutes of reads, the ship and the
# timers lie between the two, so one limit for both would let a run that started in time ship, arm and then end untouched on a healthy system.
#   run 2  starts by (time), upgrades by (time): its run and its baseline step (about 30 min, more with a slow NTS source) then leave run 1 its time
#   run 1  starts by (time), upgrades by (time): after (time) nothing of node1 is changed
panel_hhmm() { local v i; for i in 1 2 3; do v=$(PT=20 pssh 'date -u +%H%M' < /dev/null 2> /dev/null | tr -d ' \r\n'); case $v in [0-2][0-9][0-5][0-9]) echo "$v"; return 0;; esac; [ "$i" = 3 ] || dsleep 5; done; }
clock_gate() { # clock_gate STOPFUNCTION start|upgrade
  local v last what
  case $2 in
  start) what=starts; last=120; [ "$N" = 2 ] || last=215;;
  *) what='is upgraded'; last=135; [ "$N" = 2 ] || last=220;;
  esac
  v=$(panel_hhmm)
  [ -n "$v" ] || { "$1" 'CLOCK_UNREAD the panel time could not be read'; return; }
  { [ $((10#$v)) -ge 100 ] && [ $((10#$v)) -le "$last" ]; } || "$1" "OUTSIDE_WINDOW node$N $what from 01:00 to 0${last:0:1}:${last:1:2}Z, the panel reads $v"
}
clock_gate stop0 start

# ---- the srvtest adapters
d01_snap() { ( cd "$HERE/srvtest-b7" && SRV_STATE="$D01STATE" SRV_LOGDIR="$HERE/srvtest-b7/logs" bash d01-domain-snap.sh snap "$1" __LAB_ZONE__ zoneA ) 2>&1; }
# bounded like every other call: ConnectTimeout does not cover a session that is up and then loses its packets
bracket() { local h; for h in "$@"; do timeout 30 "${SSH_BIN:-ssh}" "${SSHO[@]}" "$h" true < /dev/null > /dev/null 2>&1 || return 1; done; return 0; }
enc_http() { # enc_http IP: DoT and DoH, asked from the panel. The DoH name is inside the live zone: bundle 7 answers 421 for any other
  PT=90 pssh "ip=$1; N=ns1.__LAB_ZONE__; Q=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE
    dd=\$(timeout 20 dig +tls +time=5 +tries=1 @\$ip -p 853 example.com A 2>&1 | sed -n 's/.*status: \\([A-Z]*\\),.*/\\1/p' | head -1)
    al=\$(echo | timeout 20 openssl s_client -connect \$ip:443 -servername \$N -alpn h2,http/1.1 2>&1 | sed -n 's/^ALPN protocol: //p' | head -1)
    c=\$(curl -s -o /dev/null -k --http2 --max-time 15 --resolve \$N:443:\$ip -w '%{http_code} h%{http_version}' \"https://\$N/dns-query?dns=\$Q\" 2>/dev/null)
    echo \"dot_dig=\$dd\"; echo \"doh_alpn=\$al\"; echo \"doh_http=\${c:-none}\"" < /dev/null 2> /dev/null
}
[ "$PROOF" = 1 ] && [ -n "${B7_OVERRIDES:-}" ] && . "$B7_OVERRIDES"
. "$HERE/b7-enc.sh"

pairgate() { # pairgate_once, again while the panel could not be read
  local i
  for i in 1 2 3; do
    pairgate_once && return 0
    [ "$PAIR_RESULT" = unread ] || return 1
    [ "$i" = 3 ] || dsleep 10
  done
  return 1
}
pairgate_once() { # runs p4b-pairgate on the panel; classifies PAIR_NOT_NORMAL by the node it names
  local raw rc line s1 s2 name bad1 bad2 bt bo
  raw=$(PT=120 pssh "${HELP}bash /root/stage/p4b-pairgate.sh" < /dev/null 2>&1; echo "@@rc=$?"); rc=${raw##*@@rc=}; raw=$(printf '%s' "${raw%@@rc=*}" | rd)
  [ -z "$raw" ] || printf '%s\n' "$raw"
  if [ "$rc" = 0 ] && printf '%s\n' "$raw" | grep -q '^PAIR_NORMAL'; then return 0; fi
  case $rc in 255|124) PAIR_RESULT=unread; return 1;; esac
  if printf '%s\n' "$raw" | grep -q '^PLAIN_NOT_REFUSED'; then
    name=$(printf '%s\n' "$raw" | sed -n 's/^PLAIN_NOT_REFUSED //p' | head -1)
    if [ "$name" = "$THIS" ]; then PAIR_RESULT=this; elif [ "$name" = "$OTHER" ]; then PAIR_RESULT=other; else PAIR_RESULT=none; fi; return 1
  fi
  line=$(printf '%s\n' "$raw" | grep -E '^[0-9]:w=' | tail -1)
  s1=$(printf '%s\n' "$line" | tr ' ' '\n' | grep -E "^${SLOT_N1}:" | head -1); s2=$(printf '%s\n' "$line" | tr ' ' '\n' | grep -E "^${SLOT_N2}:" | head -1)
  bad1=0; bad2=0; [ "$s1" = "${SLOT_N1}:w=false,h=false,r=false" ] || bad1=1; [ "$s2" = "${SLOT_N2}:w=false,h=false,r=false" ] || bad2=1
  if [ "$N" = 1 ]; then bt=$bad1; bo=$bad2; else bt=$bad2; bo=$bad1; fi
  if [ "$bt" = 1 ]; then PAIR_RESULT=this; elif [ "$bo" = 1 ]; then PAIR_RESULT=other; else PAIR_RESULT=none; fi
  return 1
}
pair_rec() {
  pairgate && return 0
  case $PAIR_RESULT in
  this) rec P PAIR_NOT_NORMAL 'the non-normal slot is this node'"'"'s';;
  other) rec E PAIR_NOT_NORMAL 'only the other node'"'"'s slot is not normal';;
  unread) rec A MEASURE_PATH_FAILED 'the pair gate could not be read (ssh lost)';;
  *) rec A PAIR_NOT_NORMAL 'no slot is named';;
  esac
  return 1
}

# ---- the hub's own record. HB: unread (panel, database or no row), stale (a row was read and is not a fresh bundle 7 one) or fresh
hb_read() { # hb_read VERSION: hb_read_once, again while the row is unread
  local i
  for i in 1 2 3; do hb_read_once "$1"; [ "$HB" = unread ] || return 0; [ "$i" = 3 ] || dsleep 10; done
}
hb_read_once() { # hb_read_once VERSION: HB, HAGE, OAGE, HISO, HQUAR, HDROP
  local raw hrc hb
  raw=$(PT=30 pssh "${HELP}{ . /root/stage/p4b.sh; psqlro \"select version_info->>'node_version', version_info->>'root_version', (last_heartbeat_at > to_timestamp($E)), extract(epoch from now() - last_heartbeat_at)::int, (select extract(epoch from now() - last_heartbeat_at)::int from ctrlz.nodes where slot=$oslot and status='active'), version_info->>'isolated', version_info->>'quarantined', version_info->>'spool_dropped_rows' from ctrlz.nodes where slot=$slot and status='active'\"; }" < /dev/null 2> /dev/null; echo "@@rc=$?")
  hrc=${raw##*@@rc=}; hb=$(printf '%s' "${raw%@@rc=*}" | tr -d '\r' | tail -1)
  HB=unread; HAGE=''; OAGE=''; HISO=''; HQUAR=''; HDROP=''
  if [ "$hrc" = 0 ] && printf '%s\n' "$hb" | grep -q -E '^[^|[:space:]]+[|][^|[:space:]]*[|][tf][|][0-9]+[|][0-9]*[|][a-z]*[|][0-9]*[|][0-9]*$'; then
    HB=stale
    IFS='|' read -r _ _ _ HAGE OAGE HISO HQUAR HDROP <<EOT
$hb
EOT
    case $hb in "$1|2|t|"*) [ "$HAGE" -lt 120 ] && HB=fresh;; esac
  fi
}
hb_wait() { # hb_wait: up to 120 s for a fresh row of bundle 7. A row stale BY AGE while the other node's row is stale too says nothing about this node (the hub path)
  local hend
  if [ "$E" -le 0 ]; then rec A MEASURE_PATH_FAILED 'HB_UNREAD the heartbeat cannot be judged without E'; return; fi
  hend=$(( $(now) + 120 ))
  while :; do hb_read "$BV"; [ "$HB" != fresh ] || break; [ "$(now)" -lt "$hend" ] || break; dsleep 15; done
  case $HB in
  fresh) say HB_FRESH_AFTER_UPGRADE;;
  stale)
    if [ "$HAGE" -ge 120 ] && { [ -z "$OAGE" ] || [ "$OAGE" -ge 120 ]; }; then
      rec A MEASURE_PATH_FAILED "HB_PATH this node's row is ${HAGE} s old and the other node's ${OAGE:-not read} s: the hub or the path to it is stale"
    else
      rec P NO_HEARTBEAT "the hub has a heartbeat row of this node that is stale or not $BV with root 2 after the upgrade, while the hub itself is alive"
    fi;;
  *) rec A MEASURE_PATH_FAILED 'HB_UNREAD the hub row of this node could not be read in 120 s';;
  esac
}
# free DNS counter batches of this node that the panel accepted since WHEN (a SQL timestamp expression); empty = unread
free_count() {
  local i c=''
  for i in 1 2 3; do c=$(free_count_once "$1"); [ -z "$c" ] || break; [ "$i" = 3 ] || dsleep 10; done
  [ -z "$c" ] || echo "$c"
}
free_count_once() {
  PT=30 pssh "${HELP}{ . /root/stage/p4b.sh; psqlro \"select count(*) from ctrlz.free_dns_counter_batches b join ctrlz.nodes n on n.id = b.node_id where n.slot=$slot and n.status='active' and b.received_at > $1\"; }" < /dev/null 2> /dev/null | tr -d ' \r' | tail -1 | grep -E '^[0-9]+$' || true
}

# =====================================================================================================================================================
say "B7_RUN node$N BV=$BV commit=${NODE_COMMIT:0:7} THIS=<this> OTHER=<other>"
# 1 the pair. In run 1 a slot that is read as not normal for node2 alone is a finding about node2.
pairgate || { [ "$N" != 1 ] || [ "$PAIR_RESULT" != other ] || NODE2_BAD=1; stop0 PAIR_NOT_NORMAL; }
# 2 the node is on bundle 5, and its floor allows 7
v() { printf '%s\n' "$st" | sed -n "s/^$1=//p" | head -1; }
for i in 1 2 3; do
  st=$(nssh 'cd /etc/ctrlz/versions && echo "floor=$(cat node 2>/dev/null)"; echo "running=$(cat node.running 2>/dev/null)"; echo "failed=$(cat node.failed 2>/dev/null | tr "\n" " ")"; echo "node=$(sha256sum /usr/local/bin/ctrlz-node | cut -c1-64)"; echo "verify=$(sha256sum /usr/local/sbin/ctrlz-verify | cut -c1-64)"' < /dev/null 2> /dev/null)
  [ -z "$(v verify)" ] || break
  [ "$i" = 3 ] || dsleep 5
done
[ -n "$(v verify)" ] || stop0 'NODE_UNREAD the versions of the node could not be read'
[ "$(v node)" = "$B7_OLD_NODE" ] && [ "$(v verify)" = "$B7_OLD_VERIFY" ] || stop0 NODE_NOT_ON_BUNDLE5
# node1 was never upgraded (floor 5); node2 took bundle 6 and went back (floor 6). Bundle 5's binary takes `upgrade 7` from both. A floor of 7 is an upgrade of this
# bundle that went back, and only a bundle 8 can follow it.
case $(v floor) in 5|6) ;; *) stop0 "NODE_FLOOR_IS_$(v floor) bundle 5 refuses \`upgrade 7\` above a floor of 6: a node that went back from bundle 7 needs a signed bundle 8";; esac
usual=5; [ "$N" = 1 ] || usual=6
[ "$(v floor)" = "$usual" ] || say "NOTE_FLOOR node$N reads floor $(v floor), the night was planned on floor $usual"
case $(v running) in ''|5) ;; *) stop0 NODE_NOT_ON_BUNDLE5;; esac
# bundle 7's agent will not take a version listed here from the panel; bundle 5 writes no such list, so a 7 in it means somebody was here
case " $(v failed) " in *' 7 '*) stop0 'NODE_FAILED_LIST_HAS_7 read /etc/ctrlz/versions/node.failed before anything';; esac
say "NODE_ON_BUNDLE5 floor=$(v floor) failed-list=[$(v failed)]"
stage || stop0 'STAGE_FAILED the node scripts could not be staged or their hashes differ'
# node2 is on bundle 7 and healthy before node1 is prepared. It may have no timer any more (an earlier run 1 kept it); one is armed again before node1 is changed.
if [ "$N" = 1 ]; then
  TN=2; node_truth; TN=1
  if ! { [ "$TRUTH_OK" = 1 ] && [ "$(tf pair)" = 7/b7 ] && [ "$(tf units)" = none ] && [ "$(tf rbsvc)" = none ]; }; then
    [ "$TRUTH_OK" != 1 ] || [ "$(tf units)" = none ] || NODE2_BAD=1
    stop0 "NODE2_NOT_READY ${TRUTH:-unread}"
  fi
fi
# 3 the encrypted transports before anything is touched; the values and the leaf serials of this run are what the later reads are compared with
rm -f "$STATE"/enchttp-b7-pre-*.txt "$STATE"/serial-b7-pre-n*.txt
enc_gate "n${N}pre" || {
  # node2 missed in every read that could be judged: a finding about node2, not a lost read
  [ "$N" != 1 ] || [ "$ENC_NOTUNREAD" = 0 ] || [ "$ENC_OTHER_CLEAN" = 1 ] || NODE2_BAD=1
  stop0 'ENC_PRE_UNREAD no complete read in three; nothing is touched'
}
for ip in "$THIS" "$OTHER"; do cp "$STATE/enchttp-b7-n${N}pre-r$ENC_LASTR-$ip.txt" "$STATE/enchttp-b7-pre-$ip.txt"; done
for k in 1 2; do
  cp "$D01STATE/zone-b7-n${N}pre-r$ENC_LASTR-n$k.env" "$STATE/serial-b7-pre-n$k.txt" 2> /dev/null
  [ -n "$(serial_of "$STATE/serial-b7-pre-n$k.txt")" ] || stop0 "ENC_PRE_UNREAD no leaf serial of node$k; nothing is touched"
done
say ENC_PRE_OK
# 4 the baselines, the panel's view before, and the bound of the upgrade unit
again b7-nodechk.sh pre; [ "$PRC" = 0 ] && printf '%s\n' "$POUT" | grep -q '^NODECHK_PRE_B7' || stop0 NODECHK_PRE_FAILED
E=0; hb_read 1.14.0
[ "$HB" != unread ] || stop0 'HUB_ROW_UNREAD the panel could not be read; nothing is touched'
QPRE=${HQUAR:-0}
FREE24=$(free_count "now() - interval '24 hours'")
[ -n "$FREE24" ] || stop0 'UPLOAD_PATH_UNREAD the panel could not count the counter batches; nothing is touched'
[ "$FREE24" != 0 ] || say 'NOTE_NO_COUNTER_BATCHES_IN_24H the upload check judges only the spool'
again b7-upgrade.sh preflight
printf '%s\n' "$POUT" | grep -q '^UPGRADE_BOUND_PROVEN' || stop0 'UPGRADE_BOUND_NOT_APPLIED nothing is shipped and no timer is armed'
clock_gate stop0 upgrade
# ---- from here on a failure before the upgrade is "untouched"
ARMED=1
# 5 the ship, then the proof that the way back will pass bundle 7's check
ship_raw=$(N=$N timeout 900 bash "$HERE/b7-ship.sh" 2>&1); ship_rc=$?; printf '%s\n' "$ship_raw" | rd
timer_pin || stop0 'ROLLBACK_PIN_NOT_WRITTEN the node was not changed beyond the store'
if [ "$ship_rc" != 0 ] || ! printf '%s\n' "$ship_raw" | grep -q '^TREE_HASH_EQUAL' || ! printf '%s\n' "$ship_raw" | grep -q '^FILE_HASHES_EQUAL'; then untouched_stop "SHIP_FAILED_NODE$N"; fi
again b7-nodechk.sh kept5
printf '%s\n' "$POUT" | grep -q '^KEPT5_OK' || untouched_stop KEPT5_BAD
# 6 the first timer, armed before the first change
pinned b7-timers.sh arm 45
if ! printf '%s\n' "$POUT" | grep -q '^ROLLBACK_TIMER_ARMED'; then
  # a lost answer says nothing about the node, and the lost call may even have armed a timer: rearm arms a fresh one, stops every other and repeats a lost call
  case $PRC in
  255|124) { reach && rearm 45; } || untouched_stop ROLLBACK_TIMER_NOT_ARMED;;
  *) untouched_stop ROLLBACK_TIMER_NOT_ARMED;;
  esac
fi
# node2's couple timer is renewed so that it cannot fire during node1's upgrade and soak
if [ "$N" = 1 ]; then TN=2 rearm 60 || { TN=1; untouched_stop COUPLE_TIMER_NOT_ARMED; }; TN=1; fi
# 8 the probe on the panel (40 lines, 5 s apart). It runs on in the background and writes a marker when it has ended; step 18 reads the file only then. On
# (date) the driver read it 165 s after the start, a probe of 40 lines needs about 204 s, and 33 lines sent a healthy node2 back.
PROBE=/root/stage/p6/probe-b7-n$N.txt
t0=$(pretry 'date -u +%s' | tr -d ' \r\n'); case $t0 in ''|*[!0-9]*) DAY0=0;; *) DAY0=$((t0 / 86400 * 86400));; esac
# only the probe goes to the background, inside a group: `HELP && nohup ... &` would keep sshd's pipes open for the whole probe
probe_start 40 "$PROBE" || untouched_stop PROBE_NOT_STARTED
# 9 the upgrade, alone, bounded. The clock is asked once more, against the upgrade's own limit: the ship can be slow
clock_gate untouched_stop upgrade
: > "$STATE/due-n$N"         # from here on this node's processes change, however the run ends
UPG_STARTED=1
NT=900 pinned b7-upgrade.sh
UPRC=$PRC; UPOUT=$POUT
T9=$(PT=20 pretry 'date +%s' | tr -d ' \r\n'); case $T9 in ''|*[!0-9]*) T9=-;; esac
read_e() {
  local i v
  E=0
  v=$(printf '%s\n' "$UPOUT" | sed -n 's/^UPGRADE_EPOCH \([0-9][0-9]*\)$/\1/p' | tail -1)
  case $v in ''|*[!0-9]*) ;; *) if [ "$v" -gt 0 ]; then E=$v; return 0; fi;; esac
  for i in 1 2 3; do
    v=$(nssh 'cat /root/stage/upgrade7.epoch' < /dev/null 2> /dev/null | tr -d ' \r\n')
    case $v in ''|*[!0-9]*) ;; *) if [ "$v" -gt 0 ]; then E=$v; return 0; fi;; esac
    [ "$i" = 3 ] || dsleep 5
  done
  return 1
}
read_e
if [ "$UPRC" != 0 ]; then
  st=$(printf '%s\n' "$UPOUT" | sed -n 's/^UPGRADE_STATE //p' | tail -1)
  if printf '%s\n' "$UPOUT" | grep -q '^UPGRADE_BOUND_NOT_PROVEN'; then untouched_stop "NODE${N}_UPGRADE_FAILED UPGRADE_BOUND_NOT_PROVEN"; fi
  UNKNOWN9=0
  if [ -z "$st" ] || [ "$UPRC" = 255 ] || [ "$UPRC" = 124 ]; then
    UNKNOWN9=1
    reach || { FIN_RC=1; finish 'NODE_UNREACHABLE after the upgrade started; the timer on the node takes it back'; }
    again b7-upgrade.sh state
    st=$(printf '%s\n' "$POUT" | sed -n 's/^UPGRADE_STATE //p' | tail -1)
    [ "$E" -gt 0 ] || read_e
  fi
  if [ "$st" = 'versions=5 binary=old' ]; then untouched_stop "NODE${N}_UPGRADE_FAILED"; fi
  POST9=1
  if [ "$UNKNOWN9" = 1 ] && [ "$st" = 'versions=7 binary=b7' ]; then rec N SSH_LOST "ssh returned $UPRC in the upgrade but the node reads '$st': it completed"
  else rec P "NODE${N}_UPGRADE_FAILED" "the state is '${st:-unread}': half-applied or unknown"; fi
fi
POST9=1
say "UPGRADE_DONE E=$E"
[ "$E" -gt 0 ] || rec A PROBE_INCOMPLETE 'E (the upgrade epoch) could not be read'
# ---- collect
# 11 verify (settles first; every check runs)
NT=300 reread 11 b7-verify.sh "$BV" || true
VRC=$PRC
ingest "$POUT"
if [ "$VRC" != 0 ] && ! printf '%s\n' "$POUT" | grep -q '^GATE_FAIL '; then rec A VERIFY_UNCLASSIFIED "b7-verify.sh exited $VRC with no GATE_FAIL line"; fi
# guard_gate STEP: the firewall guard, after the upgrade and again after the soak
guard_gate() {
  if ! reread "$1" b7-nodechk.sh guard; then :
  elif printf '%s\n' "$POUT" | grep -q '^NFT_GUARD_STEADY'; then :
  elif printf '%s\n' "$POUT" | grep -q '^NFT_HEAL_LOOP'; then rec P NFT_HEAL_LOOP "$(printf '%s\n' "$POUT" | grep '^NFT_HEAL_LOOP' | head -1)"
  elif printf '%s\n' "$POUT" | grep -q '^NFT_FAILED'; then rec P NFT_FAILED 'an nft_failed alert since the upgrade'
  elif printf '%s\n' "$POUT" | grep -q '^NFT_REAPPLIED'; then rec A NFT_REAPPLIED 'the table changed once in the first window and then held'
  else rec A NFT_NOT_STEADY "the guard gave no steady verdict (rc $PRC)"; fi
}
# 13 the firewall guard
guard_gate 13
# units_gate STEP: every unit active, after the upgrade and again after the soak
units_gate() {
  if ! reread "$1" b7-nodechk.sh units; then :
  elif printf '%s\n' "$POUT" | grep -q '^UNITS_ACTIVE'; then :
  elif printf '%s\n' "$POUT" | grep -q '^UNIT_DOWN'; then rec P UNIT_DOWN "$(printf '%s\n' "$POUT" | grep '^UNIT_DOWN' | head -1)"
  else rec A MEASURE_PATH_FAILED "the units read printed no verdict (rc $PRC)"; fi
}
# 14 the units
units_gate 14
# 15 s05, bracketed over the three aliases
if ! srvtest_check; then rec A SRVTEST_NOT_PINNED 'srvtest-b7 differs from its pin after the upgrade'; else
  # a read whose ssh bracket failed says nothing: it is taken again before it counts
  for i in 1 2 3; do
    b15=0; bracket ctrlz-panel ctrlz-node1 ctrlz-node2 || b15=1
    s5raw=$( ( cd "$HERE/srvtest-b7" && SRV_STATE="$D01STATE" SRV_LOGDIR="$HERE/srvtest-b7/logs" bash s05-unbound-e2e.sh ) 2>&1 ); s5rc=$?; s5=$(printf '%s\n' "$s5raw" | rd)
    bracket ctrlz-panel ctrlz-node1 ctrlz-node2 || b15=1
    [ "$b15" = 1 ] || break
    [ "$i" = 3 ] || dsleep 20
  done
  printf '%s\n' "$s5" | mask > "$STATE/s05-b7-n$N.txt"
  ON=$((3 - N))
  if [ "$b15" = 1 ]; then rec A MEASURE_PATH_FAILED 'the ssh bracket around s05 failed'
  elif [ "$s5rc" = 0 ] && ! printf '%s\n' "$s5" | grep -q -E '^ +BAD '; then say UNBOUNDE2E_OK
  else
    t=$(printf '%s\n' "$s5" | grep -c -E "^ +BAD  n$N" || true); o=$(printf '%s\n' "$s5" | grep -c -E "^ +BAD  n$ON" || true)
    if [ "$t" -gt 0 ] && [ "$o" -gt 0 ]; then rec A MEASURE_PATH_FAILED 'lines of both nodes fail in s05'
    elif [ "$t" -gt 1 ]; then rec P UNBOUNDE2E_FAIL "$t failing lines name this node and none names the other"
    elif [ "$t" -gt 0 ]; then rec A UNBOUNDE2E_FAIL 'one failing line names this node'
    elif [ "$o" -gt 0 ]; then rec E UNBOUNDE2E_FAIL 'only the other node'"'"'s lines fail'
    else rec A UNBOUNDE2E_FAIL 'no failing line names a node'; fi
  fi
fi
# 16 the heartbeat
hb_wait
# 17 NTS
if ! NT=700 reread 17 b7-nodechk.sh nts; then :
elif printf '%s\n' "$POUT" | grep -q '^NTS_BACK'; then :
elif printf '%s\n' "$POUT" | grep -q '^NTS_NOT_BACK'; then rec E NTS_NOT_BACK "$(printf '%s\n' "$POUT" | grep '^NTS_NOT_BACK' | head -1)"
else rec A MEASURE_PATH_FAILED "the NTS read printed no verdict (rc $PRC)"; fi
probe_read() { # the findings of b7-probe.sh become findings of the run; a reader that judged nothing is an A, never a pass
  local pr=$1 ff=$2 l c w t nc nf ok
  printf '%s\n' "$pr" | grep -E '^(PROBE_COUNTS|PROBE_OK|SOAK_OK)' || true
  printf '%s\n' "$pr" | while IFS= read -r l; do case $l in FINDING\ *) echo "${l#FINDING }";; esac; done > "$ff"
  nc=$(printf '%s\n' "$pr" | grep -c -E '^PROBE_COUNTS .*(lines=[0-9]+|unjudged=1)' || true)
  ok=$(printf '%s\n' "$pr" | grep -c -E '^(PROBE_OK|SOAK_OK)$' || true)
  nf=$(grep -c . "$ff" || true)
  while read -r c w t; do rec "$c" "$w" "$t"; done < "$ff"
  if [ "$nc" = 0 ] || { [ "$ok" = 0 ] && [ "$nf" = 0 ]; }; then rec A PROBE_INCOMPLETE 'the probe reader printed no verdict'; fi
}
# 18 the probe of the upgrade, split per line with the gap window
probe_wait 40 "$PROBE" || true
PT=60 pretry "cat $PROBE" | tr -d '\r' > "$STATE/probe-b7-n$N.txt"
mt=$(pretry "stat -c %Y $PROBE" | tr -d ' \r\n'); case $mt in ''|*[!0-9]*) mt=-;; esac
probe_read "$(bash "$HERE/b7-probe.sh" gap "$STATE/probe-b7-n$N.txt" "$THIS" "$OTHER" 40 "$DAY0" "$E" "$T9" "$mt")" "$STATE/probe-b7-n$N.findings"
pair_rec
# 19 the encrypted transports after the upgrade
enc_phase "n${N}post"
# 20 the soak's own timers; without them the soak is skipped (an older timer could fire inside it). In run 1 node2's couple timer is set again too: it was last
# set before node1's upgrade, and slow reads since then can bring its end onto node1's, so that a driver that dies in the soak would leave both nodes going back,
# and restarting DNS, at the same time. 45 against 25 keeps node1 first and node2 well after it.
soak_timers() {
  rearm 25 || { rec A REARM_FAILED 'the soak timer could not be armed: the soak is skipped'; return 1; }
  [ "$N" = 1 ] || return 0
  if ! TN=2 rearm 45; then TN=1; rec A COUPLE_TIMER_NOT_ARMED "node2's couple timer could not be renewed for the soak: the soak is skipped"; return 1; fi
  TN=1
}
# free_gate WHEN: plain queries to this node's free address, asked from the panel, one of which must be answered NOERROR. dig ends with 0 on a SERVFAIL or a REFUSED
# too, so its status is read: a node whose free Unbound is broken replies to every question.
free_gate() {
  local fq
  fq=$(PT=60 pretry "for i in 1 2 3 4 5; do dig +time=2 +tries=1 @$FREE example.com A 2>&1 | grep -q 'status: NOERROR' && echo FREEQ_OK; sleep 1; done")
  printf '%s\n' "$fq" | grep -q FREEQ_OK || rec A FREE_QUERY_FAILED "no query to the free address of this node was answered NOERROR $1"
}
if soak_timers; then
  reread 20 b7-nodechk.sh pids save || true
  printf '%s\n' "$POUT" | grep -q '^PIDS_SAVED' || rec A MEASURE_PATH_FAILED 'the process ids could not be read before the soak'
  # plain queries to this node's free address, so that there is a counter batch the panel must accept
  FREE=$( . "$HERE/srvtest-b7/lib.sh" > /dev/null 2>&1; free_ip "n$N" 2> /dev/null )
  free_gate 'before the soak'
  # 21 the soak probe, 120 lines, ten minutes
  SOAK_PROBE=/root/stage/p6/probe-b7-n$N-soak.txt
  SOAK_AT=$(now)
  # the marker is waited for even when no start call answered: its token proves a probe of this run. With neither, there is no file to judge.
  started=1; probe_start 120 "$SOAK_PROBE" || started=0
  ended=1; probe_wait 120 "$SOAK_PROBE" || ended=0
  # ten minutes at least, whatever the probe did: the process ids, the spools and the hub row read after it speak about that time
  until [ $(( $(now) - SOAK_AT )) -ge 620 ]; do dsleep 20; done
  # 22 the soak read
  if [ "$started$ended" = 00 ]; then rec A PROBE_INCOMPLETE 'the soak probe did not start'
  else
    PT=60 pretry "cat $SOAK_PROBE" | tr -d '\r' > "$STATE/probe-b7-n$N-soak.txt"
    probe_read "$(bash "$HERE/b7-probe.sh" soak "$STATE/probe-b7-n$N-soak.txt" "$THIS" "$OTHER" 120)" "$STATE/probe-b7-n$N-soak.findings"
  fi
  enc_phase "n${N}soak"
  pair_rec
  if ! reread 22 b7-nodechk.sh pids check; then :
  elif printf '%s\n' "$POUT" | grep -q '^PIDS_STEADY'; then :
  elif printf '%s\n' "$POUT" | grep -q '^PIDS_CHANGED'; then rec P UNIT_RESTARTED "$(printf '%s\n' "$POUT" | grep '^PIDS_CHANGED' | head -1)"
  else rec A MEASURE_PATH_FAILED 'the process ids could not be judged after the soak'; fi
  # the upload check: the spools drain on the node and the panel accepted a counter batch
  if ! reread 22 b7-nodechk.sh spool "$E"; then :
  elif printf '%s\n' "$POUT" | grep -q '^SPOOL_DRAINED'; then :
  elif printf '%s\n' "$POUT" | grep -q '^SPOOL_STUCK'; then rec A SPOOL_STUCK "$(printf '%s\n' "$POUT" | grep '^SPOOL_STUCK' | head -1)"
  else rec A MEASURE_PATH_FAILED 'the spool could not be judged'; fi
  c=$(free_count "to_timestamp($E)")
  if [ -z "$c" ]; then rec A MEASURE_PATH_FAILED 'the panel could not count the counter batches after the soak'
  elif [ "$c" -ge 1 ]; then say "UPLOAD_ACCEPTED batches=$c"
  elif [ "$FREE24" != 0 ]; then rec A UPLOAD_NOT_ACCEPTED 'the panel accepted no counter batch of this node since the upgrade'; fi
  # the hub's view after the soak: still fresh, not isolated, no new quarantine, no dropped log rows
  hb_read "$BV"
  if [ "$HB" != fresh ]; then rec A HEARTBEAT_NOT_FRESH "after the soak the hub row is $HB"
  else
    [ "$HISO" = false ] || rec P ISOLATED 'the node reports that no upstream answers'
    [ "${HQUAR:-0}" -le "$QPRE" ] 2> /dev/null || rec E QUARANTINE_GREW "quarantined went from $QPRE to $HQUAR"
    [ "${HDROP:-0}" = 0 ] || rec A SPOOL_DROPPED "spool_dropped_rows is $HDROP"
  fi
  # the free path, the units, the journal and the firewall guard once more, last of all: a unit that died and an alert raised during the soak fail no probe of the
  # zone, so without these reads an unhealthy node would be kept. The classes are those of steps 11, 13 and 14.
  free_gate 'after the soak'
  units_gate 22
  if reread 22 b7-verify.sh journal; then
    ingest "$POUT"
    if ! printf '%s\n' "$POUT" | grep -q -x 'NODE_B7_JOURNAL_OK' && ! printf '%s\n' "$POUT" | grep -q '^GATE_FAIL '; then rec A VERIFY_UNCLASSIFIED "the journal scan after the soak gave no verdict (rc $PRC)"; fi
  fi
  guard_gate 22
else
  say SOAK_SKIPPED
fi

# =====================================================================================================================================================
# 23 the decision
say "FINDINGS rank=$RANK words:$WORDS"
accept_marker() { printf 'tree=%s\nepoch=%s\n' "$B7_TREE" "$(now)" > "$STATE/accepted-n$N"; }
if [ "$RANK" = 0 ] && [ "$N" = 2 ]; then
  # minutes to (time), the latest moment node1 may still follow plus its run
  v=$(panel_hhmm); m=90; [ -z "$v" ] || m=$(( 195 - (10#${v:0:2} * 60 + 10#${v:2:2}) )); [ "$m" -ge 45 ] || m=45; [ "$m" -le 135 ] || m=135
  if rearm "$m"; then
    accept_marker; ARMED=0; ACCEPTED=1
    say "COUPLE_TIMER node2 goes back by itself in $m minutes unless run 1 accepts node1"
    FIN_RC=0; finish NODE_B7_ACCEPTED
  fi
  rec A COUPLE_TIMER_NOT_ARMED 'node2 cannot be kept without the timer that takes it back if node1 does not follow'
elif [ "$RANK" = 0 ]; then
  # node1 first: node2's couple timer stays until node1 is kept for certain
  kept=0
  if try_disarm; then kept=1
  else
    if printf '%s\n' "$POUT" | grep -q '^DISARM_TOO_LATE'; then FIN_RC=1; finish "DISARM_TOO_LATE $(printf '%s\n' "$POUT" | grep '^NODE_TRUTH ' | tail -1)"; fi
    node_truth
    if [ "$TRUTH_OK" != 1 ]; then FIN_RC=1; finish 'DISARM_UNKNOWN node1 cannot be read: it is kept, or its own timer takes it back'
    # guard=off too: a disarm that could not remove the boot guard (DISARM_FAILED_GUARD) reads the same otherwise, and the next reboot would send node1 back
    elif [ "$(tf pair)" = 7/b7 ] && [ "$(tf timers)" = none ] && [ "$(tf units)" = none ] && [ "$(tf rbsvc)" = none ] && [ "$(tf markers)" = none ] && [ "$(tf guard)" = off ]; then
      say "DISARM_HAD_TAKEN_EFFECT $TRUTH"; kept=1
    else rec A DISARM_FAILED "node1 reads $TRUTH"; fi
  fi
  if [ "$kept" = 1 ]; then
    ARMED=0; accept_marker; ACCEPTED=1
    TN=2
    if ! try_disarm; then
      node_truth
      say "NODE2_COUPLE_TIMER_NOT_DISARMED node1 is kept on bundle 7; node2: $(timer_read). If node2 goes back the pair is mixed (Plan.md D203 (3)); node1 is not sent back for it"
    fi
    TN=1
    FIN_RC=0; finish NODE_B7_ACCEPTED
  fi
fi
do_rollback "FINDINGS$WORDS"
