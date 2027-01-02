#!/usr/bin/env bash
# lib.sh - shared helpers of the srvtest-p6 gates. Sourced, never run by itself.
#
# Why this file exists: every gate of the plan has to behave the same way. It prints exactly one
# verdict word (NAME_OK or NAME_FAIL:why), it fails closed (an unexpected exit is a failure, a
# missing fixture is a failure, too few checks is a failure), it never prints a client address or a
# secret, and anything it changed is put back by a trap that runs on failure too.
#
# Everything is driven from this Windows machine over the ssh aliases ctrlz-panel, ctrlz-node1 and
# ctrlz-node2 (root, BatchMode). SSH_BIN may point to a stub, which is how the proofs run.

SRV_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# F3 (amendment 1): the stub proofs set SRV_LOGDIR to their own directory, so a stub pass can never be read as a line of a live run; and a
# begin line carries "(stub)" whenever SSH_BIN is not plain ssh (gate_begin).
LOGDIR="${SRV_LOGDIR:-$SRV_DIR/logs}"
STATE="${SRV_STATE:-$SRV_DIR/state}"   # the stub proofs point this elsewhere so they never overwrite the live readings
mkdir -p "$LOGDIR" "$STATE"

# The fixed address plan of the test servers (Plan.md D104 to D119). Documentation only: these are
# the servers' own addresses, never a client's.
PANEL_IP=__LAB_PANEL__
N1_DNS=__LAB_N1__; N1_PX=__LAB_N1_PX__; N1_FREE=__LAB_N1_FREE__; N1_PRIV=__LAB_N1_PRIV__
N2_DNS=__LAB_N2__; N2_PX=__LAB_N2_PX__; N2_FREE=__LAB_N2_FREE__; N2_PRIV=__LAB_N2_PRIV__
PANEL_PRIV=__LAB_PANEL_PRIV__
REMOTE_DIR="${SRV_REMOTE_DIR:-/root/srvtest-p6}"     # the only place the tests write on a server (SRV_REMOTE_DIR: a sandbox path, proofs only)

alias_of() { case "$1" in panel) echo ctrlz-panel ;; n1) echo ctrlz-node1 ;; n2) echo ctrlz-node2 ;; *) return 1 ;; esac; }
dns_ip()   { case "$1" in n1) echo "$N1_DNS" ;; n2) echo "$N2_DNS" ;; *) return 1 ;; esac; }
px_ip()    { case "$1" in n1) echo "$N1_PX" ;; n2) echo "$N2_PX" ;; *) return 1 ;; esac; }
free_ip()  { case "$1" in n1) echo "$N1_FREE" ;; n2) echo "$N2_FREE" ;; *) return 1 ;; esac; }
other()    { case "$1" in n1) echo n2 ;; n2) echo n1 ;; *) return 1 ;; esac; }

# ---------------------------------------------------------------------------------- redaction
# A client address (the owner's phone) shows up in journals, ss and ClickHouse. Nothing here prints
# those raw, and what is printed goes through redact: every IPv4 that is not one of ours, a
# loopback, a private-net or a documentation address becomes x.x.x.x, a bearer value and anything
# that looks like a long token disappear.
ALLOW_RE='^(__LAB_NET__.(__LAB_HOSTS__)|192.168.[0-9]+.[0-9]+|10.[0-9]+.[0-9]+.[0-9]+|100.64.[0-9]+.[0-9]+|169.254.[0-9]+.[0-9]+|172.(1[6-9]|2[0-9]|3[01]).[0-9]+.[0-9]+|203.0.113.[0-9]+|127.[0-9]+.[0-9]+.[0-9]+|0.0.0.0|224.0.0.0)$'
export ALLOW_RE
redact() {
  awk 'BEGIN { allow = ENVIRON["ALLOW_RE"]; allow6 = ENVIRON["ALLOW6_RE"] } {
    out = ""; s = $0
    while (match(s, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) {
      ip = substr(s, RSTART, RLENGTH); pre = substr(s, 1, RSTART - 1)
      rep = (ip ~ allow) ? ip : "x.x.x.x"
      out = out pre rep; s = substr(s, RSTART + RLENGTH)
    }
    s = out s; out = ""
    # IPv6 (R1-17): a run of hex digits and colons is an address when it holds "::" or seven colons.
    # Ours (the hosts /64, the private fd00 range, link-local, loopback, the unspecified address) stay.
    while (match(s, /[0-9A-Fa-f:]+/)) {
      run = substr(s, RSTART, RLENGTH); pre = substr(s, 1, RSTART - 1)
      n = gsub(/:/, ":", run); v6 = (n == 7 || (index(run, "::") > 0 && n <= 7)) && n >= 2   # a colon-separated fingerprint (31 colons) is not an address
      rep = run
      if (v6 && run !~ allow6) rep = "x:x::x"
      out = out pre rep; s = substr(s, RSTART + RLENGTH)
    }
    print out s }' |
    sed -E 's/([Bb]earer|[Aa]uthorization:?) +[A-Za-z0-9._~+\/=-]+/\1 <redacted>/g; s/[A-Za-z0-9+\/_=-]{40,}/<long>/g'
}
ALLOW6_RE='^(__LAB_V6__|[Ff][Dd]00:|[Ff][Ee]80:|::1$|::$|::ffff:)'
export ALLOW6_RE
# redact_file RAW DEST: the raw output of a remote tool never stays on disk. It is written to RAW while the
# tool runs, then redacted into DEST and RAW is removed (R1-17: the raw files used to bypass say).
redact_file() { [ -f "$1" ] || return 0; redact <"$1" >"$2"; rm -f "$1"; }

GATE=""; GATE_MIN=1; CHECKS=0; FAILS=0; BADS=(); VERDICT_DONE=0; LOGFILE=""; RB=(); RB_VERIFY=""; GAPS=0
RO=0   # 1: a read-only run; rx refuses anything that could write

say() { # print and log one line, redacted (the awk pipeline runs only when the line has something to hide)
  local l="$*"
  if [[ "$l" =~ ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|[Bb]earer|[Aa]uthorization|[A-Za-z0-9+/_=-]{40,}|[0-9A-Fa-f]*::[0-9A-Fa-f:]*|([0-9A-Fa-f]{1,4}:){7}) ]]; then
    l=$(printf '%s\n' "$l" | redact)
  fi
  printf '%s\n' "$l"
  [ -n "$LOGFILE" ] && printf '%(%H:%M:%S)T %s\n' -1 "$l" >>"$LOGFILE"
  return 0
}
note() { say "  # $*"; }

# ---------------------------------------------------------------------------------- ssh
SSH_BIN="${SSH_BIN:-ssh}"

# ro_refuse CMD: succeeds (returns 0) when CMD contains something that writes. Belt and braces for
# the read-only proof runs; the real guard is that those runs only issue the commands written in
# the script, which this check lets a reviewer see rejected.
ro_refuse() {
  local c=" $1 " t
  t=$(printf '%s' "$c" | sed -E 's/2>&1//g; s/[0-9]?>[[:space:]]*\/dev\/null//g; s/2>[[:space:]]*\/dev\/null//g')
  case "$t" in *'>'*) return 0 ;; esac
  printf '%s' "$t" | grep -q -E '(^|[ ;&|(`])(restart|start|stop|kill|killall|pkill|reload|reset-failed|rm|rmdir|mv|cp|tee|dd|chmod|chown|apt|apt-get|dpkg|mkdir|touch|truncate|ln|scp|systemd-run|runuser|setpriv|useradd|sysctl -w|iptables|ip (addr|link|route) (add|del|set))([ ;&|)`]|$)' && return 0
  printf '%s' "$t" | grep -q -E 'nft +(add|delete|flush|insert|replace|create|-f)|nft -f|docker +(run|rm|stop|start|restart|exec|update|tag|build|pull|prune|kill|cp|compose .* (up|down|restart|stop|start|rm|exec|run))|unbound-control.* (forward_add|forward_remove|flush|reload|stub_add|stub_remove)|sed +-i|curl .*-X +(POST|PUT|DELETE|PATCH)|systemctl +(enable|disable|mask|edit|daemon-reload)|kill +-' && return 0
  return 1
}

# rx ALIAS CMD...: run CMD on a test host. Output is returned raw to the caller (never printed by
# rx itself); callers print through say or count.
rx() {
  local h; h=$(alias_of "$1") || { echo "rx: unknown host $1" >&2; return 97; }
  shift
  if [ "$RO" = 1 ] && ro_refuse "$*"; then echo "RO_GUARD_REFUSED" >&2; return 98; fi
  "$SSH_BIN" -o BatchMode=yes -o ConnectTimeout=8 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 "$h" "$@"
}
# rxo VAR HOST CMD: like rx, output into VAR and the status into RC (stderr is joined).
RC=0
rxo() { local __v=$1; shift; local __o; __o=$(rx "$@" 2>&1); RC=$?; printf -v "$__v" '%s' "$__o"; return 0; }
# rxscript HOST FILE ARGS...: run a local script on a host through bash -s (the script is a hashed
# file of this directory, so what runs is what was reviewed).
rxscript() {
  local h; h=$(alias_of "$1") || return 97; local f=$2; shift 2
  if [ "$RO" = 1 ]; then echo "RO_GUARD_REFUSED" >&2; return 98; fi
  "$SSH_BIN" -o BatchMode=yes -o ConnectTimeout=8 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 "$h" "bash -s -- $*" <"$f"
}

# ---------------------------------------------------------------------------------- gate frame
# gate_begin NAME MIN [--ro]: MIN is the least number of checks that must have run for an OK, so a
# script that exits early or skips its body cannot pass by counting nothing.
gate_begin() {
  GATE=$1; GATE_MIN=$2; shift 2
  [ "${1:-}" = "--ro" ] && RO=1
  LOGFILE="$LOGDIR/${GATE,,}.log"
  CHECKS=0; FAILS=0; BADS=(); VERDICT_DONE=0
  trap '_on_exit' EXIT
  trap 'exit 130' INT TERM HUP
  # GATE_INFO (amendment 8, W1V1-01): a gate that runs against a chosen node says which one on its begin line (t017-limits.sh: the target, where the real clients come from, where the spoofed flood is made); unset, the line is as it was
  say "== $GATE begin $(date -u +%FT%TZ)$( [ "$RO" = 1 ] && echo ' (read-only)')$( [ "$SSH_BIN" != ssh ] && echo ' (stub)')${GATE_INFO:+ (${GATE_INFO})}"
}

# chk_show CMD ARGS...: amendment 7 (W1-T017-F2). A failing numeric check said only BAD, because eq, ge, le and gt print no values, so the first live run of T-017 mode F
# could not say what it had seen. With CHK_SHOW=1 (t017-limits.sh sets it, for its counts and words) every eq, ge, le and gt check, passing or failing, writes one note line
# with what it got and what it wanted, cut at 160 characters and redacted by say like every line. It prints and nothing else: it cannot change a verdict, a count or a status,
# and with CHK_SHOW unset (every other script) the output is byte for byte what it was.
chk_show() {
  [ "${CHK_SHOW:-0}" = 1 ] || return 0
  case "${1:-}" in
    eq|ge|le|gt) local g w; g=$(printf '%s' "${2-}" | tr '\n' ' '); w=$(printf '%s' "${3-}" | tr '\n' ' '); note "got: ${g:0:160} | want ($1): ${w:0:160}" ;;
  esac
  return 0
}
chk() { # chk LABEL CMD ARGS... : one counted check; a non-zero status is a failure
  local label=$1; shift
  CHECKS=$((CHECKS + 1))
  if "$@"; then say "  ok   $label"; else say "  BAD  $label"; FAILS=$((FAILS + 1)); BADS+=("$label"); fi
  chk_show "$@"
  return 0
}
# (blocked_rc, which accepted rc 1 as blocked, is gone: xray_out drops and never rejects, so a drop is rc 124 and rc 1 means the packet got past it, A1-R2-05.)
# gap_known: the orchestrator wrote state/v6-gap-known (it holds the text "D121 V6D") because the node bundle with the IPv6 fix of the Node
# lane V6D is not installed yet. While it exists, an IPv6 hole is REPORTED (the result word V6_GAP_OPEN with its target) and does not fail
# the step; the orchestrator removes the file when the fixed bundle runs, and from then on the same hole fails the step.
gap_known() { [ -s "$STATE/v6-gap-known" ] && grep -q -F 'D121 V6D' "$STATE/v6-gap-known"; }
# chk_gap LABEL VERDICT TARGET: a judged check. VERDICT is "closed" (pass), "open" (V6_GAP_OPEN while gap_known, a failure without the
# file) or anything else (a read that did not work: always a failure, with or without the file, so a broken probe never reads as a known gap).
chk_gap() {
  local label=$1 v=$2 target=$3
  CHECKS=$((CHECKS + 1))
  case "$v" in
    closed) say "  ok   $label" ;;
    open)
      if gap_known; then GAPS=$((GAPS + 1)); say "  V6_GAP_OPEN $label target=$target (known gap, D121 V6D; the step is not failed)"
      else say "  BAD  $label (target=$target)"; FAILS=$((FAILS + 1)); BADS+=("$label"); fi ;;
    *) say "  BAD  $label (the probe gave no usable answer)"; FAILS=$((FAILS + 1)); BADS+=("$label") ;;
  esac
  return 0
}

# ---------------------------------------------------------------------------------- IPv6 cover of xray_out (A1-R1-01, A1-R2-02, A1-R2-03)
# Which of the given IPv6 addresses the xray_out chain refuses for uid 988, computed ON the node from nft's own JSON (no address is typed here).
# It lives here because s02 (a judged check), x01 (the gate of the Xray install) and v6d-rebase.sh all read the chain the same way. Read only: nft -j
# list, python3 -c. No single quote and no greater-than sign in the python text: it travels inside a single-quoted ssh argument (and the read-only
# guard refuses a redirect). Two shapes cover an address:
#   whole: a rule  meta skuid 988 meta nfproto ipv6 drop  (the shape the Node lane V6D built: Xray has no IPv6 egress at all), which covers ::/0;
#   set:   a rule  meta skuid 988 ip6 daddr { ... } drop  (the shape before V6D), which covers the listed prefixes, hosts and ranges.
# A rule counts only when its op is ==, it has no other match, and it stands BEFORE the first accept that can apply to uid 988 (A1-R2-02): an accept
# is skipped only when its uid test cannot hold for 988 (another uid, != 988), or it is limited to IPv4 (meta nfproto ipv4, any ip saddr or ip daddr
# match), or it is the accept of the non-SYN packets of established flows (tcp flags != syn). Any other accept (an accept for every uid, a port or
# protocol limited one, a uid set that holds 988, != another uid) ends the scan, because a drop behind it never sees that traffic. A jump, goto or
# return verdict makes the parse fail (a chain this parser cannot follow is not a cover). Output: v6m_whole=0|1, v6m_entries=N (set entries
# counted), and one line "v6m ADDRESS yes|no" per address given.
read -r -d '' V6M <<'PYEOF'
import sys, json, ipaddress as ip
d = json.load(sys.stdin)
XU = 988
def mt(e):
    m = e.get("match")
    if m is None:
        return None
    l = m["left"]
    if isinstance(l, dict) and "meta" in l:
        return ("meta " + l["meta"]["key"], m["op"], m["right"])
    if isinstance(l, dict) and "payload" in l:
        return (l["payload"]["protocol"] + " " + l["payload"]["field"], m["op"], m["right"])
    if isinstance(l, dict) and "&" in l and isinstance(l["&"][0], dict) and "payload" in l["&"][0]:
        p = l["&"][0]["payload"]
        return (p["protocol"] + " " + p["field"] + " &", m["op"], m["right"])
    return ("other", m["op"], m["right"])
def applies(m):
    # can this uid test hold for 988? unknown shapes count as yes (the scan then ends, which is the safe side)
    xs = m[2]["set"] if isinstance(m[2], dict) and "set" in m[2] else [m[2]]
    inn = False
    for x in xs:
        if isinstance(x, dict) and "range" in x and all(isinstance(v, int) for v in x["range"]):
            inn = inn or x["range"][0] <= XU <= x["range"][1]
        elif isinstance(x, int):
            inn = inn or x == XU
        else:
            return True
    if m[1] in ("==", "in"):
        return inn
    if m[1] == "!=":
        return not inn
    return True
def v4only(m):
    return (m[0] == "meta nfproto" and m[1] == "==" and m[2] in ("ipv4", 2)) or m[0].startswith("ip ")
span = []
entries = 0
whole = 0
for it in d["nftables"]:
    r = it.get("rule")
    if r is None:
        continue
    xs = r["expr"]
    ms = [mt(e) for e in xs if "match" in e]
    keys = [k for e in xs for k in e]
    if "jump" in keys or "goto" in keys or "return" in keys:
        sys.exit("v6m: a jump, goto or return verdict in the chain")
    uidm = [m for m in ms if m[0] == "meta skuid"]
    rest = [m for m in ms if m[0] != "meta skuid"]
    if "accept" in keys:
        if not all(applies(m) for m in uidm):
            continue
        if any(v4only(m) for m in rest):
            continue
        if len(rest) == 1 and rest[0] == ("tcp flags &", "!=", "syn"):
            continue
        break
    if "drop" not in keys or len(uidm) != 1 or uidm[0][1] != "==" or uidm[0][2] != XU or len(rest) != 1 or rest[0][1] != "==":
        continue
    k, op, rt = rest[0]
    if k == "meta nfproto" and rt in ("ipv6", 10):
        whole = 1
    elif k == "ip6 daddr":
        for x in (rt["set"] if isinstance(rt, dict) and "set" in rt else [rt]):
            if isinstance(x, str):
                span.append((ip.ip_address(x), ip.ip_address(x)))
            elif "prefix" in x:
                n = ip.ip_network(x["prefix"]["addr"] + "/" + str(x["prefix"]["len"]), strict=False)
                span.append((n[0], n[-1]))
            elif "range" in x:
                span.append((ip.ip_address(x["range"][0]), ip.ip_address(x["range"][1])))
            else:
                continue
            entries += 1
print("v6m_whole=" + str(whole))
print("v6m_entries=" + str(entries))
for a in sys.argv[1:]:
    t = ip.ip_address(a)
    print("v6m " + a + " " + ("yes" if whole or any(lo <= t <= hi for lo, hi in span) else "no"))
PYEOF
# the parse floor: either one whole-IPv6 drop rule was seen (V6D) or the old ip6 set of at least 40 entries; neither is a failed parse.
v6_parsed() { [ "$1" = 1 ] || ge "$2" 40; }
# v6_peers NODE: the global IPv6 addresses of the panel and of the node that is not NODE (the targets xray_out must refuse), one line of words.
v6_peers() {
  local o; o=$(other "$1")
  printf '%s%s' "$(rx panel "ip -6 -o a show scope global | awk '{print \$4}' | cut -d/ -f1 | grep -v -E '^f[cd]'" 2>/dev/null | grep -E '^[0-9A-Fa-f:]+$' | tr '\n' ' ')" "$(rx "$o" "ip -6 -o a show scope global | awk '{print \$4}' | cut -d/ -f1 | grep -v -E '^f[cd]'" 2>/dev/null | grep -E '^[0-9A-Fa-f:]+$' | tr '\n' ' ')"
}
# v6m_cmd PEERS: the read-only command that runs the parser on a node over its own xray_out chain.
v6m_cmd() { printf "nft -j list chain inet ctrlz_agent xray_out | python3 -c '%s' fe80::1 2001:4860:4860::8888 %s" "$V6M" "$1"; }
# v6_live_closed NODE (A1-R2-03): read-only, from the LIVE chain and never from a marker file: succeeds only when xray_out of NODE refuses uid 988 on
# every global IPv6 address of the panel and the other node, with the same parser and controls s02 uses (a whole-IPv6 drop rule, or every address
# inside an ip6 set of at least 40 entries; fe80::1 covered; the public control covered exactly when the whole rule was seen). V6L_WHY says why not.
V6L_WHY=""
v6_live_closed() {
  local n=$1 peers M whole ents a pubwant=no
  V6L_WHY=""
  peers=$(v6_peers "$n")
  [ "$(printf '%s\n' $peers | grep -c .)" -ge 2 ] || { V6L_WHY=no_peer_addresses; return 1; }
  M=$(rx "$n" "$(v6m_cmd "$peers")" 2>&1) || { V6L_WHY=parser_did_not_run; return 1; }
  whole=$(kv "$M" v6m_whole); ents=$(kv "$M" v6m_entries)
  v6_parsed "$whole" "$ents" || { V6L_WHY=chain_not_parsed; return 1; }
  [ "$whole" = 1 ] && pubwant=yes
  [ "$(printf '%s\n' "$M" | awk '$1=="v6m" && $2=="fe80::1" {print $3}')" = yes ] || { V6L_WHY=control_fe80_wrong; return 1; }
  [ "$(printf '%s\n' "$M" | awk '$1=="v6m" && $2=="2001:4860:4860::8888" {print $3}')" = "$pubwant" ] || { V6L_WHY=control_public_wrong; return 1; }
  for a in $peers; do
    [ "$(printf '%s\n' "$M" | awk -v a="$a" '$1=="v6m" && $2==a {print $3}')" = yes ] || { V6L_WHY=address_not_refused; return 1; }
  done
  return 0
}

# small predicates for chk
eq()  { [ "$1" = "$2" ]; }
ne()  { [ "$1" != "$2" ]; }
ge()  { [ "$1" -ge "$2" ] 2>/dev/null; }
le()  { [ "$1" -le "$2" ] 2>/dev/null; }
gt()  { [ "$1" -gt "$2" ] 2>/dev/null; }
has() { printf '%s' "$1" | grep -q -F -- "$2"; }
hasnt() { ! printf '%s' "$1" | grep -q -F -- "$2"; }
re()  { printf '%s' "$1" | grep -q -E -- "$2"; }
num() { printf '%s' "$1" | grep -q -E '^[0-9]+$'; }
# kv OUT KEY: the value of "KEY=value" or "KEY value" from tool output; empty when absent
kv() { printf '%s\n' "$1" | tr ' ' '\n' | sed -n "s/^$2=//p" | head -1; }
# stat_of OUT KEY: value of "KEY N" lines (ctrlz-node grants-stats)
stat_of() { printf '%s\n' "$1" | awk -v k="$2" '$1==k {print $2; exit}'; }

rb_add() { local s; s=$(printf '%q ' "$@"); RB+=("$s"); }   # rollback commands run LIFO on any exit

_on_exit() {
  local rc=$? i bad=0
  trap - EXIT
  for ((i = ${#RB[@]} - 1; i >= 0; i--)); do
    eval "${RB[$i]}" >/dev/null 2>&1 || { say "ROLLBACK_STEP_FAILED: ${RB[$i]%% *}"; bad=1; }
  done
  if [ -n "$RB_VERIFY" ]; then
    if ! "$RB_VERIFY" >/dev/null 2>&1; then say "${GATE}_FAIL:STATE_NOT_BACK"; VERDICT_DONE=1; rc=1; fi
  fi
  if [ "$bad" = 1 ] && [ "$VERDICT_DONE" = 0 ]; then say "${GATE}_FAIL:ROLLBACK_STEP_FAILED"; VERDICT_DONE=1; rc=1; fi
  if [ "$VERDICT_DONE" = 0 ]; then say "${GATE}_FAIL:NO_VERDICT"; rc=1; fi   # fail closed
  exit "$rc"
}

verdict() { # print the one verdict word; exit status 0 only for OK
  if [ "$CHECKS" -lt "$GATE_MIN" ]; then
    say "${GATE}_FAIL:TOO_FEW_CHECKS($CHECKS<$GATE_MIN)"; VERDICT_DONE=1; return 1
  fi
  if [ "$FAILS" -gt 0 ]; then
    local list; list=$(printf '%s,' "${BADS[@]:0:4}"); say "${GATE}_FAIL:${list%,}"; VERDICT_DONE=1; return 1
  fi
  [ "$GAPS" -gt 0 ] && say "  # V6_GAP_OPEN x$GAPS: known open IPv6 targets (state/v6-gap-known, D121 V6D); the verdict below does not hide them"
  say "${GATE}_OK"; VERDICT_DONE=1; return 0
}
fail_now() { say "${GATE}_FAIL:$1"; VERDICT_DONE=1; exit 1; }
finish() { verdict; exit $?; }

# ---------------------------------------------------------------------------------- shared probes
# zone_detect: the zone the nodes serve now. The nodes answer apex NS for their live zone with aa
# even to an unclaimed source, so the candidates are asked in turn (the placeholder zone first,
# since it is what is served today). Never reads a config.
ZONE=""
zone_detect() {
  local z o
  for z in "${ZONE_CANDIDATES[@]}"; do
    o=$(rx panel "dig +time=2 +tries=1 +noall +comments +answer NS $z @$N1_DNS" 2>&1) || continue
    if printf '%s' "$o" | grep -q 'status: NOERROR' && printf '%s' "$o" | grep -q 'flags:.* aa'; then ZONE=$z; return 0; fi
  done
  return 1
}
ZONE_CANDIDATES=(dns.ctrlz.invalid __LAB_ZONE__ __LAB_ZONE2__)

# dns_alive NODE: the node answers its own ns1 name (an exempt name: no limit can stop it) over
# UDP from the panel. Prints 1 or 0.
dns_alive() {
  local n=$1 ip o
  ip=$(dns_ip "$n") || return 1
  o=$(rx panel "dig +time=1 +tries=1 +short ns1.$ZONE A @$ip" 2>/dev/null) || { echo 0; return 0; }
  printf '%s' "$o" | grep -q -E '^__LAB_NET_RE__\.[0-9]+$' && echo 1 || echo 0
}
# pair_ok: both nodes alive, three times in a row, 1 s apart. The common precondition and the
# common abort test of every step that could disturb a node.
pair_ok() {
  local i a b
  for i in 1 2 3; do
    a=$(dns_alive n1); b=$(dns_alive n2)
    [ "$a" = 1 ] && [ "$b" = 1 ] || return 1
    sleep 1
  done
  return 0
}
# counters NODE: grants-stats as "key value" lines
counters() { rx "$1" "ctrlz-node grants-stats" 2>/dev/null; }
# res NODE: load1 mem_available_mb psi_cpu_avg10 on one host, e.g. "0.33 5387 1.20"
res() {
  rx "$1" "echo \$(cut -d' ' -f1 /proc/loadavg) \$(awk '/MemAvailable/{print int(\$2/1024)}' /proc/meminfo) \$(awk '/^some/{split(\$2,a,\"=\"); print a[2]}' /proc/pressure/cpu)" 2>/dev/null
}
sha_of() { sha256sum "$1" | cut -d' ' -f1; }
now_s() { date +%s; }

# ---------------------------------------------------------------------------------- state shared by u01, x01, s01 and z99 (fix round 3)
# WITHDRAW_HOLD: seconds after a kill of the identified Unbound before a read of the hub's own record of that node (the admin Nodes page) can
# say anything about the withdrawal. The hub withdraws a node some seconds after the kill and brings it back after S(X): 300 s measured 312.8 s,
# or 1800 s when the flap rule set dns_flap_until (a withdrawal less than 3600 s after a failback). 480 s is the measured time plus a margin; a
# node that is still withdrawn at that point is simply not attested, and nothing is killed on the other node (R3-01).
WITHDRAW_HOLD=480
# xray_kept NODE: step 16 kept an Xray install on that node. The marker is a file of state/, not an environment variable: an environment
# variable does not carry from one orchestrator command to the next, and step 17 failed on a healthy node because of that (R3-02).
xray_kept() { [ -s "$STATE/xray-kept-$1.env" ]; }
# node_release_want: the node release (VERSION/BUNDLE) the baseline expects. 1.14.0/4 is what the test nodes ran when this plan was written; after the fixed node
# bundle of D121 V6D was installed, v6d-rebase.sh records the release it read in state/node-release-want.env (A1-R2-01), and only that file changes the answer.
# bundle 7 kit: the two nodes can be on different releases for part of a night, so a wanted release can be given per node (want_n1=, want_n2=); want= is the rest
node_release_want() {
  local f="$STATE/node-release-want.env" w=''
  if [ -s "$f" ]; then w=$(sed -n "s/^want_${1:-none}=//p" "$f" | head -1); [ -n "$w" ] || w=$(sed -n "s/^want=//p" "$f" | head -1); fi
  echo "${w:-1.14.0/4}"
}
# agent_pid_ref NODE: the pid the agent must have now. It is the one of the first baseline, unless an Xray rollback of ours had to restart the
# agent on purpose (x01 ROLLSH, R3-03), which writes state/agent-pid-NODE.env with the new pid. Only a deliberate restart is ever recorded here.
agent_pid_ref() {
  local f="$STATE/agent-pid-$1.env"
  if [ -s "$f" ]; then sed -n 's/^to=//p' "$f" | head -1; else sed -n "s/^${1}_ctrlz_agent_pid=//p" "$STATE/baseline.env" 2>/dev/null | head -1; fi
}
# rx_script NODE SCRIPT: run a script text on a node as one base64 argument, so no quoting of the shell or of ssh can bend it (the same way x01 sends its
# rollback). Output and status come back as from rx.
rx_script() { local n=$1; shift; rx "$n" "echo $(printf %s "$*" | base64 -w0) | base64 -d | bash"; }
# note_agent_restart NODE: bring the record of a node-side Xray rollback home, and keep the new agent pid in state/ for s01, s03 and z99. Nothing is written on
# the node. SRV-P6-R4-01: the rollback timer (srvtest-p6-xray-rollback) runs ON THE NODE when the orchestrator is away, so the local trap that used to record
# the restart never ran, and step 16 stopped on a node that had rolled back correctly (the agent pid differs from the first baseline). The rollback script
# therefore writes its own record, last and atomically, in $REMOTE_DIR/xray-rollback.done: epoch, acted (1 when the agent had acted on the candidate and was
# restarted), agent_from (the pid it stopped) and agent_to (the pid of the agent it started, read after the start). This function reads that file and, when
# acted=1 and agent_to is a pid, writes state/agent-pid-NODE.env (from, to, epoch), which agent_pid_ref returns. It is called by x01 (every mode), s01, s03 and z99
# before they judge a pid, so it does not matter who ran the rollback or whether anybody was there. A pid after the recorded one is NOT accepted: a later
# restart of the agent shows up as a mismatch, as it should. The old marker (agent-restarted, the pid before the stop only) is read as before when the new record is
# absent, for a rollback that was cut off between the stop and the end.
note_agent_restart() {
  local n=$1 old to ep rec
  rec=$(rx_script "$n" "cat $REMOTE_DIR/xray-rollback.done 2>/dev/null" 2>/dev/null)
  if printf '%s\n' "$rec" | grep -q '^acted='; then
    [ "$(kv "$rec" acted)" = 1 ] || return 0
    old=$(kv "$rec" agent_from); to=$(kv "$rec" agent_to); ep=$(kv "$rec" epoch)
    re "${to:-x}" '^[1-9][0-9]*$' || return 0
    re "${old:-x}" '^[0-9]+$' || old=0
    re "${ep:-x}" '^[0-9]+$' || ep=0
    printf 'from=%s\nto=%s\nepoch=%s\nsource=node-record\n' "$old" "$to" "$ep" >"$STATE/agent-pid-$n.env"
    return 0
  fi
  old=$(rx_script "$n" "cat $REMOTE_DIR/agent-restarted 2>/dev/null" 2>/dev/null | head -1)
  re "${old:-x}" '^[0-9]+$' || return 0
  printf 'from=%s\nto=%s\nepoch=%s\n' "$old" "$(rx "$n" "systemctl show -p MainPID --value ctrlz-agent")" "$(date +%s)" >"$STATE/agent-pid-$n.env"
}
