# b6-lib.sh: helpers shared by every b6 script that runs on a node. Sourced, never run by itself; pinned (SH_B6_LIB) with the scripts that source it.
#
# "A rollback timer is armed" means PENDING (SubState=waiting) everywhere: a timer reads ActiveState=active while its service runs and after it has elapsed, so
# is-active says nothing about a future elapse (bundle 5, B5R5-01). Every place that decides "armed" calls b6_pending.
#
# The test hooks (B6_ROOT, B6_STAGE, B6_CLOCK, B6_CGROUP_FILE) are empty on a node. The proof harness sets them; the driver refuses them outside a proof world.

B6_ROOT=${B6_ROOT:-}
S=${B6_STAGE:-$B6_ROOT/root/stage}

# The binaries. OLD is bundle 5's (bundle5.sha256). NEW is written here by b6-pins-gen.sh from the build record (build-b6.txt); "none" means not built yet.
: "${B6_OLD_NODE:=de5b576ca2fa2858b3e99270de0e810d45bb6eeabe9046f6e5e453b2d70fcad5}"
: "${B6_OLD_VERIFY:=84a32bbd59d05a4ca177410d5416da584b8773bee2f2c47ecba3ef2e6c68d5a8}"
: "${B6_NEW_NODE:=none}"
: "${B6_NEW_VERIFY:=none}"
B6_HEALTH_UNITS="ctrlz-agent ctrlz-dns ctrlz-proxy ctrlz-block ctrlz-xrayctl ctrlz-unbound ctrlz-unbound-free chrony"
B6_RESTART_UNITS="ctrlz-agent ctrlz-dns ctrlz-proxy ctrlz-block ctrlz-xrayctl chrony"
# the root-owned copies `ctrlz-node upgrade` keeps; the way back installs from KEEP/5 with the apply.sh of KEEP/6
KEEP=$B6_ROOT/var/lib/ctrlz-upgrade/node

b6_now() { if [ -n "${B6_CLOCK:-}" ]; then cat "$B6_CLOCK"; else date +%s; fi; }
b6_sleep() {
  if [ -n "${B6_CLOCK:-}" ]; then echo $(( $(cat "$B6_CLOCK") + ${1%.*} )) > "$B6_CLOCK"; sleep "${B6_REALSLEEP:-0.02}"; else sleep "$1"; fi
}
# stdin with B6_ROOT cut off the front of every line. awk, not sed: B6_ROOT is EMPTY on a node and sed has no regex then (bundle 5, B5I-02).
b6_unroot() { U_ROOT=$B6_ROOT awk 'BEGIN { r = ENVIRON["U_ROOT"]; n = length(r) } n > 0 && index($0, r) == 1 { $0 = substr($0, n + 1) } { print }'; }

# The version that RUNS. After a rollback of a completed upgrade versions/node stays 6 (the floor) and node.running says 5; bundle 5 writes no node.running.
b6_ver() { head -1 "$B6_ROOT/etc/ctrlz/versions/$1" 2> /dev/null; }
b6_running() { local v; v=$(b6_ver node.running); [ -n "$v" ] || v=$(b6_ver node); echo "${v:-?}"; }
b6_sha() { sha256sum "$B6_ROOT/$1" 2> /dev/null | cut -c1-64; }
# which binary is installed: old, b6 or other. The version files are written LAST by apply.sh, so a half-applied upgrade is seen only here.
b6_kind() { case $(b6_sha usr/local/bin/ctrlz-node) in "$B6_OLD_NODE") echo old;; "$B6_NEW_NODE") echo b6;; *) echo other;; esac; }
b6_pair() { echo "$(b6_running)/$(b6_kind)"; }   # healthy bundle 5 reads 5/old, healthy bundle 6 reads 6/b6

# The number of `alert code=nft_failed` lines of the agent since EPOCH, or "?" when journalctl itself failed (an unread journal is never "no alert").
b6_nft_alerts() {
  local o
  o=$(journalctl -u ctrlz-agent --since "@$1" --no-pager 2> /dev/null) || { echo '?'; return 0; }
  printf '%s\n' "$o" | grep -c 'alert code=nft_failed' || true
}

# The service unit this process runs in, from its own cgroup. Empty outside a rollback service.
b6_own_unit() {
  sed -n 's#^0::.*/\(ctrlz-b6-rollback-[A-Za-z0-9._-]*\)\.service$#\1#p' "${B6_CGROUP_FILE:-/proc/self/cgroup}" 2>/dev/null | head -1
}
b6_timers_all() { systemctl list-units --all --plain --no-legend 'ctrlz-b6-rollback-*.timer' 2>/dev/null | awk 'NF >= 4 {print $1, $4}'; }
b6_loaded() { b6_timers_all | awk '{print $1}'; }
# PENDING timers: SubState=waiting, never the caller's own timer.
b6_pending() { local own; own=$(b6_own_unit); b6_timers_all | awk -v own="${own:+$own.timer}" '$2 == "waiting" && $1 != own {print $1}'; }
b6_fired() { b6_timers_all | awk '$2 != "waiting" {print $1 ":" $2}'; }
# the boot guard runs the same rollback, so it counts as a running one wherever the driver or a disarm asks
b6_rb_services() { systemctl list-units --all --plain --no-legend 'ctrlz-b6-rollback-*.service' 'ctrlz-b6-guard.service' 2>/dev/null | awk '$3 == "active" || $3 == "activating" || $3 == "deactivating" {print $1}'; }

# ---- the boot guard. The rollback timers are transient units (systemd-run): they live in /run and a reboot or a power cycle forgets them, which is one of the
# main reasons a node stops answering ssh. So while a node is not yet kept, a unit on disk rolls it back 3 minutes after ANY boot. It is enabled and never
# started (OnBootSec on a machine that has been up for days would elapse at once), and it is removed by a disarm and after a finished rollback.
GUARD_DIR=$B6_ROOT/etc/systemd/system
b6_guard_on() {
  local h1 h2 h3 h cmd
  h1=$(sed -n 1p "$S/b6-rollback.pin" 2>/dev/null | cut -d' ' -f1); h2=$(sed -n 2p "$S/b6-rollback.pin" 2>/dev/null | cut -d' ' -f1); h3=$(sed -n 3p "$S/b6-rollback.pin" 2>/dev/null | cut -d' ' -f1)
  for h in "$h1" "$h2" "$h3"; do printf '%s' "$h" | grep -q -E '^[0-9a-f]{64}$' || return 1; done
  # no %, no $ and no backslash: systemd would read each of them itself
  cmd="{ echo '$h1  $S/b6-rollback.sh'; echo '$h2  $S/b6-lib.sh'; echo '$h3  $S/b6-nodechk.sh'; } | sha256sum -c --quiet --strict - && exec /bin/bash $S/b6-rollback.sh auto || { touch $S/b6-ROLLBACK-PIN-MISMATCH; logger -t ctrlz-b6-rollback B6_ROLLBACK_PIN_MISMATCH; }"
  mkdir -p "$GUARD_DIR" || return 1
  printf '%s\n' '[Unit]' 'Description=ctrlz-b6-guard' "ConditionPathExists=$S/b6-guard.armed" '[Service]' 'Type=oneshot' 'TimeoutStartSec=40min' 'TimeoutStopSec=120' "ExecStart=/bin/bash -c \"$cmd\"" > "$GUARD_DIR/ctrlz-b6-guard.service" || return 1
  printf '%s\n' '[Unit]' 'Description=ctrlz-b6-guard' '[Timer]' 'OnBootSec=3min' 'AccuracySec=1s' '[Install]' 'WantedBy=timers.target' > "$GUARD_DIR/ctrlz-b6-guard.timer" || return 1
  : > "$S/b6-guard.armed" || return 1
  systemctl daemon-reload > /dev/null 2>&1
  systemctl enable ctrlz-b6-guard.timer > /dev/null 2>&1 || return 1
  [ "$(systemctl is-enabled ctrlz-b6-guard.timer 2> /dev/null)" = enabled ] || return 1
  return 0
}
# the marker goes first: without it the unit does nothing even if the disable failed
b6_guard_off() {
  rm -f "$S/b6-guard.armed"
  [ -e "$GUARD_DIR/ctrlz-b6-guard.timer" ] || [ -e "$GUARD_DIR/ctrlz-b6-guard.service" ] || return 0
  systemctl disable ctrlz-b6-guard.timer > /dev/null 2>&1
  rm -f "$GUARD_DIR/ctrlz-b6-guard.timer" "$GUARD_DIR/ctrlz-b6-guard.service"
  systemctl daemon-reload > /dev/null 2>&1
  [ ! -e "$S/b6-guard.armed" ]
}
# on: the node's next boot would still roll it back, or the unit that would is still enabled. A node is accepted only with "off".
b6_guard_state() {
  if [ -e "$S/b6-guard.armed" ] || [ "$(systemctl is-enabled ctrlz-b6-guard.timer 2> /dev/null)" = enabled ]; then echo on; else echo off; fi
}

b6_minutes_left() {
  local nxt
  nxt=$(systemctl list-timers --all -o json 2>/dev/null | sed 's/},[[:space:]]*{/}\n{/g' | grep -F "\"unit\":\"$1\"" | sed -n 's/.*"next":\([0-9]*\).*/\1/p' | head -1)
  case $nxt in ''|0|*[!0-9]*) echo '?'; return 0;; esac
  echo $(( (nxt / 1000000 - $(b6_now) + 59) / 60 ))
}
b6_next_num() {
  local m=0 n u
  for u in $(b6_loaded); do n=${u#ctrlz-b6-rollback-}; n=${n%.timer}; case $n in ''|*[!0-9]*) continue;; esac; [ "$n" -gt "$m" ] && m=$n; done
  if [ -r "$S/b6-timer.env" ]; then
    u=$(sed -n 's/^unit=//p' "$S/b6-timer.env" | head -1); n=${u#ctrlz-b6-rollback-}
    case $n in ''|*[!0-9]*) ;; *) [ "$n" -gt "$m" ] && m=$n;; esac
  fi
  echo $((m + 1))
}
# A ROLLED_BACK marker newer than the baseline means a rollback already ran (or started) since the pre-checks.
b6_rolled_back_since() {
  local f e pre; pre=$(cat "$S/pre-b6.epoch" 2>/dev/null || echo 0)
  for f in "$S"/b6-ROLLED_BACK.*; do [ -e "$f" ] || continue; e=${f##*.}; case $e in ''|*[!0-9]*) continue;; esac; [ "$e" -ge "$pre" ] && return 0; done
  return 1
}

# b6_arm UNIT MINUTES: arm one rollback timer. The service checks the sha256 of b6-rollback.sh, b6-lib.sh and b6-nodechk.sh against the literals in b6-rollback.pin
# before it runs anything. 0 only when the timer is PENDING, the hash stands once on its ExecStart= line and the service has the bound.
# 2: pin file bad; 3: systemd-run failed; 4: not pending; 5: no hash in the unit; 6: no bound.
b6_arm() {
  local unit=$1 min=$2 h1 h2 h3 h cmd
  h1=$(sed -n 1p "$S/b6-rollback.pin" 2>/dev/null | cut -d' ' -f1); h2=$(sed -n 2p "$S/b6-rollback.pin" 2>/dev/null | cut -d' ' -f1); h3=$(sed -n 3p "$S/b6-rollback.pin" 2>/dev/null | cut -d' ' -f1)
  for h in "$h1" "$h2" "$h3"; do printf '%s' "$h" | grep -q -E '^[0-9a-f]{64}$' || return 2; done
  cmd="printf '%s\\n' '$h1  $S/b6-rollback.sh' '$h2  $S/b6-lib.sh' '$h3  $S/b6-nodechk.sh' | sha256sum -c --quiet --strict - && exec /bin/bash $S/b6-rollback.sh auto || { touch $S/b6-ROLLBACK-PIN-MISMATCH; logger -t ctrlz-b6-rollback B6_ROLLBACK_PIN_MISMATCH; }"
  systemd-run --unit="$unit" --description=ctrlz-b6-rollback --on-active="${min}min" --timer-property=AccuracySec=1s --property=Type=oneshot --property=TimeoutStartSec=40min --property=TimeoutStopSec=120 /bin/bash -c "$cmd" > /dev/null 2>&1 || return 3
  b6_pending | grep -qx "$unit.timer" || return 4
  [ "$(systemctl cat "$unit.service" 2>/dev/null | grep '^ExecStart=' | grep -c -F "$h1")" = 1 ] || return 5
  [ "$(systemctl show "$unit.service" -p Type -p TimeoutStartUSec 2>/dev/null | tr '\n' ' ')" = 'Type=oneshot TimeoutStartUSec=40min ' ] || return 6
  return 0
}

# One line that tells where a node is, from the node itself. No address, no secret.
b6_truth() {
  local t f rs d u mk n
  t=$(for n in $(b6_pending); do echo "$n:$(b6_minutes_left "$n")min"; done | tr '\n' ','); t=${t%,}
  f=$(b6_fired | tr '\n' ','); f=${f%,}
  rs=$(b6_rb_services | tr '\n' ','); rs=${rs%,}
  d=''; for u in $B6_HEALTH_UNITS; do [ "$(systemctl is-active "$u" 2>/dev/null)" = active ] || d="$d$u,"; done; d=${d%,}
  mk=''
  [ -e "$S/b6-rollback.restoring" ] && mk="${mk}restoring,"
  b6_rolled_back_since && mk="${mk}rolled-back,"
  [ -e "$S/b6-ROLLBACK-PIN-MISMATCH" ] && mk="${mk}PIN-MISMATCH,"
  [ -e "$S/b6-ROLLBACK-GAVE-UP" ] && mk="${mk}GAVE-UP,"
  [ -e "$S/b6-ROLLBACK-NO-BACKUP" ] && mk="${mk}NO-BACKUP,"
  mk=${mk%,}
  echo "NODE_TRUTH pair=$(b6_pair) floor=$(b6_ver node) timers=${t:-none} fired=${f:-none} rbsvc=${rs:-none} units=${d:-none} markers=${mk:-none} guard=$(b6_guard_state)"
}
