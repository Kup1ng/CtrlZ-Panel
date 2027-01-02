# b7-lib.sh: helpers shared by every b7 script that runs on a node. Sourced, never run by itself; pinned (SH_B7_LIB) with the scripts that source it.
#
# "A rollback timer is armed" means PENDING (SubState=waiting) everywhere: a timer reads ActiveState=active while its service runs and after it has elapsed, so
# is-active says nothing about a future elapse (bundle 5, B5R5-01). Every place that decides "armed" calls b7_pending.
#
# The test hooks (B7_ROOT, B7_STAGE, B7_CLOCK, B7_CGROUP_FILE) are empty on a node. The proof harness sets them; the driver refuses them outside a proof world.

B7_ROOT=${B7_ROOT:-}
S=${B7_STAGE:-$B7_ROOT/root/stage}

# The binaries. OLD is bundle 5's (bundle5.sha256). NEW is written here by b7-pins-gen.sh from the build record (build-b7.txt); "none" means not built yet.
: "${B7_OLD_NODE:=__LAB_OLD_NODE__}"
: "${B7_OLD_VERIFY:=__LAB_OLD_VERIFY__}"
: "${B7_NEW_NODE:=none}"
: "${B7_NEW_VERIFY:=none}"
B7_HEALTH_UNITS="ctrlz-agent ctrlz-dns ctrlz-proxy ctrlz-block ctrlz-xrayctl ctrlz-unbound ctrlz-unbound-free chrony"
B7_RESTART_UNITS="ctrlz-agent ctrlz-dns ctrlz-proxy ctrlz-block ctrlz-xrayctl chrony"
# the root-owned copies `ctrlz-node upgrade` keeps; the way back installs from KEEP/5 with the apply.sh of KEEP/7
KEEP=$B7_ROOT/var/lib/ctrlz-upgrade/node

b7_now() { if [ -n "${B7_CLOCK:-}" ]; then cat "$B7_CLOCK"; else date +%s; fi; }
b7_sleep() {
  if [ -n "${B7_CLOCK:-}" ]; then echo $(( $(cat "$B7_CLOCK") + ${1%.*} )) > "$B7_CLOCK"; sleep "${B7_REALSLEEP:-0.02}"; else sleep "$1"; fi
}
# stdin with B7_ROOT cut off the front of every line. awk, not sed: B7_ROOT is EMPTY on a node and sed has no regex then (bundle 5, B5I-02).
b7_unroot() { U_ROOT=$B7_ROOT awk 'BEGIN { r = ENVIRON["U_ROOT"]; n = length(r) } n > 0 && index($0, r) == 1 { $0 = substr($0, n + 1) } { print }'; }

# The version that RUNS. After a way back versions/node keeps the floor of the build that was left (6 on node2 before the first night of this kit, 7 after a way
# back of bundle 7) and node.running says 5; bundle 5 writes no node.running, so a node that was never upgraded has none.
b7_ver() { head -1 "$B7_ROOT/etc/ctrlz/versions/$1" 2> /dev/null; }
b7_running() { local v; v=$(b7_ver node.running); [ -n "$v" ] || v=$(b7_ver node); echo "${v:-?}"; }
b7_sha() { sha256sum "$B7_ROOT/$1" 2> /dev/null | cut -c1-64; }
# which binary is installed: old, b7 or other. The version files are written LAST by apply.sh, so a half-applied upgrade is seen only here.
b7_kind() { case $(b7_sha usr/local/bin/ctrlz-node) in "$B7_OLD_NODE") echo old;; "$B7_NEW_NODE") echo b7;; *) echo other;; esac; }
b7_pair() { echo "$(b7_running)/$(b7_kind)"; }   # healthy bundle 5 reads 5/old, healthy bundle 7 reads 7/b7

# The number of `alert code=nft_failed` lines of the agent since EPOCH, or "?" when journalctl itself failed (an unread journal is never "no alert").
b7_nft_alerts() {
  local o
  o=$(journalctl -u ctrlz-agent --since "@$1" --no-pager 2> /dev/null) || { echo '?'; return 0; }
  printf '%s\n' "$o" | grep -c 'alert code=nft_failed' || true
}

# The service unit this process runs in, from its own cgroup. Empty outside a rollback service.
b7_own_unit() {
  sed -n 's#^0::.*/\(ctrlz-b7-rollback-[A-Za-z0-9._-]*\)\.service$#\1#p' "${B7_CGROUP_FILE:-/proc/self/cgroup}" 2>/dev/null | head -1
}
b7_timers_all() { systemctl list-units --all --plain --no-legend 'ctrlz-b7-rollback-*.timer' 2>/dev/null | awk 'NF >= 4 {print $1, $4}'; }
b7_loaded() { b7_timers_all | awk '{print $1}'; }
# PENDING timers: SubState=waiting, never the caller's own timer.
b7_pending() { local own; own=$(b7_own_unit); b7_timers_all | awk -v own="${own:+$own.timer}" '$2 == "waiting" && $1 != own {print $1}'; }
b7_fired() { b7_timers_all | awk '$2 != "waiting" {print $1 ":" $2}'; }
# the boot guard runs the same rollback, so it counts as a running one wherever the driver or a disarm asks
b7_rb_services() { systemctl list-units --all --plain --no-legend 'ctrlz-b7-rollback-*.service' 'ctrlz-b7-guard.service' 2>/dev/null | awk '$3 == "active" || $3 == "activating" || $3 == "deactivating" {print $1}'; }

# ---- the boot guard. The rollback timers are transient units (systemd-run): they live in /run and a reboot or a power cycle forgets them, which is one of the
# main reasons a node stops answering ssh. So while a node is not yet kept, a unit on disk rolls it back 3 minutes after ANY boot. It is enabled and never
# started (OnBootSec on a machine that has been up for days would elapse at once), and it is removed by a disarm and after a finished rollback.
GUARD_DIR=$B7_ROOT/etc/systemd/system
b7_guard_on() {
  local h1 h2 h3 h cmd
  h1=$(sed -n 1p "$S/b7-rollback.pin" 2>/dev/null | cut -d' ' -f1); h2=$(sed -n 2p "$S/b7-rollback.pin" 2>/dev/null | cut -d' ' -f1); h3=$(sed -n 3p "$S/b7-rollback.pin" 2>/dev/null | cut -d' ' -f1)
  for h in "$h1" "$h2" "$h3"; do printf '%s' "$h" | grep -q -E '^[0-9a-f]{64}$' || return 1; done
  # no %, no $ and no backslash: systemd would read each of them itself
  cmd="{ echo '$h1  $S/b7-rollback.sh'; echo '$h2  $S/b7-lib.sh'; echo '$h3  $S/b7-nodechk.sh'; } | sha256sum -c --quiet --strict - && exec /bin/bash $S/b7-rollback.sh auto || { touch $S/b7-ROLLBACK-PIN-MISMATCH; logger -t ctrlz-b7-rollback B7_ROLLBACK_PIN_MISMATCH; }"
  mkdir -p "$GUARD_DIR" || return 1
  printf '%s\n' '[Unit]' 'Description=ctrlz-b7-guard' "ConditionPathExists=$S/b7-guard.armed" '[Service]' 'Type=oneshot' 'TimeoutStartSec=40min' 'TimeoutStopSec=120' "ExecStart=/bin/bash -c \"$cmd\"" > "$GUARD_DIR/ctrlz-b7-guard.service" || return 1
  printf '%s\n' '[Unit]' 'Description=ctrlz-b7-guard' '[Timer]' 'OnBootSec=3min' 'AccuracySec=1s' '[Install]' 'WantedBy=timers.target' > "$GUARD_DIR/ctrlz-b7-guard.timer" || return 1
  : > "$S/b7-guard.armed" || return 1
  systemctl daemon-reload > /dev/null 2>&1
  systemctl enable ctrlz-b7-guard.timer > /dev/null 2>&1 || return 1
  [ "$(systemctl is-enabled ctrlz-b7-guard.timer 2> /dev/null)" = enabled ] || return 1
  # Written to disk before it counts. In a way back started by hand after an accepted word the guard is new and the restore begins at once: a power cut seconds
  # later would else leave empty unit files beside a half-restored node, and the transient timers do not survive the reboot. The enable link is on the same file
  # system as the unit files.
  sync -f "$GUARD_DIR" && sync -f "$S" || return 1
  return 0
}
# the marker goes first: without it the unit does nothing even if the disable failed
b7_guard_off() {
  rm -f "$S/b7-guard.armed"
  [ -e "$GUARD_DIR/ctrlz-b7-guard.timer" ] || [ -e "$GUARD_DIR/ctrlz-b7-guard.service" ] || return 0
  systemctl disable ctrlz-b7-guard.timer > /dev/null 2>&1
  rm -f "$GUARD_DIR/ctrlz-b7-guard.timer" "$GUARD_DIR/ctrlz-b7-guard.service"
  systemctl daemon-reload > /dev/null 2>&1
  [ ! -e "$S/b7-guard.armed" ]
}
# on: the node's next boot would still roll it back, or the unit that would is still enabled. A node is accepted only with "off".
b7_guard_state() {
  if [ -e "$S/b7-guard.armed" ] || [ "$(systemctl is-enabled ctrlz-b7-guard.timer 2> /dev/null)" = enabled ]; then echo on; else echo off; fi
}

b7_minutes_left() {
  local nxt
  nxt=$(systemctl list-timers --all -o json 2>/dev/null | sed 's/},[[:space:]]*{/}\n{/g' | grep -F "\"unit\":\"$1\"" | sed -n 's/.*"next":\([0-9]*\).*/\1/p' | head -1)
  case $nxt in ''|0|*[!0-9]*) echo '?'; return 0;; esac
  echo $(( (nxt / 1000000 - $(b7_now) + 59) / 60 ))
}
b7_next_num() {
  local m=0 n u
  for u in $(b7_loaded); do n=${u#ctrlz-b7-rollback-}; n=${n%.timer}; case $n in ''|*[!0-9]*) continue;; esac; [ "$n" -gt "$m" ] && m=$n; done
  if [ -r "$S/b7-timer.env" ]; then
    u=$(sed -n 's/^unit=//p' "$S/b7-timer.env" | head -1); n=${u#ctrlz-b7-rollback-}
    case $n in ''|*[!0-9]*) ;; *) [ "$n" -gt "$m" ] && m=$n;; esac
  fi
  echo $((m + 1))
}
# A ROLLED_BACK marker newer than the baseline means a rollback already ran (or started) since the pre-checks.
b7_rolled_back_since() {
  local f e pre; pre=$(cat "$S/pre-b7.epoch" 2>/dev/null || echo 0)
  for f in "$S"/b7-ROLLED_BACK.*; do [ -e "$f" ] || continue; e=${f##*.}; case $e in ''|*[!0-9]*) continue;; esac; [ "$e" -ge "$pre" ] && return 0; done
  return 1
}

# b7_arm UNIT MINUTES: arm one rollback timer. The service checks the sha256 of b7-rollback.sh, b7-lib.sh and b7-nodechk.sh against the literals in b7-rollback.pin
# before it runs anything. 0 only when the timer is PENDING, the hash stands once on its ExecStart= line and the service has the bound.
# 2: pin file bad; 3: systemd-run failed; 4: not pending; 5: no hash in the unit; 6: no bound.
b7_arm() {
  local unit=$1 min=$2 h1 h2 h3 h cmd
  h1=$(sed -n 1p "$S/b7-rollback.pin" 2>/dev/null | cut -d' ' -f1); h2=$(sed -n 2p "$S/b7-rollback.pin" 2>/dev/null | cut -d' ' -f1); h3=$(sed -n 3p "$S/b7-rollback.pin" 2>/dev/null | cut -d' ' -f1)
  for h in "$h1" "$h2" "$h3"; do printf '%s' "$h" | grep -q -E '^[0-9a-f]{64}$' || return 2; done
  cmd="printf '%s\\n' '$h1  $S/b7-rollback.sh' '$h2  $S/b7-lib.sh' '$h3  $S/b7-nodechk.sh' | sha256sum -c --quiet --strict - && exec /bin/bash $S/b7-rollback.sh auto || { touch $S/b7-ROLLBACK-PIN-MISMATCH; logger -t ctrlz-b7-rollback B7_ROLLBACK_PIN_MISMATCH; }"
  systemd-run --unit="$unit" --description=ctrlz-b7-rollback --on-active="${min}min" --timer-property=AccuracySec=1s --property=Type=oneshot --property=TimeoutStartSec=40min --property=TimeoutStopSec=120 /bin/bash -c "$cmd" > /dev/null 2>&1 || return 3
  b7_pending | grep -qx "$unit.timer" || return 4
  [ "$(systemctl cat "$unit.service" 2>/dev/null | grep '^ExecStart=' | grep -c -F "$h1")" = 1 ] || return 5
  [ "$(systemctl show "$unit.service" -p Type -p TimeoutStartUSec 2>/dev/null | tr '\n' ' ')" = 'Type=oneshot TimeoutStartUSec=40min ' ] || return 6
  return 0
}

# One line that tells where a node is, from the node itself. No address, no secret.
b7_truth() {
  local t f rs d u mk n
  t=$(for n in $(b7_pending); do echo "$n:$(b7_minutes_left "$n")min"; done | tr '\n' ','); t=${t%,}
  f=$(b7_fired | tr '\n' ','); f=${f%,}
  rs=$(b7_rb_services | tr '\n' ','); rs=${rs%,}
  d=''; for u in $B7_HEALTH_UNITS; do [ "$(systemctl is-active "$u" 2>/dev/null)" = active ] || d="$d$u,"; done; d=${d%,}
  mk=''
  [ -e "$S/b7-rollback.restoring" ] && mk="${mk}restoring,"
  b7_rolled_back_since && mk="${mk}rolled-back,"
  [ -e "$S/b7-ROLLBACK-PIN-MISMATCH" ] && mk="${mk}PIN-MISMATCH,"
  [ -e "$S/b7-ROLLBACK-GAVE-UP" ] && mk="${mk}GAVE-UP,"
  [ -e "$S/b7-ROLLBACK-NO-BACKUP" ] && mk="${mk}NO-BACKUP,"
  mk=${mk%,}
  echo "NODE_TRUTH pair=$(b7_pair) floor=$(b7_ver node) timers=${t:-none} fired=${f:-none} rbsvc=${rs:-none} units=${d:-none} markers=${mk:-none} guard=$(b7_guard_state)"
}
