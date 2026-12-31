#!/bin/bash
# b6-rollback.sh auto|manual: put a node back on bundle 5. Root, on the node, always as its own systemd unit: auto is the service of an armed
# ctrlz-b6-rollback-<k> timer, manual is `systemd-run --unit=ctrlz-b6-rollback-manual --wait`. Never inside an ssh session.
#
# The way back is bundle 6's own `apply.sh rollback` from KEEP/6, installing the root-owned copy KEEP/5 that the upgrade left, after bundle 6's `ctrlz-verify kept`
# held it to its manifest. A tarball of the binaries (bundle 5's way) is not enough here: bundle 6's units would stay, node.running would stay 6, and both Unbound
# configs would say extended-statistics yes, which the bundle 5 agent refuses. `ctrlz-node rollback` is not used either: on a half-applied upgrade it takes the
# version file (still 5) as running and picks the wrong copy.
#
# What it is built around: it decides from what is ON DISK (binary and versions; apply.sh writes the versions last); nothing is touched before the guards pass; a
# dead-man retry timer is armed before the first change (a SIGKILL runs no trap); the other timers are stopped only after the units run again; the result is judged
# on its core (NODECHK_ROLLBACK_OK), other differences are notes.
set -u
export LC_ALL=C
umask 077
MODE=${1:?auto or manual}
case $MODE in auto|manual) ;; *) echo 'usage: b6-rollback.sh auto|manual'; exit 2;; esac
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/b6-lib.sh"
EPOCH=$(b6_now)
LOG=$S/b6-rollback.$EPOCH.log
say() { printf '%s\n' "$*"; printf '%s\n' "$*" >> "$LOG" 2> /dev/null; return 0; }
R=$B6_ROOT
RESTORING=$S/b6-rollback.restoring
ARM_LOCK=$S/b6-rollback.arm.lock
UPG_UNIT=ctrlz-upgrade-6.service
TRAP_ON=0      # set once the restore has started: only then does a non-zero exit start the units and arm a retry
KT=''          # the root-only directory of the verifier's copy (kept_ok)
# the version a node runs on when it must not be touched; bundle 5 reads versions/node only, which stays 6 after a completed upgrade
OLD=5

# ---- the arm lock: arm_retry and the marker removal never cross
with_arm_lock() { ( flock -w 60 8 || exit 9; "$@" ) 8> "$ARM_LOCK"; }
arm_retry_locked() {
  local need=$1 n
  if [ "$need" = 1 ] && [ ! -e "$RESTORING" ]; then say 'B6_ROLLBACK_RETRY_NOT_NEEDED the marker is gone'; return 0; fi
  if b6_pending | grep -q '^ctrlz-b6-rollback-retry-'; then say 'B6_ROLLBACK_RETRY_ALREADY_PENDING'; return 0; fi
  n=$(( $(cat "$S/b6-rollback.retries" 2> /dev/null || echo 0) + 1 ))
  if [ "$n" -gt 6 ]; then touch "$S/b6-ROLLBACK-GAVE-UP"; logger -t ctrlz-b6-rollback B6_ROLLBACK_GAVE_UP; say B6_ROLLBACK_GAVE_UP; return 1; fi
  echo "$n" > "$S/b6-rollback.retries"
  if b6_arm "ctrlz-b6-rollback-retry-$n" 10; then say "B6_ROLLBACK_RETRY_ARMED retry-$n"; return 0; fi
  say "B6_ROLLBACK_RETRY_NOT_ARMED retry-$n"; return 1
}
arm_retry() { with_arm_lock arm_retry_locked "${1:-0}"; }
stop_other_timers_locked() {
  local own t stopped=''; own=$(b6_own_unit)
  for t in $(b6_loaded); do [ "$t" = "${own:+$own.timer}" ] && continue; systemctl stop "$t" > /dev/null 2>&1; stopped="$stopped $t"; done
  say "TIMERS_STOPPED${stopped:- none}"
  b6_guard_off || say 'B6_GUARD_NOT_REMOVED'
}
finish_restore_locked() { rm -f "$RESTORING"; stop_other_timers_locked; }
start_units() { local u started=''; for u in $B6_RESTART_UNITS; do [ "$(systemctl is-active "$u" 2> /dev/null)" = active ] || { systemctl start "$u" > /dev/null 2>&1; started="$started $u"; }; done; say "STARTED${started:- none}"; }
all_up() { local u; for u in $B6_RESTART_UNITS; do [ "$(systemctl is-active "$u" 2> /dev/null)" = active ] || return 1; done; return 0; }
# Bundle 6's upgrade units stay installed by its apply.sh rollback. The binary of bundle 5 has no role for them, while its agent can still write the request that
# starts the root one, so they are switched off; the apply.sh of a later bundle enables them again.
old_release_units() {
  [ "$(b6_running)" = "$OLD" ] || return 0
  systemctl disable --now ctrlz-upgrade.path > /dev/null 2>&1
  systemctl disable ctrlz-upgrade.service > /dev/null 2>&1
  return 0
}
# the shipped bundle 6 leaves the store, so that the agent reports 5 as what it holds
drop_store() { runuser -u ctrlz-agent -g ctrlz -- rm -rf "$R/var/lib/ctrlz/bundles/node/6"; }

on_exit() {
  local rc=$? u st=''
  [ -z "$KT" ] || rm -rf "$KT"
  if [ "$TRAP_ON" = 1 ] && [ "$rc" != 0 ]; then
    # a failed restore must never leave the node without DNS: start what is down, keep the marker, make sure a retry is pending
    trap '' HUP INT TERM
    start_units
    if [ -e "$RESTORING" ]; then arm_retry 1 || true; fi
    for u in $B6_RESTART_UNITS; do st="$st $u=$(systemctl is-active "$u" 2> /dev/null)"; done
    say "ROLLBACK_FAILED rc=$rc units:$st retry:$(b6_pending | grep '^ctrlz-b6-rollback-retry-' | tr '\n' ' ')"
  fi
  say "ROLLBACK_EXIT rc=$rc"
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 1' HUP INT TERM

say "ROLLBACK_START mode=$MODE epoch=$EPOCH"

# ---- guards. Nothing is touched here.
exec 9> "$S/b6-rollback.lock"
if [ "$MODE" = manual ]; then
  flock -w 120 9 || { say ROLLBACK_LOCKED; exit 3; }
else
  # an auto run that finds the lock held waits: a timer that fires during a slow restore must not spend itself
  if ! flock -w 900 9; then
    say ROLLBACK_LOCK_WAIT_EXPIRED
    [ ! -e "$RESTORING" ] || arm_retry 1 || true
    say ROLLBACK_LOCKED; exit 3
  fi
fi

# wait (at most 300 s) for the upgrade unit to end; past its bound, stop it
upg_running() { case $(systemctl is-active "$UPG_UNIT" 2> /dev/null) in active|activating|deactivating) return 0;; esac; return 1; }
end=$(( $(b6_now) + 300 ))
while upg_running && [ "$(b6_now)" -lt "$end" ]; do b6_sleep 5; done
if upg_running; then
  uep=$(cat "$S/upgrade6.epoch" 2> /dev/null || echo 0); case $uep in ''|*[!0-9]*) uep=0;; esac
  if [ "$(b6_now)" -gt $(( uep + 840 )) ]; then
    # 600 s TimeoutStartSec + 180 s TimeoutStopSec + 60 s: systemd failed to end it at its bound
    timeout 240 systemctl stop "$UPG_UNIT" > /dev/null 2>&1
    say UPGRADE_STOPPED_PAST_BOUND
    if upg_running; then say UPGRADE_UNSTOPPABLE; [ "$MODE" = manual ] || arm_retry 0 || true; exit 4; fi
  else
    say UPGRADE_STILL_RUNNING
    [ "$MODE" = manual ] || arm_retry 0 || true
    exit 4
  fi
fi

: > "$S/b6-ROLLED_BACK.$EPOCH"
logger -t ctrlz-b6-rollback "$MODE"

# ---- the decision, from the disk
restore=0
if [ -e "$RESTORING" ]; then
  say ROLLBACK_RESUMED; restore=1
elif [ "$(b6_ver node)" = 6 ] || [ "$(b6_ver node.running)" = 6 ] || [ "$(b6_sha usr/local/bin/ctrlz-node)" != "$B6_OLD_NODE" ] || [ "$(b6_sha usr/local/sbin/ctrlz-verify)" != "$B6_OLD_VERIFY" ]; then
  # a floor of 6 with node.running 5 and the old binaries is a node already back: nothing to install then
  if [ "$(b6_running)" = "$OLD" ] && [ "$(b6_kind)" = old ] && [ "$(b6_sha usr/local/sbin/ctrlz-verify)" = "$B6_OLD_VERIFY" ]; then restore=0; else restore=1; fi
fi

read_rollback() { # the rollback read; returns 0 only on NODECHK_ROLLBACK_OK
  local o rc
  o=$(bash "$HERE/b6-nodechk.sh" post old 5 1.14.0 rollback 2>&1); rc=$?
  printf '%s\n' "$o" | while IFS= read -r l; do say "$l"; done
  [ "$rc" = 0 ] && printf '%s\n' "$o" | grep -q '^NODECHK_ROLLBACK_OK'
}

if [ "$restore" = 0 ]; then
  say ROLLBACK_NOT_NEEDED
  old_release_units
  drop_store
  # a ship that failed or lost its ssh leaves the tar and a root-run script here; only the last line of a whole ship removes them
  rm -rf "$R/var/lib/ctrlz-stage"
  # a kept copy of a bundle that does not run would be the wrong neighbour for a later upgrade
  [ "$(b6_ver node)" != 5 ] || rm -rf "$KEEP/6" "$KEEP/6.new"
  start_units
  if all_up && read_rollback; then
    with_arm_lock stop_other_timers_locked
    say ROLLBACK_NOT_NEEDED_OK
    exit 0
  fi
  say ROLLBACK_NOT_NEEDED_UNHEALTHY
  exit 5
fi

# ---- the way back guard: refuse before anything is touched, stop no timer
# The files of a kept copy have NO execute bit: bundle 5's `upgrade` stages them 0600 and keep_copy keeps the modes (`cp -a`), so KEEP/6/bin/ctrlz-verify
# cannot be run where it lies, not even by root. As apply.sh does with a download, a copy is made in a fresh root-only directory, given the bit, held to the hash
# and run. Nothing inside KEEP is changed for it: `ctrlz-verify kept` holds a copy to its manifest.
kept_ok() {
  local v
  KT=$(mktemp -d "$S/kept.XXXXXX") || { KT=''; say 'KEPT: no directory for the copy of ctrlz-verify'; return 1; }
  v=$KT/verify
  cp "$KEEP/6/bin/ctrlz-verify" "$v" 2> /dev/null && chmod 0700 "$v" && [ "$(sha256sum "$v" 2> /dev/null | cut -c1-64)" = "$B6_NEW_VERIFY" ] || { say 'KEPT: KEEP/6 has no ctrlz-verify of the built bundle 6'; return 1; }
  # bundle 5's upgrade left its chrony scratch file in its copy; bundle 6's check refuses a file the manifest does not list
  rm -f "$KEEP/5/chrony.conf.prev" "$KEEP/6/chrony.conf.prev"
  "$v" kept --dir "$KEEP/5" --version 5 || { say 'KEPT: ctrlz-verify kept refuses KEEP/5'; return 1; }
  "$v" kept --dir "$KEEP/6" --version 6 || { say 'KEPT: ctrlz-verify kept refuses KEEP/6'; return 1; }
  rm -rf "$KT"; KT=''
  [ "$(sha256sum "$KEEP/5/bin/ctrlz-node" 2> /dev/null | cut -c1-64)" = "$B6_OLD_NODE" ] || { say 'KEPT: KEEP/5 does not hold the bundle 5 ctrlz-node'; return 1; }
  return 0
}
applied=0
if [ ! -e "$KEEP/6" ] && [ "$(b6_ver node.running)" = "$OLD" ] && [ "$(b6_kind)" = old ]; then
  applied=1     # an earlier run got as far as apply.sh's last step (it removes KEEP/6); only the units and the read are left
elif ! kept_ok; then
  say ROLLBACK_NO_BACKUP
  if [ "$MODE" = auto ]; then touch "$S/b6-ROLLBACK-NO-BACKUP"; logger -t ctrlz-b6-rollback B6_ROLLBACK_NO_BACKUP; fi
  exit 2
fi

# ---- the restore. Marker first, then the dead-man retry, then the trap, then apply.sh, which stops the units itself.
TRAP_ON=1
: > "$RESTORING"
arm_retry 1 || say 'B6_ROLLBACK_NO_DEADMAN (the retry could not be armed; the restore goes on)'
# The retry is a transient timer and a reboot forgets it. An accepted node has no boot guard any more (the disarm removed it), so it is put back before the first
# change: a power cut in the middle of apply.sh would else leave a mix of the two bundles that nothing finishes. finish_restore_locked removes it again.
b6_guard_on || say 'B6_ROLLBACK_NO_BOOT_GUARD (a reboot before the end would not resume this restore; it goes on)'
if [ "$applied" = 0 ]; then
  sh "$KEEP/6/packaging/install/apply.sh" rollback --stage "$KEEP/5" --version 5 --leaving 6 >> "$LOG" 2>&1 || { say "ROLLBACK_APPLY_FAILED rc=$?"; exit 8; }
  say ROLLBACK_APPLIED
fi
old_release_units
drop_store
systemctl daemon-reload > /dev/null 2>&1
start_units
all_up || { say ROLLBACK_START_FAILED; exit 9; }
with_arm_lock finish_restore_locked
say ROLLBACK_FILES_RESTORED

# ---- the rollback read. A core failure is exit 6; the node runs bundle 5 with its units up, so another restore would change nothing.
if read_rollback; then
  TRAP_ON=0
  say ROLLBACK_RESTORED
  exit 0
fi
say ROLLBACK_RESTORED_UNHEALTHY
exit 6
