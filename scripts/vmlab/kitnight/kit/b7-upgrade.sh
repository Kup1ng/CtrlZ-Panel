#!/bin/bash
# b7-upgrade.sh [preflight|state]: bundle 7's upgrade on one node, as its own bounded systemd unit. Root, on the node, from the driver's pinned().
#
#   preflight   before the ship: proves on two throw-away units that systemd applies the bound of PROPS and that a short bound really ends a unit
#   (none)      the upgrade alone. It needs a fresh b7-bound.ok, else UPGRADE_BOUND_NOT_PROVEN and nothing runs
#   state       waits (at most 300 s) for the upgrade unit to end, then prints UPGRADE_STATE
#
# `ctrlz-node upgrade 7` is run by the INSTALLED bundle 5 binary: it verifies and runs bundle 7's apply.sh. None of bundle 7's own safety runs this time (no
# check-policy, no watch, no automatic rollback), so this kit's timer and gates are the only protection. The unit is named ctrlz-upgrade-7, never ctrlz-upgrade,
# which bundle 7 itself installs. A oneshot has no TimeoutStartSec by default, so the bound is set and proved.
set -u
export LC_ALL=C
umask 077
. "$(dirname "$0")/b7-lib.sh"
R=$B7_ROOT
MODE=${1:-upgrade}
PROPS=(--property=Type=oneshot --property=TimeoutStartSec=600 --property=TimeoutStopSec=180)
PROPS_SHA=$(printf '%s\n' "${PROPS[*]}" | sha256sum | cut -c1-64)
UNIT=ctrlz-upgrade-7

state_line() { echo "UPGRADE_STATE versions=$(b7_running) binary=$(b7_kind)"; }
running() { case $(systemctl is-active "$UNIT.service" 2> /dev/null) in active|activating|deactivating) return 0;; esac; return 1; }

case $MODE in
preflight)
  rm -f "$S/b7-bound.ok"
  trap 'systemctl stop ctrlz-b7-boundcheck.service > /dev/null 2>&1; systemctl stop ctrlz-b7-boundproof.service > /dev/null 2>&1; systemctl reset-failed ctrlz-b7-boundproof.service > /dev/null 2>&1' EXIT
  systemd-run --unit=ctrlz-b7-boundcheck --no-block --collect "${PROPS[@]}" /bin/sleep 20 > /dev/null 2>&1 || { echo UPGRADE_BOUND_NOT_APPLIED systemd-run; exit 1; }
  got=$(systemctl show ctrlz-b7-boundcheck.service -p Type -p TimeoutStartUSec -p TimeoutStopUSec 2> /dev/null | LC_ALL=C sort | tr '\n' ' ')
  [ "$got" = 'TimeoutStartUSec=10min TimeoutStopUSec=3min Type=oneshot ' ] || { echo "UPGRADE_BOUND_NOT_APPLIED properties: $got"; exit 1; }
  systemctl stop ctrlz-b7-boundcheck.service > /dev/null 2>&1
  systemd-run --unit=ctrlz-b7-boundproof --no-block --property=Type=oneshot --property=TimeoutStartSec=3 --property=TimeoutStopSec=5 /bin/sleep 60 > /dev/null 2>&1 || { echo UPGRADE_BOUND_NOT_APPLIED systemd-run-short; exit 1; }
  end=$(( $(b7_now) + 20 )); res=''
  while :; do
    res=$(systemctl show ctrlz-b7-boundproof.service -p Result --value 2> /dev/null)
    [ "$res" = timeout ] && break
    [ "$(b7_now)" -lt "$end" ] || break
    b7_sleep 2
  done
  [ "$res" = timeout ] || { echo "UPGRADE_BOUND_NOT_APPLIED the 3 s bound did not end the unit (Result=$res)"; exit 1; }
  printf '%s %s\n' "$(b7_now)" "$PROPS_SHA" > "$S/b7-bound.ok"
  echo "UPGRADE_BOUND_PROVEN $PROPS_SHA"
  ;;
state)
  end=$(( $(b7_now) + 300 ))
  while running && [ "$(b7_now)" -lt "$end" ]; do b7_sleep 5; done
  if running; then echo UPGRADE_STILL_RUNNING; exit 1; fi
  state_line
  ;;
upgrade)
  # floor 5 on a node that was never upgraded, 6 on one that went back from bundle 6; bundle 5's binary takes `upgrade 7` from both
  case $(b7_ver node) in 5|6) ;; *) echo 'UPGRADE_NODE_FLOOR'; state_line; exit 1;; esac
  [ "$(b7_running)" = 5 ] || { echo 'UPGRADE_NODE_NOT_ON_B5'; state_line; exit 1; }
  [ -d "$R/var/lib/ctrlz/bundles/node/7" ] || { echo 'UPGRADE_BUNDLE_NOT_IN_STORE'; state_line; exit 1; }
  read -r bep bhash < "$S/b7-bound.ok" 2> /dev/null || { bep=0; bhash=none; }
  pre=$(cat "$S/pre-b7.epoch" 2> /dev/null || echo 0)
  ok=1
  case $bep in ''|*[!0-9]*) ok=0;; esac
  [ "$ok" = 1 ] && [ "$bep" -gt "$pre" ] && [ $(( $(b7_now) - bep )) -le 1800 ] && [ "$bhash" = "$PROPS_SHA" ] || ok=0
  [ "$ok" = 1 ] || { echo UPGRADE_BOUND_NOT_PROVEN; state_line; exit 1; }
  echo "start $(date -u +%T)"
  b7_now > "$S/upgrade7.epoch"
  echo "UPGRADE_EPOCH $(cat "$S/upgrade7.epoch")"
  # read once while the unit runs, for the record; a running upgrade is never stopped over it (that would make the half state the bound exists to prevent)
  ( b7_sleep 2; echo "UPGRADE_BOUND $(systemctl show $UNIT.service -p Type --value 2> /dev/null) $(systemctl show $UNIT.service -p TimeoutStartUSec --value 2> /dev/null)" ) &
  bg=$!
  rc=0
  systemd-run --unit=$UNIT --wait --collect "${PROPS[@]}" /usr/local/bin/ctrlz-node upgrade 7 || rc=$?
  wait "$bg" 2> /dev/null
  echo "rc=$rc end $(date -u +%T)"
  journalctl -u $UNIT --no-pager -o cat 2> /dev/null | tail -25 | cut -c1-200
  [ "$rc" = 0 ] || state_line
  exit "$rc"
  ;;
*) echo 'usage: b7-upgrade.sh [preflight|state]'; exit 2;;
esac
