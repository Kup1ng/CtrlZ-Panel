#!/bin/bash
# b6-timers.sh MODE ...: the node side of the rollback timers. Run through the driver's pinned() on the node, root.
#   pin H_ROLLBACK H_LIB H_NODECHK   write b6-rollback.pin (the three literals every armed service checks before it runs anything)
#   arm MINUTES                      step 6: arm ctrlz-b6-rollback-<k>, check it, write b6-timer.env
#   rearm MINUTES                    arm the next number, then stop EVERY other loaded b6 timer (B6R4-05)
#   disarm                           read first, stop only when no rollback has started (B6R3-02, B6R4-02)
#   truth                            one NODE_TRUTH line, read only (B6R4-02)
# Why a script and not a heredoc of the driver: it is pinned with the others, so what runs as root is what was reviewed, and no quoting crosses ssh twice.
# "Armed" always means PENDING (b6_pending, B6R5-01): a timer whose service runs reads active, and so does an elapsed one.
set -u
export LC_ALL=C
umask 077
. "$(dirname "$0")/b6-lib.sh"
MODE=${1:?pin, arm, rearm, disarm or truth}

# Is any rollback running or already done? Prints the reason and returns 0 when one has started.
rollback_started() {
  local rs; rs=$(b6_rb_services | tr '\n' ' ')
  [ -z "$rs" ] || { echo "service $rs"; return 0; }
  b6_rolled_back_since && { echo "ROLLED_BACK marker"; return 0; }
  [ -e "$S/b6-rollback.restoring" ] && { echo "restoring marker"; return 0; }
  return 1
}
# A b6_arm that fails after systemd-run (rc 3 to 6: not pending, no hash in the unit, no bound) leaves the new timer loaded, and a pending timer would run the rollback in 45 minutes
# on a node the driver believes untouched (B6S1-06). So the NEW unit is stopped here and what is pending afterwards is printed. Only the new unit: the older timers are the
# guard of a running install and are never stopped by a failed arm. rc 2 (the pin file is bad) comes before systemd-run, nothing was created.
arm_failed() { # arm_failed UNIT RC WORD
  [ "$2" = 2 ] || systemctl stop "$1.timer" > /dev/null 2>&1
  echo "$3 $1 rc=$2 pending=[$(b6_pending | tr '\n' ' ' | sed 's/ $//')]"
}
write_env() { printf 'unit=%s\narmed=%s\nminutes=%s\n' "$1" "$(b6_now)" "$2" > "$S/b6-timer.env"; }

case $MODE in
pin)
  for h in "${2:-}" "${3:-}" "${4:-}"; do printf '%s' "$h" | grep -q -E '^[0-9a-f]{64}$' || { echo PIN_BAD; exit 1; }; done
  printf '%s  %s\n%s  %s\n%s  %s\n' "$2" "$S/b6-rollback.sh" "$3" "$S/b6-lib.sh" "$4" "$S/b6-nodechk.sh" > "$S/b6-rollback.pin"
  # the three scripts on the node must be the pinned ones, else an armed timer would only leave a PIN-MISMATCH marker
  sha256sum -c --quiet --strict "$S/b6-rollback.pin" || { echo PIN_NOT_THE_FILES; exit 1; }
  echo PIN_WRITTEN
  ;;
arm)
  min=${2:?minutes}; case $min in ''|*[!0-9]*) echo BAD_MINUTES; exit 2;; esac
  rb=$(rollback_started) && { echo "ROLLBACK_STARTED_DURING_RUN $rb"; exit 3; }
  unit=ctrlz-b6-rollback-$(b6_next_num)
  b6_arm "$unit" "$min"; rc=$?
  [ "$rc" = 0 ] || { arm_failed "$unit" "$rc" ROLLBACK_TIMER_NOT_ARMED; exit 4; }
  # without the unit that survives a reboot the node is not protected: nothing is changed then
  b6_guard_on || { arm_failed "$unit" 7 ROLLBACK_TIMER_NOT_ARMED; b6_guard_off; exit 4; }
  write_env "$unit" "$min"
  echo "ROLLBACK_TIMER_ARMED $unit minutes=$(b6_minutes_left "$unit.timer")"
  ;;
rearm)
  min=${2:?minutes}; case $min in ''|*[!0-9]*) echo BAD_MINUTES; exit 2;; esac
  # refuse when a rollback has started: arming would be pointless, and stopping the old timers is exactly what must not happen to a run that needs them
  rb=$(rollback_started) && { echo "ROLLBACK_STARTED_DURING_RUN $rb"; exit 3; }
  unit=ctrlz-b6-rollback-$(b6_next_num)
  b6_arm "$unit" "$min"; rc=$?
  [ "$rc" = 0 ] || { arm_failed "$unit" "$rc" REARM_FAILED; exit 4; }
  b6_guard_on || { arm_failed "$unit" 7 REARM_FAILED; exit 4; }
  write_env "$unit" "$min"
  stopped=''
  for t in $(b6_loaded); do
    [ "$t" = "$unit.timer" ] && continue
    systemctl stop "$t" > /dev/null 2>&1; stopped="$stopped $t"
  done
  # a timer that fired between the first read and the stop keeps its service (stopping a timer never stops it); say so, the driver treats it as a started rollback
  rb=$(rollback_started) && { echo "REARMED $unit STOPPED${stopped:- none}"; echo "ROLLBACK_STARTED_DURING_RUN $rb"; exit 3; }
  echo "REARMED $unit STOPPED${stopped:- none}"
  ;;
disarm)
  # 1. read before anything is stopped
  too_late=''
  rb=$(rollback_started) && too_late="$rb"
  flock -n "$S/b6-rollback.lock" true || too_late="${too_late:+$too_late, }rollback lock held"
  for m in b6-ROLLBACK-PIN-MISMATCH b6-ROLLBACK-GAVE-UP b6-ROLLBACK-NO-BACKUP; do [ -e "$S/$m" ] && too_late="${too_late:+$too_late, }$m"; done
  if [ -n "$too_late" ]; then
    # a running rollback is never killed; wait for it (bounded at 10 minutes), then say where the node is. DISARM_TOO_LATE does not mean "on bundle 5".
    end=$(( $(b6_now) + 600 ))
    while [ -n "$(b6_rb_services)" ] && [ "$(b6_now)" -lt "$end" ]; do b6_sleep 5; done
    echo "DISARM_TOO_LATE $too_late"; b6_truth; exit 5
  fi
  # 2. stop every b6 timer, then read once more: a timer that fired between the read and the stop shows as a running service
  for t in $(b6_loaded); do systemctl stop "$t" > /dev/null 2>&1; done
  late=$(b6_rb_services | tr '\n' ' '); pend=$(b6_pending | tr '\n' ' ')
  if [ -n "$late" ] || [ -n "$pend" ]; then echo "DISARM_TOO_LATE after the stop: service [$late] pending [$pend]"; b6_truth; exit 5; fi
  # last: a node that is kept must not roll itself back at its next boot
  b6_guard_off || { echo "DISARM_FAILED_GUARD the boot guard could not be removed"; b6_truth; exit 5; }
  echo ROLLBACK_TIMER_DISARMED
  ;;
truth)
  b6_truth
  ;;
*) echo 'usage: b6-timers.sh pin|arm|rearm|disarm|truth'; exit 2;;
esac
