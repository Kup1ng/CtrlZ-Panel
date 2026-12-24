#!/bin/sh
# The fault injector of scripts/adoptlab/run.sh, installed on the runner as /usr/local/sbin/{docker,systemctl,nft,cp}. The units of
# `ctrlz adopt` run with systemd's PATH, which holds that directory first, and the script verbs get the same PATH, so every external
# call of the job and of the way back passes here. A call of anything else (the lab itself, the panel's other units) goes straight
# to the real program: an arm file names the one unit it acts in, and the unit is read from this process's cgroup.
#
# An arm file /run/adoptlab/arm.N holds:
#   F_PROG    the program (docker, systemctl, nft, cp)
#   F_UNIT    job or back
#   F_STEP    the step of adopt.json the call must be made in, or empty
#   F_RESULT  open, adopted or reverted, or empty
#   F_ARG     a word, or words in a row, that the arguments must hold, or empty
#   F_ACTION  kill (SIGKILL the whole unit), hold (wait for the lab's verdict), fail (end with 1), hang (never answer), pass (only
#             count the call: the next arm then meets a later one, or the call is proven to have been made)
# Only the lowest numbered arm file is looked at, and it is used once: faults happen in the order the lab armed them.

name=${0##*/}
dir=/run/adoptlab
real=$(cat "$dir/real.$name")

arm=""
for f in "$dir"/arm.*; do
  [ -f "$f" ] && { arm=$f; break; }
done
[ -n "$arm" ] || exec "$real" "$@"

F_PROG="" F_UNIT="" F_STEP="" F_RESULT="" F_ARG="" F_ACTION=""
. "$arm"
[ "$name" = "$F_PROG" ] || exec "$real" "$@"
unit=ctrlz-adopt-$F_UNIT.service
grep -q "/$unit" /proc/self/cgroup || exec "$real" "$@"

state=/var/lib/ctrlz-ops/adopt.json
if [ -n "$F_STEP" ] && ! grep -q "\"step\":$F_STEP," "$state" 2>/dev/null; then exec "$real" "$@"; fi
case $F_RESULT in
  open) grep -q '"result":""' "$state" 2>/dev/null || exec "$real" "$@" ;;
  adopted | reverted) grep -q "\"result\":\"$F_RESULT\"" "$state" 2>/dev/null || exec "$real" "$@" ;;
esac
if [ -n "$F_ARG" ]; then
  case " $* " in *" $F_ARG "*) ;; *) exec "$real" "$@" ;; esac
fi

# Used now, before the action: a kill of the unit ends this process too. Two calls at once must not both fire.
mv "$arm" "$dir/fired.${arm##*/arm.}" 2>/dev/null || exec "$real" "$@"
echo "$(date -u +%H:%M:%S) $name $unit $F_ACTION step=$F_STEP result=$F_RESULT" >> "$dir/fired.log"

kill_unit() {
  /usr/bin/systemctl kill --signal=SIGKILL "$unit"
  sleep 30
  exit 1
}
case $F_ACTION in
  kill) kill_unit ;;
  hold)
    : > "$dir/holding"
    n=0
    while [ ! -f "$dir/go" ] && [ "$n" -lt 600 ]; do sleep 0.2; n=$((n + 1)); done
    verdict=$(cat "$dir/go" 2>/dev/null)
    rm -f "$dir/go" "$dir/holding"
    case $verdict in
      kill) kill_unit ;;
      stop)
        # Every process of the unit, this one too: the run then only ends by its deadline.
        /usr/bin/systemctl kill --signal=SIGSTOP "$unit"
        sleep 3600
        exit 1
        ;;
      fail) exit 1 ;;
      *) exec "$real" "$@" ;;
    esac
    ;;
  fail) exit 1 ;;
  hang) exec sleep 3600 ;;
esac
exec "$real" "$@"
