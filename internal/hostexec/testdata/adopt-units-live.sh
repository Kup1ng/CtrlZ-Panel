#!/bin/sh
# The way back of `ctrlz adopt` under the systemd that runs this machine (internal/hostexec TestAdoptUnitsUnderRealSystemd): what
# `is-enabled` and `show` print for the things the tool reads, and what a start and a restart do to a unit that waits for its next try.
# Arguments: "sudo" or "", the directory with the way back, the deadline timer, a drop-in of docker.service and the program the way
# back runs here, which notes each of its runs in the file "tries" beside it and fails.
# It writes units to /etc/systemd/system, so it runs on a runner that is thrown away with its job and nowhere else.
# Exit 77: this machine can not run it.
set -eu

how=$1 src=$2
[ "$how" = sudo ] || { echo "adopt-live: only on a runner that is thrown away" >&2; exit 77; }
command -v systemctl >/dev/null || { echo "adopt-live: there is no systemctl" >&2; exit 77; }
[ -d /run/systemd/system ] || { echo "adopt-live: systemd does not run this machine" >&2; exit 77; }
if [ "$(id -u)" != 0 ]; then
	sudo -n true 2>/dev/null || { echo "adopt-live: not root" >&2; exit 77; }
	exec sudo -n sh "$0" "$@"
fi
systemctl cat docker.service >/dev/null 2>&1 || { echo "adopt-live: there is no docker.service" >&2; exit 77; }

units=/etc/systemd/system
back=ctrlz-adopt-back.service
timer=ctrlz-adopt-back.timer
dropdir=$units/docker.service.d
dropin=$dropdir/ctrlz-adopt.conf
for f in "$units/$back" "$units/$timer" "$dropin"; do
	if [ -e "$f" ]; then
		echo "adopt-live: $f is there already, so nothing is touched" >&2
		exit 1
	fi
done
made=
[ -d "$dropdir" ] || made=1

cleanup() {
	systemctl stop "$timer" "$back" >/dev/null 2>&1 || true
	systemctl disable "$back" >/dev/null 2>&1 || true
	rm -f "$units/$back" "$units/$timer" "$dropin"
	[ -z "$made" ] || rmdir "$dropdir" 2>/dev/null || true
	systemctl daemon-reload || true
	systemctl reset-failed "$back" >/dev/null 2>&1 || true
}
trap cleanup EXIT

fail() {
	echo "adopt-live: $*" >&2
	systemctl status "$back" --no-pager >&2 || true
	exit 1
}
# The number of times the command of the way back has run.
tries() { if [ -f "$src/tries" ]; then grep -c . "$src/tries"; else echo 0; fi; }
# wait_tries N: the command has run N times and the unit waits for its next try.
wait_tries() {
	n=0
	until [ "$(tries)" = "$1" ] && [ "$(systemctl show "$back" --property=SubState)" = SubState=auto-restart ]; do
		n=$((n + 1))
		[ "$n" -lt 100 ] || fail "the way back ran $(tries) times and does not wait after try $1"
		sleep 0.1
	done
}

mkdir -p "$dropdir"
cp "$src/$back" "$units/$back"
cp "$src/$timer" "$units/$timer"
cp "$src/dropin.conf" "$dropin"
systemctl daemon-reload
systemctl enable "$back" >/dev/null 2>&1 || fail "the way back can not be enabled"
systemctl start "$timer" || fail "the deadline can not be started"

# The deadline is a point since boot, so a reload leaves it where it is. A span from the start of the timer (OnActiveSec) is counted
# again from each reload by systemd 255, and the run of adopt reloads.
next() { systemctl show "$timer" --property=NextElapseUSecMonotonic; }
before=$(next)
case $before in
*=infinity | *= | *=0) fail "the deadline has no time: $before" ;;
esac
sleep 3
systemctl daemon-reload
after=$(next)
[ "$before" = "$after" ] || fail "a daemon-reload moved the deadline: $before, then $after"

echo "== is-enabled"
systemctl is-enabled "$back"
echo "== drop-ins"
systemctl show docker.service --property=DropInPaths
echo "== deadline"
systemctl show "$timer" --property=ActiveState --property=SubState --property=NextElapseUSecMonotonic

# The way back given here fails at once, so it waits 30 seconds for its next try.
systemctl start --no-block "$back"
wait_tries 1
echo "== waiting"
systemctl show "$back" --property=SubState

# The reason StartBack restarts a unit that waits: a start of it runs nothing until the wait is over.
systemctl start --no-block "$back" || fail "a start of a waiting unit fails"
sleep 3
[ "$(tries)" = 1 ] || fail "a start ran the way back at once, so StartBack needs no restart"
systemctl restart --no-block "$back" || fail "a restart of a waiting unit fails"
wait_tries 2
echo "== end"
