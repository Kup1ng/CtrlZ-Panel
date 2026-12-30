#!/bin/sh
# The unit of a run of `ctrlz upgrade` under the systemd that runs this machine (internal/hostexec TestUpgradeUnitUnderRealSystemd), with a
# stand-in for the tool: what a kill and a failed try do, what a pause between two tries looks like and what ends it, what an end with 0
# does, where the output goes, and what the start limit needs of the command that starts the unit again.
# Arguments: "sudo" or "", the directory with the unit and the stand-in. The stand-in notes each run as a line with its time in "tries"
# beside it, and does what the file "mode" says: die (it kills itself with SIGKILL), end (it ends with 0) or stay.
# It writes a unit to /etc/systemd/system, so it runs on a runner that is thrown away with its job and nowhere else.
# Exit 77: this machine can not run it.
set -eu

how=$1 src=$2
[ "$how" = sudo ] || { echo "upgrade-live: only on a runner that is thrown away" >&2; exit 77; }
command -v systemctl >/dev/null || { echo "upgrade-live: there is no systemctl" >&2; exit 77; }
[ -d /run/systemd/system ] || { echo "upgrade-live: systemd does not run this machine" >&2; exit 77; }
if [ "$(id -u)" != 0 ]; then
	sudo -n true 2>/dev/null || { echo "upgrade-live: not root" >&2; exit 77; }
	exec sudo -n sh "$0" "$@"
fi

unit=ctrlz-upgrade-run.service
file=/etc/systemd/system/$unit
if [ -e "$file" ]; then
	echo "upgrade-live: $file is there already, so nothing is touched" >&2
	exit 1
fi

cleanup() {
	systemctl stop "$unit" >/dev/null 2>&1 || true
	systemctl disable "$unit" >/dev/null 2>&1 || true
	rm -f "$file"
	systemctl daemon-reload || true
	systemctl reset-failed "$unit" >/dev/null 2>&1 || true
}
trap cleanup EXIT

fail() {
	echo "upgrade-live: $*" >&2
	systemctl status "$unit" --no-pager >&2 || true
	cat "$src/log" >&2 || true
	exit 1
}
tries() { if [ -f "$src/tries" ]; then grep -c . "$src/tries"; else echo 0; fi; }
prop() { systemctl show "$unit" --property="$1" --value; }
# state TITLE: what the tool reads of the unit, for the Go test to read with its own reader.
state() {
	echo "== $1"
	systemctl show "$unit" --property=ActiveState --property=SubState --property=UnitFileState
}
# wait_for N SUB: the stand-in has run N times and the unit is in the sub state SUB (a prefix of it).
wait_for() {
	n=0
	while :; do
		sub=$(prop SubState)
		if [ "$(tries)" = "$1" ]; then
			case $sub in "$2"*) return 0 ;; esac
		fi
		n=$((n + 1))
		[ "$n" -lt 600 ] || fail "after $(tries) tries the unit is $sub, not $1 tries and $2"
		sleep 0.1
	done
}

cp "$src/$unit" "$file"
systemctl daemon-reload
systemctl enable "$unit" >/dev/null 2>&1 || fail "the unit can not be enabled"
echo "== enabled"
systemctl is-enabled "$unit"

# A try that is killed is started again, after a pause that grows.
echo die >"$src/mode"
systemctl start "$unit" || fail "the unit does not start"
wait_for 1 auto-restart
state waiting
wait_for 2 auto-restart
wait_for 3 auto-restart
echo "== pauses"
awk 'NR==1{a=$1} NR==2{b=$1} NR==3{c=$1} END{printf "%d %d\n", (b-a)*10, (c-b)*10}' "$src/tries"

# A plain start does nothing to a unit that waits, which is why the tool restarts it; a restart ends the pause.
systemctl start --no-block "$unit" || fail "a start of a waiting unit fails"
sleep 3
[ "$(tries)" = 3 ] || fail "a start ran a waiting unit at once, so the tool needs no restart"
systemctl restart --no-block "$unit" || fail "a restart of a waiting unit fails"
wait_for 4 auto-restart

# A stop ends the pause and the unit does not come back.
systemctl stop "$unit" || fail "a waiting unit can not be stopped"
sleep 14
[ "$(tries)" = 4 ] || fail "a stopped unit came back: $(tries) tries"
state stopped

# An end with 0 is not started again, and the output of every try was appended to what the log held.
echo end >"$src/mode"
systemctl reset-failed "$unit" >/dev/null 2>&1 || true
systemctl start "$unit" || fail "the unit does not start again"
sleep 14
[ "$(tries)" = 5 ] || fail "an end with 0 was followed by $(tries) tries"
state ended
[ "$(head -n 1 "$src/log")" = earlier ] || fail "the log lost what it held"
[ "$(grep -c '^stand-in: upgrade --job$' "$src/log")" = 5 ] || fail "the output of the tries is not all in the log"

# A try that runs is running, and a SIGKILL of it brings the next one.
echo stay >"$src/mode"
systemctl start "$unit" || fail "the unit does not start"
wait_for 6 running
state running
kill -9 "$(prop MainPID)"
echo die >"$src/mode"
wait_for 7 auto-restart
systemctl stop "$unit"

# The start limit counts starts that went well too: the one after its burst in a day is refused until the counter is reset, which is what the
# tool does before it starts the unit.
burst=$(sed -n 's/^StartLimitBurst=//p' "$file")
[ -n "$burst" ] || fail "the unit sets no start limit"
systemctl reset-failed "$unit" >/dev/null 2>&1 || true
echo end >"$src/mode"
k=1
while [ "$k" -le "$burst" ]; do
	systemctl start "$unit" || fail "start $k of the day is refused"
	n=0
	while [ "$(prop ActiveState)" != inactive ]; do
		n=$((n + 1))
		[ "$n" -lt 100 ] || fail "the stand-in does not end"
		sleep 0.1
	done
	k=$((k + 1))
done
if systemctl start "$unit" 2>/dev/null; then fail "the start limit of the unit is not in force"; fi
systemctl reset-failed "$unit" || fail "the counter can not be reset"
systemctl start "$unit" || fail "after a reset the unit does not start"

systemctl disable "$unit" >/dev/null 2>&1 || fail "the unit can not be disabled"
echo "== disabled"
systemctl is-enabled "$unit" || true
echo "== end"
