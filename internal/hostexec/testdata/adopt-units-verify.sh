#!/bin/sh
# The units of `ctrlz adopt` as systemd reads them (internal/hostexec TestAdoptUnitsAsSystemdReadsThem).
# Arguments: "sudo" or "" (not used: nothing here needs root), the directory with the units.
# Exit 77: this machine can not run it.
set -eu

dir=$2
command -v systemd-analyze >/dev/null || { echo "adopt-units: there is no systemd-analyze" >&2; exit 77; }

# A unit with a key that does not exist. verify only warns of it and ends with 0, so the words are what is judged, and this unit
# shows that they are there to be judged.
printf '[Service]\nType=oneshot\nExecStart=/bin/true\nTimeoutStartSecc=1\n' >"$dir/ctrlz-planted.service"

# systemd also reports other units of the machine that these pull in, so only lines about ours count. A fault of the drop-in is
# reported under the name of its file (a bad key) or of docker.service (a program that is not there).
out=$(SYSTEMD_UNIT_PATH="$dir:" systemd-analyze verify "$dir/ctrlz-planted.service" 2>&1 || true)
case $out in
*ctrlz-planted*TimeoutStartSecc*) ;;
*)
	printf 'adopt-units: systemd-analyze says nothing about a key that does not exist:\n%s\n' "$out" >&2
	exit 1
	;;
esac
rm "$dir/ctrlz-planted.service"

status=0
out=$(SYSTEMD_UNIT_PATH="$dir:" systemd-analyze verify "$dir/ctrlz-adopt-job.service" "$dir/ctrlz-adopt-back.service" \
	"$dir/ctrlz-adopt-back.timer" "$dir/ctrlz-adopt-cleanup.service" "$dir/ctrlz-adopt-cleanup.timer" "$dir/docker.service" 2>&1) || status=$?
if bad=$(printf '%s\n' "$out" | grep -F -e ctrlz-adopt -e docker.service -e "$dir"); then
	printf 'adopt-units: systemd does not take the units:\n%s\n' "$bad" >&2
	exit 1
fi
# A failure that names none of them would say nothing about them either way; it is printed for the reader of the log.
[ "$status" = 0 ] || printf 'adopt-units: verify ended with %s:\n%s\n' "$status" "$out" >&2
