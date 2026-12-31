#!/bin/sh
# The unit of a run of `ctrlz upgrade` as systemd reads it (internal/hostexec TestUpgradeUnitAsSystemdReadsIt).
# Arguments: "sudo" or "" (not used: nothing here needs root), the directory with the unit.
# Exit 77: this machine can not run it.
set -eu

dir=$2
command -v systemd-analyze >/dev/null || { echo "upgrade-verify: there is no systemd-analyze" >&2; exit 77; }

# A unit with a key that does not exist. verify only warns of it and ends with 0, so the words are what is judged, and this unit
# shows that they are there to be judged.
printf '[Service]\nType=oneshot\nExecStart=/bin/true\nTimeoutStartSecc=1\n' >"$dir/ctrlz-planted.service"
out=$(SYSTEMD_UNIT_PATH="$dir:" systemd-analyze verify "$dir/ctrlz-planted.service" 2>&1 || true)
case $out in
*ctrlz-planted*TimeoutStartSecc*) ;;
*)
	printf 'upgrade-verify: systemd-analyze says nothing about a key that does not exist:\n%s\n' "$out" >&2
	exit 1
	;;
esac
rm "$dir/ctrlz-planted.service"

status=0
out=$(SYSTEMD_UNIT_PATH="$dir:" systemd-analyze verify "$dir/ctrlz-upgrade-run.service" 2>&1) || status=$?
if bad=$(printf '%s\n' "$out" | grep -F -e ctrlz-upgrade-run -e "$dir"); then
	printf 'upgrade-verify: systemd does not take the unit:\n%s\n' "$bad" >&2
	exit 1
fi
# A failure that does not name it would say nothing about it either way; it is printed for the reader of the log.
[ "$status" = 0 ] || printf 'upgrade-verify: verify ended with %s:\n%s\n' "$status" "$out" >&2
