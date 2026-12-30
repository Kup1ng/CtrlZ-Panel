#!/bin/sh
# T-158: the catalogue build at the size of D31, timed and measured (p6-catalog 17.6). CI runs it in a job of its own; no test shard does,
# because a shard runs the lists at a thousandth.
#
# Why a script and not a line of a workflow: the run proves something only if all of this holds, and it is reviewed here beside the test it
# serves. CTRLZ_SCALE=1, or every list is a thousandth. No -race, which multiplies the memory the test measures. A -timeout far over the 15
# minutes of the build's own limit, because writing the lists comes first and go test's default of 10 minutes would kill the run before its
# assertion. And the log is read, because go test exits 0 for a -run that matches nothing.
#
# The build needs no container, a few GB of free disk and a machine that does nothing else, or the time it prints is not the build's.
# The delay run after it (scripts/delay-scale.sh) needs Docker.
set -eu
cd "$(dirname "$0")/.."
name=TestCatalogBuildAtTheSizeOfD31
log=$(mktemp)
trap 'rm -f "$log"' EXIT
status=0
CTRLZ_SCALE=1 go test -count=1 -v -timeout 45m -run "^$name\$" ./internal/catalog/importer >"$log" 2>&1 || status=$?
cat "$log"
[ "$status" -eq 0 ] || exit "$status"
grep -q -- "^--- PASS: $name " "$log" || { echo "catalog-scale: no test of the name $name passed" >&2; exit 1; }
grep -q 'T-158 (CTRLZ_SCALE="1"): ' "$log" || { echo "catalog-scale: the test did not run at the size of D31" >&2; exit 1; }

# T-081 runs in this job too, after the build and not beside it: the delay from a change to the entry a node receives, at full size.
sh scripts/delay-scale.sh
