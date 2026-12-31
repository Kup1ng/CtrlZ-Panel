#!/bin/sh
# T-081: the delay from a user's change to the entry a node receives, at full size and judged against its limits (p4-nodes 11.6).
# scripts/catalog-scale.sh starts it after the catalogue build, so that it runs in the CI job `catalog scale`, on a runner that runs
# nothing beside it. No test shard measures it: a shard runs the small cases and judges no delay.
#
# CTRLZ_SCALE=1, or the cases are small and no delay is judged. No -race, which slows what is measured. The test needs Docker for its
# Postgres; the reaper of testcontainers is an image by a floating tag and stays off, as in the test shards, since the runner is
# thrown away with the job. A -timeout over the test's own 14 minutes, and the log is read, because go test exits 0 for a -run that
# matches nothing.
set -eu
cd "$(dirname "$0")/.."
name=TestDelayFromAUsersChangeToTheEntryANodeReceives
log=$(mktemp)
trap 'rm -f "$log"' EXIT
status=0
TESTCONTAINERS_RYUK_DISABLED=true CTRLZ_SCALE=1 go test -count=1 -v -timeout 20m -run "^$name\$" ./internal/hub/hubfault >"$log" 2>&1 || status=$?
cat "$log"
[ "$status" -eq 0 ] || exit "$status"
grep -q -- "^--- PASS: $name " "$log" || { echo "delay-scale: no test of the name $name passed" >&2; exit 1; }
for case in idle cap sustained move membership; do
  grep -q "T-081 (CTRLZ_SCALE=\"1\"): $case: .* commit to entry received" "$log" || { echo "delay-scale: the case $case was not measured at full size" >&2; exit 1; }
done
