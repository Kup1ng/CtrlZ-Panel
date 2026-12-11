#!/bin/sh
# Builds ctrlz/panel:dev from the checkout, for the jobs that need the image (the shard that holds
# TestImageSmoke, and the Compose smoke).
#
# The module step of the Dockerfile (`go mod download`) is the build's one fetch from the Go module
# proxy. In run 48398112044 (2026-12-09) that step failed in one job while the same tree had built in
# the other job of the run and in the run before it, and `docker build -q` had hidden go's own message,
# so the log said only "exit code: 1". The build output is therefore kept and its end printed on any
# failure. A failure of the module step alone is tried again, twice: go.sum and the checksum database
# pin every module, so a second fetch cannot build anything else. Any other failure (a compile error,
# a COPY) fails at once, and three failed fetches fail the job with all three messages in its log.
set -eu

log=$(mktemp)
trap 'rm -f "$log"' EXIT
n=1
while :; do
  if docker build --progress=plain -f deploy/docker/Dockerfile -t ctrlz/panel:dev . >"$log" 2>&1; then
    exit 0
  fi
  echo "build-image: attempt $n of 3 failed; the end of its output:" >&2
  tail -n 60 "$log" >&2
  if ! grep -q 'process "/bin/sh -c go mod download" did not complete successfully' "$log"; then
    echo "build-image: the failure is not in the module download, so it is not tried again" >&2
    exit 1
  fi
  if [ "$n" -ge 3 ]; then
    echo "build-image: the module download failed three times" >&2
    exit 1
  fi
  n=$((n + 1))
  sleep 20
done
