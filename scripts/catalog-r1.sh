#!/bin/sh
# The real data run R1 of p6-catalog 17.7, for the manual GitHub job (.github/workflows/realdata.yml of the published tree).
#
# It builds the release tool and runs `catalog r1`, which fetches the sources the owner allowed (Plan.md D167 item 12), prints
# counts and hashes and keeps no file: the log is the only result. With nothing in scripts/catalog-r1-pins.yaml it fetches the
# licence texts only and prints them with the hashes to pin; with sources pinned it fetches and judges them. It exits 1 when a
# source did not pass, after it has reported all of them.
#
# The owner allowed these downloads on GitHub Actions only, so it refuses to run anywhere else (the command refuses too).
set -eu

if [ "${GITHUB_ACTIONS:-}" != true ]; then
  echo "catalog-r1: this run downloads the catalogue lists, which is allowed on GitHub Actions only (Plan.md D167 item 12)" >&2
  exit 2
fi

here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# The job's shell is dash, which runs no EXIT trap when a signal kills it, and a cancelled or timed-out job sends one. A shell also
# holds a trap back until its foreground child has ended, so the tool runs in the background and the shell waits for it: a signal
# that reaches the script alone then stops the tool at once and removes what it had fetched. The tool handles no signal of its
# own, so TERM ends it, also after an INT, which a shell makes its background children ignore.
stop() {
  if [ -n "${!:-}" ]; then
    kill "$!" 2>/dev/null || true
    wait "$!" 2>/dev/null || true
  fi
  exit "$1"
}
trap 'stop 130' INT
trap 'stop 143' TERM

cd "$here"
GOTOOLCHAIN=local go build -o "$work/ctrlz-release" ./cmd/ctrlz-release
# The run's own temporary files go inside the directory the traps remove. `wait` gives the script the tool's exit status.
TMPDIR="$work" "$work/ctrlz-release" catalog r1 --pins "$here/scripts/catalog-r1-pins.yaml" &
wait "$!"
