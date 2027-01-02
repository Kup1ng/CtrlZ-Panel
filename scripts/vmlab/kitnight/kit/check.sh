#!/bin/bash
# check.sh HASH: run before any file of bundle7/. HASH is the sha256 of bundle7/SHA256SUMS from the report or the Plan.md row, never from this directory: someone
# who can change a script can regenerate the list. It checks the hash of the list, every file in it, and refuses a script-like file that is not listed. Reads only.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
WANT=${1:-}
printf '%s' "$WANT" | grep -q -E '^[0-9a-f]{64}$' || { echo 'CHECK_REFUSED: give the sha256 of SHA256SUMS from the report as the one argument'; exit 1; }
[ "$(sha256sum < "$HERE/SHA256SUMS" | cut -c1-64)" = "$WANT" ] || { echo 'CHECK_REFUSED: SHA256SUMS is not the one the report records'; exit 1; }
( cd "$HERE" && sha256sum -c --quiet --strict SHA256SUMS ) || { echo 'CHECK_REFUSED: a file of the directory differs from SHA256SUMS'; exit 1; }
LISTED=$(sed -E 's/^[0-9a-f]{64} [ *]//' "$HERE/SHA256SUMS" | LC_ALL=C sort)
PRESENT=$( cd "$HERE" && { find . -maxdepth 1 -type f | sed 's#^[.]/##' | grep -E '[.](sh|js|mjs|env|ps1|py|md)$' || true; [ ! -d proof ] || find proof -type f ! -path 'proof/logs/*'; [ ! -d labcopy ] || find labcopy -type f; } | LC_ALL=C sort )
EXTRA=$(comm -13 <(printf '%s\n' "$LISTED") <(printf '%s\n' "$PRESENT"))
[ -z "$EXTRA" ] || { echo 'CHECK_REFUSED: the directory holds a script-like file that SHA256SUMS does not list:'; printf '%s\n' "$EXTRA" | head -10; exit 1; }
echo "B7_CHECK_OK $(printf '%s\n' "$LISTED" | wc -l) files"
