#!/usr/bin/env bash
# check.sh ANCHOR - verify this directory against SHA256SUMS and the anchor.
#
# ANCHOR is the sha256 of SHA256SUMS that the orchestrator wrote down when the plan was approved.
# Why two layers: SHA256SUMS says which bytes every script has, the anchor says SHA256SUMS itself
# was not rewritten after approval. Both must hold or nothing runs (CHECK_FAIL, exit 1). Paths with
# a space are fine: the directory is derived from this file and every use is quoted.
set -u -o pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
anchor="${1:-}"
fail() { echo "CHECK_FAIL:$1"; exit 1; }
[[ "$anchor" =~ ^[0-9a-f]{64}$ ]] || fail "ANCHOR_MISSING_OR_MALFORMED"
[ -f "$DIR/SHA256SUMS" ] || fail "SHA256SUMS_MISSING"
got=$(sha256sum "$DIR/SHA256SUMS" | cut -d' ' -f1)
[ "$got" = "$anchor" ] || fail "ANCHOR_MISMATCH"
n=0
while IFS= read -r line; do
  [ -n "$line" ] || continue
  want="${line%% *}"; file="${line#*  }"
  [[ "$want" =~ ^[0-9a-f]{64}$ ]] || fail "BAD_LINE"
  case "$file" in /*|*..*) fail "BAD_PATH:$file" ;; esac
  [ -f "$DIR/$file" ] || fail "FILE_MISSING:$file"
  have=$(sha256sum "$DIR/$file" | cut -d' ' -f1)
  [ "$have" = "$want" ] || fail "HASH_MISMATCH:$file"
  n=$((n + 1))
done <"$DIR/SHA256SUMS"
[ "$n" -ge 1 ] || fail "EMPTY_LIST"
# Every script of the directory must be listed: a script added after approval is not run.
while IFS= read -r f; do
  f="${f#"$DIR"/}"
  grep -q -F -- "  $f" "$DIR/SHA256SUMS" || fail "UNLISTED_FILE:$f"
done < <(find "$DIR" -maxdepth 1 -type f \( -name '*.sh' -o -name '*.mjs' -o -name '*.json' \) | sort)
echo "CHECK_OK files=$n"
