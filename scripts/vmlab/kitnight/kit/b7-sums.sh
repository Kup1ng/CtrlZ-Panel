#!/bin/bash
# b7-sums.sh: write SHA256SUMS of the kit, after b7-pins-gen.sh and after the last edit of a file. Its own sha256 goes to the report and the Plan.md row, where
# check.sh reads it back from OUTSIDE the directory. Build outputs, state/, proof/logs and srvtest-b7 (it has its own check.sh and anchor) are not in it.
set -eu
cd "$(dirname "$0")"
{ ls -1 | grep -E '^(b7-.*[.]sh|check[.]sh|payloadcmp[.]js|pins-b7[.]env|node-commit|README[.]md)$'
  [ ! -d proof ] || find proof -type f ! -path 'proof/logs/*'
  [ ! -d labcopy ] || find labcopy -type f
} | LC_ALL=C sort | while IFS= read -r f; do printf '%s  %s\n' "$(sha256sum < "$f" | cut -c1-64)" "$f"; done > SHA256SUMS
echo "SHA256SUMS $(wc -l < SHA256SUMS) files, sha256 $(sha256sum < SHA256SUMS | cut -c1-64)"
# the changed server test kit has its own list and anchor (ANCHOR7)
( cd srvtest-b7 && for f in $(ls -1 *.sh | LC_ALL=C sort); do printf '%s  %s\n' "$(sha256sum < "$f" | cut -c1-64)" "$f"; done > SHA256SUMS && echo "ANCHOR7 $(sha256sum < SHA256SUMS | cut -c1-64)" )
