#!/bin/sh
# The job "xray corpus" (docs/specs/p4b-proxy.md 15.5, T-067): the Go half of the Xray corpus test needs a real Xray binary,
# which no other job has. The pinned release is fetched from github.com over https and checked against its pinned SHA-256 and
# against the release's own .dgst file, the same pin as xray-check.sh of the Node overlay; a bump changes both files together.
# The test shards accept the skip of this one test, by its reason (expectedSkips of shardrun), because they have no binary;
# here the test must pass: a skip, a failure, or a log without its PASS line fails the job.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
sh "$here/scripts/go-pin-check.sh"

tag=v26.11.9
asset=Xray-linux-64.zip
# The value GitHub shows for the asset of the release (read 2026-11-25 with the API) and the one in the release's .dgst file.
zip_sha256=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82
test=TestAcceptedCorpusPassesXrayRunTest

work=$(mktemp -d)
base="https://github.com/XTLS/Xray-core/releases/download/$tag"
curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-all-errors -o "$work/$asset" "$base/$asset"
curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-all-errors -o "$work/$asset.dgst" "$base/$asset.dgst"
echo "xray-corpus: fetched $asset ($(wc -c <"$work/$asset") bytes) and its .dgst"
echo "$zip_sha256  $work/$asset" | sha256sum -c -
if ! grep -qi "$zip_sha256" "$work/$asset.dgst"; then
  echo "xray-corpus: the release's .dgst file does not carry the pinned SHA-256; it says:" >&2
  cat "$work/$asset.dgst" >&2
  exit 1
fi

mkdir "$work/bin"
unzip -q -o "$work/$asset" xray -d "$work/bin"
chmod +x "$work/bin/xray"
bin="$work/bin/xray"
"$bin" version | head -n 1

# A test that only ever sees "accepted" proves nothing unless the binary can refuse: an outbound protocol Xray does not know
# must make `run -test` exit non-zero.
printf '%s\n' '{"outbounds":[{"protocol":"ctrlz-no-such-protocol"}]}' >"$work/bad.json"
if "$bin" run -test -c "$work/bad.json" >"$work/bad.log" 2>&1; then
  echo "xray-corpus: xray run -test accepted an unknown outbound protocol, so its acceptance proves nothing:" >&2
  cat "$work/bad.log" >&2
  exit 1
fi
echo "xray-corpus: xray run -test refuses a bad config"

cd "$here"
log="$work/test.log"
status=0
CTRLZ_XRAY_BIN="$bin" go test ./internal/xraycorpus -count=1 -run "^$test\$" -v >"$log" 2>&1 || status=$?
cat "$log"
if [ "$status" -ne 0 ]; then
  echo "xray-corpus: go test failed (exit $status)" >&2
  exit 1
fi
if grep -q -- "--- SKIP: $test" "$log" || ! grep -q -- "--- PASS: $test" "$log"; then
  echo "xray-corpus: $test did not pass; with CTRLZ_XRAY_BIN set a skip is a failure" >&2
  exit 1
fi
echo "xray-corpus: done"
