#!/usr/bin/env bash
# The block page root on Ubuntu (docs/specs/p4b-proxy.md 15.9, Plan.md T-208): Chrome on its NSS database and Firefox get it
# the way the certificate guide says. It goes into the system's store too, which the guide does not ask: that is where curl,
# openssl and wget read, so it is how they are asked to hold the name constraints.
set -euo pipefail

# First, before anything else runs: this installs a test root certificate.
if [ "${CI:-}" != "true" ] || [ "${GITHUB_ACTIONS:-}" != "true" ] || [ "${RUNNER_ENVIRONMENT:-}" != "github-hosted" ]; then
  echo "ostrust: refused: this script installs a test root certificate and runs only on a GitHub-hosted runner" >&2
  exit 3
fi

cd "$(dirname "$0")/../.."
SCREEN=$PWD/packages/ui/src/docs/CertGuideScreen.tsx
. tools/ostrust/common.sh

# The file the guide's removal names, for a root that somebody put into the system's store.
ANCHOR=/usr/local/share/ca-certificates/ctrlz-block.crt
# The profile Firefox is copied from. Firefox on Linux does not take the system's roots, so the root goes into its own
# database, as the Firefox tab's "Import" does.
FFT=$W/firefox-template

cleanup() {
  local rc=$?
  set +e
  if [ -e "$ANCHOR" ]; then
    sudo rm -f "$ANCHOR"
    sudo update-ca-certificates >/dev/null 2>&1
  fi
  stop_tool
  exit "$rc"
}
trap cleanup EXIT

start_tool
# A new home for everything from here on: Chrome's NSS database is under it, the guide's certutil line writes to the same
# one, and nothing the image left in the runner's home is read. The tool is built already, so the Go caches are not needed.
HOME=$W/home
mkdir -p "$HOME" "$FFT"

CHROME=$(command -v google-chrome || true)
FIREFOX=$(command -v firefox || true)
NSS=$(command -v certutil || true)
CURL_V=
OPENSSL_V=
WGET_V=
CHROME_V=
FIREFOX_V=

if command -v curl >/dev/null; then CURL_V=$(version_of curl); else skip curl "curl is not on this image"; fi
if command -v openssl >/dev/null; then OPENSSL_V=$(openssl version); else skip openssl "openssl is not on this image"; fi
if command -v wget >/dev/null; then WGET_V=$(version_of wget); else skip wget "wget is not on this image"; fi
if [ -z "$CHROME" ]; then
  skip chrome "Google Chrome is not on this image"
elif [ -z "$NSS" ]; then
  skip chrome "libnss3-tools (certutil) is not on this image, so the guide's line cannot run"
  CHROME=
else
  CHROME_V=$(version_of "$CHROME")
fi
if [ -z "$FIREFOX" ]; then
  skip firefox "Firefox is not on this image"
elif [ -z "$NSS" ]; then
  skip firefox "libnss3-tools (certutil) is not on this image, so no root can be imported"
  FIREFOX=
else
  FIREFOX_V=$(version_of "$FIREFOX")
  certutil -d "sql:$FFT" -N --empty-password
fi

curl_check() {
  local n rc=0
  n=$(mark)
  curl --silent --show-error --noproxy '*' --max-time 20 --resolve "$2:$3:127.0.0.1" "https://$2:$3/" \
    >"$W/client.log" 2>&1 </dev/null || rc=$?
  record -client curl -version "$CURL_V" -case "$1" -since "$n" -exit "$rc" -log "$W/client.log"
}

openssl_check() {
  local n rc=0
  local peer=(-servername "$2" -verify_hostname "$2")
  # An address is checked against the address names of a leaf, and no server name is sent for it.
  if [ "$2" = 127.0.0.1 ]; then peer=(-noservername -verify_ip "$2"); fi
  n=$(mark)
  # A request follows the handshake, so the server sees it only when the chain verified.
  printf 'GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$2" |
    timeout 20 openssl s_client -quiet -connect "127.0.0.1:$3" "${peer[@]}" \
      -verify_return_error >"$W/client.log" 2>&1 || rc=$?
  record -client openssl -version "$OPENSSL_V" -case "$1" -since "$n" -exit "$rc" -log "$W/client.log"
}

wget_check() {
  local n rc=0
  n=$(mark)
  timeout 30 wget --no-proxy --no-hsts --tries=1 --timeout=10 -O /dev/null "https://$2:$3/" \
    >"$W/client.log" 2>&1 </dev/null || rc=$?
  record -client wget -version "$WGET_V" -case "$1" -since "$n" -exit "$rc" -log "$W/client.log"
}

chrome_check() { chromium chrome "$CHROME_V" "$1" "$2" "$3" "$CHROME" --password-store=basic; }
ff_check() { firefox_check "$FIREFOX_V" "$FIREFOX" "$FFT" "$1" "$2" "$3"; }

phase() {
  if [ -n "$CURL_V" ]; then each_case "$1" curl_check; fi
  if [ -n "$OPENSSL_V" ]; then each_case "$1" openssl_check; fi
  if [ -n "$WGET_V" ]; then each_case "$1" wget_check; fi
  if [ -n "$CHROME" ]; then each_case "$1" chrome_check; fi
  if [ -n "$FIREFOX" ]; then each_case "$1" ff_check; fi
}

# guide_nss linux-add|linux-remove: the guide's own certutil line, in the folder of the downloaded file.
guide_nss() {
  local line
  line=$("$T" guide -screen "$SCREEN" -what "$1") && (cd "$D" && bash -c "$line")
}

# The first Chrome run is also the guide's "open the browser once": it makes the database the line writes to.
phase before

step install sh -c 'sudo cp "$1" "$2" && sudo update-ca-certificates' sh "$D/ctrlz-block-root.pem" "$ANCHOR"
if [ -n "$CHROME" ]; then step install-chrome-nss guide_nss linux-add; fi
if [ -n "$FIREFOX" ]; then step install-firefox certutil -d "sql:$FFT" -A -a -t C,, -n ctrlz-block -i "$D/ctrlz-block-root.pem"; fi

phase installed
# The forged leaves that some client's constraint check does not cover: only a client seen to take one may open it (judge.go).
phase limit

# The guide: for Chrome the certutil line; for a root in the system's store, delete the file and update.
step remove sh -c 'sudo rm "$1" && sudo update-ca-certificates' sh "$ANCHOR"
if [ -n "$CHROME" ]; then step remove-chrome-nss guide_nss linux-remove; fi
if [ -n "$FIREFOX" ]; then step remove-firefox certutil -d "sql:$FFT" -D -n ctrlz-block; fi

phase removed

"$T" verdict -dir "$D" -os linux
