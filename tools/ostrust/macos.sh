#!/usr/bin/env bash
# The block page root on macOS (docs/specs/p4b-proxy.md 15.9, Plan.md T-208): the guide's Keychain Access steps done with
# `security` (the System keychain, Always Trust), judged with /usr/bin/curl, nscurl and Safari (CFNetwork and Apple's trust
# evaluation), Chrome and Firefox. The Apple profile cannot be installed without a dialog, so it is only linted.
set -euo pipefail

# First, before anything else runs: this installs a test root certificate.
if [ "${CI:-}" != "true" ] || [ "${GITHUB_ACTIONS:-}" != "true" ] || [ "${RUNNER_ENVIRONMENT:-}" != "github-hosted" ]; then
  echo "ostrust: refused: this script installs a test root certificate and runs only on a GitHub-hosted runner" >&2
  exit 3
fi

cd "$(dirname "$0")/../.."
. tools/ostrust/common.sh

CURL=/usr/bin/curl
NSCURL=/usr/bin/nscurl
CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
FIREFOX=/Applications/Firefox.app/Contents/MacOS/firefox
KEYCHAIN=/Library/Keychains/System.keychain
WEBDRIVER=http://127.0.0.1:4567
SAFARIDRIVER=
CN=

cleanup() {
  local rc=$?
  set +e
  if [ -n "$CN" ]; then
    # The trust setting first, and whether the certificate is still there or not: deleting a certificate leaves it behind.
    sudo security remove-trusted-cert -d "$D/ctrlz-block-root.crt" >/dev/null 2>&1
    if security find-certificate -c "$CN" "$KEYCHAIN" >/dev/null 2>&1; then
      sudo security delete-certificate -c "$CN" "$KEYCHAIN"
    fi
  fi
  if [ -n "$SAFARIDRIVER" ]; then
    kill "$SAFARIDRIVER" 2>/dev/null
  fi
  stop_tool
  exit "$rc"
}
trap cleanup EXIT

start_tool
CN=$(cat "$D/root.cn")

# bounded SECONDS COMMAND...: macOS has no timeout program.
bounded() {
  local secs=$1
  local p w
  local rc=0
  shift
  "$@" </dev/null &
  p=$!
  (
    sleep "$secs"
    kill -9 "$p" 2>/dev/null
  ) >/dev/null 2>&1 &
  w=$!
  wait "$p" || rc=$?
  kill "$w" 2>/dev/null || true
  wait "$w" 2>/dev/null || true
  return "$rc"
}

# webdriver ARGS...: a request to safaridriver, which only drives the browser; Safari does the TLS itself.
webdriver() { "$CURL" --silent --noproxy '*' --max-time 40 -H 'Content-Type: application/json' "$@"; }

safari_session() {
  webdriver -d '{"capabilities":{"alwaysMatch":{"browserName":"safari"}}}' "$WEBDRIVER/session" |
    sed -n 's/.*"sessionId" *: *"\([^"]*\)".*/\1/p'
}

CURL_V=
NSCURL_V=
CHROME_V=
FIREFOX_V=
SAFARI_V=
if [ -x "$CURL" ]; then CURL_V=$(version_of "$CURL"); else skip curl "/usr/bin/curl is not on this image"; fi
if [ -x "$NSCURL" ]; then NSCURL_V="macOS $(sw_vers -productVersion)"; else skip nscurl "/usr/bin/nscurl is not on this image"; fi
if [ -x "$CHROME" ]; then CHROME_V=$(version_of "$CHROME"); else skip chrome "Google Chrome is not on this image"; fi
if [ -x "$FIREFOX" ]; then FIREFOX_V=$(version_of "$FIREFOX"); else skip firefox "Firefox is not on this image"; fi

# Safari has no headless mode. safaridriver drives it without a dialog once an administrator enabled it; where that does
# not work on a runner, Safari is left out and nscurl stands for its network stack.
if sudo safaridriver --enable >"$W/safari-enable.log" 2>&1; then
  /usr/bin/safaridriver --port 4567 >"$W/safaridriver.log" 2>&1 &
  SAFARIDRIVER=$!
  sleep 3
  probe=$(safari_session || true)
  if [ -n "$probe" ]; then
    webdriver -X DELETE "$WEBDRIVER/session/$probe" >/dev/null || true
    SAFARI_V="Safari $(defaults read /Applications/Safari.app/Contents/Info CFBundleShortVersionString)"
  else
    skip safari "safaridriver gave no session: $(tail -n 1 "$W/safaridriver.log")"
  fi
else
  skip safari "safaridriver could not be enabled: $(tail -n 1 "$W/safari-enable.log")"
fi

curl_check() {
  local n rc=0
  n=$(mark)
  "$CURL" --silent --show-error --noproxy '*' --max-time 20 --resolve "$2:$3:127.0.0.1" "https://$2:$3/" \
    >"$W/client.log" 2>&1 </dev/null || rc=$?
  record -client curl -version "$CURL_V" -case "$1" -since "$n" -exit "$rc" -log "$W/client.log"
}

nscurl_check() {
  local n rc=0
  n=$(mark)
  bounded 30 "$NSCURL" "https://$2:$3/" >"$W/client.log" 2>&1 || rc=$?
  record -client nscurl -version "$NSCURL_V" -case "$1" -since "$n" -exit "$rc" -log "$W/client.log"
}

safari_check() {
  local n session pid=
  session=$(safari_session || true)
  n=$(mark)
  if [ -n "$session" ]; then
    webdriver -d "{\"url\":\"https://$2:$3/\"}" "$WEBDRIVER/session/$session/url" >"$W/client.log" 2>&1 &
    pid=$!
  fi
  record -client safari -version "$SAFARI_V" -case "$1" -since "$n" -wait 40s
  if [ -n "$session" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    webdriver -X DELETE "$WEBDRIVER/session/$session" >/dev/null || true
  fi
}

# --use-mock-keychain: Chrome's own password item would otherwise ask with a dialog. It has no part in which roots are trusted.
chrome_check() { chromium chrome "$CHROME_V" "$1" "$2" "$3" "$CHROME" --use-mock-keychain; }
ff_check() { firefox_check "$FIREFOX_V" "$FIREFOX" "" "$1" "$2" "$3"; }

phase() {
  if [ -n "$CURL_V" ]; then each_case "$1" curl_check; fi
  if [ -n "$NSCURL_V" ]; then each_case "$1" nscurl_check; fi
  if [ -n "$SAFARI_V" ]; then each_case "$1" safari_check; fi
  if [ -n "$CHROME_V" ]; then each_case "$1" chrome_check; fi
  if [ -n "$FIREFOX_V" ]; then each_case "$1" ff_check; fi
}

step profile-lint plutil -lint "$D/ctrlz-block-root.mobileconfig"

phase before

# The guide: add the .crt to System, then Trust, "Always Trust". An administrator of the runner does both without a dialog.
step install sudo security add-trusted-cert -d -r trustRoot -k "$KEYCHAIN" "$D/ctrlz-block-root.crt"

phase installed
# The forged leaves that no name constraint covers: only a client already known to take one may open it (judge.go).
phase limit

# The guide: find it in System and delete it.
step remove sudo security delete-certificate -c "$CN" "$KEYCHAIN"

# "Always Trust" is a setting of its own, which the deletion above may leave behind. The case that sends the root in the
# handshake says whether a system still honours it; this line says whether it is still there.
if sudo security dump-trust-settings -d 2>/dev/null | grep -qF "$CN"; then
  echo "ostrust: after the deletion the admin trust settings still list the root"
else
  echo "ostrust: after the deletion the admin trust settings do not list the root"
fi

phase removed

"$T" verdict -dir "$D" -os macos
