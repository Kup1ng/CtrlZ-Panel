#!/usr/bin/env bash
# The block page root on macOS (docs/specs/p4b-proxy.md 15.9, Plan.md T-208): the guide's Keychain Access steps done with
# `security` (the System keychain, Always Trust, and Use System Defaults before the deletion), judged with /usr/bin/curl,
# nscurl and Safari (CFNetwork and Apple's trust evaluation), Chrome and Firefox. The Apple profile cannot be installed
# without a dialog, so it is only linted.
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

# trust_tool ARGS...: `security` as root, for every call that changes what the Mac trusts. Such a call can open an
# authorization dialog that nobody on a runner answers, and then it waits until the job's time limit ends everything, as
# the clean up of run 51621699353 did. macOS has no timeout program, and `bounded` below runs as the user, who cannot
# end a process of root's. So perl, root already, sets an alarm and turns into `security`: the alarm stays across exec.
TRUST_SECONDS=60
trust_tool() {
  local rc=0
  sudo /usr/bin/perl -e 'alarm shift; exec @ARGV' "$TRUST_SECONDS" /usr/bin/security "$@" </dev/null || rc=$?
  # The last line of a step's output is its reason in the results. 142 is the alarm.
  if [ "$rc" -ne 0 ]; then
    echo "security $1 failed with status $rc (142: still waiting after $TRUST_SECONDS s, so it was ended)"
  fi
  return "$rc"
}

cleanup() {
  local rc=$?
  set +e
  # First, so that nothing below can leave it running.
  if [ -n "$SAFARIDRIVER" ]; then
    kill "$SAFARIDRIVER" 2>/dev/null
    sleep 1
    kill -9 "$SAFARIDRIVER" 2>/dev/null
  fi
  if [ -n "$CN" ]; then
    # The trust setting first, and whether the certificate is still there or not: deleting a certificate leaves it behind.
    # After a run that got to the end both are gone already, and these two only fail.
    trust_tool remove-trusted-cert -d "$D/ctrlz-block-root.crt" >/dev/null 2>&1
    if security find-certificate -c "$CN" "$KEYCHAIN" >/dev/null 2>&1; then
      trust_tool delete-certificate -c "$CN" "$KEYCHAIN"
    fi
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

# Taking a trust setting back can ask for an authorization in a dialog, even of root. A GitHub runner is thrown away after
# the job, so here nobody is asked. Never on a person's machine: after this, a change of what the Mac trusts goes through
# without anybody's consent. If it fails, the steps below still say what worked, each within its time.
trust_tool authorizationdb write com.apple.trust-settings.admin allow ||
  echo "ostrust: the right to change trust settings was not opened"

# The guide: add the .crt to System, then Trust, "Always Trust".
step install trust_tool add-trusted-cert -d -r trustRoot -k "$KEYCHAIN" "$D/ctrlz-block-root.crt"

phase installed
# The forged leaves that some client's constraint check does not cover: only a client seen to take one may open it (judge.go).
phase limit

# The guide: open the certificate, Trust, "Use System Defaults" while it is still in the keychain, and only then delete it.
# "Always Trust" is a setting of its own that a deletion leaves behind: after a deletion alone, curl, nscurl and Safari
# still opened a page whose server sent the root (run 51621699353). The case after-removal-root-sent judges the two steps.
step remove-trust trust_tool remove-trusted-cert -d "$D/ctrlz-block-root.crt"
step remove trust_tool delete-certificate -c "$CN" "$KEYCHAIN"

phase removed

"$T" verdict -dir "$D" -os macos
