# shellcheck shell=bash
# What linux.sh and macos.sh share. Each sources it after its own guard; it is never run by itself.
# bash 3.2 (the one of macOS) has to read it.

W=$(mktemp -d "${RUNNER_TEMP:-/tmp}/ostrust.XXXXXX")
D=$W/run
T=$W/ostrust
SRV=
RULES=

mark() { "$T" mark -dir "$D"; }
record() { "$T" record -dir "$D" "$@"; }

# skip CLIENT REASON: a client that cannot be run here. The verdict fails for one that is the system's own.
skip() { record -client "$1" -case '*' -outcome skip -reason "$2"; }

# step NAME COMMAND...: a step of the guide, kept in the results. The command is one program or one `sh -c` chain: inside
# an `if` a function of several commands would hide all but the last one's failure.
step() {
  local name=$1
  shift
  if "$@" >"$W/step.log" 2>&1; then
    record -client step -case "$name" -outcome ok
  else
    cat "$W/step.log"
    record -client step -case "$name" -outcome failed -reason "$(tail -n 1 "$W/step.log")"
  fi
}

start_tool() {
  go build -o "$T" ./tools/ostrust
  "$T" serve -dir "$D" >"$W/serve.log" 2>&1 &
  SRV=$!
  local i=0
  while [ ! -f "$D/ready" ]; do
    i=$((i + 1))
    if [ "$i" -gt 150 ] || ! kill -0 "$SRV" 2>/dev/null; then
      cat "$W/serve.log" >&2
      echo "ostrust: the server did not start" >&2
      exit 1
    fi
    sleep 0.2
  done
  RULES=$(cat "$D/resolver-rules")
  sudo tee -a /etc/hosts <"$D/hosts" >/dev/null
}

# stop_tool takes back the hosts lines, ends the server and removes every file of the run.
stop_tool() {
  sudo sed -i.ostrust '/# ostrust$/d' /etc/hosts
  sudo rm -f /etc/hosts.ostrust
  if [ -n "$SRV" ]; then
    kill "$SRV" 2>/dev/null
    wait "$SRV" 2>/dev/null
  fi
  [ -f "$D/ostrust.marker" ] && "$T" clean -dir "$D"
  rm -rf "$W"
}

# each_case PHASE FUNCTION: calls FUNCTION with the id, the name (or address) and the port of each case of the phase, in
# the order of the table. The table is read on descriptor 3, so a client that reads its standard input cannot eat it.
each_case() {
  local id phase name port
  # The fields are case ids, phases, host names and ports, none with a space, so the default splitting reads them.
  while read -r id phase name port <&3; do
    if [ "$phase" = "$1" ]; then "$2" "$id" "$name" "$port"; fi
  done 3<"$D/cases.tsv"
}

# watch_browser CLIENT VERSION CASE PROFILE PROGRAM ARGS...: a browser with no window has no exit status that says what it
# saw, and some never end, so it runs until the server has seen what it did and is then killed.
watch_browser() {
  local client=$1
  local version=$2
  local id=$3
  local profile=$4
  local n pid
  shift 4
  n=$(mark)
  "$@" >"$profile.log" 2>&1 </dev/null &
  pid=$!
  record -client "$client" -version "$version" -case "$id" -since "$n" -wait 40s -log "$profile.log"
  kill "$pid" 2>/dev/null || true
  pkill -f -- "$profile" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}

# chromium CLIENT VERSION CASE NAME PORT PROGRAM...: Chrome or Edge with a new profile. The resolver rules send every name but
# ours nowhere, so nothing the browser asks for by itself leaves the machine.
chromium() {
  local client=$1
  local version=$2
  local id=$3
  local name=$4
  local port=$5
  local profile
  shift 5
  profile=$(mktemp -d "$W/chromium.XXXXXX")
  watch_browser "$client" "$version" "$id" "$profile" "$@" --headless --disable-gpu --no-first-run \
    --no-default-browser-check --disable-background-networking --disable-component-update --disable-sync \
    --disable-default-apps --disable-extensions --user-data-dir="$profile" --host-resolver-rules="$RULES" \
    --enable-logging=stderr --dump-dom "https://$name:$port/"
}

# firefox_check VERSION PROGRAM TEMPLATE CASE NAME PORT: a fresh profile each time (a copy of TEMPLATE when one is given), so no
# answer of an earlier visit is remembered. user.js keeps it off the network and says nothing about certificates.
firefox_check() {
  local profile
  profile=$(mktemp -d "$W/firefox.XXXXXX")
  if [ -n "$3" ]; then cp -R "$3/." "$profile/"; fi
  cp "$D/user.js" "$profile/user.js"
  watch_browser firefox "$1" "$4" "$profile" "$2" --headless --no-remote --profile "$profile" \
    --screenshot "$profile/shot.png" "https://$5:$6/"
}

# version_of PROGRAM: the first line of what it calls itself. sed reads all of it, so no pipe breaks under pipefail.
version_of() { "$1" --version 2>/dev/null </dev/null | sed -n 1p; }
