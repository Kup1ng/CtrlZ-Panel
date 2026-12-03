#!/bin/bash
# Fault checks of ../ctrlz-acme-renew for the paths that stop or restart caddy: the stop marker of a reinstall, and the snippets
# that a stop leaves half written. Each case runs ONE function of the script (cut out of it with sed) with stubs in place of
# docker, caddy and the volume, so no Docker call is made and the live volume is never opened.
#
# Run (any host with bash):   bash deploy/host/test/acme-fault-test.sh
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/acme-test-lib.sh"

ACTIVATE=$(sed -n '/^activate() {/,/^}/p' "$RENEW")
CLEANUP=$(sed -n '/^cleanup() {/,/^}/p' "$RENEW")
[ -n "$ACTIVATE" ] && [ -n "$CLEANUP" ] || { bad "activate or cleanup was not found in the script"; finish; exit 1; }
CALLS=$T/calls

# act <verb> <live> <bring_up rc> <restore rc> [pre-existing marker 0|1]: activate in a subshell with stubs; prints
# "rc=<activate> stopped=<caddy_stopped> dirty=<snippets_dirty> marker=<0|1>" and leaves the stub calls in $CALLS.
act() {
  local verb=$1 live=$2 up=$3 rs=$4 pre=${5:-0}
  : >"$CALLS"; rm -f "$T/mark"; [ "$pre" = 1 ] && : >"$T/mark"
  (
    eval "$ACTIVATE"
    log() { :; }; logerr() { :; }
    fp() { echo FP; }
    caddy_bring_up() { echo "up $1" >>"$CALLS"; return "$up"; }
    restore_snippets() { echo restore >>"$CALLS"; return "$rs"; }
    LIVE=$live; MARK=$T/mark; caddy_stopped=0; snippets_dirty=1
    activate /x/crt "$verb"; rc=$?
    echo "rc=$rc stopped=$caddy_stopped dirty=$snippets_dirty marker=$([ -e "$MARK" ] && echo 1 || echo 0)"
  )
}

echo "== a reinstall restart carries the stop marker"
expect_same "restart that works: marker gone, nothing left to start" "$(act restart 1 0 0)" "rc=0 stopped=0 dirty=1 marker=0"
expect_same "restart that never works: the marker and the flag stay for the trap and ExecStopPost" "$(act restart 1 1 0)" "rc=1 stopped=1 dirty=0 marker=1"
expect_same "  it tried the new pair, rolled back and restarted once more" "$(tr '\n' ',' <"$CALLS")" "up restart,restore,up restart,"
expect_same "restart that never works and a rollback that fails: snippets stay dirty for the trap" "$(act restart 1 1 1)" "rc=1 stopped=1 dirty=1 marker=1"
expect_same "a scratch volume is not restarted and gets no marker" "$(act restart 0 1 0)" "rc=0 stopped=0 dirty=1 marker=0"
expect_same "  and no call of caddy was made for it" "$(cat "$CALLS")" ""
expect_same "the end of an issuance (start) leaves its own marker to the caller" "$(act start 1 0 0 1)" "rc=0 stopped=0 dirty=1 marker=1"
# A marker that cannot be written: caddy must not be restarted.
OUTX=$(
  eval "$ACTIVATE"
  log() { :; }; logerr() { :; }; fp() { echo FP; }
  caddy_bring_up() { echo called; return 0; }
  LIVE=1; MARK=$T/no-such-dir/mark; caddy_stopped=0
  activate /x/crt restart 2>/dev/null; echo "rc=$? stopped=$caddy_stopped"
)
expect_same "no marker, no restart" "$OUTX" "rc=1 stopped=0"

echo "== the EXIT trap after a failed restart or a stop in the middle of the snippets"
# cleanup <dirty> <stopped> <restore rc> <start rc>: prints the order of the stub calls and the exit status.
clean() {
  : >"$CALLS"; : >"$T/mark"
  (
    eval "$CLEANUP"
    log() { :; }; logerr() { :; }
    rearm_timer() { return 0; }
    rsrc=$3; strc=$4
    restore_snippets() { echo restore >>"$CALLS"; return "$rsrc"; }
    caddy_start() { echo start >>"$CALLS"; return "$strc"; }
    work=$T/work; mkdir -p "$work"; lego_started=0; MARK=$T/mark
    snippets_dirty=$1; caddy_stopped=$2
    ( cleanup 0 ); rc=$?
    echo "rc=$rc"
  ) | tr '\n' ','
  echo "calls=$(tr '\n' ',' <"$CALLS") marker=$([ -e "$T/mark" ] && echo 1 || echo 0)"
}
expect_same "half-written snippets go back before caddy starts" "$(clean 1 1 0 0)" "rc=0,calls=restore,start, marker=0"
expect_same "half-written snippets, caddy was not stopped: only the snippets" "$(clean 1 0 0 0)" "rc=0,calls=restore, marker=1"
expect_same "whole snippets are not touched" "$(clean 0 1 0 0)" "rc=0,calls=start, marker=0"
expect_same "snippets that cannot go back fail the run, caddy still starts" "$(clean 1 1 1 0)" "rc=1,calls=restore,start, marker=0"
expect_same "caddy that cannot start fails the run and keeps the marker" "$(clean 0 1 0 1)" "rc=1,calls=start, marker=1"

finish
