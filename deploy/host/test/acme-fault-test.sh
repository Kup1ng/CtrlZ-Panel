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

echo "== a stale stop marker met by --backup or --restore: caddy is recovered, the parked timer is left alone"
BRANCH=$(sed -n '/^if \[ "\$MODE" = backup \] || \[ "\$MODE" = restore \]; then/,/^fi$/p' "$RENEW")
[ -n "$BRANCH" ] || bad "the backup and restore branch was not found in the script"
# branch <mode> <marker 0|1>: the branch runs in a subshell with stubs; prints the calls and the exit status.
branch() {
  : >"$CALLS"; rm -f "$T/mark"; [ "$2" = 1 ] && : >"$T/mark"
  (
    log() { :; }; logerr() { :; }
    flock() { return 0; }
    take_apply_lock() { return 0; }
    stand_aside() { echo stand-aside >>"$CALLS"; }
    take_host_lock() { echo host-lock >>"$CALLS"; return 0; }
    read_layout() { :; }
    recover() { echo "recover rearm=$REARM" >>"$CALLS"; return 0; }
    tls_backup() { echo backup >>"$CALLS"; return 0; }
    tls_restore() { echo restore >>"$CALLS"; return 0; }
    rearm_timer() { echo REARM-TIMER >>"$CALLS"; }
    MODE=$1; ARG=/x/dir; MARK=$T/mark; REARM=0
    eval "$BRANCH"
  )
  echo "rc=$? calls=$(tr '\n' ',' <"$CALLS")"
}
# catches: a branch that recovers caddy before it asks whether a conversion is open, a restore without the host lock, and one that
# does not ask again once it has the lock
expect_same "backup with a marker recovers caddy, and does not arm the timer" "$(branch backup 1)" "rc=0 calls=stand-aside,recover rearm=0,backup,"
expect_same "restore with a marker recovers caddy, and does not arm the timer" "$(branch restore 1)" "rc=0 calls=stand-aside,host-lock,stand-aside,recover rearm=0,restore,"
expect_same "backup without a marker touches no caddy" "$(branch backup 0)" "rc=0 calls=stand-aside,backup,"

echo "== a failed install or activation after an issuance starts the backoff"
TAIL=$(sed -n '/^install_pair "\$crt" "\$key" ||/,/^activate "\$crt" start ||/p' "$RENEW")
[ "$(printf '%s\n' "$TAIL" | wc -l)" = 2 ] || bad "the install and activate lines were not found in the script"
# tail <install rc> <activate rc>: prints the calls and the exit status of the two lines.
tail_run() {
  : >"$CALLS"
  (
    crt=/c; key=/k
    ipc=$1; acc=$2
    install_pair() { echo install >>"$CALLS"; return "$ipc"; }
    activate() { echo activate >>"$CALLS"; return "$acc"; }
    note_failure() { echo NOTE >>"$CALLS"; }
    eval "$TAIL"
    echo reached >>"$CALLS"
  ) >/dev/null 2>&1
  echo "calls=$(tr '\n' ',' <"$CALLS")"
}
expect_same "a failed install notes the failure and stops" "$(tail_run 1 0)" "calls=install,NOTE,"
expect_same "a failed activation notes the failure and stops" "$(tail_run 0 1)" "calls=install,activate,NOTE,"
expect_same "both fine: no note" "$(tail_run 0 0)" "calls=install,activate,reached,"

echo "== --backup builds the kit beside its name; an interrupted run leaves no kit that --restore would trust"
SAFE_RE_LINE=$(sed -n '/^SAFE_NAME_RE=/p' "$RENEW")
SAFE_FN=$(sed -n '/^safe_name() {/p' "$RENEW")
BACKUP=$(sed -n '/^tls_backup() {/,/^}/p' "$RENEW")
RESTORE=$(sed -n '/^tls_restore() {/,/^}/p' "$RENEW")
NORM=$(sed -n '/^norm_dir() {/,/^}/p' "$RENEW")
[ -n "$BACKUP" ] && [ -n "$RESTORE" ] && [ -n "$NORM" ] && [ -n "$SAFE_RE_LINE" ] || bad "tls_backup, tls_restore, norm_dir or the name rule was not found"
# backup <dir> <die after N reads, 0 = never>: tls_backup in a subshell; a "die" ends the subshell hard in the middle of the copy.
backup_run() {
  (
    eval "$SAFE_RE_LINE"; eval "$SAFE_FN"; eval "$NORM"; eval "$BACKUP"
    log() { :; }; logerr() { :; }
    install() { mkdir -p -- "${@: -1}"; chmod 700 "${@: -1}"; }
    vlist() { printf '%s\n' ctrlz-web-20261203010203.crt ctrlz-web-20261203010203.key a.example.ir.caddy; }
    reads=0
    vread() { reads=$((reads + 1)); [ "$DIE" = 0 ] || [ "$reads" -lt "$DIE" ] || kill -KILL $BASHPID; echo "data-$1"; }
    DIE=$2
    tls_backup "$1"
  ) 2>/dev/null
  echo "rc=$?"
}
KIT=$T/kit-ok
expect_same "a finished backup puts the kit under its name" "$(backup_run "$KIT" 0 | tr '\n' ' ')$(ls "$KIT" | tr '\n' ' ')" "rc=0 a.example.ir.caddy ctrlz-web-20261203010203.crt ctrlz-web-20261203010203.key "
expect_same "  and leaves no partial directory beside it" "$(ls -d "$KIT".partial.* 2>/dev/null | wc -l)" "0"
KIT=$T/kit-cut
{ backup_run "$KIT" 3 >/dev/null; } 2>/dev/null
expect_same "a backup killed after two files leaves no directory under the kit's name" "$([ -e "$KIT" ] && echo there || echo none)" "none"
PARTIAL=$(ls -d "$KIT".partial.* 2>/dev/null | head -n1)
expect_same "  only an unfinished one beside it" "$([ -d "$PARTIAL" ] && echo yes || echo no)" "yes"
RES=$(
  eval "$SAFE_RE_LINE"; eval "$SAFE_FN"; eval "$NORM"; eval "$RESTORE"
  log() { :; }; logerr() { echo "$*"; }; vput() { echo WRITTEN; }; vlist() { :; }; vrm() { echo REMOVED; }
  tls_restore "$PARTIAL"; echo "rc=$?"
)
case "$RES" in *"unfinished backup"*"rc=1"*) ok "--restore refuses the unfinished directory" ;; *) bad "--restore did not refuse the unfinished directory: $RES" ;; esac

# A trailing slash (tab completion) names the same kit: the partial directory stays beside it and the rename works (AC-r3-1).
KIT=$T/kit-slash
expect_same "a DIR with a trailing slash gives the kit under the name without it" "$(backup_run "$KIT/" 0 | tr "
" " ")$(ls "$KIT" | tr "
" " ")" "rc=0 a.example.ir.caddy ctrlz-web-20261203010203.crt ctrlz-web-20261203010203.key "
expect_same "  and leaves no partial directory" "$(ls -d "$KIT".partial.* 2>/dev/null | wc -l)" "0"
KIT=$T/kit-slashes
expect_same "  also with several slashes" "$(backup_run "$KIT//" 0 | tr "
" " ")" "rc=0 "
# The partial name is predictable ($$ is the pid of this script in the subshell): an entry planted there is refused, not
# followed, so nothing is chowned, chmodded or written through it (AC-r3-2).
KIT=$T/kit-planted; VICTIM=$T/victim; mkdir "$VICTIM"; chmod 755 "$VICTIM"
ln -s "$VICTIM" "$KIT.partial.$$"
expect_same "an entry planted at the partial name fails the backup" "$(backup_run "$KIT" 0 | tr "
" " ")" "rc=1 "
expect_same "  nothing was written through it" "$(ls -A "$VICTIM" | wc -l)" "0"
expect_same "  and its mode was left alone" "$(stat -c %a "$VICTIM")" "755"
expect_same "  and no kit exists under the name" "$([ -e "$KIT" ] && echo there || echo none)" "none"
# A missing parent is made, and an existing parent keeps its mode.
KIT=$T/new-parent/kit
expect_same "a missing parent directory is made" "$(backup_run "$KIT" 0 | tr "
" " ")" "rc=0 "
PM=$(stat -c %a "$T"); backup_run "$T/kit-mode" 0 >/dev/null
expect_same "  an existing parent keeps its mode" "$(stat -c %a "$T")" "$PM"

echo "== an inherited BACKUP_PARTIAL is never removed by the exit trap (AC-r3-3)"
EARLY=$(sed -n "/^early_exit() {/,/^}/p" "$RENEW")
INIT=$(sed -n "/^BACKUP_PARTIAL=/p" "$RENEW")
[ -n "$EARLY" ] && [ -n "$INIT" ] || bad "early_exit or the BACKUP_PARTIAL initialisation was not found in the script"
KEEP=$T/must-stay; mkdir "$KEEP"; : >"$KEEP/file"
(
  BACKUP_PARTIAL=$KEEP # what an inherited environment would have put there
  eval "$INIT"; eval "$EARLY"
  rearm_timer() { return 0; }
  early_exit
) >/dev/null 2>&1
expect_same "the script starts with its own value, so the trap leaves the inherited directory alone" "$([ -f "$KEEP/file" ] && echo kept || echo removed)" "kept"

finish
