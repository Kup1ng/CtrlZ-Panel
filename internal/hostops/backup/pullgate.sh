#!/bin/sh
# pull-gate.sh: the forced command of the account `ctrlz-pull` (p7-admin-ops 9.5). The off-site machine connects with one key, from
# one address, and may do two things: send `ack <line number> <line hash>`, which is written to one file of the account, and read
# the repository through rrsync, read only. Anything else is rrsync's refusal. The command line the machine sent is data: only the
# exact form of an ack is written, and nothing of it reaches a shell.
set -eu
ack=${CTRLZ_PULL_ACK:-/var/lib/ctrlz-pull/state/ack}
repo=${CTRLZ_BACKUP_DIR:-/var/backups/ctrlz/repo}
cmd=${SSH_ORIGINAL_COMMAND:-}
case "$cmd" in
  "ack "*)
    set -f
    # shellcheck disable=SC2086
    set -- $cmd
    [ $# -eq 3 ] || exit 1
    case "$2" in ''|*[!0-9]*) exit 1 ;; esac
    [ "${#2}" -le 12 ] || exit 1
    case "$3" in ''|*[!0-9a-f]*) exit 1 ;; esac
    [ "${#3}" -eq 64 ] || exit 1
    umask 022
    tmp="$ack.tmp.$$"
    trap 'rm -f -- "$tmp"' EXIT
    printf 'ack %s %s\n' "$2" "$3" > "$tmp"
    mv -f -- "$tmp" "$ack"
    ;;
  *)
    exec rrsync -ro "$repo"
    ;;
esac
