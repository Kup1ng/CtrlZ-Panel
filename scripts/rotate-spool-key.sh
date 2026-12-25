#!/bin/sh
# Rotate the key the nodes seal their log and counter files to (P5 3.4, 5.4).
#
#   scripts/rotate-spool-key.sh                      make a new spool_key, move the old one to spool_key_prev, restart the hub
#   scripts/rotate-spool-key.sh --drop-prev          empty spool_key_prev once nothing is sealed to it any more
#   scripts/rotate-spool-key.sh --drop-prev --lose-spooled    ... before that time, accepting that what is still sealed to it is lost
#
# Why two files. The hub opens a batch with spool_key and, if that fails, with spool_key_prev, so a node that has not yet picked up the
# new public key (it gets it in its NodeConfig when the hub restarts and the node reconnects) and files that wait in a node's spool
# for days are still opened. A rotation is refused while spool_key_prev is not empty: a second one would push the key a spooled file is
# sealed to out of both files, and that file would never open. --drop-prev refuses before 31 days from the rotation (the time is kept
# in spool_key_prev.at), which is past the age limit of every spool file (p5-analytics 4.5), unless --lose-spooled is given too.
#
# No key is printed. Options: --dir DIR (default ./secrets), --no-restart (the hub is restarted by hand), --yes (no prompt).
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
dir="$here/secrets"
mode=rotate
restart=1
lose=0
yes=0
while [ $# -gt 0 ]; do
  case "$1" in
    --dir) [ $# -ge 2 ] || { echo "rotate-spool-key: --dir wants a directory" >&2; exit 2; }; dir=$2; shift 2 ;;
    --drop-prev) mode=drop; shift ;;
    --lose-spooled) lose=1; shift ;;
    --no-restart) restart=0; shift ;;
    --yes) yes=1; shift ;;
    *) echo "rotate-spool-key: unknown argument $1" >&2; exit 2 ;;
  esac
done
umask 077
cur="$dir/spool_key"
prev="$dir/spool_key_prev"
at="$dir/spool_key_prev.at"
hold=$((31 * 86400))

restart_hub() {
  [ "$restart" -eq 1 ] || { echo "rotate-spool-key: restart the hub by hand: it sends the new public key to the nodes when it starts"; return 0; }
  if [ -n "${CTRLZ_ENV_FILE:-}" ]; then
    docker compose -f "$here/deploy/compose/docker-compose.yml" --env-file "$CTRLZ_ENV_FILE" restart hub
  else
    docker compose -f "$here/deploy/compose/docker-compose.yml" restart hub
  fi
}

# put_file writes a file whole by a temporary file and a rename, so the hub never reads half a key.
put_file() { # put_file TARGET SOURCE
  t=$(mktemp "$dir/.spool_key.XXXXXX")
  cat "$2" > "$t" && chmod 0444 "$t" && mv -f "$t" "$1" || { rm -f "$t"; return 1; }
}

[ -s "$cur" ] || { echo "rotate-spool-key: $cur is missing or empty; run scripts/gen-secrets.sh first" >&2; exit 1; }

if [ "$mode" = rotate ]; then
  if [ -s "$prev" ]; then
    echo "rotate-spool-key: spool_key_prev is not empty, so a rotation is still going on. Drop it with --drop-prev when nothing is sealed to it any more (31 days after the rotation)" >&2
    exit 1
  fi
  command -v openssl >/dev/null 2>&1 || { echo "rotate-spool-key: openssl is needed to make the key" >&2; exit 1; }
  work=$(mktemp "$dir/.spool_new.XXXXXX")
  trap 'rm -f "$work"' EXIT
  if ! openssl genpkey -algorithm X25519 > "$work" 2>/dev/null || ! grep -q "PRIVATE KEY" "$work"; then
    echo "rotate-spool-key: could not make the new key" >&2
    exit 1
  fi
  # The time first, then the old key into spool_key_prev, then the new key in its place: a stop between the steps leaves the old key
  # in use and a rerun that finishes the rotation or is refused with the reason above.
  date +%s > "$work.at"
  put_file "$at" "$work.at"
  rm -f "$work.at"
  put_file "$prev" "$cur"
  put_file "$cur" "$work"
  echo "rotate-spool-key: a new spool_key is in place and the old one is spool_key_prev"
  restart_hub
  echo "rotate-spool-key: drop the previous key in 31 days with: scripts/rotate-spool-key.sh --drop-prev"
  exit 0
fi

# --drop-prev
if [ ! -s "$prev" ]; then
  echo "rotate-spool-key: spool_key_prev is already empty; nothing to drop" >&2
  exit 1
fi
when=$(cat "$at" 2>/dev/null || true)
case "$when" in ''|*[!0-9]*) when="" ;; esac
now=$(date +%s)
if [ -z "$when" ] || [ $((now - when)) -lt "$hold" ]; then
  if [ "$lose" -ne 1 ]; then
    if [ -z "$when" ]; then
      echo "rotate-spool-key: the time of the rotation is not recorded; give --lose-spooled to drop the previous key anyway" >&2
    else
      echo "rotate-spool-key: the previous key is still needed for $(( (hold - (now - when) + 86399) / 86400 )) more day(s); give --lose-spooled to drop it anyway" >&2
    fi
    exit 1
  fi
  if [ "$yes" -ne 1 ]; then
    echo "Everything still sealed to the previous key is lost for good: log rows and counter windows that wait in a node's spool, or in the hub's WAL, are not opened." >&2
    printf 'Type "lose-spooled" to go on: ' >&2
    read -r answer || answer=""
    [ "$answer" = "lose-spooled" ] || { echo "rotate-spool-key: not confirmed" >&2; exit 1; }
  fi
fi
: > "$dir/.spool_empty.$$"
put_file "$prev" "$dir/.spool_empty.$$"
rm -f "$dir/.spool_empty.$$" "$at"
echo "rotate-spool-key: spool_key_prev is empty"
restart_hub
