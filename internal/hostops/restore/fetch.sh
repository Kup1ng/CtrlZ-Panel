#!/bin/sh
# fetch.sh %f %p: the restore_command of the recovery container (p7-admin-ops 9.6 step 5). The container has no network and no key.
# It asks the host's feeder for the file by writing its name in req/, and waits for the decrypted copy in out/ (a tmpfs the host
# writes) or for `<name>.none`, which means the repository has no such file and recovery is to end there.
set -eu
dir=${CTRLZ_WALFEED:-/walfeed}
f=${1:?fetch.sh: the name}
p=${2:?fetch.sh: the path}
case "$f" in ''|.*|*[!0-9A-Za-z.]*) exit 1 ;; esac
: > "$dir/req/$f"
waited=0
limit=${CTRLZ_WALFEED_WAIT:-600}
while [ "$waited" -lt "$limit" ]; do
  if [ -e "$dir/out/$f.none" ]; then exit 1; fi
  if [ -e "$dir/out/$f" ]; then
    cp -- "$dir/out/$f" "$p"
    exit 0
  fi
  sleep 1
  waited=$((waited + 1))
done
exit 1
