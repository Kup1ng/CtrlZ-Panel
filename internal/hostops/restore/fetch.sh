#!/bin/sh
# fetch.sh %f %p: the restore_command of the recovery container (p7-admin-ops 9.6 step 5). The container has no network and no key.
# It asks the host's feeder for the file by writing its name in req/, and waits for the decrypted copy in out/ (a tmpfs the host
# writes) or for `<name>.none`, which means there is no such file to be had: recovery ends there or, with a target that it has not reached,
# PostgreSQL refuses. The host says `.none` for a lost file only where that is right (Feeder.absent).
#
# PostgreSQL reads the exit status: 1 means "the archive does not have this file", and recovery then ends and promotes. A status above
# 125 is fatal and recovery stops. Only `.none` may answer 1. A late or dead feeder, a request that cannot be written and a copy that
# fails say 255, since the end of recovery on a fault would promote a cluster that lacks data and call the restore done (P7A5-r1-11).
set -eu
fatal() { echo "fetch.sh: $1" >&2; exit 255; }
dir=${CTRLZ_WALFEED:-/walfeed}
f=${1:?fetch.sh: the name}
p=${2:?fetch.sh: the path}
case "$f" in ''|.*|*[!0-9A-Za-z.]*) fatal "not a WAL file name" ;; esac
# `true`, not `:`: a failed redirection on a special built-in such as `:` ends a POSIX shell with status 2 before `|| fatal` is reached,
# and 2 is not above 125, so PostgreSQL would read it as an ordinary failure instead of the fatal stop.
true > "$dir/req/$f" || fatal "the request could not be written"
waited=0
limit=${CTRLZ_WALFEED_WAIT:-600}
while [ "$waited" -lt "$limit" ]; do
  if [ -e "$dir/out/$f.none" ]; then exit 1; fi
  if [ -e "$dir/out/$f" ]; then
    cp -- "$dir/out/$f" "$p" || fatal "the file could not be copied"
    exit 0
  fi
  sleep 1
  waited=$((waited + 1))
done
fatal "the feeder did not answer"
