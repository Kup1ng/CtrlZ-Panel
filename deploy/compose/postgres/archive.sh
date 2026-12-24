#!/bin/sh
# archive.sh %p %f: PostgreSQL's archive_command (p7-admin-ops 9.2). It runs in the postgres container as the postgres user and
# copies a finished WAL file into the queue, the volume `walarchive`, where the host's `ctrlz backup run wal` compresses, encrypts
# and catalogues it. It never blocks the database: a file nobody will read is dropped with success, so the volume cannot fill the disk.
#
#   .on   is made by the host when it holds a valid recipient. Without it nothing is kept: the segment is dropped.
#   .gap  is made here when the queue passed the limit. The host closes the recovery window with a `gap` line, empties the queue,
#         removes the file and starts a base.
#
# An identical file already in the queue is success (PostgreSQL archives a segment again after a crash); a different one under the
# same name fails, so the segment stays in pg_wal and the alert fires (9.4).
set -eu
dir=${CTRLZ_WALARCHIVE:-/walarchive}
limit=${CTRLZ_WALARCHIVE_LIMIT:-1024}
p=${1:?archive.sh: the path of the file}
f=${2:?archive.sh: the name of the file}
case "$f" in
  ''|.*|*[!0-9A-Za-z.]*) echo "archive.sh: a name that is not a WAL file name" >&2; exit 1 ;;
esac
umask 027
[ -e "$dir/.on" ] || exit 0
[ -e "$dir/.gap" ] && exit 0
if [ -e "$dir/$f" ]; then
  if cmp -s -- "$p" "$dir/$f"; then exit 0; fi
  echo "archive.sh: $f is queued with other content" >&2
  exit 1
fi
queued=$(find "$dir" -maxdepth 1 -type f ! -name '.*' | wc -l)
if [ "$queued" -ge "$limit" ]; then
  : > "$dir/.gap"
  exit 0
fi
tmp="$dir/.tmp.$f.$$"
trap 'rm -f -- "$tmp"' EXIT
cp -- "$p" "$tmp"
sync -- "$tmp"
mv -- "$tmp" "$dir/$f"
sync -- "$dir"
