#!/bin/sh
# clickhouse-client for the host tool's backup and restore (p7-admin-ops 9.2, package B6). It runs inside the clickhouse container, started
# by `docker compose exec -T clickhouse sh /ctrlz-clickhouse/client.sh backup|migrator`, and reads its SQL from standard input.
#
# Why a script: the password of ctrlz_backup (and of ctrlz_migrator, which a restore uses) may be on no command line (`ps` shows it to
# every process of the container) and in no environment variable (TestNoPasswordIsAnEnvironmentOfALongRunningProcess). A client reads user
# and password from a config file, so this makes one in a private directory of the container's memory file system, runs the client on it, and
# removes it on every way out. The secret file is read here and printed nowhere; `printf` is a built-in, so its arguments are not a process
# argument either.
#
#   backup    ctrlz_backup, which may run BACKUP to the disk `backups` and nothing else (users.xml)
#   migrator  ctrlz_migrator, the user that owns the tables and holds READ ON DISK for the RESTORE of `ctrlz restore full --clickhouse`
#
# Both log in from the loopback of this container, which is what users.xml lets them do.
set -eu
user=${1:?client.sh: backup or migrator}
case "$user" in
  backup|migrator) ;;
  *) echo "client.sh: the user is backup or migrator" >&2; exit 2 ;;
esac
secret="/run/secrets/clickhouse_${user}_password"
[ -r "$secret" ] || { echo "client.sh: the password file of $user is not readable" >&2; exit 1; }
umask 077
dir=$(mktemp -d /dev/shm/ctrlz-chclient.XXXXXX)
trap 'rm -rf -- "$dir"' EXIT HUP INT TERM
pw=$(tr -d '\r\n' < "$secret" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g')
[ -n "$pw" ] || { echo "client.sh: the password file of $user is empty" >&2; exit 1; }
printf '<config><user>ctrlz_%s</user><password>%s</password></config>\n' "$user" "$pw" > "$dir/client.xml"
unset pw
# Not exec: the trap above has to run when the client ends.
clickhouse-client --config-file "$dir/client.xml" --multiquery
