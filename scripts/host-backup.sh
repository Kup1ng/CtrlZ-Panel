#!/bin/sh
# The docker calls of the backup and the restore of the host tool (p7-admin-ops 9.2, 9.6). The host tool is Go, and the repository
# lets no Go file name a container runtime (internal/lint TestGoRunsNoContainerCommandOutsideDeploy), so each call is a verb of this
# script, which runs on a release: /opt/ctrlz/current/scripts/host-backup.sh, root only, started by `sh` and never by name from a PATH.
# Like host-compose.sh it takes no secret as an argument and prints nothing but what the verb says.
#
#   psql                      run the SQL on standard input in the database ctrlz as the superuser over the local socket, one row a line,
#                             fields separated by `|`, no headers (the psql of the postgres container; no port, no password)
#   basebackup NAME           pg_basebackup -F t -X stream with SHA-256 manifest checksums into NAME below the volume backup_staging
#   verifybackup NAME         pg_verifybackup -F tar -n on that directory (the checksums of the manifest, not the WAL)
#   chclient backup|migrator  clickhouse-client inside the clickhouse container (deploy/compose/clickhouse/client.sh), SQL on standard input. It reads the
#                             password file itself and makes the client config in memory, so no password is an argument or an environment
#                             variable. `backup` is ctrlz_backup (BACKUP), `migrator` is ctrlz_migrator (the RESTORE of 9.6 step 9)
#   feed-create               a tmpfs volume of 2 GiB for the decrypted WAL of a restore (it never reaches a disk)
#   feed-remove               remove that volume
#   recover-start IMAGE DATA FEED   the recovery container: no network, no key, the data directory and the feed volume only. It runs as
#                             the postgres user (999) from the start, with no capability, so the entrypoint makes no chown or gosu step
#                             that the dropped capabilities would refuse; the host gives the extracted data directory to that user
#   recover-state             print `running`, or `exited CODE`, or `none`
#   recover-promoted          print `t` once the recovered server accepts writes (pg_is_in_recovery() is false), else `f`
#   recover-stop              stop and remove the recovery container
#
# The postgres container is the compose service `postgres`; the staging directory is mounted in it at /backup-staging (package B0).
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
dir="$here/deploy/compose"
envfile=${CTRLZ_COMPOSE_ENV:-/etc/ctrlz/compose.env}
cd "$dir"
compose() { docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" "$@"; }
pgexec() { compose exec -T postgres gosu postgres "$@"; }
name_ok() { case "$1" in ''|*[!0-9A-Za-z._-]*|.*) echo "host-backup: not a plain name" >&2; exit 2 ;; esac; }
verb=${1:-}
[ $# -gt 0 ] && shift
case "$verb" in
  psql)
    exec compose exec -T postgres gosu postgres psql -U postgres -d ctrlz --no-psqlrc -X -At -F '|' -v ON_ERROR_STOP=1 -f -
    ;;
  basebackup)
    [ $# -eq 1 ] || { echo "host-backup: basebackup takes one name" >&2; exit 2; }
    name_ok "$1"
    exec compose exec -T postgres gosu postgres pg_basebackup -U postgres -D "/backup-staging/$1" -F t -X stream --manifest-checksums=SHA256 -c fast
    ;;
  verifybackup)
    [ $# -eq 1 ] || { echo "host-backup: verifybackup takes one name" >&2; exit 2; }
    name_ok "$1"
    exec compose exec -T postgres gosu postgres pg_verifybackup -F tar -n "/backup-staging/$1"
    ;;
  chclient)
    [ $# -eq 1 ] || { echo "host-backup: chclient takes backup or migrator" >&2; exit 2; }
    case "$1" in backup|migrator) ;; *) echo "host-backup: chclient takes backup or migrator" >&2; exit 2 ;; esac
    exec compose exec -T clickhouse sh /ctrlz-clickhouse/client.sh "$1"
    ;;
  feed-create)
    # The root of the feed is root-owned and not writable by the container (0711): the host side runs as root and follows what the
    # container leaves in req/, so the container must not be able to swap req or out for a link. The host gives req/ alone to uid 999.
    exec docker volume create --driver local --opt type=tmpfs --opt device=tmpfs --opt o=size=2g,uid=0,mode=0711 ctrlz-walfeed
    ;;
  feed-remove)
    exec docker volume rm -f ctrlz-walfeed
    ;;
  recover-start)
    [ $# -eq 3 ] || { echo "host-backup: recover-start takes the image, the data directory and the feed" >&2; exit 2; }
    case "$1" in *[!0-9A-Za-z._:@/-]*|'') echo "host-backup: not an image name" >&2; exit 2 ;; esac
    case "$2$3" in *[!0-9A-Za-z._/-]*) echo "host-backup: not a plain path" >&2; exit 2 ;; esac
    exec docker run -d --pull never --name ctrlz-restore --user 999:999 --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
      --tmpfs /var/run/postgresql:uid=999,mode=0700 -v "$2:/var/lib/postgresql/data" -v "$3:/walfeed" \
      "$1" postgres -c listen_addresses= -c archive_mode=off
    ;;
  recover-state)
    s=$(docker inspect --format '{{.State.Status}} {{.State.ExitCode}}' ctrlz-restore 2>/dev/null) || { echo none; exit 0; }
    case "$s" in running*) echo running ;; *) echo "exited ${s#* }" ;; esac
    ;;
  recover-promoted)
    docker exec ctrlz-restore psql -U postgres -d postgres --no-psqlrc -X -At -c 'SELECT NOT pg_is_in_recovery()' 2>/dev/null || echo f
    ;;
  recover-stop)
    docker rm -f ctrlz-restore >/dev/null 2>&1 || true
    ;;
  *)
    echo "host-backup: unknown verb" >&2
    exit 2
    ;;
esac
