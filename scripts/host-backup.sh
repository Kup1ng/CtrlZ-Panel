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
#   feed-create               a host tmpfs of 2 GiB at /run/ctrlz-walfeed for the decrypted WAL of a restore (it never reaches a disk), root-owned 0711.
#                             A bind mount of a host directory, not a Docker tmpfs volume: such a volume exists only while a container mounts it,
#                             so the host could neither make req/ and out/ nor put fetch.sh in it before the container starts (P7A5-r3-1)
#   feed-remove               unmount and remove it
#   recover-start IMAGE DATA FEED   the recovery container: no network, no key, the data directory and the feed only. It runs as
#                             the postgres user (999) from the start, with no capability; the host gives the extracted data directory to that user.
#                             The server binary is run itself (--entrypoint postgres), with -D on the mount, and not through the image's
#                             docker-entrypoint.sh: that script looks for a database at PGDATA (/var/lib/postgresql/18/docker), not at -D, finds
#                             nothing there and stops for want of a superuser password before any server starts. The binary never initialises a
#                             database, so an empty or wrong mount fails. hot_standby is off: no query is answered before the promotion, so
#                             recovery does not require max_connections and its siblings to be at least what the backed-up server ran (the
#                             release's postgresql.conf sets none, the default is 100, the standard profile runs 206: recovery stopped with
#                             "insufficient parameter settings"). The release's pg_hba.conf is mounted where its postgresql.conf says it is (hba_file)
#   recover-state             print `running`, or `exited CODE`, or `none`
#   recover-promoted          print `t` once the recovered server accepts writes (pg_is_in_recovery() is false), else `f`
#   recover-stop              stop and remove the recovery container
#   pg-image                  print the image of the compose service postgres, which recover-start runs
#   scratch-start IMAGE DATA [NAME]  the recovered data directory of a tenant restore (9.9) as a plain server: no network, no key, no feed; waits until it accepts
#   scratch-psql [NAME]       run the SQL on standard input in the scratch database as its superuser (the format of `psql`)
#   scratch-amcheck [NAME]    pg_amcheck of the scratch database (the rehearsal of 9.10 check 4); a non-zero exit is a finding
#   scratch-dump FILE [NAME]  pg_dump of the schema tenant_extract of the scratch database into FILE (mode 0600, below /var/lib/ctrlz-ops)
#   scratch-stop [NAME]       stop and remove the scratch container
#                             NAME is ctrlz-scratch (the default: the scratch of `restore tenant`) or ctrlz-rehearsal (the database of `restore rehearse`, 9.10)
#   svc-stop                  compose stop of every running service but postgres (9.6 step 2)
#   pg-stop, pg-up            stop postgres with time to shut down; start it and wait until it is healthy (9.6 steps 3 and 7)
#   set-passwords             ALTER ROLE of each login role from its secret file, inside the container (9.6 step 7); a password goes through
#                             psql's backtick, never an argument
#   bootstrap-repair          migrations/postgres/bootstrap/repair.sh in the container (9.6 step 7)
#   migrate                   compose run --rm migrate (9.6 step 7)
#   ch-up                     start clickhouse and wait until it is healthy (9.6 step 9)
#   migrate-analytics         compose run --rm --no-deps migrate-analytics: the ClickHouse migrations, so that a new server's empty ClickHouse has the
#                             ctrlz tables that the staged restore compares with (9.6 step 9); a ClickHouse that has them is left as it is
#   pull-account              make the account ctrlz-pull of the off-site copy and its home, or set an existing one right, and print the
#                             id of its group (9.5); no docker call
#   pull-gid                  print the id of that group and change nothing: what a restore asks (9.5); no docker call
#
# The postgres container is the compose service `postgres`; the staging directory is mounted in it at /backup-staging (package B0).
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
dir="$here/deploy/compose"
envfile=${CTRLZ_COMPOSE_ENV:-/etc/ctrlz/compose.env}
cd "$dir"
compose() { docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" "$@"; }
# become_compose replaces this shell with the compose client, for a verb whose last act is one compose call: the process the host tool
# kills on a cancel is then the client, not a shell that would leave it running after the host lock is gone. It is a function that execs
# because `exec compose ...` cannot work: exec looks for a program on the PATH and never for a function, so such a verb ended with 127
# before docker was called (internal/lint TestNoShellScriptExecsItsOwnFunction).
become_compose() { exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" "$@"; }
feed=/run/ctrlz-walfeed
logins="migrator tenant hub compiler worker admin keytool domain_apply"
name_ok() { case "$1" in ''|*[!0-9A-Za-z._-]*|.*) echo "host-backup: not a plain name" >&2; exit 2 ;; esac; }
# The two containers of the scratch verbs. A name from outside is refused, since it becomes a docker argument.
scname() { case "${1:-ctrlz-scratch}" in ctrlz-scratch|ctrlz-rehearsal) echo "${1:-ctrlz-scratch}" ;; *) echo "host-backup: not a scratch name" >&2; return 2 ;; esac; }
verb=${1:-}
[ $# -gt 0 ] && shift
case "$verb" in
  psql)
    become_compose exec -T postgres gosu postgres psql -U postgres -d ctrlz --no-psqlrc -X -At -F '|' -v ON_ERROR_STOP=1 -f -
    ;;
  basebackup)
    [ $# -eq 1 ] || { echo "host-backup: basebackup takes one name" >&2; exit 2; }
    name_ok "$1"
    become_compose exec -T postgres gosu postgres pg_basebackup -U postgres -D "/backup-staging/$1" -F t -X stream --manifest-checksums=SHA256 -c fast
    ;;
  verifybackup)
    [ $# -eq 1 ] || { echo "host-backup: verifybackup takes one name" >&2; exit 2; }
    name_ok "$1"
    become_compose exec -T postgres gosu postgres pg_verifybackup -F tar -n "/backup-staging/$1"
    ;;
  chclient)
    [ $# -eq 1 ] || { echo "host-backup: chclient takes backup or migrator" >&2; exit 2; }
    case "$1" in backup|migrator) ;; *) echo "host-backup: chclient takes backup or migrator" >&2; exit 2 ;; esac
    become_compose exec -T clickhouse sh /ctrlz-clickhouse/client.sh "$1"
    ;;
  feed-create)
    # The root of the feed is root-owned and not writable by the container (0711): the host side runs as root and follows what the
    # container leaves in req/, so the container must not be able to swap req or out for a link. The host gives req/ alone to uid 999.
    mkdir -p "$feed"
    grep -q " $feed tmpfs " /proc/mounts || mount -t tmpfs -o size=2g,mode=0711,uid=0,gid=0,nosuid,nodev tmpfs "$feed"
    chmod 0711 "$feed"
    ;;
  feed-remove)
    if grep -q " $feed tmpfs " /proc/mounts; then umount "$feed"; fi
    rmdir "$feed" 2>/dev/null || true
    ;;
  recover-start)
    [ $# -eq 3 ] || { echo "host-backup: recover-start takes the image, the data directory and the feed" >&2; exit 2; }
    case "$1" in *[!0-9A-Za-z._:@/-]*|'') echo "host-backup: not an image name" >&2; exit 2 ;; esac
    case "$2$3" in *[!0-9A-Za-z._/-]*) echo "host-backup: not a plain path" >&2; exit 2 ;; esac
    exec docker run -d --pull never --name ctrlz-restore --user 999:999 --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
      --tmpfs /var/run/postgresql:uid=999,mode=0700 -v "$2:/var/lib/postgresql/data" -v "$3:/walfeed" \
      -v "$dir/postgres/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro" \
      --entrypoint postgres "$1" -D /var/lib/postgresql/data -c listen_addresses= -c archive_mode=off -c hot_standby=off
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
  scratch-start)
    # The scratch database of `restore tenant` (9.9): the recovered data directory, started as a plain server with no network, no key and
    # no WAL feed. It is a second container beside the one that recover-start ran, named for what it is for. The binary is run itself, for
    # the reason given at recover-start.
    { [ $# -eq 2 ] || [ $# -eq 3 ]; } || { echo "host-backup: scratch-start takes the image, the data directory and optionally a name" >&2; exit 2; }
    sc=$(scname "${3:-}") || exit 2
    case "$1" in *[!0-9A-Za-z._:@/-]*|'') echo "host-backup: not an image name" >&2; exit 2 ;; esac
    case "$2" in *[!0-9A-Za-z._/-]*|'') echo "host-backup: not a plain path" >&2; exit 2 ;; esac
    docker rm -f "$sc" >/dev/null 2>&1 || true
    docker run -d --pull never --name "$sc" --user 999:999 --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
      --tmpfs /var/run/postgresql:uid=999,mode=0700 -v "$2:/var/lib/postgresql/data" \
      -v "$dir/postgres/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro" \
      --entrypoint postgres "$1" -D /var/lib/postgresql/data -c listen_addresses= -c archive_mode=off >/dev/null
    i=0
    until docker exec "$sc" pg_isready -U postgres -d postgres >/dev/null 2>&1; do
      i=$((i + 1))
      [ "$i" -lt 180 ] || { echo "host-backup: the scratch database did not start" >&2; exit 1; }
      sleep 1
    done
    ;;
  scratch-psql)
    sc=$(scname "${1:-}") || exit 2
    exec docker exec -i "$sc" psql -U postgres -d ctrlz --no-psqlrc -X -At -F '|' -v ON_ERROR_STOP=1 -f -
    ;;
  scratch-dump)
    # The staging schema of the scratch database as plain SQL into FILE, readable by root alone: it holds one tenant's rows.
    { [ $# -eq 1 ] || [ $# -eq 2 ]; } || { echo "host-backup: scratch-dump takes a file and optionally a name" >&2; exit 2; }
    sc=$(scname "${2:-}") || exit 2
    case "$1" in /var/lib/ctrlz-ops/tenant-stage-*.sql) ;; *) echo "host-backup: not a stage file" >&2; exit 2 ;; esac
    case "$1" in *[!0-9A-Za-z._/-]*) echo "host-backup: not a plain path" >&2; exit 2 ;; esac
    umask 077
    docker exec "$sc" pg_dump -U postgres -d ctrlz --no-owner --no-privileges --no-comments -n tenant_extract > "$1"
    ;;
  scratch-stop)
    sc=$(scname "${1:-}") || exit 2
    docker rm -f "$sc" >/dev/null 2>&1 || true
    ;;
  scratch-amcheck)
    # A corrupt page or index is a non-zero exit. --install-missing makes the extension in the scratch database, which is thrown away.
    sc=$(scname "${1:-}") || exit 2
    exec docker exec "$sc" pg_amcheck -U postgres -d ctrlz --install-missing --heapallindexed --jobs 2
    ;;
  pg-image)
    compose config --images postgres | head -n 1
    ;;
  svc-stop)
    run=$(compose ps --services --status running | grep -vx postgres || true)
    [ -z "$run" ] || { set -f; become_compose stop $run; }
    ;;
  pg-stop)
    become_compose stop -t 120 postgres
    ;;
  pg-up)
    become_compose up -d --no-deps --wait --wait-timeout 300 postgres
    ;;
  set-passwords)
    {
      for r in $logins; do echo "\\set pw_$r \`cat /run/secrets/pg_${r}_password\`"; done
      for r in $logins; do echo "ALTER ROLE ctrlz_$r PASSWORD :'pw_$r';"; done
    } | compose exec -T postgres gosu postgres psql -U postgres -d postgres --no-psqlrc -X -q -v ON_ERROR_STOP=1 -f -
    ;;
  bootstrap-repair)
    become_compose exec -T postgres gosu postgres sh /ctrlz-bootstrap/repair.sh
    ;;
  migrate)
    become_compose run --rm migrate
    ;;
  ch-up)
    become_compose up -d --no-deps --wait --wait-timeout 300 clickhouse
    ;;
  migrate-analytics)
    become_compose run --rm --no-deps migrate-analytics
    ;;
  pull-account)
    # A system account with no usable password ('*', which no password hashes to, and which sshd does not take for a locked account as
    # it takes '!' on a host without PAM) and the shell /bin/sh, since sshd runs a forced command through the shell. What the account
    # may do is the one line of authorized_keys that `backup allow-pull` writes.
    [ $# -eq 0 ] || { echo "host-backup: pull-account takes no argument" >&2; exit 2; }
    acct=ctrlz-pull
    home=/var/lib/ctrlz-pull
    # Standard output carries the group id and nothing else: usermod says "no changes" there on a second run.
    getent group "$acct" >/dev/null || groupadd --system "$acct" >&2
    if entry=$(getent passwd "$acct"); then
      # --groups '' too: an account made by hand may sit in a group that reads more than the copy.
      usermod --gid "$acct" --groups '' --shell /bin/sh --password '*' "$acct" >&2
      # The home only when it differs: usermod refuses to move the home of an account that has a process, a pull that is connected.
      [ "$(printf '%s\n' "$entry" | cut -d: -f6)" = "$home" ] || usermod --home "$home" "$acct" >&2
    else
      useradd --system --gid "$acct" --home-dir "$home" --no-create-home --shell /bin/sh --password '*' "$acct" >&2
    fi
    # The home is root's, so that the account cannot move .ssh aside and write itself another key; state/ alone is the account's, where
    # the gate writes the acknowledgement.
    install -d -o root -g root -m 0755 "$home"
    # An account that was there before may have owned its home and what is in it. A link it left at one of the two directories would send
    # the ownership below to what it names; a .ssh or an authorized_keys of its own, or an authorized_keys2 (which sshd reads too),
    # would let it give itself a key with no forced command.
    for d in "$home/.ssh" "$home/state"; do [ ! -L "$d" ] || rm -f "$d"; done
    install -d -o root -g root -m 0755 "$home/.ssh"
    rm -f "$home/.ssh/authorized_keys2"
    keys="$home/.ssh/authorized_keys"
    if [ -e "$keys" ] || [ -L "$keys" ]; then
      [ -f "$keys" ] && [ ! -L "$keys" ] && [ "$(stat -c %u "$keys")" = 0 ] || rm -f "$keys"
    fi
    install -d -o "$acct" -g "$acct" -m 0755 "$home/state"
    command -v rrsync >/dev/null 2>&1 || echo "host-backup: rrsync is not on this server (the package rsync holds it); the off-site machine cannot read until it is" >&2
    id -g "$acct"
    ;;
  pull-gid)
    # A restore gives the repository to the group and leaves the account alone: pull-account would give the shell and the login back to
    # one the operator disabled, say after the off-site machine was stolen.
    [ $# -eq 0 ] || { echo "host-backup: pull-gid takes no argument" >&2; exit 2; }
    entry=$(getent group ctrlz-pull) || { echo "host-backup: there is no group ctrlz-pull" >&2; exit 1; }
    printf '%s\n' "$entry" | cut -d: -f3
    ;;
  *)
    echo "host-backup: unknown verb" >&2
    exit 2
    ;;
esac
