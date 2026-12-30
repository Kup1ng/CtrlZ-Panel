#!/bin/sh
# The docker calls of the restore rehearsal's database and its one-off containers (p7-admin-ops 9.10, 9.13 item 17). Like host-backup.sh it is a set of
# verbs run by `sh` as root through the host tool's Runner, takes no secret as an argument and prints nothing but what the verb says. It owns the part of the
# rehearsal that needs more than the scratch of `restore tenant`: a database that the one-off migrate and worker containers can log in to over a socket
# with passwords made for the run, and nothing else. The scratch verbs of host-backup.sh (scratch-psql, scratch-dump, scratch-amcheck, scratch-stop) keep
# working on this database, because it has the same container name.
#
# Everything lives below /run/ctrlz-rehearsal (root, 0700, a tmpfs by the host's /run) and below the artifact directory, and `teardown` removes all of it:
#
#   sock/            the socket directory of the rehearsal database, bound into it and into the one-offs (owner 999, 0711)
#   pw/              the passwords of ctrlz_migrator and ctrlz_compiler, random for this run, one file a role; mounted read-only into the database
#                    so psql's backtick can set them (never an argument, never an environment)
#   secrets/         a tmpfs. secrets/migrate and secrets/worker hold exactly the files a one-off reads, mounted read-only as /run/secrets
#   pg_hba.conf      written by the host tool: the superuser by peer, the two roles by scram, everything else rejected
#   pg.env, migrate.env, worker.env   written by the host tool or this script: names and paths, no value that is a secret
#
#   prepare                   make the directories and the tmpfs, and the artifact directory of the compiler (owner 65532)
#   start IMAGE DATA          the rehearsal database on the recovered data directory DATA: no network, read-only, no capability; waits until it accepts
#                             The database and the one-offs have a memory limit (p6-ops 9.11): 1 GiB, 256 MiB for migrate (the Compose service has 128)
#                             and 1536 MiB for the worker, the largest MEM_WORKER of a profile.
#   setpw                     ALTER ROLE of ctrlz_migrator and ctrlz_compiler from pw/, inside the container, by psql's backtick
#   repair                    migrations/postgres/bootstrap/repair.sh in the container (the same call as host-backup.sh bootstrap-repair)
#   image SERVICE             the image of the compose service migrate or worker, which the one-offs run
#   run migrate|worker IMAGE  the release's one-off: migrate, or `worker --restart-once` (the compiler alone). No network, read-only, no capability, at most
#                             600 seconds; the exit code is the command's
#   caps                      print the capabilities of this rig, one word a line: `clickhouse` when it can run check 7 in a ClickHouse of its own
#   ch-start IMAGE MEMORY     the rig's own ClickHouse (J4, check 7 on a machine with no panel): ctrlz-rehearsal-ch from the staged release's image, with no network, no
#                             published port, no volume of the live stack and run-only passwords; waits until it answers. Needs ch-entry.sh, ch.env and six password
#                             files that the host tool wrote below /run/ctrlz-rehearsal first
#   ch-client                 clickhouse-client as ctrlz_migrator inside that container, the SQL on standard input (the password is a file there, never an argument)
#   ch-stop                   remove that container and its data and backup directories
#   teardown                  remove the containers (the rig's ClickHouse too), the tmpfs, /run/ctrlz-rehearsal, the artifact directory and the ClickHouse directories
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
dir="$here/deploy/compose"
envfile=${CTRLZ_COMPOSE_ENV:-/etc/ctrlz/compose.env}
base=/run/ctrlz-rehearsal
art=/var/lib/ctrlz-ops/rehearsal/artifacts
chdir=/var/lib/ctrlz-ops/rehearsal/ch
db=ctrlz-rehearsal
oneoff=ctrlz-rehearsal-oneoff
chname=ctrlz-rehearsal-ch
cd "$dir"
compose() { docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" "$@"; }
image_ok() { case "$1" in *[!0-9A-Za-z._:@/-]*|'') echo "host-rehearsal: not an image name" >&2; exit 2 ;; esac; }
verb=${1:-}
[ $# -gt 0 ] && shift
case "$verb" in
  prepare)
    [ $# -eq 0 ] || { echo "host-rehearsal: prepare takes no argument" >&2; exit 2; }
    umask 077
    mkdir -p "$base"
    chmod 0700 "$base"
    mkdir -p "$base/sock" "$base/pw" "$base/secrets"
    chown 999:999 "$base/sock"
    chmod 0711 "$base/sock"
    # The passwords are files of this run only; the database reads them as uid 999, so the directory and its files are world-readable inside the
    # 0700 directory above, which no other user can enter.
    chmod 0755 "$base/pw"
    grep -q " $base/secrets tmpfs " /proc/mounts || mount -t tmpfs -o size=64m,mode=0700,uid=0,gid=0,nosuid,nodev,noexec tmpfs "$base/secrets"
    mkdir -p "$base/secrets/migrate" "$base/secrets/worker"
    chmod 0755 "$base/secrets/migrate" "$base/secrets/worker"
    # The artifacts of the compiler one-off: the image runs as 65532.
    mkdir -p "$art"
    chown 65532:65532 "$art"
    chmod 0750 "$art"
    ;;
  start)
    [ $# -eq 2 ] || { echo "host-rehearsal: start takes the image and the data directory" >&2; exit 2; }
    image_ok "$1"
    case "$2" in *[!0-9A-Za-z._/-]*|'') echo "host-rehearsal: not a plain path" >&2; exit 2 ;; esac
    [ -f "$base/pg_hba.conf" ] || { echo "host-rehearsal: run prepare and write pg_hba.conf first" >&2; exit 2; }
    # A database that check 2 started under this name is stopped, not killed, so its data directory needs no crash recovery.
    docker stop -t 60 "$db" >/dev/null 2>&1 || true
    docker rm -f "$db" >/dev/null 2>&1 || true
    # The bootstrap variables of the live database (its connection limits and timeouts), so repair.sh sets the bounds that the live server has. Only names
    # of the CTRLZ_PG and CTRLZ_DB_NAME family are taken, none of which is a secret.
    cid=$(compose ps -q postgres 2>/dev/null | head -n 1 || true)
    : > "$base/pg.env"
    if [ -n "$cid" ]; then
      docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$cid" | grep -E '^(CTRLZ_DB_NAME|CTRLZ_PG_CONN_[A-Z]+|CTRLZ_PG_[A-Z_]*TIMEOUT)=' > "$base/pg.env" || true
    fi
    # The server binary itself, not the image's docker-entrypoint.sh, which looks for a database at PGDATA and not at -D (the reason is told at
    # recover-start of host-backup.sh).
    docker run -d --pull never --name "$db" --user 999:999 --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
      --memory 1g --env-file "$base/pg.env" \
      -v "$2:/var/lib/postgresql/data" -v "$base/sock:/var/run/postgresql" \
      -v "$base/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro" -v "$base/pw:/run/rehearsal-pw:ro" \
      -v "$here/migrations/postgres/bootstrap:/ctrlz-bootstrap:ro" \
      --entrypoint postgres "$1" -D /var/lib/postgresql/data -c listen_addresses= -c archive_mode=off -c hba_file=/etc/postgresql/pg_hba.conf >/dev/null
    i=0
    until docker exec "$db" pg_isready -U postgres -d postgres >/dev/null 2>&1; do
      i=$((i + 1))
      [ "$i" -lt 180 ] || { echo "host-rehearsal: the rehearsal database did not start" >&2; exit 1; }
      sleep 1
    done
    ;;
  setpw)
    [ $# -eq 0 ] || { echo "host-rehearsal: setpw takes no argument" >&2; exit 2; }
    {
      for r in migrator compiler; do echo "\\set pw_$r \`cat /run/rehearsal-pw/$r\`"; done
      for r in migrator compiler; do echo "ALTER ROLE ctrlz_$r PASSWORD :'pw_$r';"; done
    } | docker exec -i "$db" psql -U postgres -d postgres --no-psqlrc -X -q -v ON_ERROR_STOP=1 -f -
    ;;
  repair)
    docker exec "$db" sh /ctrlz-bootstrap/repair.sh
    ;;
  image)
    [ $# -eq 1 ] || { echo "host-rehearsal: image takes one service" >&2; exit 2; }
    case "$1" in migrate|worker) ;; *) echo "host-rehearsal: image takes migrate or worker" >&2; exit 2 ;; esac
    # The service's own image, read from its own entry of the resolved configuration. `config --images SERVICE` lists the images of the whole closure that
    # Compose selects with the service (migrate depends on postgres, the worker on migrate and the services behind it), so its first line can be a
    # dependency's image, and the one-off would then start that image with the command `migrate` (R6-6). The JSON is indented two spaces a level, which the
    # patterns rely on; output of any other shape finds nothing and fails closed. The spaces are spelled out because interval expressions are not in every awk.
    img=$(compose config --format json "$1" | awk -v svc="$1" '
      $0 == "    \"" svc "\": {" { inside = 1; next }
      inside && ($0 == "    }" || $0 == "    },") { exit }
      inside && index($0, "      \"image\": \"") == 1 { s = substr($0, 17); sub(/",?$/, "", s); print s; exit }')
    [ -n "$img" ] || { echo "host-rehearsal: the service has no image in the configuration" >&2; exit 1; }
    image_ok "$img"
    printf '%s\n' "$img"
    ;;
  run)
    [ $# -eq 2 ] || { echo "host-rehearsal: run takes migrate or worker and an image" >&2; exit 2; }
    image_ok "$2"
    [ -f "$base/$1.env" ] || { echo "host-rehearsal: no environment file for the one-off" >&2; exit 2; }
    docker rm -f "$oneoff" >/dev/null 2>&1 || true
    trap 'docker rm -f "$oneoff" >/dev/null 2>&1 || true' EXIT
    case "$1" in
      migrate)
        timeout 600 docker run --rm --pull never --name "$oneoff" --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
          --memory 256m --security-opt "seccomp=$dir/seccomp.json" --env-file "$base/migrate.env" \
          -v "$base/sock:/var/run/postgresql" -v "$base/secrets/migrate:/run/secrets:ro" \
          "$2" migrate
        ;;
      worker)
        timeout 600 docker run --rm --pull never --name "$oneoff" --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
          --memory 1536m --security-opt "seccomp=$dir/seccomp.json" --env-file "$base/worker.env" \
          -v "$base/sock:/var/run/postgresql" -v "$base/secrets/worker:/run/secrets:ro" -v "$art:/var/lib/ctrlz/artifacts" \
          "$2" worker --restart-once
        ;;
      *) echo "host-rehearsal: run takes migrate or worker" >&2; exit 2 ;;
    esac
    ;;
  caps)
    [ $# -eq 0 ] || { echo "host-rehearsal: caps takes no argument" >&2; exit 2; }
    echo clickhouse
    ;;
  ch-start)
    [ $# -eq 2 ] || { echo "host-rehearsal: ch-start takes the image and the memory limit" >&2; exit 2; }
    image_ok "$1"
    case "$2" in [0-9]*) ;; *) echo "host-rehearsal: not a memory limit" >&2; exit 2 ;; esac
    case "$2" in *[!0-9kmg]*) echo "host-rehearsal: not a memory limit" >&2; exit 2 ;; esac
    [ -f "$base/ch-entry.sh" ] && [ -f "$base/ch.env" ] || { echo "host-rehearsal: write ch-entry.sh and ch.env first" >&2; exit 2; }
    for u in migrator ingest api preview janitor backup; do
      [ -f "$base/secrets/clickhouse/clickhouse_${u}_password" ] || { echo "host-rehearsal: a password file of the rig's ClickHouse is missing" >&2; exit 2; }
    done
    umask 077
    mkdir -p "$chdir/data" "$chdir/backups"
    docker rm -f "$chname" >/dev/null 2>&1 || true
    # The service of the Compose file, minus everything that reaches the live stack: no network at all (the client runs by docker exec on the container's
    # own loopback, which users.xml admits for ctrlz_migrator), no published port, its own data and backup directories and the six passwords of this run.
    docker run -d --pull never --name "$chname" --network none --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID --cap-add FOWNER --cap-add DAC_OVERRIDE \
      --security-opt no-new-privileges --security-opt "seccomp=$dir/seccomp.json" --ulimit nofile=262144:262144 --memory "$2" --env-file "$base/ch.env" \
      -v "$chdir/data:/var/lib/clickhouse" -v "$chdir/backups:/backups" \
      -v "$dir/clickhouse/ctrlz.xml:/etc/clickhouse-server/config.d/ctrlz.xml:ro" -v "$dir/clickhouse/users.xml:/etc/clickhouse-server/users.d/ctrlz-users.xml:ro" \
      -v "$dir/clickhouse/client.sh:/ctrlz-clickhouse/client.sh:ro" -v "$base/secrets/clickhouse:/run/secrets:ro" -v "$base/ch-entry.sh:/ctrlz-entry.sh:ro" \
      --entrypoint /bin/sh "$1" /ctrlz-entry.sh >/dev/null
    i=0
    until docker exec "$chname" wget --spider -q http://127.0.0.1:8123/ping >/dev/null 2>&1; do
      i=$((i + 1))
      [ "$i" -lt 180 ] || { echo "host-rehearsal: the rig's ClickHouse did not start" >&2; exit 1; }
      sleep 1
    done
    ;;
  ch-client)
    [ $# -eq 0 ] || { echo "host-rehearsal: ch-client takes no argument" >&2; exit 2; }
    exec docker exec -i "$chname" sh /ctrlz-clickhouse/client.sh migrator
    ;;
  ch-stop)
    [ $# -eq 0 ] || { echo "host-rehearsal: ch-stop takes no argument" >&2; exit 2; }
    docker rm -f "$chname" >/dev/null 2>&1 || true
    rm -rf "$chdir"
    ;;
  teardown)
    [ $# -eq 0 ] || { echo "host-rehearsal: teardown takes no argument" >&2; exit 2; }
    docker rm -f "$db" "$oneoff" "$chname" >/dev/null 2>&1 || true
    rm -rf "$chdir"
    rc=0
    if grep -q " $base/secrets tmpfs " /proc/mounts; then umount "$base/secrets" || rc=1; fi
    rm -rf "$base" "$art"
    exit "$rc"
    ;;
  *)
    echo "host-rehearsal: unknown verb" >&2
    exit 2
    ;;
esac
