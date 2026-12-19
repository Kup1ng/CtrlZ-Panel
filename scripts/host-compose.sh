#!/bin/sh
# The docker calls of the panel host tool (p6-ops 9.2, 9.3, 9.5). The host tool is Go, and the repository lets no Go file name a
# container runtime (internal/lint TestGoRunsNoContainerCommandOutsideDeploy), so every call it needs is a verb of this script, which
# runs on a release: /opt/ctrlz/current/scripts/host-compose.sh, root only, started by `sh` and never by name from a PATH.
#
#   up [SECONDS]       compose up -d --wait for the whole stack (the unit ctrlz-panel.service and install step 5)
#   stop               compose stop
#   recreate SERVICE.. compose up -d --no-deps --force-recreate for hub, worker or admin only
#   worker-created     print the creation time of the running worker container (RFC 3339), or nothing when it does not run
#   load FILE          docker load -i FILE: an image archive of the release's images/
#   image-id TAG       print the id of a local image, or nothing
#   debs DIR           scripts/host-debs.sh on the release's debs/ (the offline install of the packages)
#   gen-secrets VER    scripts/gen-secrets.sh into /srv/ctrlz/secrets with the image ctrlz/panel:VER (it runs the image to prove the keys)
#   admin-bootstrap OUT  ctrlz-admin bootstrap in a one-off admin container, its one-time password written in a private directory of root's and copied to OUT (root 0600); exit 10: an admin exists already
#   health             one line per service: name, state, health, exit code (doctor)
#   rotate-endpoint TENANT ID..  ctrlz rotate-endpoint in the running api container: new identity for each Endpoint a restore brought back (P3 8.1, p7-admin-ops 9.6, 9.9)
#   admin-oneoff audit-verify|audit-note|ops-record  ctrlz-admin in a one-off admin container (a restore has stopped the running one), stdin passed
#   admin bundles|acme|trust|ops-record|audit-verify|audit-note|nodes|node-target ..   ctrlz-admin inside the running admin container (install step 6; `keys --new acme` reads acme; `rotate policy` reads trust; the backup
#                        runs of p7-admin-ops 9.1 write ops-record and ask audit-verify, and the rotations and `unlock-user` write audit-note, B6; `ctrlz upgrade` reads nodes and raises a target with node-target, 10.3). The first admin is made by admin-bootstrap alone: in the running container the only writable path is the worker's inbox (O10-r2-4)
#
# Compose runs with the files of 9.2 (docker-compose.yml and the generated release.yml) and the environment file outside the release,
# /etc/ctrlz/compose.env, so an upgrade replaces the release and keeps the hosts, ports and resolvers the operator wrote. Nothing is
# pulled: release.yml gives every service pull_policy never.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
dir="$here/deploy/compose"
envfile=${CTRLZ_COMPOSE_ENV:-/etc/ctrlz/compose.env}
need_env() { [ -f "$envfile" ] || { echo "host-compose: $envfile is missing" >&2; exit 1; }; }
cd "$dir"
verb=${1:-}
[ $# -gt 0 ] && shift
case "$verb" in
  up)
    need_env
    wait=${1:-300}
    case "$wait" in ''|*[!0-9]*) echo "host-compose: up takes a number of seconds" >&2; exit 2 ;; esac
    exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" up -d --wait --wait-timeout "$wait"
    ;;
  stop)
    need_env
    exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" stop
    ;;
  recreate)
    need_env
    [ $# -gt 0 ] || { echo "host-compose: recreate takes a service" >&2; exit 2; }
    for s in "$@"; do
      case "$s" in hub|worker|admin) ;; *) echo "host-compose: recreate takes hub, worker or admin" >&2; exit 2 ;; esac
    done
    exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" up -d --no-deps --force-recreate "$@"
    ;;
  worker-created)
    need_env
    id=$(docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" ps --status running -q worker 2>/dev/null | head -n 1)
    [ -n "$id" ] || exit 0
    docker inspect --format '{{.Created}}' "$id"
    ;;
  load)
    [ $# -eq 1 ] || { echo "host-compose: load takes one file" >&2; exit 2; }
    exec docker load -i "$1"
    ;;
  image-id)
    [ $# -eq 1 ] || { echo "host-compose: image-id takes one tag" >&2; exit 2; }
    docker image inspect --format '{{.Id}}' "$1" 2>/dev/null || true
    ;;
  debs)
    [ $# -eq 1 ] || { echo "host-compose: debs takes one directory" >&2; exit 2; }
    [ "$1" = "$here/debs" ] || { echo "host-compose: debs takes the debs/ of this release" >&2; exit 2; }
    exec sh "$here/scripts/host-debs.sh" "$1"
    ;;
  gen-secrets)
    [ $# -eq 1 ] || { echo "host-compose: gen-secrets takes a version" >&2; exit 2; }
    case "$1" in *[!A-Za-z0-9._-]*|"") echo "host-compose: gen-secrets takes a version" >&2; exit 2 ;; esac
    CTRLZ_IMAGE="ctrlz/panel:$1" exec sh "$here/scripts/gen-secrets.sh" /srv/ctrlz/secrets
    ;;
  admin-bootstrap)
    need_env
    [ $# -eq 1 ] || { echo "host-compose: admin-bootstrap takes one output file" >&2; exit 2; }
    out=$1
    [ ! -e "$out" ] && [ ! -L "$out" ] || { echo "host-compose: $out exists" >&2; exit 1; }
    # The one-time password must reach no directory another service can read. The inbox is the worker's too (read-write, same uid),
    # so a worker that ran foreign code could read the password there, swap the file for a link between root's check and root's
    # read, or make the file first. So root makes a directory of its own under /run (0700, handed to the admin's uid), a one-off
    # admin container mounts only that directory, and the container's file is read after the container has ended. Nothing else
    # mounts the directory, so nothing can change what is in it while root looks. Nothing is copied out of a container with
    # `compose cp`, which keeps a link a compromised container planted and would hand it to root.
    base=${CTRLZ_RUN_DIR:-/run}
    tmp=$(mktemp -d "$base/ctrlz-bootstrap.XXXXXX") || { echo "host-compose: no private directory under $base" >&2; exit 1; }
    trap 'rm -rf "$tmp"' EXIT
    chown "${CTRLZ_BOOTSTRAP_UID:-65532}:${CTRLZ_BOOTSTRAP_UID:-65532}" "$tmp" || { echo "host-compose: the private directory was not handed to the admin" >&2; exit 1; }
    chmod 700 "$tmp"
    errf=$(mktemp)
    rc=0
    docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" run --rm --no-deps -T -v "$tmp:/out" admin ctrlz-admin bootstrap --out-file /out/otp >&2 2>"$errf" || rc=$?
    cat "$errf" >&2
    exists=0
    grep -q 'an admin already exists' "$errf" && exists=1
    rm -f "$errf"
    if [ "$rc" -ne 0 ]; then
      # 10 is "the first admin exists already", which the install does not count as a failure; any other code is one.
      [ "$exists" -eq 1 ] && exit 10
      exit 1
    fi
    # The container is gone. A link, a special file or a second entry in the directory is still refused, and never read through.
    src="$tmp/otp"
    if [ ! -f "$src" ] || [ -L "$src" ] || [ "$(ls -A "$tmp" | wc -l)" -ne 1 ]; then
      echo "host-compose: the password file is not a regular file" >&2
      exit 1
    fi
    umask 077
    ( set -C; head -c 4096 < "$src" > "$out" ) || { echo "host-compose: $out was not written" >&2; exit 1; }
    printf '%s\n' "$out"
    ;;
  health)
    need_env
    exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" ps --all --format '{{.Service}} {{.State}} {{.Health}} {{.ExitCode}}'
    ;;
  admin)
    need_env
    case "${1:-}" in bundles|acme|trust|ops-record|audit-verify|audit-note|nodes|node-target) ;; *) echo "host-compose: admin takes bundles, acme, trust, ops-record, audit-verify, audit-note, nodes or node-target" >&2; exit 2 ;; esac
    exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" exec -T admin ctrlz-admin "$@"
    ;;
  unlock-user)
    # sudo ctrlz unlock-user TENANT (p7-admin-ops 5.8): the console tool of the api container, which holds the keys of the throttle.
    # The id is judged here as well as in the host tool, so nothing but the 36 characters of a UUID reaches the container's command line.
    need_env
    case "${1:-}" in
      [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
      *) echo "host-compose: unlock-user takes a tenant id" >&2; exit 2 ;;
    esac
    exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" exec -T api ctrlz unlock-user "$1"
    ;;
  admin-oneoff)
    # `admin` in a one-off container, for a restore: step 2 stopped every service but postgres, so there is no running admin container to exec in.
    # Only the three commands a restore needs (audit-verify of step 8, audit-note of step 10, ops-record of its run), standard input passed through.
    need_env
    case "${1:-}" in audit-verify|audit-note|ops-record) ;; *) echo "host-compose: admin-oneoff takes audit-verify, audit-note or ops-record" >&2; exit 2 ;; esac
    exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" run --rm --no-deps -T admin ctrlz-admin "$@"
    ;;
  rotate-endpoint)
    # sudo ctrlz restore ... then `ctrlz rotate-endpoint TENANT ID..` in the api container (p3 8.1, p7-admin-ops 9.6 step 10 and 9.9), the one
    # that holds the key of the DoH token. Every argument is judged here as a UUID, so nothing else reaches the container's command line.
    need_env
    [ $# -ge 2 ] || { echo "host-compose: rotate-endpoint takes a tenant id and at least one Endpoint id" >&2; exit 2; }
    for a in "$@"; do
      case "$a" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
        *) echo "host-compose: rotate-endpoint takes ids only" >&2; exit 2 ;;
      esac
    done
    exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" exec -T api ctrlz rotate-endpoint "$@"
    ;;
  *)
    echo "usage: host-compose.sh up [SECONDS] | stop | recreate SERVICE.. | worker-created | load FILE | image-id TAG | debs DIR | gen-secrets VERSION | admin-bootstrap OUT | health | unlock-user TENANT | rotate-endpoint TENANT ID.. | admin-oneoff audit-verify|audit-note|ops-record | admin bundles|acme|trust|ops-record|audit-verify|audit-note|nodes|node-target .." >&2
    exit 2
    ;;
esac
