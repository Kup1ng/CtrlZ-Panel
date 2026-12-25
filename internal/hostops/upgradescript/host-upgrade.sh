#!/bin/sh
# The docker calls of `ctrlz upgrade` and `ctrlz rollback` (p7-admin-ops 10.9 items 4 to 6). The host tool is Go, and the repository lets
# no Go file name a container runtime (internal/lint TestGoRunsNoContainerCommandOutsideDeploy), so each call is a verb of this script.
#
# Unlike host-compose.sh and host-backup.sh this script is not shipped in a release. The host tool embeds it and writes it to
# /var/lib/ctrlz-host/host-upgrade.sh before each use, and passes the release directory it is to drive as the first argument: the tool of
# release N must be able to drive the files of release N-1 after a rollback, and a release older than this script has none of these verbs.
# Root only, started by `sh`, never by name from a PATH. It takes no secret as an argument and prints nothing but what the verb says.
#
#   settle RELEASE_DIR [cut]       wait for the containers of `migrate` and `migrate-analytics` that an earlier try left running, and remove the
#                                  one-off ones: a `compose run` is a client, and a kill ends it while the container goes on. Of `migrate` the
#                                  service container that lives is waited for too: the start of the panel runs a release's migrations in it. There
#                                  is no deadline. With `cut` they are stopped and removed at once: the run goes back from the release that
#                                  migration is of
#   stop-apps RELEASE_DIR          stop hub, worker, admin, api and migrate-analytics, so that nothing writes while the data services are recreated
#   data RELEASE_DIR               recreate postgres, clickhouse and the two Valkeys with --force-recreate and wait until they are healthy: a file
#                                  that is mounted can differ while the image does not, and Compose does not see that
#   bootstrap-repair RELEASE_DIR   migrations/postgres/bootstrap/repair.sh in the new postgres
#   migrate RELEASE_DIR            `migrate` and then `migrate-analytics` as one-off containers, after the service's own container of
#                                  migrate-analytics is removed. Exit 10 says it ended before migrate-analytics was started
#   migrate-analytics RELEASE_DIR  `migrate-analytics` alone: the restore of a kept release (`restore full --release N`) runs it from here, since the scripts of a
#                                  release older than this verb do not have it; a rollback over a migrate that did not end runs the failed release's.
#                                  A HUP, INT or TERM removes its container and ends the client (exit 128 plus the signal's number)
#   apps RELEASE_DIR               up -d --wait --remove-orphans for everything else but migrate-analytics, which migrate has run
#   ready RELEASE_DIR              /readyz of api and of admin, asked from inside their containers by the binary's own healthcheck
#   hub-pin RELEASE_DIR            prints hub_tls.spki, the pin the hub wrote on the hub_public volume (admin mounts it), read from the host side of
#                                  the mount so that no image needs a program for it
#   image-rm RELEASE_DIR TAG..     docker image rm of tags that no kept release names; a tag in use is left, and a failure is not an error
set -eu
envfile=${CTRLZ_COMPOSE_ENV:-/etc/ctrlz/compose.env}
releases=${CTRLZ_RELEASES:-/opt/ctrlz/releases}
verb=${1:-}
rel=${2:-}
[ $# -ge 2 ] || { echo "host-upgrade: a verb and a release directory" >&2; exit 2; }
shift 2
# The directory is one of the releases the tool keeps, and nothing else: a name of digits and dots below the releases directory.
case "$rel" in
  "$releases"/*[!0-9.]*|"$releases"/|"$releases") echo "host-upgrade: not a release directory" >&2; exit 2 ;;
  "$releases"/[0-9]*) ;;
  *) echo "host-upgrade: not a release directory" >&2; exit 2 ;;
esac
[ -f "$envfile" ] || { echo "host-upgrade: $envfile is missing" >&2; exit 1; }
dir="$rel/deploy/compose"
[ -d "$dir" ] || { echo "host-upgrade: $rel is not a release" >&2; exit 1; }
cd "$dir"
compose() { docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" "$@"; }
# migrate-analytics has a fixed address (the only one ClickHouse lets its user in from) and restarts on failure. A container of it that still
# waits or retries holds the address, so the one-off below would be refused it, and ClickHouse has no lock against two migration runners.
# A release whose ClickHouse migration keeps failing would then refuse the upgrade that carries the fix.
drop_analytics() { compose rm -sf migrate-analytics; }

# The verb migrate-analytics is ended by a TERM of the host tool: the bound of the retry a rollback makes, or a cancel. A client in the
# foreground would go on after that, and its container, on the one address ClickHouse lets the migrator in from, would still drop and make
# views while the older release's hub inserts. So the client runs in the background (dash runs a trap only once a foreground command has
# ended) and the container has a name, by which the trap removes it: `compose run` without a terminal passes no signal on to the
# container (host-compose.sh, run_oneoff).
end_analytics() {
  trap '' HUP INT TERM
  # `$!` is the client when the signal came between its start and `child=$!`; with no client yet it is empty.
  child=${child:-${!:-}}
  docker rm -f "$cname" >/dev/null 2>&1 || :
  if [ -n "$child" ]; then
    kill -TERM "$child" 2>/dev/null || :
    wait "$child" 2>/dev/null || :
    # The signal can come while the client's create or start is still on its way: the first removal then found nothing.
    docker rm -f "$cname" >/dev/null 2>&1 || :
  fi
  exit "$1"
}
case "$verb" in
  settle)
    # The verbs that follow must not recreate the data services under a migration that still moves, nor ask for the one address of
    # migrate-analytics while it is held (10.11.5 of p7-admin-ops). Nothing is judged. A run that goes forward waits: the verbs that follow
    # run the migrations again, which then do nothing. A run that goes back would wait for the very migration it gives up, for ever when
    # it hangs, so it asks for `cut`: PostgreSQL rolls back the transaction of a client that is gone, and the host tool runs a ClickHouse
    # migration that did not end once more.
    mode=${1:-}
    case "$mode" in
      ''|cut) ;;
      *) echo "host-upgrade: settle takes cut or nothing" >&2; exit 2 ;;
    esac
    project=${COMPOSE_PROJECT_NAME:-ctrlz}
    oneoff=label=com.docker.compose.oneoff=True
    for s in migrate migrate-analytics; do
      # What holds a migration of an earlier try: the one-off containers of `compose run`, and of migrate the service's own container while
      # it lives. ctrlz-panel.service runs a release's migrations in that one, and it goes on when that unit gives up waiting for it; its
      # restart is "no", so a wait for it ends. The service container of migrate-analytics restarts on failure, so a wait for it could never
      # end: stop-apps and drop_analytics take it. A container that has ended is removed only when it is a one-off.
      set -- --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.service=$s"
      [ "$s" = migrate ] || set -- "$@" --filter "$oneoff"
      if [ "$mode" = cut ]; then
        live=$(docker ps -q "$@" --filter status=running --filter status=restarting --filter status=paused) || exit 1
        ended=$(docker ps -aq "$@" --filter "$oneoff" --filter status=created --filter status=exited --filter status=dead) || exit 1
        for c in $live $ended; do
          echo "host-upgrade: stopping the $s of an earlier try" >&2
          docker rm -f "$c" >/dev/null 2>&1 || :
        done
        # One that the daemon could not stop must not be run beside.
        live=$(docker ps -q "$@" --filter status=running --filter status=restarting --filter status=paused) || exit 1
        [ -z "$live" ] || { echo "host-upgrade: the $s of an earlier try could not be stopped" >&2; exit 1; }
        continue
      fi
      n=0
      while :; do
        # Several filters of one name are any of them.
        live=$(docker ps -q "$@" --filter status=running --filter status=restarting --filter status=paused) || exit 1
        [ -n "$live" ] || break
        [ $((n % 30)) -ne 0 ] || echo "host-upgrade: waiting for the $s of an earlier try to end" >&2
        n=$((n + 1))
        sleep 2
      done
      left=$(docker ps -aq "$@" --filter "$oneoff") || exit 1
      # The daemon removes a container of `run --rm` by itself, so one that is gone already is not a failure.
      for c in $left; do docker rm "$c" >/dev/null 2>&1 || :; done
    done
    ;;
  stop-apps)
    compose stop hub worker admin api migrate-analytics
    ;;
  data)
    compose up -d --no-deps --force-recreate --wait --wait-timeout 300 postgres clickhouse valkey-api valkey-admin
    ;;
  bootstrap-repair)
    compose exec -T postgres gosu postgres sh /ctrlz-bootstrap/repair.sh
    ;;
  migrate)
    # Here and not only in stop-apps: a rollback runs the failed release's migrate before it stops anything.
    # Code 10 tells the host tool that ClickHouse was not touched, so a rollback has no statistics view to make again
    # (upgradescript.ExitBeforeAnalytics). migrate-analytics itself ends with 0, 1 or a signal's code.
    drop_analytics || exit 10
    compose run --rm migrate || exit 10
    compose run --rm migrate-analytics
    ;;
  migrate-analytics)
    # --no-deps, as host-backup.sh's verb of the same name: Compose would otherwise start the Postgres `migrate` service this one depends on, which a restore
    # under --release must not do before its own steps (JOIN-R2-4).
    cname="ctrlz-migrate-analytics-run-$$"
    child=
    trap 'end_analytics 129' HUP
    trap 'end_analytics 130' INT
    trap 'end_analytics 143' TERM
    drop_analytics
    docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" run --rm --no-deps -T --name "$cname" migrate-analytics </dev/null &
    child=$!
    rc=0
    wait "$child" || rc=$?
    # A client that fails by itself can leave its container running (its connection to dockerd broke).
    [ "$rc" -eq 0 ] || docker rm -f "$cname" >/dev/null 2>&1 || :
    exit "$rc"
    ;;
  apps)
    # migrate-analytics is left out: the migrate verb has just run it as a one-off. It is a one-shot that no service waits for, and `up --wait`
    # counts a container that has exited, with 0 too, as a failure unless another service waits for its completion. Started here it failed this
    # step, and rolled a healthy upgrade back, whenever it ended before Compose first looked at it. Its old container is removed.
    compose up -d --wait --wait-timeout 300 --remove-orphans --scale migrate-analytics=0
    ;;
  ready)
    compose exec -T api /usr/local/bin/ctrlz healthcheck http://127.0.0.1:8080/readyz
    compose exec -T admin /usr/local/bin/ctrlz healthcheck http://127.0.0.1:8081/readyz
    ;;
  hub-pin)
    # Every call is bounded: a docker that hangs would hold the end test, and the rollback that follows it, for ever (C3-W22R3-2).
    c=$(timeout 10 docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" ps -q admin)
    [ -n "$c" ] || { echo "host-upgrade: admin is not running" >&2; exit 1; }
    src=$(timeout 10 docker inspect --format '{{range .Mounts}}{{if eq .Destination "/var/lib/ctrlz/hub_public"}}{{.Source}}{{end}}{{end}}' "$c")
    # The hub writes this file as the container's user, and root reads it from the host side of the volume. A link there would be followed
    # out of the volume and a FIFO would be waited on for ever, so only a plain file is read, without following a link, and for a few seconds.
    f="$src/hub_tls.spki"
    [ -n "$src" ] && [ ! -L "$src" ] && [ -f "$f" ] && [ ! -L "$f" ] || { echo "host-upgrade: the hub has written no pin" >&2; exit 1; }
    timeout 10 dd if="$f" bs=256 count=1 iflag=nofollow status=none
    ;;
  image-rm)
    for t in "$@"; do
      case "$t" in
        ctrlz/*:[A-Za-z0-9]*) ;;
        *) echo "host-upgrade: image-rm takes the tags of ctrlz images" >&2; exit 2 ;;
      esac
      case "$t" in *[!A-Za-z0-9._/:-]*) echo "host-upgrade: image-rm takes plain tags" >&2; exit 2 ;; esac
    done
    for t in "$@"; do
      docker image rm "$t" >/dev/null 2>&1 || true
    done
    ;;
  *)
    echo "usage: host-upgrade.sh settle|stop-apps|data|bootstrap-repair|migrate|apps|ready|hub-pin|image-rm RELEASE_DIR [cut|TAG..]" >&2
    exit 2
    ;;
esac
