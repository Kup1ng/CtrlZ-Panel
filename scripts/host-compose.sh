#!/bin/sh
# The docker calls of the panel host tool (p6-ops 9.2, 9.3, 9.5). The host tool is Go, and the repository lets no Go file name a
# container runtime (internal/lint TestGoRunsNoContainerCommandOutsideDeploy), so every call it needs is a verb of this script, which
# runs on a release: /opt/ctrlz/current/scripts/host-compose.sh, root only, started by `sh` and never by name from a PATH.
#
#   up [SECONDS]       compose up -d --wait for the whole stack but the one-shot migrate-analytics, which is then started and not waited for
#                      (the unit ctrlz-panel.service, install step 5 and step 10 of a restore)
#   stop               compose stop
#   recreate SERVICE.. compose up -d --no-deps --force-recreate for hub, worker or admin only
#   remount SERVICE..  compose up -d --no-deps --force-recreate for services that bind a file of the release directory (install step 5,
#                      when a repeat install replaced such a file)
#   worker-created     print the creation time of the running worker container (RFC 3339), or nothing when it does not run
#   load FILE          docker load -i FILE: an image archive of the release's images/
#   image-id TAG       print the id of a local image, or nothing
#   debs DIR           scripts/host-debs.sh on the release's debs/ (the offline install of the packages)
#   gen-secrets VER    scripts/gen-secrets.sh into /srv/ctrlz/secrets with the image ctrlz/panel:VER (it runs the image to prove the keys)
#   admin-otp bootstrap|reset-password|reset-totp OUT NAME  that ctrlz-admin command in a one-off admin-cli container, its one-time password written in a private directory of root's and copied to OUT (root 0600); exit 10: an admin exists already (bootstrap); 11: no such admin; 12: an argument refused (p7-admin-ops 10.10)
#   admin-unlock NAME  ctrlz-admin unlock in a one-off admin-cli container
#   admin-sms pending | confirm PROVIDER HINT FINGERPRINT | discard PROVIDER  ctrlz-admin sms in a one-off admin-cli container
#   admin-reap         remove the one-off admin containers an earlier run left (docker rm -f; prints how many on stderr)
#   key-recreate api|admin|worker  one container anew, waited for until it is healthy: `rekey` changed a key file it reads (p7-admin-ops 10.10.9)
#   admin-rekey admin_totp|sms_cred  ctrlz-admin rekey in a one-off admin-cli container
#   admin-declare-lost sms_cred N  ctrlz-admin keys declare-lost sms_cred --key-number N --yes in a one-off admin-cli container
#   keytool-rekey      ctrlz rekey user_totp in a one-off container of the tools service rekey
#   keytool-declare-lost N  ctrlz declare-lost user_totp --key-number N --yes in that service
#   keytool-reap       remove the one-off containers of rekey that an earlier run left: they hold the one address its database role logs in from
#   admin-key-counts admin_totp|sms_cred  ctrlz-admin keys status DOMAIN --counts in a one-off admin-cli container: `keys status` asks which values open
#   keytool-counts     ctrlz key-counts user_totp in a one-off container of the tools service rekey, for the same question
#   key-verbs          does nothing: a script of a release without the key commands answers it with 2
#   health             one line per service: name, state, health, exit code (doctor)
#   rotate-endpoint TENANT ID..  ctrlz rotate-endpoint in the running api container: new identity for each Endpoint a restore brought back (P3 8.1, p7-admin-ops 9.6, 9.9)
#   admin-oneoff audit-verify|audit-note|ops-record  ctrlz-admin in a one-off admin-cli container (a restore has stopped the running admin), stdin passed
#   admin bundles|acme|trust|ops-record|audit-verify|audit-note|nodes|node-target ..   ctrlz-admin inside the running admin container (install step 6; `keys --new acme` reads acme; `rotate policy` reads trust; the backup
#                        runs of p7-admin-ops 9.1 write ops-record and ask audit-verify, and the rotations and `unlock-user` write audit-note, B6; `ctrlz upgrade` reads nodes and raises a target with node-target, 10.3). The first admin and the resets are made by admin-otp alone: in the running container the only writable path is the worker's inbox (O10-r2-4)
#
# Compose runs with the files of 9.2 (docker-compose.yml and the generated release.yml) and the environment file outside the release,
# /etc/ctrlz/compose.env, so an upgrade replaces the release and keeps the hosts, ports and resolvers the operator wrote. Nothing is
# pulled: release.yml gives every service pull_policy never.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
dir="$here/deploy/compose"
envfile=${CTRLZ_COMPOSE_ENV:-/etc/ctrlz/compose.env}
need_env() { [ -f "$envfile" ] || { echo "host-compose: $envfile is missing" >&2; exit 1; }; }

# run_client runs one compose call of `up` and leaves its code in rc. The client runs in the background and is waited for, for the reason
# run_oneoff does: a trap of dash runs only after a foreground command has ended. `up` makes two calls, so neither can be exec'd.
run_client() {
  docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" "$@" &
  child=$!
  rc=0
  wait "$child" || rc=$?
  child=
}
# end_client passes a HUP, INT or TERM on: it sends the client of run_client a TERM, waits until it has ended and exits with 128 plus the
# signal's number. Without it the client would go on starting services after the host tool has ended and let the host lock go.
end_client() {
  # `$!` is the client when the signal came between its start and `child=$!`; with no client it is empty, or one that has ended.
  child=${child:-${!:-}}
  if [ -n "$child" ]; then
    kill -TERM "$child" 2>/dev/null || :
    wait "$child" 2>/dev/null || :
  fi
  exit "$1"
}

# refuse is a refusal of an argument by this script. It is 12 and never 2, so the host tool reads a 2 as "this release has no such verb" (10.10.5).
refuse() { echo "host-compose: $*" >&2; exit 12; }

# The byte rules, judged under the LC_ALL=C that hostexec sets (p7-admin-ops 10.10.3). name_ok: not empty, at most 256 bytes, no byte
# from 0x00 to 0x20 and no 0x7F. The name is always joined to --user= or --username=, so there is no rule for its first byte. Every byte
# refused is a rune that adminname.Valid refuses, and 64 runes of at most 4 bytes are 256 bytes, so Valid implies name_ok.
name_ok() {
  [ -n "$1" ] || return 1
  [ "${#1}" -le 256 ] || return 1
  case "$1" in *[[:cntrl:]]*|*' '*) return 1 ;; esac
  return 0
}
# hint_ok: at most 64 bytes, no byte from 0x00 to 0x1F and no 0x7F. A hint may be empty, may hold a space and may begin with -.
hint_ok() {
  [ "${#1}" -le 64 ] || return 1
  case "$1" in *[[:cntrl:]]*) return 1 ;; esac
  return 0
}
provider_ok() { case "$1" in sms_ir|melipayamak) return 0 ;; esac; return 1; }
fingerprint_ok() {
  case "$1" in
    [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) return 0 ;;
  esac
  return 1
}

# run_oneoff runs one command in a one-off container (compose run --rm --no-deps -T): `ctrlz-admin` in admin-cli (the profile-gated service
# that holds what a command reads and no more, T-567), or, with oneoff_prefix set, a
# tool of the profile service rekey (Compose turns a profile on for a service that `run` names, so no --profile is given). The client runs in the
# background and the script waits for it, because dash runs a trap only after a foreground command has ended: a TERM to this script
# would otherwise wait for the container. Standard input is the null device on purpose: no command of these verbs may wait on a prompt.
# The container has a name of its own, so a signal can stop it by name: `docker compose run` run from a pipe or a null device does not
# pass a TERM on to the container (the CLI only forwards a signal to the plugin when it has a terminal), so a TERM to the client alone
# would leave the container running to its end (AVS3-1). The code of the container is in rc.
run_oneoff() {
  cname="${oneoff_prefix:-ctrlz-admin-run}-$$"
  # Set before the client is started: a signal can arrive between the start and `child=$!`, and on_signal must still clean up.
  started=1
  docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" run --rm --no-deps -T --name "$cname" "$@" </dev/null &
  child=$!
  rc=0
  wait "$child" || rc=$?
  # A client that ends by itself can leave its container running (its connection to dockerd broke), and the host tool lets the lock
  # go when this script ends. So the name is removed here, unless the code is one the command inside answers with when it is done.
  case "$rc" in
    0|10|11) ;;
    *) docker rm -f "$cname" >/dev/null 2>&1 || : ;;
  esac
  started=
  child=
}
# on_signal ends the run for a HUP, INT or TERM: it removes the container by its name (which stops it at once, and the compose client
# then ends), tells the client, and exits with 128 plus the signal's number, which runs the EXIT trap that removes the run directory.
# A signal can arrive before the container exists, while the client's create or start is still on its way: the first removal then finds
# nothing, so the name is removed again once the client has ended and can ask for nothing more (ABS1-1).
on_signal() {
  if [ -n "${started:-}" ]; then
    # `$!` is the client when the signal came before `child` was set, and empty when the client was not started yet.
    child=${child:-${!:-}}
    docker rm -f "${cname:-}" >/dev/null 2>&1 || :
    if [ -n "$child" ]; then
      kill -TERM "$child" 2>/dev/null || :
      wait "$child" 2>/dev/null || :
      docker rm -f "${cname:-}" >/dev/null 2>&1 || :
    fi
  fi
  exit "$1"
}
# number_ok: a key number, 1 to 65535 with no leading zero.
number_ok() {
  case "$1" in ''|0*|*[!0-9]*) return 1 ;; esac
  [ "${#1}" -le 5 ] && [ "$1" -le 65535 ]
}
# run_oneoff reads this; a variable of the caller's environment never does.
oneoff_prefix=
cd "$dir"
verb=${1:-}
[ $# -gt 0 ] && shift
case "$verb" in
  up)
    need_env
    wait=${1:-300}
    case "$wait" in ''|*[!0-9]*) echo "host-compose: up takes a number of seconds" >&2; exit 2 ;; esac
    # migrate-analytics is a one-shot that no service waits for, and `up --wait` counts a container that has exited, with 0 too, as a failure
    # unless another service waits for its completion. Inside the waited set it could fail a healthy start, when it ended before Compose first
    # looked at it: the boot unit was marked failed, and a restore stayed open. So the stack is waited for without it, and it is started after
    # and not waited for: it retries until ClickHouse answers, and a ClickHouse migration that fails stops no login (P5 3.4).
    child=
    trap 'end_client 129' HUP
    trap 'end_client 130' INT
    trap 'end_client 143' TERM
    run_client up -d --wait --wait-timeout "$wait" --scale migrate-analytics=0
    stack=$rc
    # After a failed wait too: what did come up stays up, and the ClickHouse migrations are owed all the same.
    run_client up -d --no-deps migrate-analytics
    [ "$stack" -ne 0 ] || [ "$rc" -eq 0 ] || stack=1
    exit "$stack"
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
  remount)
    # A repeat of `ctrlz install` replaced a file of the release that these containers bind (p6-ops 9.3). A bind mount holds the file or
    # directory it was started with, so each is made anew. The names are the services that bind the release directory and no other.
    need_env
    [ $# -gt 0 ] || refuse "remount takes a service"
    for s in "$@"; do
      case "$s" in caddy|hub|postgres|clickhouse|valkey-api|valkey-admin) ;; *) refuse "remount takes caddy, hub, postgres, clickhouse, valkey-api or valkey-admin" ;; esac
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
  admin-otp)
    # sudo ctrlz admin reset-password|reset-totp --user NAME, and install step 7 (p7-admin-ops 10.10): one `ctrlz-admin` command that makes a
    # one-time password, in a one-off admin container. OUT must not exist; NAME is one argument word, judged again here by name_ok.
    need_env
    [ $# -eq 3 ] || refuse "admin-otp takes a command, an output file and a name"
    cmd=$1
    out=$2
    name=$3
    case "$cmd" in
      bootstrap) flag=--username ;;
      reset-password|reset-totp) flag=--user ;;
      *) refuse "admin-otp takes bootstrap, reset-password or reset-totp" ;;
    esac
    { [ ! -e "$out" ] && [ ! -L "$out" ]; } || refuse "the output file exists"
    name_ok "$name" || refuse "the name must be 1 to 256 bytes with no control character and no space"
    # The one-time password must reach no directory another service can read. The inbox is the worker's too (read-write, same uid),
    # so a worker that ran foreign code could read the password there, swap the file for a link between root's check and root's
    # read, or make the file first. So root makes a directory of its own under /run (0700, handed to the admin's uid), a one-off
    # admin container mounts only that directory, and the container's file is read after the container has ended. Nothing else
    # mounts the directory, so nothing can change what is in it while root looks. Nothing is copied out of a container with
    # `compose cp`, which keeps a link a compromised container planted and would hand it to root.
    base=${CTRLZ_RUN_DIR:-/run}
    tmp=$(mktemp -d "$base/ctrlz-otp.XXXXXX") || { echo "host-compose: no private directory under $base" >&2; exit 1; }
    child=
    started=
    trap 'rm -rf "$tmp"' EXIT
    trap 'on_signal 129' HUP
    trap 'on_signal 130' INT
    trap 'on_signal 143' TERM
    chown "${CTRLZ_BOOTSTRAP_UID:-65532}:${CTRLZ_BOOTSTRAP_UID:-65532}" "$tmp" || { echo "host-compose: the private directory was not handed to the admin" >&2; exit 1; }
    chmod 700 "$tmp"
    run_oneoff -v "$tmp:/out" admin-cli ctrlz-admin "$cmd" "$flag=$name" --out-file /out/otp >/dev/null
    # The container has ended, whatever its code: from here the directory is the script's own again, so a leftover (a signal during the
    # copy) is not readable by the admin's uid. The identity is the script's own and not a literal 0:0, so a test that is not root passes
    # (AV3-1); as root it is 0:0.
    chown "$(id -u):$(id -g)" "$tmp" || { echo "host-compose: the private directory was not taken back" >&2; exit 1; }
    chmod 700 "$tmp"
    # 10 and 11 are the container's own answers; a 2 of the container is a bug of ours and is read as 1 here, so a 2 from this verb is only
    # the unknown-verb branch of an older script (10.10.5).
    case "$rc" in
      0) ;;
      10) exit 10 ;;
      11) exit 11 ;;
      *) exit 1 ;;
    esac
    # The container is gone. A link, a special file or a second entry in the directory is still refused, and never read through.
    src="$tmp/otp"
    if [ ! -f "$src" ] || [ -L "$src" ] || [ "$(ls -A "$tmp" | wc -l)" -ne 1 ]; then
      echo "host-compose: the password file is not a regular file" >&2
      exit 1
    fi
    umask 077
    ( set -C; head -c 4096 < "$src" > "$out" ) || { echo "host-compose: the output file was not written" >&2; exit 1; }
    printf '%s\n' "$out"
    ;;
  admin-unlock)
    # sudo ctrlz admin unlock --user NAME: no secret, no mount.
    need_env
    [ $# -eq 1 ] || refuse "admin-unlock takes a name"
    name_ok "$1" || refuse "the name must be 1 to 256 bytes with no control character and no space"
    name=$1
    child=
    started=
    trap 'on_signal 129' HUP
    trap 'on_signal 130' INT
    trap 'on_signal 143' TERM
    run_oneoff admin-cli ctrlz-admin unlock "--user=$name"
    case "$rc" in
      0) exit 0 ;;
      11) exit 11 ;;
      *) exit 1 ;;
    esac
    ;;
  admin-sms)
    # sudo ctrlz admin sms pending | confirm PROVIDER HINT FINGERPRINT | discard PROVIDER. Provider and fingerprint are check values, matched
    # as literals; the hint is joined to --hint= so that a hint that begins with - is never read as a flag.
    need_env
    child=
    started=
    trap 'on_signal 129' HUP
    trap 'on_signal 130' INT
    trap 'on_signal 143' TERM
    case "${1:-}" in
      pending)
        [ $# -eq 1 ] || refuse "admin-sms pending takes no argument"
        run_oneoff admin-cli ctrlz-admin sms pending
        ;;
      confirm)
        [ $# -eq 4 ] || refuse "admin-sms confirm takes a provider, a hint and a fingerprint"
        provider_ok "$2" || refuse "the provider is sms_ir or melipayamak"
        hint_ok "$3" || refuse "the hint is at most 64 bytes with no control character"
        fingerprint_ok "$4" || refuse "the fingerprint is 16 lower-case hexadecimal digits"
        run_oneoff admin-cli ctrlz-admin sms confirm "$2" "--hint=$3" "--fingerprint=$4"
        ;;
      discard)
        [ $# -eq 2 ] || refuse "admin-sms discard takes a provider"
        provider_ok "$2" || refuse "the provider is sms_ir or melipayamak"
        run_oneoff admin-cli ctrlz-admin sms discard "$2"
        ;;
      *) refuse "admin-sms takes pending, confirm or discard" ;;
    esac
    [ "$rc" -eq 0 ] || exit 1
    ;;
  admin-reap)
    # Remove the one-off admin containers an earlier run left (a SIGKILL, a power loss, a WaitDelay that ran out): the compose client and
    # the container are not children of the host tool, so nothing else ends them. The labels are Compose's own; both services are listed, one
    # call each because docker takes two filters of one label as "and": admin-cli runs the one-offs, and `admin` still has those of a release
    # before admin-cli and of the by-hand form of the tech page. The project name is the
    # `name:` of docker-compose.yml (a static check ties the two). No environment file is read: no compose file is named. Every failure of
    # docker is 1 and never docker's own code, so a 2 from this verb stays the unknown-verb answer of an older script.
    [ $# -eq 0 ] || refuse "admin-reap takes no argument"
    ids=
    for svc in admin admin-cli; do
      found=$(docker ps -aq --filter label=com.docker.compose.project=ctrlz --filter "label=com.docker.compose.service=$svc" --filter label=com.docker.compose.oneoff=True) || exit 1
      ids="$ids $found"
    done
    # Word splitting drops the separators: with nothing found no word is left.
    # shellcheck disable=SC2086
    set -- $ids
    [ $# -gt 0 ] || exit 0
    docker rm -f "$@" >/dev/null || exit 1
    echo "host-compose: removed $# one-off admin container(s) that an earlier run left" >&2
    exit 0
    ;;
  key-recreate)
    # `rekey` changed a key file: the container reads it at its start, so it is made anew and waited for until it is healthy.
    need_env
    [ $# -eq 1 ] || refuse "key-recreate takes one service"
    case "$1" in api|admin|worker) ;; *) refuse "key-recreate takes api, admin or worker" ;; esac
    exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" up -d --no-deps --force-recreate --wait --wait-timeout 300 "$1"
    ;;
  admin-rekey|admin-declare-lost|keytool-rekey|keytool-declare-lost|admin-key-counts|keytool-counts)
    # The key commands of the containers, for `ctrlz rekey`, `ctrlz keys declare-lost` and `ctrlz keys status`: no mount, and no word
    # from outside but a domain of a closed list and a key number. Each command line is written out, so no word of the caller reaches
    # Compose as a flag.
    need_env
    child=
    started=
    trap 'on_signal 129' HUP
    trap 'on_signal 130' INT
    trap 'on_signal 143' TERM
    case "$verb" in
      admin-rekey)
        [ $# -eq 1 ] || refuse "admin-rekey takes a domain"
        case "$1" in admin_totp|sms_cred) ;; *) refuse "admin-rekey takes admin_totp or sms_cred" ;; esac
        run_oneoff admin-cli ctrlz-admin rekey "$1"
        ;;
      admin-declare-lost)
        [ $# -eq 2 ] || refuse "admin-declare-lost takes a domain and a key number"
        [ "$1" = sms_cred ] || refuse "admin-declare-lost takes sms_cred"
        number_ok "$2" || refuse "the key number is 1 to 65535"
        run_oneoff admin-cli ctrlz-admin keys declare-lost sms_cred --key-number "$2" --yes
        ;;
      keytool-rekey)
        [ $# -eq 0 ] || refuse "keytool-rekey takes no argument"
        oneoff_prefix=ctrlz-rekey-run
        run_oneoff rekey rekey user_totp
        ;;
      keytool-declare-lost)
        [ $# -eq 1 ] || refuse "keytool-declare-lost takes a key number"
        number_ok "$1" || refuse "the key number is 1 to 65535"
        oneoff_prefix=ctrlz-rekey-run
        run_oneoff rekey declare-lost user_totp --key-number "$1" --yes
        ;;
      admin-key-counts)
        [ $# -eq 1 ] || refuse "admin-key-counts takes a domain"
        case "$1" in admin_totp|sms_cred) ;; *) refuse "admin-key-counts takes admin_totp or sms_cred" ;; esac
        run_oneoff admin-cli ctrlz-admin keys status "$1" --counts
        ;;
      keytool-counts)
        [ $# -eq 0 ] || refuse "keytool-counts takes no argument"
        oneoff_prefix=ctrlz-rekey-run
        run_oneoff rekey key-counts user_totp
        ;;
    esac
    [ "$rc" -eq 0 ] || exit 1
    ;;
  key-verbs)
    [ $# -eq 0 ] || refuse "key-verbs takes no argument"
    exit 0
    ;;
  keytool-reap)
    # A one-off rekey container that an earlier run left still holds the fixed address of its service, and the next one could not start.
    # The labels are Compose's own, as for admin-reap; every failure of docker is 1.
    [ $# -eq 0 ] || refuse "keytool-reap takes no argument"
    ids=$(docker ps -aq --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=rekey --filter label=com.docker.compose.oneoff=True) || exit 1
    [ -n "$ids" ] || exit 0
    # shellcheck disable=SC2086
    docker rm -f $ids >/dev/null || exit 1
    echo "host-compose: removed a rekey container that an earlier run left" >&2
    exit 0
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
    exec docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" run --rm --no-deps -T admin-cli ctrlz-admin "$@"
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
    echo "usage: host-compose.sh up [SECONDS] | stop | recreate SERVICE.. | remount SERVICE.. | worker-created | load FILE | image-id TAG | debs DIR | gen-secrets VERSION | admin-otp bootstrap|reset-password|reset-totp OUT NAME | admin-unlock NAME | admin-sms pending|confirm PROVIDER HINT FP|discard PROVIDER | admin-reap | key-recreate api|admin|worker | admin-rekey DOMAIN | admin-declare-lost sms_cred N | keytool-rekey | keytool-declare-lost N | keytool-reap | admin-key-counts DOMAIN | keytool-counts | key-verbs | health | unlock-user TENANT | rotate-endpoint TENANT ID.. | admin-oneoff audit-verify|audit-note|ops-record | admin bundles|acme|trust|ops-record|audit-verify|audit-note|nodes|node-target .." >&2
    exit 2
    ;;
esac
