#!/bin/sh
# The Compose smoke of spec 18.4 (once per phase): bring up the Go services of
# the Panel in production mode on a throw-away project and secrets directory,
# run `ctrlz-admin bootstrap` and `reset-password` in it, and prove that the
# one-time passwords reached no docker log, no stdout or stderr, no audit row and
# no admin session row. ctrlz-admin never prints a password (spec 10.1): it writes
# it to --out-file and prints the path, so the check is the same for every way the
# container was started. Then run the network checks of spec 17.2.
#
# Needs Docker and the image (docker build -f deploy/docker/Dockerfile -t ctrlz/panel:dev .).
# Starts every service of the Compose file that runs on its own: postgres, the two Valkey servers
# (valkey-api, valkey-admin), clickhouse, migrate, api, admin, worker, hub, caddy and the two web
# containers (the busybox placeholder, see below). Round 8 started only the Go services and caddy, so the Valkey ACL line, the ClickHouse wrapper and the hub never ran,
# the secret canary searched the logs of containers that never read those secrets, and the
# console's Valkey clear only ever met a Valkey that was not there (round 9, admin-r9-4). Everything
# is removed at the end, including the volumes of the throw-away project.
# Values are never printed: a failure names the sink, not the secret.
#
#   scripts/compose-smoke.sh
#
# CTRLZ_SMOKE_PROFILE is the Compose profile the stack runs with (mini, small or standard). Unset, it is mini under CTRLZ_CI and
# small otherwise (the block "profile choice" below says why). The two web containers are the busybox placeholder here, so the
# memory limit and the heap bound of the web services are not judged by this run.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"
export MSYS_NO_PATHCONV=1
project="${CTRLZ_SMOKE_PROJECT:-ctrlzsmoke}"
http_port="${CTRLZ_SMOKE_HTTP_PORT:-18080}"
https_port="${CTRLZ_SMOKE_HTTPS_PORT:-18443}"
image="${CTRLZ_IMAGE:-ctrlz/panel:dev}"
# --- profile choice begin (internal/lint TestComposeSmokeRunsMiniUnderCI runs this block alone)
# Under CTRLZ_CI a run that names no profile takes mini. It is then the one run that starts the whole stack with mini's limits and
# settings on real services, so a value that a service refuses, or cannot start under, shows here and not when a lost panel of 6 GB
# is rebuilt. small, the values of the Compose file, is started by compose-restore-e2e.sh and compose-upgrade-smoke.sh, which both
# take profiles/small.env. A developer's own run takes small.
default_profile=small
[ -z "${CTRLZ_CI:-}" ] || default_profile=mini
profile="${CTRLZ_SMOKE_PROFILE:-$default_profile}"
# --- profile choice end
fail() { echo "compose-smoke: $*" >&2; exit 1; }
# A one-off ctrlz-admin run that failed names its reason on stderr, which is kept in a file and was shown nowhere: run
# 49864511316 ended with "bootstrap failed" and no cause, and nothing could tell a code defect from a Docker hiccup. The tail is
# shown on a failure only. ctrlz-admin never prints a password (the canary below scans these files for that), and any token that has
# the shape of a one-time password is masked anyway, so a failure still names the sink and not a secret.
show_err() { # file
  [ -s "$1" ] || { echo "  (no stderr)" >&2; return 0; }
  tail -n 30 "$1" | tr -d '\r' | sed -E 's/[A-Z2-7]{24}/<masked>/g' | cut -c1-300 | sed 's/^/  /' >&2
}
# SQLSTATE 57P01 in a one-off run (run 50257004223: bootstrap, right after the migrate dependency started) means Postgres ended the
# backend: the watchdog (migrations/postgres/bootstrap/watchdog.sql) or a shutdown. The CLI's stderr cannot say which, so a failure also
# shows the lines of the server log that name an ended session, a restart or a recovery, and nothing else: no statement, no parameter.
show_pg() {
  dc logs --no-color --no-log-prefix --tail 400 postgres 2>/dev/null | tr -d '\r' | grep -E 'FATAL|terminating|shutdown|server process|recovery|ready to accept|watchdog' | tail -n 20 | sed -E 's/[A-Z2-7]{24}/<masked>/g' | cut -c1-300 | sed 's/^/  pg: /' >&2 || true
}

case "$profile" in mini|small|standard) ;; *) fail "CTRLZ_SMOKE_PROFILE is mini, small or standard" ;; esac
docker image inspect "$image" >/dev/null 2>&1 || fail "image $image not found; build it first (docker build -f deploy/docker/Dockerfile -t $image .)"

# The Go CI has no token and no CDN, so it cannot build the web images (deploy/docker/web.Dockerfile). The two web
# containers run the busybox placeholder instead, through ci-placeholder.yml: this run judges the Go services, the
# networks and the secrets, and the real web images are the business of scripts/ci-web.sh. The placeholder image
# is the one the Compose file pins by digest for caddy-init, the one place that names it (round 16, admin-r16-9),
# as a literal with no variable to override it (round 17, admin-r17-6): read it from there. The stack has pulled it
# by now; a docker run says --pull never like every docker run of this script.
bb=$(awk '/^  caddy-init:/ {f=1; next} f && /^    image:/ {print $2; exit}' deploy/compose/docker-compose.yml)
[ -n "$bb" ] || fail "the Compose file has no image for caddy-init"
docker image inspect "$bb" >/dev/null 2>&1 || docker pull -q "$bb" >/dev/null || fail "the placeholder image $bb is not on this machine and could not be pulled"

# A path Docker Desktop on Windows can mount; on Linux the path is already right.
host_path() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else echo "$1"; fi; }

work=$(mktemp -d)
secrets="$work/secrets"
out="$work/out"
mkdir -p "$out"
chmod 0777 "$out"   # the container runs as 65532 and writes the --out-file here

envfile="$work/env"
{
  grep -v '^#' deploy/compose/.env.example | grep -v '^$' | grep -v '^CTRLZ_HTTP_PORT\|^CTRLZ_HTTPS_PORT\|^CTRLZ_IMAGE'
  grep -v '^#' "deploy/compose/profiles/$profile.env" | grep -v '^$'
  echo "CTRLZ_IMAGE=$image"
  echo "CTRLZ_WEB_PANEL_IMAGE=$bb"
  echo "CTRLZ_WEB_ADMIN_IMAGE=$bb"
  echo "CTRLZ_HTTP_PORT=$http_port"
  echo "CTRLZ_HTTPS_PORT=$https_port"
  echo "CTRLZ_SECRETS_DIR=$(host_path "$secrets")"
  # The worker's pinned resolver (docker-compose.yml): TEST-NET-1, which answers nothing. The smoke resolves no outside name.
  echo "CTRLZ_WORKER_DNS1=192.0.2.53"
} > "$envfile"

dc() { docker compose -p "$project" -f deploy/compose/docker-compose.yml -f deploy/compose/ci-placeholder.yml --env-file "$(host_path "$envfile")" "$@"; }

events_pid=""
cleanup() {
  [ -z "$events_pid" ] || kill "$events_pid" >/dev/null 2>&1 || true
  docker rm -f "${project}-bootstrap" "${project}-reset" "${project}-tty" "${project}-tty-init" "${project}-unlock" >/dev/null 2>&1 || true
  dc down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

sh scripts/gen-secrets.sh "$secrets" >/dev/null || fail "gen-secrets failed"
for f in kek_root kek_user_totp kek_admin_totp kek_sms_cred kek_otp_delivery kek_auth_mac kek_admin_mac kek_doh_token kek_invite_sign pub_invite_sign; do
  [ -s "$secrets/$f" ] || fail "gen-secrets did not make $f"
done

# A stack in the middle of a rotation of the spool key: the hub then holds two private keys, and the canary below looks for both
# (p5-analytics 11.2 A5). spool_key_prev is empty in a fresh install, so without this nothing would ever search for it.
sh scripts/rotate-spool-key.sh --dir "$secrets" --no-restart >/dev/null || fail "rotate-spool-key failed"
[ -s "$secrets/spool_key_prev" ] || fail "the rotation left no previous spool key to look for"

# The host directories the worker writes, made as an install makes them (scripts/compose-host-dirs.sh says why).
sh scripts/compose-host-dirs.sh >/dev/null 2>&1 || fail "could not make the host directories under /srv/ctrlz"

# The container events of the whole run are read as they happen, for the check for kills at a memory limit at the end. The state of
# a container cannot say it: the services have restart: unless-stopped, and Docker clears State.OOMKilled when a container starts
# again, so a service that was killed at its limit and came back reads false (this is how web-panel failed on a test server, 8
# restarts at 128m). A replay with `docker events --until` at the end would not do either: the daemon keeps the last 256 events, and
# the health checks of this stack fill that soon. The start events are asked for too, so that a listener that saw nothing is told
# from a quiet one. --since closes the gap between this line and the moment the listener is subscribed.
docker events --since "$(date +%s)" --filter type=container --filter event=oom --filter event=start \
  --filter "label=com.docker.compose.project=$project" --format '{{.Action}} {{.Actor.Attributes.name}}' >"$work/events" 2>/dev/null &
events_pid=$!

echo "compose-smoke: starting the stack with the profile $profile"
# stderr goes to a file and its tail is shown on failure: compose reports a failed pull, a refused port or a
# dependency that exited there and nowhere else, and when nothing had started yet `dc logs` is empty (run
# 47022308732 failed with no text at all). Compose prints names, states and daemon errors, not the values of
# the env file, so the tail is safe to show.
dc up -d >/dev/null 2>"$work/up.err" || {
  tail -n 30 "$work/up.err" 2>/dev/null | cut -c1-300 | sed 's/^/  /' >&2
  dc ps -a 2>&1 | sed 's/^/  /' >&2 || true
  dc logs --no-color --tail 40 2>&1 | sed 's/^/  /' >&2
  fail "docker compose up failed"
}

wait_healthy() { # service
  i=0
  while [ $i -lt 120 ]; do
    cid=$(dc ps -q "$1" 2>/dev/null || true)
    if [ -n "$cid" ]; then
      st=$(docker inspect --format '{{.State.Health.Status}}' "$cid" 2>/dev/null || echo none)
      [ "$st" = "healthy" ] && return 0
    fi
    i=$((i + 1)); sleep 2
  done
  dc logs --no-color --tail 30 "$1" 2>&1 | sed 's/^/  /' >&2
  fail "$1 did not become healthy"
}
# Every long-running service that holds a secret: the three Go roles that read keys, the hub, and the
# three stores whose start lines (the Valkey ACL line, the ClickHouse wrapper, the Postgres init) are
# the places a careless echo would leave a password in a log.
for s in api admin worker hub valkey-api valkey-admin clickhouse; do wait_healthy "$s"; done
# The ClickHouse one-shot (P5 3.4) runs beside the stack and nothing waits for it, so it is waited for here: it must
# have applied the migrations as ctrlz_migrator and exited 0. It is also the consumer of the migrator's secret
# in the canary below, so its log has to exist.
wait_exit0() { # service
  i=0
  while [ $i -lt 120 ]; do
    cid=$(dc ps -a -q "$1" 2>/dev/null || true)
    if [ -n "$cid" ]; then
      st=$(docker inspect --format '{{.State.Status}} {{.State.ExitCode}}' "$cid" 2>/dev/null || echo none)
      [ "$st" = "exited 0" ] && return 0
    fi
    i=$((i + 1)); sleep 2
  done
  dc logs --no-color --tail 30 "$1" 2>&1 | sed 's/^/  /' >&2
  fail "$1 did not finish with exit 0"
}
wait_exit0 migrate-analytics

# Production mode: the roles run on their key files, not on throw-away keys. Each service must have
# printed its own start line, so a container that is up but silent (or never started) fails here and
# not as an empty search in the canary below.
expect_start() { # service ERE
  dc logs --no-color "$1" 2>&1 | grep -Eq -- "$2" || fail "$1 logged no start line"
}
for s in api admin worker hub; do expect_start "$s" '"msg":"started"|database connected'; done
expect_start valkey-api 'the ACL file is written'
expect_start valkey-admin 'the ACL file is written'
expect_start clickhouse 'the user file is written'
expect_start migrate-analytics 'migrate-analytics: ok'
expect_start postgres 'database system is ready to accept connections'

# The backup layout of p7-admin-ops 9.2 (package B0), on the stack as the Compose file starts it: the settings the host tool relies on,
# the queue of WAL segments, the base backup over the local socket and its check, and the directory of the ClickHouse disk. The Go container
# tests run the same things in single containers; this proves that the volumes, the mounts and the entrypoint of the real file hold together.
pgq() { dc exec -T -u postgres postgres psql -U postgres -d postgres --no-psqlrc -X -At -c "$1"; }
[ "$(pgq 'SHOW archive_mode')" = on ] || fail "archive_mode is not on"
[ "$(pgq 'SHOW archive_command')" = "sh /ctrlz-postgres/archive.sh %p %f" ] || fail "archive_command is not the one of postgresql.conf"
[ "$(dc exec -T postgres stat -c '%U %a' /walarchive /backup-staging | tr '\n' ' ')" = "postgres 700 postgres 700 " ] || fail "the backup volumes of postgres are not the server user's"
# Without `.on` (no recipient yet) a segment is dropped with success; with it, a finished segment is queued under its own name.
dc exec -T -u postgres postgres touch /walarchive/.on || fail "could not switch the WAL queue on"
pgq "CREATE TABLE IF NOT EXISTS backup_smoke (i int)" >/dev/null
pgq "INSERT INTO backup_smoke VALUES (1)" >/dev/null
pgq "SELECT pg_switch_wal()" >/dev/null
i=0
while [ $i -lt 60 ]; do
  [ -n "$(dc exec -T postgres ls -A /walarchive | grep -E '^[0-9A-F]{24}$' || true)" ] && break
  i=$((i + 1)); sleep 1
done
[ -n "$(dc exec -T postgres ls -A /walarchive | grep -E '^[0-9A-F]{24}$' || true)" ] || fail "no WAL segment reached the queue within a minute of a segment switch"
[ "$(pgq 'SELECT failed_count FROM pg_stat_archiver')" = 0 ] || fail "archive_command failed"
dc exec -T -u postgres postgres rm -f /walarchive/.on
dc exec -T -u postgres postgres pg_basebackup -U postgres -D /backup-staging/smoke -F t -X stream --manifest-checksums=SHA256 -c fast >/dev/null 2>&1 || fail "pg_basebackup over the local socket failed"
dc exec -T -u postgres postgres pg_verifybackup -F tar -n /backup-staging/smoke >/dev/null 2>&1 || fail "pg_verifybackup refused the base backup"
dc exec -T -u postgres postgres rm -rf /backup-staging/smoke
# The disk of the ClickHouse backup: the wrapper made it, and the server user may write it.
dc exec -T -u clickhouse clickhouse sh -c 'touch /backups/.smoke && rm /backups/.smoke' || fail "the server user cannot write the ClickHouse backup disk"

# The hub logs in to ClickHouse as ctrlz_ingest with the file gen-secrets.sh wrote (it ends in a newline, which the wrapper strips before it hashes).
# A hub that sent the newline got AUTHENTICATION_FAILED, kept every batch in its WAL and said nothing; the writer's gate now says it (code 516) and,
# once it is in, one line. Waited for here because the gate asks at most every few seconds.
i=0
while [ $i -lt 60 ]; do
  dc logs --no-color hub 2>&1 | grep -q 'ClickHouse accepted the hub' && break
  dc logs --no-color hub 2>&1 | grep -q '"ch_code":516' && fail "the hub could not log in to ClickHouse as ctrlz_ingest (AUTHENTICATION_FAILED): the secret file is read with its newline"
  i=$((i + 1)); sleep 2
done
dc logs --no-color hub 2>&1 | grep -q 'ClickHouse accepted the hub' || fail "the hub's ClickHouse gate did not open in two minutes"

# The node file of the host firewall (p6-ops 9.5): the worker, in production mode, through the mount of the real Compose file and
# with its own database role. `firewall apply` opens 9443, 4460 and 123 from this file alone, so a panel whose worker does not
# write it has no node. A token bound to an address of TEST-NET-1 has to reach sources_9443 within a few reads and leave it once
# the row is gone. The file is read as its owner, 65532: its mode keeps everybody else out.
nodes_file() { docker run --pull never --rm --user 65532:65532 --cap-drop ALL --network none -v /srv/ctrlz/hostfw:/h:ro "$bb" sh -c "$1" 2>/dev/null; }
wait_nodes_file() { # 1 to wait for the address, 0 to wait for it to be gone
  i=0
  while [ $i -lt 45 ]; do
    body=$(nodes_file 'cat /h/nodes.json' || true)
    case "$body" in
      *'"written_at"'*)
        case "$body" in *'"192.0.2.77"'*) has=1 ;; *) has=0 ;; esac
        [ "$has" = "$1" ] && return 0 ;;
    esac
    i=$((i + 1)); sleep 2
  done
  dc logs --no-color --tail 30 worker 2>&1 | sed 's/^/  /' >&2
  return 1
}
fwsql() { dc exec -T -u postgres postgres psql -d ctrlz -v ON_ERROR_STOP=1 --no-psqlrc -X -At -c "$1"; }
fwsql "INSERT INTO ctrlz.node_enrollments (token_hash, expires_at, bound_ip) VALUES (sha256(convert_to('compose-smoke', 'UTF8')), now() + interval '15 minutes', '192.0.2.77')" >/dev/null || fail "could not add the enrolment of the node file check"
wait_nodes_file 1 || fail "an issued enrolment did not reach /srv/ctrlz/hostfw/nodes.json: the host firewall would keep 9443 closed"
[ "$(nodes_file 'stat -c "%u %a" /h/nodes.json')" = "65532 640" ] || fail "nodes.json is not the worker's file of mode 0640"
fwsql "DELETE FROM ctrlz.node_enrollments WHERE bound_ip = '192.0.2.77'" >/dev/null || fail "could not remove the enrolment of the node file check"
wait_nodes_file 0 || fail "the address of a removed enrolment stayed in nodes.json"

# Through the front door: the panel's public configuration, and the admin API
# refusing an unauthenticated call. -k because Caddy uses its own private CA.
cfg=$(curl -sk --resolve "panel.localhost:$https_port:127.0.0.1" "https://panel.localhost:$https_port/api/v1/auth/config" || true)
echo "$cfg" | grep -q 'registration_mode' || fail "GET /auth/config through Caddy: $cfg"
code=$(curl -sk -o /dev/null -w '%{http_code}' --resolve "admin.localhost:$https_port:127.0.0.1" "https://admin.localhost:$https_port/api/v1/me" || true)
[ "$code" = "401" ] || fail "GET /me on the admin host without a session gave $code"

# The claim host (P3 7.5): curl, which sends Accept */*, gets the command text for a machine without a browser, and a browser's Accept gets the page. Neither
# presses. The value has the shape of a link and is not one, which is the point: the text is static and reads nothing from the api. The host name is the
# default of the Compose file (verify.localhost) and is printed in the text from the same variable as the site address.
claim=abcdefabcdefabcdefabcdefab
claim_get() { curl -sk --resolve "verify.localhost:$https_port:127.0.0.1" "$@" "https://verify.localhost:$https_port/c/$claim" || true; }
claim_text=$(claim_get -H 'Accept: */*' -D "$work/claim-headers")
grep -qi '^content-type: text/plain; charset=utf-8' "$work/claim-headers" || fail "the claim host gave curl no text/plain: $(head -c 300 "$work/claim-headers")"
grep -qi '^cache-control: no-store' "$work/claim-headers" || fail "the claim host's command text is cacheable"
echo "$claim_text" | grep -qF -e "-d '{\"link\":\"$claim\"}' https://verify.localhost/api/v1/public/claim-link" || fail "the claim host's text lacks the unconfirmed press: $claim_text"
echo "$claim_text" | grep -qF "If this is not your code, stop here." || fail "the claim host's text lacks the account code warning: $claim_text"
echo "$claim_text" | grep -qF "curl -4 -sS -H 'Content-Type: application/json' -d '{\"link\":\"$claim\",\"confirm\":true}' https://verify.localhost/api/v1/public/claim-link"   || fail "the claim host's text lacks the curl line: $claim_text"
echo "$claim_text" | grep -qF "wget -O- --header='Content-Type: application/json'" || fail "the claim host's text lacks the wget line: $claim_text"
claim_page=$(claim_get -H 'Accept: text/html,application/xhtml+xml,*/*;q=0.8')
echo "$claim_page" | grep -q '<script>' || fail "the claim host gave a browser no page: $(echo "$claim_page" | head -c 300)"
echo "$claim_page" | grep -q 'wrote nothing' && fail "the claim host gave a browser the command text"

# The CLI. Without --out-file it must refuse as a usage error and write nothing
# (10.1). The old rule asked whether stdout was a terminal and guessed from the
# process id and its parent whether the terminal was a log (admin-r1-2, admin-r2-6,
# admin-r3-6); the CLI no longer looks, so every start form below must give the same
# answer, and none may leave a password-shaped token in a log. The refusal comes
# before the database is touched, so the tty forms need no network.
shape='[A-Z2-7]{24}'
# Every console command runs in admin-cli, the service `up` never starts (T-567): the `up` above must have left no container of it. It is
# asked before the first `run`, which would make one.
[ -z "$(docker ps -aq --filter "label=com.docker.compose.project=$project" --filter label=com.docker.compose.service=admin-cli)" ] || fail "docker compose up started admin-cli"
if dc run -T --rm admin-cli ctrlz-admin bootstrap --username smoke-admin >"$work/refused" 2>&1; then fail "bootstrap without --out-file succeeded"; fi
grep -q -- "--out-file" "$work/refused" || fail "the refusal did not point at --out-file"

# 'docker run --pull never -t' (the CLI is PID 1 on a terminal), with an init process (PID 7,
# parent 1), and 'docker exec -t' (a terminal outside the log): all refuse, and what
# the logging driver recorded says so and holds no password.
tty="${project}-tty"
if docker run --pull never -t --name "$tty" --network none "$image" ctrlz-admin reset-password --user smoke-admin >/dev/null 2>&1; then fail "reset-password on a terminal as PID 1 succeeded without --out-file"; fi
docker logs "$tty" 2>&1 | grep -q -- "--out-file" || fail "the PID 1 terminal refusal did not point at --out-file"
tty_init="${project}-tty-init"
if docker run --pull never -t --init --name "$tty_init" --network none "$image" ctrlz-admin reset-password --user smoke-admin >/dev/null 2>&1; then fail "reset-password on a terminal under an init process succeeded without --out-file"; fi
docker logs "$tty_init" 2>&1 | grep -q -- "--out-file" || fail "the init-process terminal refusal did not point at --out-file"
admin_cid=$(dc ps -q admin)
[ -n "$admin_cid" ] || fail "no admin container to exec in"
if docker exec -t "$admin_cid" ctrlz-admin reset-password --user smoke-admin >"$work/exec.out" 2>&1; then fail "reset-password through docker exec -t succeeded without --out-file"; fi
grep -q -- "--out-file" "$work/exec.out" || fail "the exec refusal did not point at --out-file"

# One-off containers without --rm and with a fixed name, so the logging driver's
# record of them can be read afterwards. The password goes to the 0600 file only.
dc run -T --name "${project}-bootstrap" -v "$(host_path "$out"):/out" admin-cli ctrlz-admin bootstrap --username smoke-admin --out-file /out/bootstrap >"$work/bootstrap.stdout" 2>"$work/bootstrap.stderr" || { show_err "$work/bootstrap.stderr"; show_pg; fail "bootstrap failed"; }
dc run -T --name "${project}-reset" -v "$(host_path "$out"):/out" admin-cli ctrlz-admin reset-password --user smoke-admin --out-file /out/reset >"$work/reset.stdout" 2>"$work/reset.stderr" || { show_err "$work/reset.stderr"; show_pg; fail "reset-password failed"; }
# What the console service really got, as Docker made it (T-567): its two internal networks, and no mount but the --out-file directory
# and the six secret files a command loads. A mount or a network that came in through an anchor of the Compose file shows here.
nets=$(docker inspect --format '{{range $name, $net := .NetworkSettings.Networks}}{{println $name}}{{end}}' "${project}-bootstrap" | sed '/^$/d' | sort | tr '\n' ' ')
[ "$nets" = "${project}_backend ${project}_vk_admin " ] || fail "the console service is on the networks: $nets"
mounts=$(docker inspect --format '{{range .Mounts}}{{println .Destination}}{{end}}' "${project}-bootstrap" | sed '/^$/d' | sort | tr '\n' ' ')
want="/out /run/secrets/kek_admin_mac /run/secrets/kek_admin_totp /run/secrets/kek_invite_sign /run/secrets/kek_sms_cred /run/secrets/pg_admin_password /run/secrets/valkey_password_admin "
[ "$mounts" = "$want" ] || fail "the console service mounts: $mounts"
# The read-only commands of the key tools and of the gateways run there too, with what the service has.
dc run -T --rm admin-cli ctrlz-admin keys status admin_totp --counts >"$work/console.out" 2>&1 || { show_err "$work/console.out"; fail "keys status failed in admin-cli"; }
dc run -T --rm admin-cli ctrlz-admin sms pending >>"$work/console.out" 2>&1 || { show_err "$work/console.out"; fail "sms pending failed in admin-cli"; }
# The files are mode 0600 and owned by uid 65532, which a non-root host user cannot
# read (Docker Desktop hides this, a Linux runner does not). Read them as root in a
# throw-away container, so the script does not depend on the host's user (review
# round 3, admin-r3-6).
read_out() { docker run --pull never --rm -v "$(host_path "$out"):/out:ro" "$bb" cat "/out/$1" || fail "could not read $1 from the out directory"; }
pw1=$(read_out bootstrap | sed 's/^[^:]*: //')
pw2=$(read_out reset | sed 's/^[^:]*: //')
[ ${#pw1} -ge 16 ] && [ ${#pw2} -ge 16 ] || fail "the one-time passwords are too short to be real"
[ "$pw1" != "$pw2" ] || fail "reset-password issued the bootstrap password again"
# stdout holds the path and nothing else. stderr is kept apart and is scanned for secrets with the rest: it carries
# the compose progress lines ("Container ... Started", Compose 5 writes them to stderr) and the notice
# "admin created; ...", which are not output of the command a script may parse (A7 did not run this
# step in CI, so the merged capture was never exercised until round 8 put the smoke into ci.sh).
[ "$(tr -d '\r' < "$work/bootstrap.stdout")" = "/out/bootstrap" ] || fail "bootstrap printed more than the path of its out-file"
[ "$(tr -d '\r' < "$work/reset.stdout")" = "/out/reset" ] || fail "reset-password printed more than the path of its out-file"

# The console's Valkey clear against the real Valkey (round 9, admin-r9-4). Valkey is running now, so the
# resets above cleared the limiter's keys as the admin ACL user (ZRANGE, UNLINK, ZREM) and must say
# nothing about a store that could not be cleared. A change to the ACL line that drops one of those
# commands makes the warning appear on every real install and would have passed while Valkey was absent
# and the warning was the normal output. `unlock` must say exactly "unlocked", the word for both stores.
for f in "$work/bootstrap.stderr" "$work/reset.stderr"; do
  grep -q '^warning: ' "$f" && fail "$(basename "$f") holds a console warning against the real Valkey and database"
done
# The admin limiter has written keys of its own by now (one failed login through Caddy, which charges the
# class admin-login and indexes its key), so the clear has something to read and UNLINK: without a key
# the clear stops after an empty ZRANGE, and a drop of +unlink from the ACL line would not show.
curl -sk -o /dev/null -X POST -H 'Content-Type: application/json' -d '{"username":"smoke-admin","password":"not-the-password"}' \
  --resolve "admin.localhost:$https_port:127.0.0.1" "https://admin.localhost:$https_port/api/v1/auth/login" || true
dc run -T --name "${project}-unlock" admin-cli ctrlz-admin unlock --user smoke-admin >"$work/unlock.stdout" 2>"$work/unlock.stderr" || { show_err "$work/unlock.stderr"; fail "unlock failed"; }
[ "$(tr -d '\r' < "$work/unlock.stdout")" = "unlocked" ] || fail "unlock did not report both stores cleared"
grep -q '^warning: ' "$work/unlock.stderr" && fail "unlock warned against the real Valkey and database"

# The stack with ClickHouse stopped (p5-analytics 11.6). No Go service depends on it, so a restart of the Panel while it is down
# comes up healthy, sign-in works, and the hub opens its gate by itself once the server is back. The stage runs before the grep
# below, so what the services say with no ClickHouse is searched for secrets too. The password goes to curl in a 0600 file.
dc stop -t 60 clickhouse >/dev/null 2>&1 || fail "clickhouse did not stop"
mark=$(date -u +%Y-%m-%dT%H:%M:%SZ)
dc restart api admin hub worker >/dev/null 2>&1 || fail "the services did not restart with clickhouse stopped"
for s in api admin worker hub; do wait_healthy "$s"; done
(umask 077; printf '{"username":"smoke-admin","password":"%s"}' "$pw2" > "$work/login.json")
code=""
i=0
while [ $i -lt 30 ]; do
  code=$(curl -sk -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$(host_path "$work/login.json")" \
    --resolve "admin.localhost:$https_port:127.0.0.1" "https://admin.localhost:$https_port/api/v1/auth/login" || true)
  case "$code" in 502|000) i=$((i + 1)); sleep 2 ;; *) break ;; esac # Caddy has not found the restarted admin yet
done
rm -f "$work/login.json"
[ "$code" = "200" ] || fail "an admin could not sign in with clickhouse stopped: $code"
cfg=$(curl -sk --resolve "panel.localhost:$https_port:127.0.0.1" "https://panel.localhost:$https_port/api/v1/auth/config" || true)
echo "$cfg" | grep -q 'registration_mode' || fail "the panel's api does not answer with clickhouse stopped: $cfg"
dc logs --no-color --since "$mark" hub 2>&1 | grep -q 'ClickHouse accepted the hub' && fail "the hub's gate is open with clickhouse stopped: the check after its start would prove nothing"
dc start clickhouse >/dev/null 2>&1 || fail "clickhouse did not start again"
wait_healthy clickhouse
i=0
while [ $i -lt 90 ]; do
  dc logs --no-color --since "$mark" hub 2>&1 | grep -q 'ClickHouse accepted the hub' && break
  i=$((i + 1)); sleep 2
done
dc logs --no-color --since "$mark" hub 2>&1 | grep -q 'ClickHouse accepted the hub' || fail "the hub did not open its gate by itself after clickhouse came back"

# The grep: docker logs of every container (the one-off ones too), the audit
# rows and the admin sessions. A match is a failure; the value is not printed.
logs="$work/logs"
{
  dc logs --no-color 2>&1 || true
  docker logs "${project}-bootstrap" 2>&1 || true
  docker logs "${project}-reset" 2>&1 || true
  docker logs "${project}-tty" 2>&1 || true
  docker logs "${project}-tty-init" 2>&1 || true
  docker logs "${project}-unlock" 2>&1 || true
} > "$logs"
# Every file a one-time password could have been printed to, and the logs of the
# containers that ran the CLI, hold nothing shaped like one.
for f in "$work/refused" "$work/console.out" "$work/exec.out" "$work/bootstrap.stdout" "$work/reset.stdout" "$work/bootstrap.stderr" "$work/reset.stderr" "$work/unlock.stdout" "$work/unlock.stderr"; do
  grep -Eq -- "$shape" "$f" && fail "something shaped like a one-time password is in $(basename "$f")"
done
for c in "${project}-bootstrap" "${project}-reset" "${project}-tty" "${project}-tty-init" "${project}-unlock"; do
  docker logs "$c" 2>&1 | grep -Eq -- "$shape" && fail "something shaped like a one-time password is in the log of $c"
done
db() { dc exec -T -u postgres postgres psql -d ctrlz -At -c "$1"; }
{
  db "SELECT t::text FROM ctrlz.audit_log t"
  db "SELECT t::text FROM ctrlz.admin_sessions t"
  db "SELECT t::text FROM ctrlz.alerts t"
} > "$work/rows"
[ -s "$work/rows" ] || fail "the audit query returned nothing; the check would be empty"
# Every secret of the stack (the key root and the key files, the database, ClickHouse and Valkey
# passwords, the proof key) is looked for in the logs of every container, in the rows and in what
# the commands printed. The Go canary tests run in process and never see what the Valkey start
# line, the ClickHouse wrapper or the shell of any container prints (round 8, admin-r8-6). The
# check names the secret FILE and the sink and never the value.
# Who reads which secret, from the Compose file itself, and the log of each of those containers on its
# own. The canary fails for a consumer whose log is empty (a container that never started, or never
# printed a line) and for a secret file nothing reads, so the check cannot be clean for a secret
# whose container it never looked at (round 9, admin-r9-4). The services under a profile (rekey) do not
# run here, so the secrets only they read are named, with the reason.
svclogs="$work/svclogs"
mkdir -p "$svclogs"
consumers="$work/consumers"
: > "$consumers"
dc config 2>/dev/null | tr -d '\r' | awk '
  /^services:/ { ins = 1; next }
  /^[a-z]/ { ins = 0 }
  ins && /^  [A-Za-z0-9_-]+:$/ { svc = $1; sub(/:$/, "", svc); insec = 0; next }
  ins && /^    secrets:$/ { insec = 1; next }
  ins && /^    [A-Za-z_]+:/ { insec = 0 }
  ins && insec && /source:/ { print $NF, svc }
' | sort -u | while read -r sname svc; do
  [ -f "$secrets/$sname" ] || continue
  [ -f "$svclogs/$svc" ] || dc logs --no-color --no-log-prefix "$svc" > "$svclogs/$svc" 2>&1 </dev/null || true
  echo "$sname $svc $svclogs/$svc" >> "$consumers"
done
[ -s "$consumers" ] || fail "no service of the Compose file reads a secret file: the consumer list is empty"
# The one secret no file holds: the maintenance password of Valkey, made by the container and written to
# its ACL file in the tmpfs (admin-r15-3). It is read out of the running container into a second directory
# the canary treats as secret files, and the Valkey log is its consumer, so a line of maintain.sh or of the
# start line that printed it fails the smoke. The sed pattern is the one TestMaintainPasswordCanary pins.
runtime="$work/runtime-secrets"
mkdir -p "$runtime"
# Each zone's server makes a maintenance password of its own (round 16, admin-r16-6).
for zone in api admin; do
  dc exec -T "valkey-$zone" sh -c 'sed -n "s/^user maint on >\([^ ]*\) .*/\1/p" /tmp/users.acl' | tr -d '\r\n' > "$runtime/valkey_password_maint_$zone"
  [ "$(wc -c < "$runtime/valkey_password_maint_$zone")" -ge 32 ] || fail "the maintenance password could not be read out of the valkey-$zone container; the canary would not look for it"
  echo "valkey_password_maint_$zone valkey-$zone $svclogs/valkey-$zone" >> "$consumers"
done
export CTRLZ_CANARY_RUNTIME_DIR="$runtime"
export CTRLZ_CANARY_CONSUMERS="$consumers"
# Secret files that no running container reads, each with its reason. kek_root is never mounted: the owner
# copies it off the server and `keys derive` reads it from the host (8.3). kek_cert_wrap belongs to the certificate
# feature of a later phase, which no service of the stack reads
# yet; the day one does, the entry goes and the check requires that container's log. policy_key_pub and catalog_key_pub are public files
# that the offline machine reads (`ctrlz root init` for the first, the root of the catalog role for the second), never a service. web_intake_key is
# read by domain-apply alone, a service of the `tools` profile, which `dc config` leaves out and this smoke does
# not start; if the smoke starts that profile, the entry goes with it. spool_key_prev.at is no secret but the date of the rotation above,
# which scripts/rotate-spool-key.sh reads on the host.
export CTRLZ_CANARY_UNCONSUMED="kek_root kek_cert_wrap policy_key_pub catalog_key_pub web_intake_key spool_key_prev.at"
sh scripts/secret-canary.sh "$secrets" "$logs" "$work/rows" "$work/console.out" "$work/refused" "$work/exec.out" "$work/bootstrap.stdout" "$work/reset.stdout" "$work/bootstrap.stderr" "$work/reset.stderr" || fail "a secret of the stack is in a log, a row or an output (named above)"
for pw in "$pw1" "$pw2"; do
  grep -qF -- "$pw" "$logs" && fail "a one-time password is in a docker log"
  grep -qF -- "$pw" "$work/rows" && fail "a one-time password is in audit_log, admin_sessions or alerts"
done
# The password hash is not a secret to find here, but a bootstrap that logged it
# would be as bad: the stored hash must not be in the logs either.
hash=$(db "SELECT password_hash FROM ctrlz.admin_users WHERE username = 'smoke-admin'")
[ -n "$hash" ] && grep -qF -- "$hash" "$logs" && fail "the admin password hash is in a docker log"

# --- ipv6 check begin (internal/lint TestComposeSmokeIPv6CheckDoesNotSkipUnderCI runs this block alone)
# An IPv6 client must reach the services under its own address, not Docker's
# gateway: with an IPv4-only ingress network the userland proxy would hand every IPv6
# client over as one address and every per-network limit would be shared (review round
# 3, admin-r3-10). The address to try is an input, CTRLZ_SMOKE_IPV6 (a global or unique-local
# address of this host, the CI job adds one to lo), and not a guess (admin-r16-3). A skip reads as a
# pass in a summary, so under CTRLZ_CI nothing is skipped: a missing or unusable address fails the
# smoke. Only a developer run, with CTRLZ_CI unset, may skip, and the output says SKIPPED. A developer
# run with no address given still looks for a global address on the host, as before; a CI run does not
# guess, because a guess that works on one runner and not on the next is the gap this closes.
v6=${CTRLZ_SMOKE_IPV6:-}
if [ -z "$v6" ] && [ -z "${CTRLZ_CI:-}" ]; then
  v6=$(ip -6 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1 || true)
fi
ipv6_skip() { # reason
  if [ -n "${CTRLZ_CI:-}" ]; then
    fail "$1; under CTRLZ_CI the IPv6 source-address check has to run: set CTRLZ_SMOKE_IPV6 to an IPv6 address of this host"
  fi
  echo "compose-smoke: SKIPPED the IPv6 source-address check: $1"
}
if [ -z "$v6" ]; then
  ipv6_skip "no IPv6 address was given in CTRLZ_SMOKE_IPV6 and this host has no global one"
elif ! curl -sk -g -o /dev/null -X POST -H 'Content-Type: application/json' -d '{"username":"smoke-v6","password":"not-the-password"}' \
    --resolve "admin.localhost:$https_port:[$v6]" "https://admin.localhost:$https_port/api/v1/auth/login"; then
  ipv6_skip "the address $v6 is not usable: the stack could not be reached through it"
else
  seen6=$(db "SELECT host(ip) FROM ctrlz.audit_log WHERE action = 'admin.login_failed' AND ip IS NOT NULL ORDER BY id DESC LIMIT 1")
  [ "$seen6" = "$v6" ] || fail "a request over IPv6 reached the admin service as $seen6, not as $v6"
fi
# --- ipv6 check end

export CTRLZ_COMPOSE_ENV="$(host_path "$envfile")"
sh scripts/compose-net-test.sh "$project" || fail "network checks failed"

# The web certificate as Caddy reads it (p6-ops 5.11): a pair, and for each of the three hosts a snippet in the words of
# `ctrlz domain-apply` (a test of internal/domainapply holds the two lines below to its own), go into Caddy's data volume, and
# after a restart each host has to serve that certificate. Before it does, curl refuses the host, which runs on Caddy's private
# CA: without that the check could not fail.
command -v openssl >/dev/null 2>&1 || fail "openssl is needed for the web certificate check"
web="$work/web"
mkdir -p "$web"
# Relative names inside the directory: openssl may be a native program that does not know the shell's paths.
(
  cd "$web" || exit 1
  new_ec() { openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "$@" 2>/dev/null; }
  new_ec -x509 -keyout ca.key -out ca.pem -days 2 -subj "/CN=smoke web CA" || exit 1
  echo 'subjectAltName = DNS:panel.localhost, DNS:verify.localhost' > panel.ext
  echo 'subjectAltName = DNS:admin.localhost' > admin.ext
  for k in panel admin; do
    new_ec -keyout "$k.key" -out "$k.csr" -subj "/CN=smoke $k" || exit 1
    openssl x509 -req -in "$k.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile "$k.ext" -out "$k.crt" 2>/dev/null || exit 1
  done
) || fail "could not make the test certificates"
caddy_put() { docker run --pull never --rm -i --user 65532:65532 --cap-drop ALL --network none -v "${project}_caddy_data:/data" "$bb" sh -c "mkdir -p /data/ctrlz-tls && cat > '/data/ctrlz-tls/$1'"; }
web_tls() { curl -s -o /dev/null --max-time 10 --cacert "$(host_path "$web/ca.pem")" --resolve "$1:$https_port:127.0.0.1" "https://$1:$https_port/"; }
for host in panel.localhost admin.localhost verify.localhost; do
  if web_tls "$host"; then fail "$host already passes against the test CA"; fi
done
sid=00000000-0000-7000-8000-000000000001
for kind in panel admin; do
  caddy_put "$kind.$sid.crt" < "$web/$kind.crt" || fail "could not put the $kind certificate in Caddy's volume"
  caddy_put "$kind.$sid.key" < "$web/$kind.key" || fail "could not put the $kind key in Caddy's volume"
done
for pair in panel:panel.localhost admin:admin.localhost panel:verify.localhost; do
  kind=${pair%%:*}
  host=${pair#*:}
  caddy_put "$host.caddy" <<EOF
# Written by ctrlz domain-apply; the Caddyfile imports it. Do not edit.
tls /data/ctrlz-tls/$kind.$sid.crt /data/ctrlz-tls/$kind.$sid.key
EOF
done
dc restart caddy >/dev/null 2>&1 || fail "caddy did not restart with the web certificate"
for host in panel.localhost admin.localhost verify.localhost; do
  i=0
  until web_tls "$host"; do
    i=$((i + 1))
    [ $i -lt 30 ] || { dc logs --no-color --tail 30 caddy 2>&1 | sed 's/^/  /' >&2; fail "caddy does not serve the snippet's certificate on $host"; }
    sleep 1
  done
done

# --- oom check begin (internal/lint TestComposeSmokeFailsForAKillAtAMemoryLimit runs this block alone)
# No container was killed at its memory limit, at any moment of the run: the ceilings of the profile under test start the whole
# stack and hold what this run asked of it (an idle stack with one admin; it is not a load test). The events are what finds a
# service that was killed and started again; the state of each container is asked too, for one that is still dead.
kill -0 "$events_pid" 2>/dev/null || fail "the listener for container events stopped: a kill at a memory limit would have gone unseen"
sleep 2 # the daemon sends an event a moment after what caused it
kill "$events_pid" 2>/dev/null || true
grep -q '^start ' "$work/events" || fail "the listener saw no container start: the check for kills at a memory limit would prove nothing"
killed=$(sed -n 's/^oom //p' "$work/events" | sort -u | tr '\n' ' ')
[ -z "$killed" ] || fail "a container was killed at its memory limit: $killed"
for cid in $(dc ps -a -q); do
  [ "$(docker inspect --format '{{.State.OOMKilled}}' "$cid")" = false ] || fail "a container was killed at its memory limit: $(docker inspect --format '{{.Name}}' "$cid")"
done
# --- oom check end
echo "compose-smoke: ok"
