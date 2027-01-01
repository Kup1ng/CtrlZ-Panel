#!/bin/sh
# The upgrade and the rollback of the panel on a real Compose stack (p7-admin-ops 10.9 item 4 steps 5 and 6 and item 5, T-354), beside
# compose-smoke.sh. The Go tests of internal/hostops drive these steps with fake seams and internal/lint runs host-upgrade.sh against a stub
# docker, so what only a real Docker decides was tested nowhere: the forced recreate of the data services from another directory, `compose run`
# of the migrations from it, `up --wait --remove-orphans` over the whole stack and the hub's pin read through docker inspect.
#
# What it does. It lays out two release directories from this tree, 999.1.0 and 999.2.0, each with the release.yml that ctrlz-release writes.
# The later one runs a Panel image with one extra migration that this script makes (a comment on a table, committed nowhere). It brings the old
# release up as an install does (`host-compose.sh up`), writes data, runs the verbs of host-upgrade.sh in the order of an upgrade, then in the
# order of a rollback, runs `host-compose.sh up` twice more on the upgraded stack in between (a boot or a restore that finds it up), and asks
# what runs (images, version, mounted files), what the database holds (data, schema) and whether the stack answers (the checks of step 6).
#
# It also runs the verbs of host-backup.sh by which a backup reaches PostgreSQL and ClickHouse (psql, basebackup, verifybackup, chclient),
# since every upgrade needs a base backup and that script's docker calls meet a real Docker nowhere else.
#
# Last, on the old release that runs after the rollback, it runs the domain-apply step of the release for real (T-344, T-346):
# scripts/compose-domainapply-e2e.sh says what it shows. It is here because this is the job that has a panel in the release layout.
#
# What it does not do: the host tool itself (upgrade.json, the backup objects, the node phase, `docker load`, ApplyHost, gen-secrets of the
# new release). Those belong to the tests of internal/hostops and to the VM lab. The verb lists below are held to what the tool calls by
# internal/hostops TestComposeUpgradeSmokeRunsTheToolsVerbs.
#
# Needs Linux, root (host-upgrade.sh is a root script and reads the pin from the volume's directory), Docker with Compose, openssl, curl,
# node (for the admin's steps of the domain-apply run), the image ctrlz/panel:dev (docker build -f deploy/docker/Dockerfile -t
# ctrlz/panel:dev .), and Go or a built ./cmd/ctrlz-release named by CTRLZ_RELEASE_BIN. It uses /srv/ctrlz, /etc/ctrlz/trust, the node
# port and the bridges of the Compose file, so it refuses to run where a panel is installed, and it runs after compose-smoke.sh has
# removed its stack, not beside it.
#
#   sudo sh scripts/compose-upgrade-smoke.sh
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"
fail() { echo "compose-upgrade-smoke: $*" >&2; exit 1; }
say() { echo "compose-upgrade-smoke: $*"; }
# Output of a failed step is shown with anything that has the shape of a one-time password masked, as compose-smoke.sh does.
mask() { sed -E 's/[A-Z2-7]{24}/<masked>/g' | cut -c1-300 | sed 's/^/  /'; }

[ "$(id -u)" = 0 ] || fail "run as root: host-upgrade.sh is a root script"
for p in /opt/ctrlz/current /etc/ctrlz/compose.env /srv/ctrlz/secrets; do
  if [ -e "$p" ]; then fail "$p exists: this host has a panel, and the run would share its directories, ports and bridges"; fi
done

# Names no real release has, so that a tag or a directory of this run is never taken for one.
old=999.1.0
new=999.2.0
project="${CTRLZ_UPGRADE_SMOKE_PROJECT:-ctrlzupgrade}"
http_port="${CTRLZ_SMOKE_HTTP_PORT:-18080}"
https_port="${CTRLZ_SMOKE_HTTPS_PORT:-18443}"
image="${CTRLZ_IMAGE:-ctrlz/panel:dev}"
docker image inspect "$image" >/dev/null 2>&1 || fail "image $image not found; build it first (docker build -f deploy/docker/Dockerfile -t $image .)"

work=$(mktemp -d)
releases="$work/releases"
secrets="$work/secrets"
out="$work/out"
envfile="$work/compose.env"
script="$work/host-upgrade.sh"
rdir="$releases/$old"
made_tags=""

# Before anything can fail: the clean-up below removes volumes, so it must never run under the file's own project name, which is the name
# of a developer's stack. host-upgrade.sh and host-compose.sh take these three in place of an installed host's paths.
export COMPOSE_PROJECT_NAME="$project"
export CTRLZ_COMPOSE_ENV="$envfile"
export CTRLZ_RELEASES="$releases"

# The Compose files of the release in $rdir, under this run's project name (COMPOSE_PROJECT_NAME, which wins over the file's own name).
dc() { docker compose -f "$rdir/deploy/compose/docker-compose.yml" -f "$rdir/deploy/compose/release.yml" --env-file "$envfile" "$@"; }

cleanup() {
  rc=$?
  if [ -f "$rdir/deploy/compose/release.yml" ] && [ -f "$envfile" ]; then
    if [ "$rc" -ne 0 ]; then
      dc ps -a 2>&1 | mask >&2 || :
      dc logs --no-color --tail 40 2>&1 | mask >&2 || :
    fi
    dc down -v --remove-orphans >/dev/null 2>&1 || :
  fi
  # The images of this run go: CI judges every image that is left on the runner, and these have no digest of their own.
  for t in $made_tags; do docker image rm "$t" >/dev/null 2>&1 || :; done
  rm -rf "$work"
}
trap cleanup EXIT

umask 022 # the release files are mounted into containers that run as other users
mkdir -p "$releases" "$out"
chmod 0777 "$out" # the admin container runs as 65532 and writes its --out-file here

tool=${CTRLZ_RELEASE_BIN:-}
if [ -z "$tool" ]; then
  command -v go >/dev/null 2>&1 || fail "no go on the PATH: set CTRLZ_RELEASE_BIN to a built ./cmd/ctrlz-release"
  tool="$work/ctrlz-release"
  go build -o "$tool" ./cmd/ctrlz-release || fail "ctrlz-release did not build"
fi

# --- the two release directories: what a release carries that the Compose file mounts or the verbs run (internal/release BuildPanel)
for v in "$old" "$new"; do
  d="$releases/$v"
  mkdir -p "$d/migrations/postgres" "$d/internal/ratelimit" "$d/scripts"
  cp -R deploy "$d/deploy"
  rm -f "$d/deploy/compose/.env" "$d"/deploy/compose/.env.*
  cp -R migrations/postgres/bootstrap "$d/migrations/postgres/bootstrap"
  cp -R internal/ratelimit/lua "$d/internal/ratelimit/lua"
  cp scripts/gen-secrets.sh scripts/host-compose.sh scripts/host-backup.sh scripts/domain-apply.sh "$d/scripts/"
  "$tool" compose --compose "$d/deploy/compose/docker-compose.yml" --version "$v" --out "$d/deploy/compose/release.yml" || fail "no release.yml for $v"
done
cp internal/hostops/upgradescript/host-upgrade.sh "$script"

# --- the images of both releases under their local tags, as `docker load` leaves them on a host
# The plan names every image of release.yml: what the tree builds, and each third-party image by the digest the Compose file pins.
"$tool" images --compose deploy/compose/docker-compose.yml --version "$old" >"$work/plan" || fail "no image plan"
while read -r verb ref tag; do
  [ "$verb" = pull ] || continue
  docker image inspect "$ref" >/dev/null 2>&1 || docker pull -q "$ref" >/dev/null || fail "could not pull $ref"
  for v in "$old" "$new"; do
    docker tag "$ref" "${tag%:*}:$v"
    made_tags="$made_tags ${tag%:*}:$v"
  done
done <"$work/plan"

# The web images are the placeholders of the VM lab: the real ones need the HeroUI token (compose-smoke.sh says why CI has none).
made_tags="$made_tags ctrlz/web-panel:$old ctrlz/web-admin:$old ctrlz/web-panel:$new ctrlz/web-admin:$new"
docker build -q -f deploy/docker/web-placeholder.Dockerfile -t "ctrlz/web-panel:$old" -t "ctrlz/web-admin:$old" \
  -t "ctrlz/web-panel:$new" -t "ctrlz/web-admin:$new" . >/dev/null || fail "the web placeholder did not build"

# The old release is the tree's image. The new one is the same tree with one more migration, the next number after the last.
last=$(ls migrations/postgres/[0-9]*.sql | sed 's#.*/##; s/_.*//' | sort | tail -n 1)
old_code=$(echo "$last" | sed 's/^0*//')
new_code=$((old_code + 1))
mkdir -p "$work/src"
tar -C "$here" --exclude=./.git --exclude=node_modules --exclude=./apps --exclude=./packages --exclude=./docs --exclude=secrets -cf - . | tar -C "$work/src" -xf -
cat >"$work/src/migrations/postgres/$(printf '%04d' "$new_code")_upgrade_smoke.sql" <<'EOF'
-- +goose Up
-- Made by scripts/compose-upgrade-smoke.sh for one test image and committed nowhere. It changes a comment and nothing else.
COMMENT ON TABLE ctrlz.schema_compat IS 'compose upgrade smoke';
EOF
made_tags="$made_tags ctrlz/panel:$old ctrlz/panel:$new"
docker tag "$image" "ctrlz/panel:$old"
say "building the image of $new (migration $new_code)"
docker build --progress=plain -f "$work/src/deploy/docker/Dockerfile" -t "ctrlz/panel:$new" "$work/src" >"$work/build.log" 2>&1 ||
  { tail -n 60 "$work/build.log" >&2; fail "the image of $new did not build"; }

# A tag the plan calls built that this script does not know would be missing at `up`; say so here and by name.
while read -r verb tag rest; do
  [ "$verb" = built ] || continue
  for v in "$old" "$new"; do
    docker image inspect "${tag%:*}:$v" >/dev/null 2>&1 || fail "the release plan builds ${tag%:*}, which this script does not make"
  done
done <"$work/plan"

# --- the host: secrets, compose.env and the directories an install makes
sh "$releases/$old/scripts/gen-secrets.sh" "$secrets" >/dev/null || fail "gen-secrets failed"
{
  grep -v '^#' deploy/compose/.env.example | grep -v '^$' | grep -v '^CTRLZ_HTTP_PORT\|^CTRLZ_HTTPS_PORT\|^CTRLZ_IMAGE\|^CTRLZ_SECRETS_DIR'
  grep -v '^#' deploy/compose/profiles/small.env | grep -v '^$'
  echo "CTRLZ_HTTP_PORT=$http_port"
  echo "CTRLZ_HTTPS_PORT=$https_port"
  echo "CTRLZ_SECRETS_DIR=$secrets"
  # As install writes it: the one-shot of domain-apply mounts this file, not a .env of the release.
  echo "CTRLZ_ENV_FILE=$envfile"
  # The worker's pinned resolver: TEST-NET-1, which answers nothing. This run resolves no outside name.
  echo "CTRLZ_WORKER_DNS1=192.0.2.53"
} >"$envfile"
panel_host=$(sed -n 's/^CTRLZ_PANEL_HOST=//p' "$envfile")
admin_host=$(sed -n 's/^CTRLZ_ADMIN_HOST=//p' "$envfile")
[ -n "$panel_host" ] && [ -n "$admin_host" ] || fail "compose.env names no panel and admin host"
for d in bundles catalog geoip inbox hostfw; do
  mkdir -p "/srv/ctrlz/$d"
  chown 65532:65532 "/srv/ctrlz/$d"
done
mkdir -p /etc/ctrlz/trust /var/lib/ctrlz-host /etc/chrony/ctrlz-nts

# --- what is asked of the stack
stack="caddy api admin worker hub web-panel web-admin postgres clickhouse valkey-api valkey-admin"
data_services="postgres clickhouse valkey-api valkey-admin"
db() { dc exec -T -u postgres postgres psql -d ctrlz --no-psqlrc -X -At -c "$1" </dev/null | tr -d '\r'; }
# Not a pipe to tr: without pipefail a failed statement would count as done.
ch() {
  answer=$(echo "$1" | dc exec -T clickhouse sh /ctrlz-clickhouse/client.sh migrator) || return 1
  printf '%s\n' "$answer" | tr -d '\r'
}
schema() { db "SELECT max(version_id) FROM ctrlz.schema_migrations WHERE is_applied"; }
cid() { dc ps -a -q "$1"; }
image_of() { docker inspect --format '{{.Config.Image}}' "$(cid "$1")"; }
src_of() { docker inspect --format "{{range .Mounts}}{{if eq .Destination \"$2\"}}{{.Source}}{{end}}{{end}}" "$(cid "$1")"; }
admin_row() { db "SELECT md5(id::text || username || password_hash) FROM ctrlz.admin_users WHERE username = 'upgrade-smoke'"; }

# Every service runs, from the images of release $1, with the files of its directory; the Go services report its name.
runs_release() {
  for s in $stack; do
    [ -n "$(dc ps --status running -q "$s")" ] || fail "$s does not run on release $1"
    case "$(image_of "$s")" in
      *":$1") ;;
      *) fail "$s runs $(image_of "$s"), not an image of release $1" ;;
    esac
  done
  for s in api admin worker hub; do
    docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$(cid "$s")" | grep -qxF "CTRLZ_VERSION=$1" || fail "$s does not report version $1"
  done
  case "$(src_of postgres /etc/postgresql/postgresql.conf)" in
    "$releases/$1/"*) ;;
    *) fail "postgres reads a configuration that is not the one of release $1" ;;
  esac
  case "$(src_of caddy /etc/caddy/Caddyfile)" in
    "$releases/$1/"*) ;;
    *) fail "caddy reads a Caddyfile that is not the one of release $1" ;;
  esac
}

# until_ok WHAT CHECK..: a service a few seconds behind another is not a failure, one that never comes is (the 120 s of CheckServices).
until_ok() {
  what=$1
  shift
  n=0
  until "$@"; do
    n=$((n + 1))
    [ "$n" -lt 60 ] || fail "$what did not pass within two minutes"
    sleep 2
  done
}
# The five checks of step 6 (hostops.CheckServices): the verb `health` of host-compose.sh, /readyz inside api and admin, the two sites
# through Caddy, the compiler's lease and the hub's leaf against its pin.
check_services() {
  sh "$rdir/scripts/host-compose.sh" health >"$work/health" 2>/dev/null || return 1
  [ -s "$work/health" ] || return 1
  [ -z "$(awk '$2 == "running" { if (NF == 4 && $3 != "healthy") print $1; next } $2 == "exited" { if ($NF != "0") print $1; next } { print $1 }' "$work/health")" ]
}
check_ready() { sh "$script" ready "$rdir" >/dev/null 2>&1; }
check_https() {
  for h in "$panel_host" "$admin_host"; do
    code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 --resolve "$h:$https_port:127.0.0.1" "https://$h:$https_port/" || :)
    [ "$code" -ge 100 ] && [ "$code" -lt 500 ] || return 1
  done
  curl -sk --max-time 10 --resolve "$panel_host:$https_port:127.0.0.1" "https://$panel_host:$https_port/api/v1/auth/config" | grep -q registration_mode
}
check_lease() { [ "$(db "SELECT count(*) FROM ctrlz.leases WHERE name = 'compiler' AND expires_at > now()")" = 1 ]; }
hub_pin=""
check_hub() {
  pin=$(sh "$script" hub-pin "$rdir" 2>/dev/null | tr -d '\r\n') || return 1
  leaf=$(openssl s_client -connect 127.0.0.1:9443 -tls1_3 -noservername </dev/null 2>/dev/null |
    openssl x509 -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | openssl dgst -sha256 -binary | base64)
  [ -n "$pin" ] && [ "$pin" = "$leaf" ]
}
healthy() {
  rdir="$releases/$1"
  until_ok "the health of the services on $1" check_services
  until_ok "/readyz on $1" check_ready
  until_ok "the panel and admin sites on $1" check_https
  until_ok "the compiler's lease on $1" check_lease
  until_ok "the hub's pin on $1" check_hub
  # The nodes hold the pin of the hub that ran first: no release change may move it.
  now_pin=$(sh "$script" hub-pin "$rdir" | tr -d '\r\n')
  [ -n "$hub_pin" ] || hub_pin=$now_pin
  [ "$now_pin" = "$hub_pin" ] || fail "the hub's pin changed on release $1"
}

# run_step VERB:old|new runs one verb of host-upgrade.sh on that release and keeps what it printed in $work/verb.out.
run_step() {
  verb=${1%:*}
  case "${1#*:}" in
    old) rv=$old ;;
    new) rv=$new ;;
    *) fail "the step $1 names no release" ;;
  esac
  rdir="$releases/$rv"
  say "$verb on $rv"
  # No standard input, as the tool runs it: `compose run` would take a terminal if it had one.
  sh "$script" "$verb" "$rdir" >"$work/verb.out" 2>&1 </dev/null || { tail -n 40 "$work/verb.out" | mask >&2; fail "host-upgrade.sh $verb on release $rv failed"; }
}
said() { grep -q -- "$1" "$work/verb.out" || { tail -n 20 "$work/verb.out" | mask >&2; fail "$2"; }; }
apps_stopped() {
  [ -z "$(dc ps --status running --status restarting -q hub worker admin api migrate-analytics)" ] || fail "stop-apps left a service that writes running"
}
# The data services are new containers of release $rv: --force-recreate, since a mounted file can differ while the image does not.
data_ids() { for s in $data_services; do cid "$s"; done; }
data_recreated() {
  for s in $data_services; do
    id=$(cid "$s")
    if printf '%s\n' "$before_ids" | grep -qxF "$id"; then fail "$s was not recreated"; fi
    case "$(image_of "$s")" in
      *":$rv") ;;
      *) fail "$s runs $(image_of "$s"), not an image of release $rv" ;;
    esac
  done
}

# A migrate-analytics that still runs holds the fixed address its one-off needs (host-upgrade.sh, drop_analytics). This leaves the service's
# own container of release $1 waiting for a ClickHouse that is not there (TEST-NET-1), as a failing migration of the release in use would.
hold_analytics() {
  rdir="$releases/$1"
  printf 'services:\n  migrate-analytics:\n    environment:\n      CTRLZ_CH_ADDR: 192.0.2.1:9000\n' >"$work/hold.yml"
  dc -f "$work/hold.yml" up -d --no-deps migrate-analytics >"$work/verb.out" 2>&1 </dev/null ||
    { tail -n 20 "$work/verb.out" | mask >&2; fail "could not leave a migrate-analytics waiting on release $1"; }
  c=$(dc ps -a -q migrate-analytics)
  [ -n "$c" ] && [ "$(docker inspect --format '{{.State.Running}}' "$c")" = true ] || fail "no migrate-analytics waits on release $1"
}
analytics_removed() { [ -z "$(dc ps -a -q migrate-analytics)" ] || fail "a container of migrate-analytics is left after its one-off"; }

# The verbs of the three runs, in the order the host tool calls them. The first install of the old release uses the same verbs.
install_verbs="data:old migrate:old apps:old"
upgrade_verbs="stop-apps:new data:new bootstrap-repair:new migrate:new apps:new"
rollback_verbs="migrate:new stop-apps:old data:old migrate:old apps:old"

# `host-compose.sh up` is what install step 5, the boot unit and step 10 of a restore run. It waits for the stack without the one-shot
# migrate-analytics and starts it after, so it is asked here that the call ends with 0 and that the one-shot then ends well.
analytics_ended() {
  c=$(dc ps -a -q migrate-analytics)
  [ -n "$c" ] && [ "$(docker inspect --format '{{.State.Status}} {{.State.ExitCode}}' "$c")" = "exited 0" ]
}
up_release() {
  rdir="$releases/$1"
  say "up on $1"
  sh "$rdir/scripts/host-compose.sh" up 300 >"$work/verb.out" 2>&1 </dev/null || { tail -n 40 "$work/verb.out" | mask >&2; fail "host-compose.sh up on release $1 failed"; }
  until_ok "migrate-analytics after host-compose.sh up on $1" analytics_ended
}

# The verbs of host-backup.sh that a backup runs, as the tool starts them: `sh`, the statement on standard input, the answer on standard
# output. The base backup is removed after, since nothing here encrypts or keeps it.
backup_verbs() {
  hb="$rdir/scripts/host-backup.sh"
  say "the backup verbs on ${rdir##*/}"
  # No pipe after the verb: without pipefail its failure would not be seen.
  answer=$(echo "SELECT 1, 2;" | sh "$hb" psql 2>"$work/verb.out") || { tail -n 20 "$work/verb.out" | mask >&2; fail "host-backup.sh psql failed"; }
  [ "$answer" = "1|2" ] || fail "host-backup.sh psql answered something else than the row of its statement"
  for v in basebackup verifybackup; do
    sh "$hb" "$v" upgrade-smoke >"$work/verb.out" 2>&1 </dev/null || { tail -n 20 "$work/verb.out" | mask >&2; fail "host-backup.sh $v failed"; }
  done
  dc exec -T -u postgres postgres rm -rf /backup-staging/upgrade-smoke </dev/null || fail "could not remove the base backup of this run"
  answer=$(echo "SELECT currentUser();" | sh "$hb" chclient backup 2>"$work/verb.out") || { tail -n 20 "$work/verb.out" | mask >&2; fail "host-backup.sh chclient backup failed"; }
  [ "$answer" = ctrlz_backup ] || fail "host-backup.sh chclient backup is not logged in as ctrlz_backup"
}

# --- the old release, and data in Postgres and in ClickHouse. It starts as an install does, on a host with nothing running.
up_release "$old"
for step in $install_verbs; do run_step "$step"; done
healthy "$old"
runs_release "$old"
[ "$(schema)" = "$old_code" ] || fail "the schema of release $old is not at $old_code"
dc run --rm --no-deps -T -v "$out:/out" admin ctrlz-admin bootstrap --username upgrade-smoke --out-file /out/otp >"$work/bootstrap.log" 2>&1 </dev/null ||
  { tail -n 20 "$work/bootstrap.log" | mask >&2; fail "bootstrap failed"; }
rm -f "$out/otp" # the one-time password is not needed, and nothing here reads it
row=$(admin_row)
[ -n "$row" ] || fail "the admin row was not written"
# Before the upgrade, as its backup step is: the release in use is the one that is backed up.
backup_verbs
ch "CREATE TABLE ctrlz_meta.upgrade_smoke (n UInt32) ENGINE = MergeTree ORDER BY n; INSERT INTO ctrlz_meta.upgrade_smoke VALUES (7);" >/dev/null || fail "could not write to ClickHouse"

# --- the upgrade: steps 5 and 6. The release in use has a migrate-analytics that still retries, which stop-apps has to stop.
hold_analytics "$old"
for step in $upgrade_verbs; do
  before_ids=""
  if [ "${step%:*}" = data ]; then before_ids=$(data_ids); fi
  run_step "$step"
  case "${step%:*}" in
    stop-apps) apps_stopped ;;
    data) data_recreated ;;
    migrate)
      said '"msg":"migrations applied".*"count":1}' "the migrate of $new did not apply exactly its one migration"
      [ "$(schema)" = "$new_code" ] || fail "the schema is not at $new_code after the migrate of $new"
      ;;
  esac
done
healthy "$new"
runs_release "$new"
# A boot, or a restore's last step, on a stack that is up already and has no migration left: the one-shot ends at once, which is when
# `up --wait` over the whole stack can fail. Twice, since the second run also meets the container the first one left.
up_release "$new"
up_release "$new"
healthy "$new"
[ "$(admin_row)" = "$row" ] || fail "the admin row changed or is gone after the upgrade"
[ "$(ch "SELECT sum(n) FROM ctrlz_meta.upgrade_smoke")" = 7 ] || fail "the ClickHouse row is gone after the upgrade"
ch "INSERT INTO ctrlz_meta.upgrade_smoke VALUES (35);" >/dev/null || fail "could not write to ClickHouse after the upgrade"

# --- the rollback (item 5): the failed release's migrate once, the floor read again, then the previous release on the newer schema. Its
# first step runs before anything is stopped, so the migrate verb itself has to get past a migrate-analytics that still retries.
hold_analytics "$new"
for step in $rollback_verbs; do
  before_ids=""
  if [ "${step%:*}" = data ]; then before_ids=$(data_ids); fi
  run_step "$step"
  case "$step" in
    migrate:new)
      analytics_removed
      said '"msg":"migrations applied".*"count":0}' "the leading migrate of $new applied something"
      floor=$(db "SELECT min_code FROM ctrlz.schema_compat")
      [ "$floor" -le "$old_code" ] || fail "the floor $floor closes the way back to release $old"
      ;;
    stop-apps:*) apps_stopped ;;
    data:*) data_recreated ;;
    migrate:old)
      said 'schema is newer than this release; nothing applied' "the migrate of $old did not leave the newer schema alone"
      ;;
  esac
done
healthy "$old"
runs_release "$old"
[ "$(schema)" = "$new_code" ] || fail "the rollback moved the schema"
[ "$(db "SELECT obj_description('ctrlz.schema_compat'::regclass)")" = "compose upgrade smoke" ] || fail "the rollback undid the migration"
[ "$(admin_row)" = "$row" ] || fail "the admin row changed or is gone after the rollback"
[ "$(ch "SELECT sum(n) FROM ctrlz_meta.upgrade_smoke")" = 42 ] || fail "a ClickHouse row written before or after the upgrade is gone after the rollback"

# --- a repeat of `ctrlz install` over a damaged file that a container binds (p6-ops 9.3). It puts the release's file back by a rename, so
# the running container still holds the file it was started with, until `host-compose.sh remount` makes that one service again. Docker decides
# both halves, and the tests of the install drive them with a fake.
say "remount after a bound file is replaced"
rdir="$releases/$old"
caddyfile="$rdir/deploy/compose/caddy/Caddyfile"
mark="# upgrade-smoke remount mark"
cp "$caddyfile" "$work/Caddyfile.new"
printf '\n%s\n' "$mark" >>"$work/Caddyfile.new"
mv "$work/Caddyfile.new" "$caddyfile"
bound_mark() { dc exec -T caddy grep -qF "$mark" /etc/caddy/Caddyfile </dev/null; }
# The exec itself works, so the grep below answers about the file and not about the container.
dc exec -T caddy test -f /etc/caddy/Caddyfile </dev/null || fail "caddy holds no Caddyfile"
if bound_mark; then fail "the running caddy already reads the renamed Caddyfile: a repeat install would need no remount"; fi
unbound_ids() { for s in hub api admin worker postgres clickhouse valkey-api valkey-admin; do cid "$s"; done; }
others_before=$(unbound_ids)
caddy_before=$(cid caddy)
sh "$rdir/scripts/host-compose.sh" remount caddy >"$work/verb.out" 2>&1 </dev/null || { tail -n 40 "$work/verb.out" | mask >&2; fail "host-compose.sh remount caddy failed"; }
[ "$(cid caddy)" != "$caddy_before" ] || fail "remount did not make caddy again"
[ "$(unbound_ids)" = "$others_before" ] || fail "remount made more than caddy again"
until_ok "caddy reading the replaced Caddyfile after remount" bound_mark
up_release "$old"
healthy "$old"

# The verb a restore of a kept release uses, and the removal of the failed release's images as the tool does it after a rollback.
hold_analytics "$old"
run_step migrate-analytics:old
analytics_removed

# `settle` is what a try of the unit of a run does first (p7-admin-ops 10.11.5). A `compose run` whose client was killed goes on in its
# container, and the verbs that follow must not run beside it: settle waits for it, with no deadline, and removes what is left. The one-off
# here is a migration that does not end by itself (hold.yml, written above), started as such a client leaves it.
say "settle beside a one-off that is still running"
oneoffs() { docker ps -aq --filter "label=com.docker.compose.project=$project" --filter label=com.docker.compose.oneoff=True; }
left=$(dc -f "$work/hold.yml" run -d --no-deps -T migrate-analytics 2>"$work/verb.out" </dev/null) ||
  { tail -n 20 "$work/verb.out" | mask >&2; fail "could not leave a one-off of migrate-analytics running"; }
[ -n "$(oneoffs)" ] || fail "the one-off does not carry the labels that settle looks for"
sh "$script" settle "$rdir" >"$work/verb.out" 2>&1 </dev/null &
settle=$!
sleep 10
kill -0 "$settle" 2>/dev/null || { tail -n 20 "$work/verb.out" | mask >&2; fail "settle did not wait for the running one-off"; }
docker stop -t 2 "$left" >/dev/null || fail "could not stop the one-off"
wait "$settle" || { tail -n 20 "$work/verb.out" | mask >&2; fail "host-upgrade.sh settle failed"; }
said 'waiting for the migrate-analytics' "settle did not say what it waited for"
[ -z "$(oneoffs)" ] || fail "settle left a one-off behind"

# A run that goes back does not wait for the migration it gives up: `cut` stops it, however long it would still run.
say "settle cut over a one-off that is still running"
dc -f "$work/hold.yml" run -d --no-deps -T migrate-analytics >"$work/verb.out" 2>&1 </dev/null ||
  { tail -n 20 "$work/verb.out" | mask >&2; fail "could not leave a one-off of migrate-analytics running"; }
[ -n "$(oneoffs)" ] || fail "the one-off of the cut case did not start"
timeout 120 sh "$script" settle "$rdir" cut >"$work/verb.out" 2>&1 </dev/null ||
  { tail -n 20 "$work/verb.out" | mask >&2; fail "host-upgrade.sh settle cut failed or waited"; }
said 'stopping the migrate-analytics' "settle cut did not say what it stopped"
[ -z "$(oneoffs)" ] || fail "settle cut left a one-off behind"

# ctrlz-panel.service runs a release's migrations in the service container of migrate, which goes on when that unit stops waiting for it.
# settle waits for it and leaves it where it is, and cut stops it. The binary's image has no program that only waits, so the container that
# stands for it runs the postgres image's sleep.
printf 'services:\n  migrate:\n    image: %s\n    entrypoint: ["sleep"]\n    command: ["600"]\n' "$(image_of postgres)" >"$work/hold-migrate.yml"
held=""
hold_migrate() {
  dc -f "$work/hold-migrate.yml" up -d --no-deps migrate >"$work/verb.out" 2>&1 </dev/null ||
    { tail -n 20 "$work/verb.out" | mask >&2; fail "could not leave the migrate service running"; }
  held=$(dc ps -a -q migrate)
  [ -n "$held" ] && [ "$(docker inspect --format '{{.State.Running}}' "$held")" = true ] || fail "no migrate service container runs"
}
say "settle beside the migrate service that is still running"
hold_migrate
sh "$script" settle "$rdir" >"$work/verb.out" 2>&1 </dev/null &
settle=$!
sleep 10
kill -0 "$settle" 2>/dev/null || { tail -n 20 "$work/verb.out" | mask >&2; fail "settle did not wait for the running migrate service"; }
docker stop -t 2 "$held" >/dev/null || fail "could not stop the migrate service"
wait "$settle" || { tail -n 20 "$work/verb.out" | mask >&2; fail "host-upgrade.sh settle failed beside the migrate service"; }
said 'waiting for the migrate of' "settle did not say that it waited for migrate"
[ -n "$(dc ps -a -q migrate)" ] || fail "settle removed the migrate service container that had ended"
say "settle cut over the migrate service that is still running"
hold_migrate
timeout 120 sh "$script" settle "$rdir" cut >"$work/verb.out" 2>&1 </dev/null ||
  { tail -n 20 "$work/verb.out" | mask >&2; fail "host-upgrade.sh settle cut failed or waited beside the migrate service"; }
said 'stopping the migrate of' "settle cut did not say that it stopped migrate"
[ -z "$(dc ps -a -q migrate)" ] || fail "settle cut left the running migrate service"

sh "$script" image-rm "$rdir" "ctrlz/panel:$new" || fail "image-rm failed"
if docker image inspect "ctrlz/panel:$new" >/dev/null 2>&1; then fail "image-rm left ctrlz/panel:$new"; fi

# --- the domain-apply step of this release on this stack. Last: it changes compose.env and release.yml.
. "$here/scripts/compose-domainapply-e2e.sh"
domainapply_e2e
say "ok"
