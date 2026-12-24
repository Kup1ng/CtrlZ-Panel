#!/bin/sh
# The docker, ss and chronyc calls of `ctrlz adopt check` and `prepare` (p7-panel-convert 3, 4.2, 5, 7). The host tool is Go, and the
# repository lets no Go file name a container runtime (internal/lint TestGoRunsNoContainerCommandOutsideDeploy), so each call is a verb
# of this script. The tool embeds it and hands its text to `sh -c`, so `check` writes no file on the host. `prepare` also writes it to
# /var/lib/ctrlz-host/adopt, for the unit that removes a rehearsal's scratch.
#
# The verbs of `check` only read (internal/lint TestHostAdoptScriptOnlyReads holds their calls to a list). The verbs of `prepare` add
# images and tags and work on a scratch database of their own; none stops, restarts or changes a container of the panel that serves
# users (TestHostAdoptScriptPrepareVerbs). Every call to docker has a time limit. The old stack is found by its Compose labels and never
# through a Compose file, because the files of the old tree are not this release's. No argument is a secret.
set -eu
project=ctrlz
die() { echo "host-adopt: $*" >&2; exit 1; }
# container SERVICE prints the id of the one container of a service, a one-off apart, and nothing when there is none.
container() {
  ids=$(timeout 20 docker ps -aq --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.service=$1" --filter "label=com.docker.compose.oneoff=False") || die "docker did not answer"
  set -- $ids
  [ $# -le 1 ] || die "two containers carry the name of one service"
  echo "${1:-}"
}
# psql_ro SQL runs one query in the old database, in a session that the server holds read-only. The client's own words go nowhere: an error
# of the server can quote a row.
psql_ro() {
  c=$(container postgres)
  [ -n "$c" ] || die "postgres has no container"
  timeout 30 docker exec -u postgres "$c" psql -X -qAt -v ON_ERROR_STOP=1 -d ctrlz -c 'SET default_transaction_read_only = on' -c "$1" 2>/dev/null ||
    die "the database was not read"
}

# The scratch of a rehearsal (5.2): a database with every tenant's data, so each thing it is made of has a fixed name and `scratch-remove`
# takes all of them away. It has no network at all: the hand-made firewall forwards only between the bridges it names, and nothing has
# to reach the database but a one-off over its socket. The directory is the only thing adopt puts in /run: 0700, so no other user of
# the host reaches the passwords or the socket below it.
scratch=ctrlz-adopt-scratch
scratch_job=ctrlz-adopt-scratch-migrate
base=${CTRLZ_ADOPT_SCRATCH:-/run/ctrlz-adopt-scratch}
case "$base" in /*/ctrlz-adopt-scratch) ;; *) die "not the directory of the scratch" ;; esac
image_ok() { case "$1" in *[!0-9A-Za-z._:/@-]* | '' | -*) die "not an image name" ;; esac; }
release_ok() {
  case "$1" in *[!0-9A-Za-z._/:-]* | '') die "not a plain path" ;; /* | [A-Za-z]:/*) ;; *) die "not a whole path" ;; esac
  [ -f "$1/deploy/compose/seccomp.json" ] && [ -f "$1/migrations/postgres/bootstrap/repair.sh" ] && [ -f "$1/deploy/compose/postgres/initdb/10-bootstrap.sh" ] ||
    die "the release has no file of the database"
}
# in_scratch COMMAND... runs in the scratch database's container as its server user.
in_scratch() { timeout 120 docker exec -u postgres "$scratch" "$@" 2>/dev/null; }
scratch_sql() { timeout 60 docker exec -u postgres "$scratch" psql -X -qAt -v ON_ERROR_STOP=1 -d ctrlz -c "$1" 2>/dev/null; }
# drop_database removes the scratch containers and the data volume, and fails unless all are seen to be gone.
drop_database() {
  timeout 60 docker rm -fv "$scratch_job" "$scratch" >/dev/null 2>&1 || true
  names=$(timeout 30 docker ps -a --format '{{.Names}}') || return 1
  if printf '%s\n' "$names" | grep -qx -e "$scratch" -e "$scratch_job"; then return 1; fi
  timeout 60 docker volume rm -f "$scratch" >/dev/null 2>&1 || true
  names=$(timeout 30 docker volume ls -q) || return 1
  if printf '%s\n' "$names" | grep -qx "$scratch"; then return 1; fi
}
verb=${1:-}
[ $# -gt 0 ] || die "a verb"
shift
case "$verb" in
  image-id | load) want=1 ;;
  scratch-db) want=3 ;;
  scratch-migrate) want=2 ;;
  *) want=0 ;;
esac
[ $# -eq "$want" ] || die "$verb takes $want arguments"
case "$verb" in
  stack)
    # SERVICE|STATE|HEALTH|IMAGE of every container of the project.
    ids=$(timeout 20 docker ps -aq --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.oneoff=False") || die "docker did not answer"
    [ -z "$ids" ] || timeout 30 docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}}|{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}|{{.Config.Image}}' $ids
    ;;
  volumes)
    # NAME|KIB|MOUNTPOINT of each volume of the project that the conversion moves or shares (4.3); a volume that is not there has no line.
    timeout 20 docker volume ls -q >/dev/null || die "docker did not answer"
    for name in pgdata valkey_api_data valkey_admin_data caddy_data caddy_config hub_public api_spool artifacts chdata hub_spool; do
      point=$(timeout 20 docker volume inspect --format '{{.Mountpoint}}' "${project}_$name" 2>/dev/null) || continue
      size=$(timeout 60 du -sk -- "$point" 2>/dev/null | cut -f1) || size=
      printf '%s|%s|%s\n' "$name" "$size" "$point"
    done
    ;;
  db-nodes)
    # ID|STATUS|HEARTBEAT_AGE_SECONDS|DNS|PANEL_SOURCE|BIND|FREE|PROXY_BIND|PROXY_ADVERTISED|NAME. panel_source_ip is newer than the live
    # schema, so it is read out of the row as JSON and is empty where the column does not exist. The age is by the database's clock.
    # The name is free text of an admin and ends a line that a program splits: only printable ASCII leaves, and no field separator.
    psql_ro "SELECT id, status, coalesce(floor(extract(epoch FROM pg_catalog.now() - last_heartbeat_at))::bigint::text, ''),
      coalesce(pg_catalog.host(dns_advertised_ip), ''), coalesce(pg_catalog.host((pg_catalog.to_jsonb(n) ->> 'panel_source_ip')::inet), ''),
      coalesce(pg_catalog.host(dns_bind_ip), ''), coalesce(pg_catalog.host(free_advertised_ip), ''),
      coalesce(pg_catalog.host(proxy_bind_ip), ''), coalesce(pg_catalog.host(proxy_advertised_ip), ''),
      pg_catalog.regexp_replace(name, '[^ -{}~]', '?', 'g')
      FROM ctrlz.nodes n ORDER BY slot"
    ;;
  db-enrolments)
    # STATE|BOUND_IP|ENROLLED_FROM|NODE_LIVE|HAS_CERTIFICATE of the enrolments that open anything (internal/store qHostFwEnrolments).
    psql_ro "SELECT e.state, coalesce(pg_catalog.host(e.bound_ip), ''), coalesce(pg_catalog.host(e.enrolled_from), ''),
      coalesce(n.status IN ('pending', 'active'), false), e.cert_der IS NOT NULL
      FROM ctrlz.node_enrollments e LEFT JOIN ctrlz.nodes n ON n.id = e.node_id
      WHERE (e.state = 'issued' AND e.expires_at > pg_catalog.now()) OR e.state = 'pending_approval' OR (e.state = 'approved' AND e.cert_der IS NULL)"
    ;;
  db-foreign)
    # setting|NAME of each setting that postgresql.auto.conf gives (`ALTER SYSTEM`) and database|NAME of each database that is not one of
    # a panel: the window carries the data directory whole. Names alone, never a value.
    psql_ro "SELECT kind, pg_catalog.regexp_replace(name, '[^ -{}~]', '?', 'g') FROM (
      SELECT 'setting' AS kind, name FROM pg_catalog.pg_file_settings WHERE sourcefile LIKE '%/postgresql.auto.conf'
      UNION ALL SELECT 'database', datname::text FROM pg_catalog.pg_database WHERE datname NOT IN ('ctrlz', 'postgres', 'template0', 'template1')
    ) AS found ORDER BY 1, 2"
    ;;
  db-hold)
    # t or f for each of the three rights of the update hold (D109): INSERT on bundle_requests and bundle_uploads, UPDATE on update_status.
    psql_ro "SELECT pg_catalog.has_any_column_privilege('ctrlz_admin', 'ctrlz.bundle_requests', 'INSERT'),
      pg_catalog.has_any_column_privilege('ctrlz_admin', 'ctrlz.bundle_uploads', 'INSERT'),
      pg_catalog.has_any_column_privilege('ctrlz_admin', 'ctrlz.update_status', 'UPDATE')"
    ;;
  ch-version)
    c=$(container clickhouse)
    [ -n "$c" ] || die "clickhouse has no container"
    # As deploy/compose/clickhouse/client.sh, which the old tree does not mount: the password goes from its file to a config file in the
    # container's memory file system, the directory goes with the shell, and `readonly 1` makes the server refuse anything but a read.
    timeout 30 docker exec -i "$c" sh -s <<'INSIDE' 2>/dev/null || die "clickhouse was not read"
set -eu
umask 077
dir=$(mktemp -d /dev/shm/ctrlz-adopt.XXXXXX)
trap 'rm -rf -- "$dir"' EXIT HUP INT TERM
pw=$(tr -d '\r\n' < /run/secrets/clickhouse_migrator_password | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g')
[ -n "$pw" ]
printf '<config><user>ctrlz_migrator</user><password>%s</password></config>\n' "$pw" > "$dir/client.xml"
unset pw
clickhouse-client --config-file "$dir/client.xml" --readonly 1 --query 'SELECT max(version_id) FROM ctrlz_meta.schema_migrations WHERE is_applied = 1'
INSIDE
    ;;
  ch-access)
    # KIND NAME of each access entity that the data volume keeps and access.sql does not make, and nothing else: the window shares the
    # volume whole. The files of the access directory are read and not the system tables, which ask for grants that no user of the
    # panel holds. Of a file only words of kind and name leave: the line of a USER holds a hash of its password. The three entities of
    # access.sql must be seen, or the directory is not the one the server uses and an empty list would prove nothing.
    c=$(container clickhouse)
    [ -n "$c" ] || die "clickhouse has no container"
    timeout 30 docker exec -i "$c" sh -s <<'INSIDE' 2>/dev/null || die "the access entities of clickhouse were not read"
set -eu
dir=/var/lib/clickhouse/access
tenant=0 maintenance=0 reader=0
for file in "$dir"/*.sql; do
  [ -e "$file" ] || continue
  a= b= c= d= e= f= rest=
  if [ -f "$file" ] && [ ! -L "$file" ]; then read -r a b c d e f rest < "$file" || true; fi
  case "$a $b $c $d $e $f" in
    'ATTACH ROW POLICY tenant_only ON ctrlz.*') tenant=1 ;;
    'ATTACH ROW POLICY maintenance ON ctrlz.*') maintenance=1 ;;
    'ATTACH QUOTA reader '*) reader=1 ;;
    'ATTACH ROW POLICY '*) printf 'ROW POLICY %s %s %s\n' "$d" "$e" "$f" ;;
    'ATTACH SETTINGS PROFILE '*) printf 'SETTINGS PROFILE %s\n' "${d%;}" ;;
    'ATTACH '*) printf '%s %s\n' "$b" "${c%;}" ;;
    *) echo 'a file of the access directory that is no entity' ;;
  esac
done
[ "$tenant$maintenance$reader" = 111 ]
INSIDE
    ;;
  hub-peers)
    # The established connections of the node port in the hub's network namespace: the source addresses as the hub sees them (7).
    c=$(container hub)
    [ -n "$c" ] || die "hub has no container"
    pid=$(timeout 10 docker inspect --format '{{.State.Pid}}' "$c")
    case "$pid" in '' | 0 | *[!0-9]*) die "the hub is not running" ;; esac
    # The gateways of the hub's networks first, one `gateway ADDRESS` a line: this host's own connections come from there, over IPv4
    # or IPv6.
    timeout 10 docker inspect --format '{{range .NetworkSettings.Networks}}{{if .Gateway}}gateway {{.Gateway}}{{println}}{{end}}{{if .IPv6Gateway}}gateway {{.IPv6Gateway}}{{println}}{{end}}{{end}}' "$c"
    timeout 10 nsenter -t "$pid" -n ss -Htn state established '( sport = :9443 )'
    ;;
  time-clients)
    # What has asked this host for time (7).
    timeout 10 chronyc -n clients
    ;;
  hub-pin)
    # The pin the hub wrote on its public volume, read as the verb hub-pin of host-upgrade.sh reads it: the hub writes the file as the
    # container's user and root reads it, so no link is followed, only a plain file is opened, and for a few seconds.
    src=$(timeout 10 docker volume inspect --format '{{.Mountpoint}}' "${project}_hub_public") || die "the volume of the pin was not found"
    f="$src/hub_tls.spki"
    [ -n "$src" ] && [ ! -L "$src" ] && [ -f "$f" ] && [ ! -L "$f" ] || die "the hub has written no pin"
    timeout 10 dd if="$f" bs=256 count=1 iflag=nofollow status=none
    ;;
  image-id)
    # The id this host holds under a tag, nothing when it holds none.
    image_ok "$1"
    timeout 60 docker images -q --no-trunc "$1" || die "docker did not answer"
    ;;
  load)
    case "$1" in */images/*.tar) ;; *) die "not an image archive of a release" ;; esac
    [ -f "$1" ] || die "there is no such archive"
    timeout 900 docker load -q -i "$1" >/dev/null || die "the image was not loaded"
    ;;
  keep-images)
    # The image of every running container of the panel gets a tag of its own, SERVICE|IMAGE a line, so that nothing that prunes or
    # rebuilds can take away what the way back starts.
    ids=$(timeout 20 docker ps -q --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.oneoff=False") || die "docker did not answer"
    [ -n "$ids" ] || die "no container of the panel is running"
    list=$(timeout 30 docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}}|{{.Image}}' $ids) || die "docker did not answer"
    printf '%s\n' "$list" | while IFS='|' read -r service image; do
      case "$service" in '' | *[!a-z0-9_-]*) die "not a service name" ;; esac
      case "$image" in sha256:*) image_ok "$image" ;; *) die "not an image id" ;; esac
      timeout 30 docker tag "$image" "ctrlz/$service:pre-adopt" || die "an image was not tagged"
      echo "$service|$image"
    done
    ;;
  scratch-remove)
    # The containers first, then the directory, and both are tried whatever the other did: a daemon that does not answer must not keep
    # the passwords on the host. The exit says whether all of it is seen to be gone.
    rc=0
    drop_database || rc=1
    rm -rf -- "$base" || rc=1
    [ "$rc" = 0 ] || die "the scratch was not removed whole"
    ;;
  scratch-make)
    [ ! -e "$base" ] && [ ! -L "$base" ] || die "an earlier scratch is still there"
    umask 077
    mkdir "$base"
    chmod 0700 "$base"
    mkdir "$base/secrets" "$base/migrate" "$base/sock"
    for role in superuser migrator tenant hub compiler worker admin keytool domain_apply; do
      pw=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
      [ ${#pw} -eq 48 ] || die "no random password"
      printf '%s' "$pw" > "$base/secrets/pg_${role}_password"
    done
    unset pw
    cp "$base/secrets/pg_migrator_password" "$base/migrate/pg_migrator_password"
    # The containers read them as their own users through the two mounts; the 0700 directory above keeps everybody else out.
    chmod 0755 "$base/secrets" "$base/migrate"
    chmod 0444 "$base"/secrets/* "$base"/migrate/*
    chown 999:999 "$base/sock"
    chmod 0755 "$base/sock"
    ;;
  scratch-env)
    # Standard input has the settings of the database service of the release and the list of D82_ACK_TENANTS: names, numbers and tenant
    # ids, no secret. A line of another shape is left out.
    [ -d "$base/secrets" ] || die "there is no scratch"
    lines=$(cat)
    {
      printf '%s\n' "$lines" | grep -E '^CTRLZ_(DB_NAME|PG_[A-Z_]+)=[0-9A-Za-z.]*$' || true
      echo POSTGRES_USER=postgres
      echo POSTGRES_DB=postgres
      echo POSTGRES_PASSWORD_FILE=/run/secrets/pg_superuser_password
    } > "$base/pg.env"
    ack=$(printf '%s\n' "$lines" | sed -n 's/^D82_ACK_TENANTS=\([0-9a-f, -]*\)$/\1/p')
    {
      printf '%s\n' CTRLZ_DB_HOST=/var/run/postgresql CTRLZ_DB_PORT=5432 CTRLZ_DB_NAME=ctrlz CTRLZ_DB_SSLMODE=disable
      printf '%s\n' CTRLZ_ENV=production CTRLZ_KEK_DIR=/run/secrets GODEBUG=multipathtcp=0
      printf '%s\n' CTRLZ_DB_PASSWORD_FILE=/run/secrets/pg_migrator_password "CTRLZ_D82_ACK_TENANTS=$ack"
    } > "$base/migrate.env"
    ;;
  scratch-db)
    # scratch-db clean|copy IMAGE RELEASE_DIR. `clean` is a database as an install makes it, by the release's own first-start hook.
    # `copy` is a bare server for the live database, which brings its roles with it.
    kind=$1 image=$2 rel=$3
    case "$kind" in clean | copy) ;; *) die "clean or copy" ;; esac
    image_ok "$image"
    release_ok "$rel"
    [ -f "$base/pg.env" ] || die "there is no scratch"
    # No log driver, and the server does not print the row or the statement of an error: what fails over the live copy would otherwise
    # write rows of tenants to a file of Docker (the same two settings as the release's postgresql.conf).
    set --
    [ "$kind" = copy ] || set -- -v "$rel/deploy/compose/postgres/initdb:/docker-entrypoint-initdb.d:ro"
    # `docker run` is spelled out, so that the lint of images reads the subcommand and the --pull never of this call.
    timeout 120 docker run -d --pull never --name "$scratch" --network none --memory 512m --log-driver none \
      --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID --cap-add FOWNER --cap-add DAC_OVERRIDE \
      --security-opt no-new-privileges --security-opt "seccomp=$rel/deploy/compose/seccomp.json" \
      -v "$scratch:/var/lib/postgresql" -v "$base/sock:/var/run/postgresql" -v "$base/secrets:/run/secrets:ro" \
      -v "$rel/migrations/postgres/bootstrap:/ctrlz-bootstrap:ro" "$@" --env-file "$base/pg.env" "$image" postgres -c listen_addresses= \
      -c log_min_error_statement=panic -c log_error_verbosity=terse >/dev/null || die "the scratch database did not start"
    # The image first runs a server of its own for the hook, which answers on the socket too; only the last one is process 1.
    i=0
    until [ "$(timeout 10 docker exec "$scratch" cat /proc/1/comm 2>/dev/null)" = postgres ] &&
      timeout 10 docker exec -u postgres "$scratch" pg_isready -q -d postgres >/dev/null 2>&1; do
      i=$((i + 1))
      [ "$i" -lt 90 ] || die "the scratch database did not answer"
      sleep 1
    done
    ;;
  scratch-load)
    # The live database into the bare scratch, through pipes: no file of it is ever written. The roles come first, without passwords.
    live=$(container postgres)
    [ -n "$live" ] || die "postgres has no container"
    rm -f "$base/status"
    {
      if timeout 120 docker exec -u postgres "$live" pg_dumpall --globals-only --no-role-passwords 2>/dev/null; then echo ok > "$base/status"; fi
    } | sed '/^CREATE ROLE postgres;$/d' | timeout 120 docker exec -i -u postgres "$scratch" psql -X -q -v ON_ERROR_STOP=1 -d postgres >/dev/null 2>&1 ||
      die "the roles were not restored"
    [ -f "$base/status" ] || die "the roles of the live database were not read"
    rm -f "$base/status"
    {
      if timeout 600 docker exec -u postgres "$live" pg_dump -Fc -d ctrlz 2>/dev/null; then echo ok > "$base/status"; fi
    } | timeout 600 docker exec -i -u postgres "$scratch" pg_restore --exit-on-error --create -d postgres >/dev/null 2>&1 ||
      die "the live database was not restored"
    [ -f "$base/status" ] || die "the live database was not read"
    rm -f "$base/status"
    ;;
  scratch-counts)
    # The counts of 8 check 4, in the order of the host tool's list.
    scratch_sql 'SELECT (SELECT count(*) FROM ctrlz.tenants), (SELECT count(*) FROM ctrlz.users), (SELECT count(*) FROM ctrlz.endpoints),
      (SELECT count(*) FROM ctrlz.profiles), (SELECT count(*) FROM ctrlz.nodes), (SELECT count(*) FROM ctrlz.sessions),
      (SELECT count(*) FROM ctrlz.webauthn_credentials), (SELECT count(*) FROM ctrlz.api_tokens)' || die "the scratch was not counted"
    ;;
  scratch-repair)
    in_scratch sh /ctrlz-bootstrap/repair.sh >/dev/null || die "bootstrap-repair failed"
    ;;
  scratch-migrate)
    # scratch-migrate IMAGE RELEASE_DIR: the release's one-off, as the window runs it. What it prints can quote a row, so of a failure
    # only the file of the migration goes out, and the tenant ids of the D82 gate, which the operator has to name in .env.
    image_ok "$1"
    release_ok "$2"
    [ -f "$base/migrate.env" ] || die "there is no scratch"
    timeout 30 docker rm -f "$scratch_job" >/dev/null 2>&1 || true
    if out=$(timeout 300 docker run --rm --pull never --name "$scratch_job" --network none --memory 128m --read-only --cap-drop ALL --log-driver none \
      --security-opt no-new-privileges --security-opt "seccomp=$2/deploy/compose/seccomp.json" \
      -v "$base/sock:/var/run/postgresql" -v "$base/migrate:/run/secrets:ro" \
      --env-file "$base/migrate.env" "$1" migrate 2>&1); then
      :
    else
      printf '%s\n' "$out" | grep -oE '[0-9]{4}_[a-z0-9_]+\.sql' | tail -n 1 | sed 's/^/failed-migration /'
      printf '%s\n' "$out" | grep -F D82_ACK_TENANTS | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | sort -u | sed 's/^/d82-tenant /'
      die "migrate failed"
    fi
    ;;
  scratch-dump)
    in_scratch pg_dump --schema-only --create -d ctrlz || die "the schema was not dumped"
    ;;
  scratch-roles)
    in_scratch pg_dumpall --roles-only --no-role-passwords || die "the roles were not dumped"
    ;;
  scratch-db-remove)
    drop_database || die "the scratch database was not removed"
    ;;
  *)
    die "not a verb of host-adopt.sh"
    ;;
esac
