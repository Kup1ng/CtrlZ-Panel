#!/bin/sh
# Builds and starts the old layout of the live panel on a throw-away CI runner, so that a conversion (spec p7-panel-convert, D174)
# can be proved against it: the tree of commit 09ed8b57 in /opt/ctrlz with its images and secrets, the hand-made host layer of
# old-host/ (two nftables tables, their loader, check and units, Docker's drop-in, chrony), the stack of
# deploy/compose/docker-compose.yml with one .env, and a few rows of two tenants to compare afterwards.
#
#   sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT sh scripts/adoptlab/old-layout.sh OLD_REF [VALUES_FILE]
#
# OLD_REF names the old tree: a ref of this repository or of its origin (the branch that holds the published tree of 09ed8b57).
# VALUES_FILE replaces placeholders of old-host/ with NAME=value lines; a lab that enrols its own nodes gives their addresses here.
# Running it again on the same machine with the same OLD_REF rebuilds nothing, keeps the secrets and the rows, and checks again.
# It prints one "ok NAME" or "FAIL NAME" line per check and ends with 1 when a check failed.
#
# It replaces the firewall, the time service, /etc/nftables.conf and Docker's settings of the machine it runs on. So it runs on a
# GitHub-hosted runner and nowhere else.
set -eu
umask 022

die() { echo "old-layout: $*" >&2; exit 1; }
say() { echo "old-layout: $*"; }

# The refusals come first: before a file is read, a command of the system is run or anything is written.
# The panel machine of the VM lab (scripts/vmlab/adopt-guest.sh) is as throw-away as a runner and says so in a file of its own.
if { [ "${GITHUB_ACTIONS:-}" != true ] || [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ]; } && [ "$(cat /etc/vmlab-machine 2>/dev/null)" != adopt ]; then
  die "this is not a GitHub-hosted runner; the script replaces the firewall, chrony and Docker's settings of the machine and runs nowhere else"
fi
[ "$(id -u)" = 0 ] || die "it needs root: run it with sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT"
. /etc/os-release
[ "$ID $VERSION_ID" = "ubuntu 24.04" ] || die "the old panel runs on Ubuntu 24.04, this is $ID $VERSION_ID"
if [ $# -lt 1 ] || [ $# -gt 2 ]; then
  echo "usage: old-layout.sh OLD_REF [VALUES_FILE]" >&2
  exit 2
fi
ref=$1
overrides=${2:-}

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
layer="$here/old-host"
. "$layer/files.sh"

state=/var/lib/ctrlz-adoptlab
tree=/opt/ctrlz
compose_dir="$tree/deploy/compose"
# A panel that this script did not make is somebody's panel.
if [ ! -f "$state/commit" ] && { [ -e "$tree" ] || [ -e /etc/ctrlz ]; }; then
  die "$tree or /etc/ctrlz exists and was not made by this script"
fi
install -d -m 0755 "$state"

# The old tree --------------------------------------------------------------------------------------------------------------
gitc() { git -c 'safe.directory=*' "$@"; }
[ -d "$state/old.git" ] || gitc init -q --bare "$state/old.git"
if gitc -C "$repo" rev-parse -q --verify "$ref^{commit}" >/dev/null; then
  gitc -C "$state/old.git" fetch -q --no-tags --update-shallow "$repo" "$(gitc -C "$repo" rev-parse "$ref^{commit}")"
else
  gitc -C "$state/old.git" fetch -q --no-tags --depth 1 "$(gitc -C "$repo" remote get-url origin)" "$ref"
fi
commit=$(gitc -C "$state/old.git" rev-parse 'FETCH_HEAD^{commit}')
if [ -f "$state/commit" ] && [ "$(cat "$state/commit")" != "$commit" ]; then
  die "this machine holds the old layout of another commit; it is built once per runner"
fi
echo "$commit" > "$state/commit"
install -d -m 0755 "$tree"
# tar.umask: without it git writes the archive group-writable, and root's tar keeps that.
gitc -c tar.umask=0022 -C "$state/old.git" archive "$commit" | tar -x -C "$tree"
[ -f "$compose_dir/docker-compose.yml" ] || die "$ref holds no deploy/compose/docker-compose.yml"

# Packages ------------------------------------------------------------------------------------------------------------------
if ! command -v nft >/dev/null || ! command -v chronyd >/dev/null; then
  apt-get update -q >/dev/null
  apt-get install -y -q nftables chrony >/dev/null
fi

# The values of the placeholders ----------------------------------------------------------------------------------------------
uplink=$(ip -4 route show default | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }')
[ -n "$uplink" ] || die "the machine has no IPv4 default route"
router=$(ip -6 route show default | awk '{ for (i = 1; i < NF; i++) if ($i == "via") { print $(i + 1); exit } }')
mac=""
if [ -n "$router" ]; then
  mac=$(ip -6 neigh show "$router" dev "$uplink" | awk '{ for (i = 1; i < NF; i++) if ($i == "lladdr") { print $(i + 1); exit } }')
fi
# A runner without IPv6 still loads the two rules that name the router; they then match nothing.
[ -n "$router" ] || router=fe80::1
[ -n "$mac" ] || mac=02:00:00:00:00:01
# The resolver of the runner itself. Never a loopback one: Docker would reach it past the firewall and the worker refuses it.
dns=$(awk '$1 == "nameserver" && $2 !~ /^127\./ && $2 !~ /:/ { print $2; exit }' /run/systemd/resolve/resolv.conf 2>/dev/null || true)
[ -n "$dns" ] || dns=192.0.2.53
# Node and private addresses are of the documentation ranges: no machine of them exists until a lab gives its own.
cat > "$state/values" <<VALUES
UPLINK_IF=$uplink
PRIV_IF=ctz-priv
ROUTER6_LL=$router
ROUTER6_MAC=$mac
NODE1_MAIN4=198.51.100.101
NODE2_MAIN4=198.51.100.103
NODE1_PROXY4=198.51.100.102
NODE2_PROXY4=198.51.100.104
NODE1_FREE4=198.51.100.121
NODE2_FREE4=198.51.100.122
NODE1_PRV4=192.0.2.11
NODE2_PRV4=192.0.2.12
PANEL_PRV4=192.0.2.7
PRV_NET4=192.0.2.0/24
CADDY_BRIDGE4=192.0.2.2
PANEL_HOST=panel.localhost
ADMIN_HOST=admin.localhost
HUB_HOST=localhost
CLAIM_HOST=verify.localhost
WORKER_DNS1=$dns
VALUES
if [ -n "$overrides" ]; then
  # A value goes into a sed program, so it holds nothing that could end or extend a substitution.
  if grep -Evq '^([A-Z0-9_]+=[A-Za-z0-9.:_/,-]+|#.*)?$' "$overrides"; then
    die "$overrides holds a line that is not NAME=value of letters, digits and . : _ / , -"
  fi
  grep -E '^[A-Z]' "$overrides" >> "$state/values" || true
fi
# The last line of a name wins, so an override replaces the default.
value() { awk -F= -v name="$1" '$1 == name { v = $2 } END { print v }' "$state/values"; }
program=$(awk -F= '{ v[$1] = $2 } END { for (name in v) printf "s|%%%%%s%%%%|%s|g\n", name, v[name] }' "$state/values")

# fill SRC DST MODE writes SRC with every placeholder replaced, as root's file of that mode.
fill() {
  filled=$(mktemp "$state/fill.XXXXXX")
  sed -e "$program" "$1" > "$filled"
  if grep -q '%%[A-Z0-9_]*%%' "$filled"; then die "a placeholder of $1 has no value"; fi
  install -D -o root -g root -m "$3" "$filled" "$2"
  rm -f "$filled"
}

# Docker as the live server has it: no daemon.json. The runner's own is kept aside, and Docker restarts before anything is built.
if [ -e /etc/docker/daemon.json ]; then
  mv /etc/docker/daemon.json "$state/daemon.json.runner"
  systemctl restart docker
fi

# The images ------------------------------------------------------------------------------------------------------------------
# build TAG DOCKERFILE CONTEXT: once per old commit. The build uses the host's network, because the firewall installed below
# (and on a second run already loaded) lets nothing out of docker0.
build() {
  have=$(docker image inspect --format '{{ index .Config.Labels "ctrlz.adoptlab.commit" }}' "$1" 2>/dev/null || true)
  [ "$have" = "$commit" ] && return 0
  say "building $1"
  docker build -q --network host --label "ctrlz.adoptlab.commit=$commit" -t "$1" -f "$2" "$3" >/dev/null
}
build ctrlz/panel:dev "$tree/deploy/docker/Dockerfile" "$tree"
# The dashboards cannot be built without the HeroUI token, so a stand-in on the node image of the old web.Dockerfile takes both names.
node_image=$(awk '$1 == "FROM" && $2 ~ /^node:.*@sha256:/ { print $2; exit }' "$tree/deploy/docker/web.Dockerfile")
[ -n "$node_image" ] || die "the old web.Dockerfile names no pinned node image"
standin="$state/web-standin"
install -d -m 0755 "$standin"
install -m 0644 "$here/web-standin.mjs" "$standin/server.mjs"
printf 'FROM %s\nCOPY server.mjs /app/server.mjs\nUSER 65532:65532\nCMD ["node", "/app/server.mjs"]\n' "$node_image" > "$standin/Dockerfile"
build ctrlz/web-panel:dev "$standin/Dockerfile" "$standin"
build ctrlz/web-admin:dev "$standin/Dockerfile" "$standin"

# The secrets and the environment file ---------------------------------------------------------------------------------------
sh "$tree/scripts/gen-secrets.sh" >/dev/null
# The leftovers of earlier layouts that the server holds beside those (files.sh), as it holds them: 49 bytes, mode 0444.
# Only when absent, so that a second run keeps them.
for name in $LEFTOVER_SECRETS; do
  [ -e "$tree/secrets/$name" ] && continue
  ( umask 077; openssl rand -hex 24 > "$tree/secrets/$name" )
  chmod 0444 "$tree/secrets/$name"
done
fill "$layer/compose.env" "$compose_dir/.env" 0600
# Some hosted runners hold 127.0.0.2:443 with a process of their own (outbound-proxy), and then 0.0.0.0:443 cannot be published
# (run 51633492234). On such a runner, and only there, the stack publishes 443 on 127.0.0.1 alone, which is where this script and
# the lab ask for the pages; 80 and 9443 stay as on the server, so a probe from outside still has an open port to find closed.
if ss -Hltn 'sport = :443' | awk '$4 !~ /^(0\.0\.0\.0|\*|\[::\]|127\.0\.0\.1):443$/ { found = 1 } END { exit !found }'; then
  echo "old-layout: this runner holds 443 on an address of its own, so 443 is published on 127.0.0.1 only"
  sed -i 's/^CTRLZ_HTTPS_PORT=443$/CTRLZ_HTTPS_PORT=127.0.0.1:443/' "$compose_dir/.env"
fi
[ -e "$compose_dir/.env.domain-apply.lock" ] || ( umask 077; : > "$compose_dir/.env.domain-apply.lock" )

# The host directories of the old stack (p6-ops 3.3).
install -d -o 65532 -g 65532 -m 0755 /srv/ctrlz/bundles /srv/ctrlz/catalog /srv/ctrlz/geoip
install -d -o root -g 65532 -m 0750 /srv/ctrlz/inbox
install -d -o 65532 -g 65532 -m 0750 /srv/ctrlz/hostfw
install -d -o root -g root -m 0755 /etc/ctrlz /etc/ctrlz/trust /var/lib/ctrlz-host
# The hub writes the NTS leaf here and chrony reads it by its group.
install -d -o 65532 -g _chrony -m 2750 /etc/chrony/ctrlz-nts

# The host layer -------------------------------------------------------------------------------------------------------------
systemctl stop ctrlz-firewall.timer 2>/dev/null || true
install -d -m 0755 /etc/chrony/ctrlz-nodes.d /etc/chrony/ctrlz-sources.d
# A here-document, not a pipe: a failure inside the loop has to end the script. A file that is the server's byte for byte is copied
# as it is, so that nothing in it is ever read as a placeholder.
while read -r name destination mode kind _; do
  [ -n "$name" ] || continue
  if [ "$kind" = exact ]; then
    install -D -o root -g root -m "$mode" "$layer/$name" "$destination"
  else
    fill "$layer/$name" "$destination" "$mode"
  fi
done <<FILES
$HOST_FILES
FILES
systemd-tmpfiles --create /etc/tmpfiles.d/ctrlz-firewall.conf
systemctl mask nftables.service >/dev/null 2>&1
systemctl daemon-reload
systemctl restart chrony
systemctl enable -q ctrlz-firewall-boot.service ctrlz-firewall.service ctrlz-firewall.timer
systemctl restart ctrlz-firewall-boot.service ctrlz-firewall.service
# What "fw-tools.sh confirm" of the server leaves: the confirmed copy and the listings the drift check compares against.
install -m 0600 /etc/ctrlz/firewall.nft /var/lib/ctrlz-host/firewall.good.nft
for table in ctrlz ctrlz_panel; do
  nft -s list table inet "$table" > "/var/lib/ctrlz-host/firewall.$table.listing"
  chmod 0644 "/var/lib/ctrlz-host/firewall.$table.listing"
done
systemctl start ctrlz-firewall.timer
# The drop-in runs the loader before Docker starts, from now on as on the server.
systemctl restart docker
docker info >/dev/null
# Docker sets this when it turns forwarding on itself, as on the server; on a runner image forwarding may be on already.
iptables -P FORWARD DROP
ip6tables -P FORWARD DROP

# The stack ------------------------------------------------------------------------------------------------------------------
# From the directory of the Compose file, as the server's project was started, so its labels name the same files.
cd "$compose_dir"
# The services that stay up; caddy-init and the two migrations run once and end.
services="admin api caddy clickhouse hub postgres valkey-admin valkey-api web-admin web-panel worker"
running() {
  docker compose ps -a --format '{{.Service}} {{.State}} {{.Health}}' |
    awk -v name="$1" '$1 == name && $2 == "running" && ($3 == "" || $3 == "healthy") { found = 1 } END { exit !found }'
}
stack_is_up() {
  for service in $services; do
    running "$service" || return 1
  done
  # The ClickHouse tables are made by a one-shot that no service waits for, and the rows below need them.
  docker compose ps -a --format '{{.Service}} {{.State}} {{.ExitCode}}' |
    awk '$1 == "migrate-analytics" && $2 == "exited" && $3 == "0" { found = 1 } END { exit !found }'
}
stack_failed() {
  docker compose ps -a >&2 || true
  for service in $services migrate migrate-analytics; do
    # Caddy's log could hold request lines.
    [ "$service" = caddy ] || running "$service" || docker compose logs --no-color --tail 30 "$service" >&2 || true
  done
  die "the old stack did not come up"
}
# Not "up --wait": on this tree it fails at random on a healthy stack, because a one-shot that nothing waits for ends meanwhile.
docker compose up -d --no-build || stack_failed
waited=0
until stack_is_up; do
  [ "$waited" -lt 900 ] || stack_failed
  sleep 5
  waited=$((waited + 5))
done

# The hub writes the NTS leaf at its first start and chrony reads it only at its own: restart it once the leaf is there.
waited=0
while [ ! -s /etc/chrony/ctrlz-nts/nts.crt ] || [ ! -s /etc/chrony/ctrlz-nts/nts.key ]; do
  [ "$waited" -lt 120 ] || break
  sleep 3
  waited=$((waited + 3))
done
systemctl restart chrony

# The web certificate's renewal -----------------------------------------------------------------------------------------------
# The live server has the script and three units. These are this repository's, not the server's (old-host/README.md): the new
# script is installed there before the window, and the conversion stops, disables and later enables the timer.
install -m 0700 -o root -g root "$repo/deploy/host/ctrlz-acme-renew" /usr/local/sbin/ctrlz-acme-renew
install -m 0644 -o root -g root "$repo/deploy/host/systemd/ctrlz-acme-renew.service" "$repo/deploy/host/systemd/ctrlz-acme-renew.timer" \
  "$repo/deploy/host/systemd/ctrlz-acme-recover.service" /etc/systemd/system/
# The timer is on, as on the server, and can never fire: a runner must place no order at a CA. Clearing OnCalendar alone would
# leave a timer with no trigger, which systemd refuses to load.
install -d -m 0755 /etc/systemd/system/ctrlz-acme-renew.timer.d
cat > /etc/systemd/system/ctrlz-acme-renew.timer.d/adoptlab.conf <<'TIMER'
[Timer]
OnCalendar=
OnCalendar=2099-01-01 00:00:00
RandomizedDelaySec=0
Persistent=false
TIMER
systemctl daemon-reload
systemctl enable -q ctrlz-acme-renew.timer ctrlz-acme-recover.service
systemctl restart ctrlz-acme-renew.timer
install -d -m 0700 /var/lib/ctrlz-acme

# The rows ---------------------------------------------------------------------------------------------------------------------
# psql inside the container as the superuser, over its own socket; the statements on standard input.
pg() { docker compose exec -T -u postgres postgres psql -X -d ctrlz -v ON_ERROR_STOP=1 -At -f -; }
# A scalar query; 0 when the database could not be asked, so that a check fails instead of the script.
count() { echo "$1" | pg 2>/dev/null || echo 0; }
tenants="'00000000-0000-7000-8000-0000000a0001','00000000-0000-7000-8000-0000000b0001'"
planted=$(echo "SELECT count(*) FROM ctrlz.tenants WHERE id IN ($tenants)" | pg)
if [ "$planted" = 0 ]; then
  # A certificate of its own, so the row holds a real chain. The key is thrown away with the directory.
  made=$(mktemp -d "$state/cert.XXXXXX")
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 90 -subj /CN=panel.localhost \
    -keyout "$made/key" -out "$made/chain" 2>/dev/null
  chain=$(cat "$made/chain")
  rm -rf "$made"
  docker compose exec -T -u postgres postgres psql -X -q -d ctrlz -v ON_ERROR_STOP=1 --single-transaction -v "chain=$chain" -f - < "$here/old-seed.sql"
fi
# clickhouse-client inside the container as ctrlz_migrator, the SQL on standard input. The password goes from its file to a
# config file in the container's memory, never to a command line or a variable of a process (as deploy/compose/clickhouse/client.sh).
ch() {
  docker compose exec -T clickhouse sh -c 'umask 077; d=$(mktemp -d /dev/shm/adoptlab.XXXXXX); trap "rm -rf $d" EXIT
    printf "<config><user>ctrlz_migrator</user><password>%s</password></config>\n" "$(cat /run/secrets/clickhouse_migrator_password)" > "$d/client.xml"
    clickhouse-client --config-file "$d/client.xml" --multiquery'
}
ch_rows() {
  echo "SELECT count() FROM ctrlz.dns_raw WHERE tenant_id = toUUID('$1')" | ch 2>/dev/null || echo 0
}
for tenant in a b; do
  id="00000000-0000-7000-8000-0000000${tenant}0001"
  [ "$(ch_rows "$id")" = 0 ] || continue
  ch <<SQL
INSERT INTO ctrlz.dns_raw (tenant_id, ts, row_id, endpoint_id, profile_id, qname_norm, qtype, action, decision_stage, ref_kind, protocol, ttl_days, ttl_months)
SELECT toUUID('$id'), now() - number * 60, number, toUUID('00000000-0000-7000-8000-0000000${tenant}0005'),
  toUUID('00000000-0000-7000-8000-0000000${tenant}0004'), concat('seed', toString(number), '.example.test'), 1, 'bypass', 'default', 'default', 'doh', 30, 1
FROM numbers(100);
SQL
done

# The checks ---------------------------------------------------------------------------------------------------------------
failed=0
ok() { echo "ok $1"; }
bad() { echo "FAIL $1: $2"; failed=1; }
# note TEXT: a line of the log from inside a check, whose own output goes nowhere.
exec 3>&1
note() { echo "note $*" >&3; }
# check NAME WHAT_IS_WRONG COMMAND... A failed check shows the last lines of what its commands said as errors, not what they printed.
check() {
  check_name=$1
  check_wrong=$2
  shift 2
  if "$@" >/dev/null 2>"$state/check.err"; then
    ok "$check_name"
  else
    bad "$check_name" "$check_wrong"
    tail -n 15 "$state/check.err" | cut -c1-300 | sed 's/^/  | /'
  fi
}
sha_is() { [ "$(sha256sum "$1" 2>/dev/null | cut -d' ' -f1)" = "$2" ]; }
tree_is_the_servers() {
  sha_is "$compose_dir/docker-compose.yml" dc1657df4c3cd53e23c120698da048941b9c9ed23915d77c4199a9bd8f4c186a &&
    sha_is "$compose_dir/caddy/Caddyfile" 276ba8c9b0ad378f810aaf9766c2bf489dd17426274995abcc109008dc0a8ff2 &&
    sha_is "$compose_dir/postgres/entrypoint.sh" acfe70fd254612dae1a436537158ae0512de190995893f285a3b2bbe45fb2c97 &&
    sha_is "$compose_dir/profiles/small.env" bb464caa8961c5c1e4f79995967268bdfacd6c2983099002775735dda1e9c941
}
images_built() {
  for image in ctrlz/panel:dev ctrlz/web-panel:dev ctrlz/web-admin:dev; do
    [ "$(docker image inspect --format '{{ index .Config.Labels "ctrlz.adoptlab.commit" }}' "$image")" = "$commit" ] || return 1
  done
}
# Every file the repository holds byte for byte must be the server's on this machine too.
exact_files_are_the_servers() {
  while read -r name destination mode kind sum; do
    [ "$kind" = exact ] || continue
    sha_is "$destination" "$sum" || { echo "$destination differs" >&2; return 1; }
  done <<FILES
$HOST_FILES
FILES
}
exited_but_active() {
  [ "$(systemctl show -p ActiveState --value "$1")" = active ] && [ "$(systemctl show -p SubState --value "$1")" = exited ]
}
firewall_units() {
  exited_but_active ctrlz-firewall-boot.service && exited_but_active ctrlz-firewall.service &&
    systemctl is-active --quiet ctrlz-firewall.timer
}
drift_check() {
  /usr/local/sbin/ctrlz-firewall-check && grep -q '"result":"ok"' /var/lib/ctrlz-host/firewall.json
}
nftables_masked() { [ "$(systemctl is-enabled nftables.service 2>/dev/null)" = masked ]; }
docker_drop_in() { systemctl show -p DropInPaths --value docker.service | grep -q 'ctrlz-firewall\.conf'; }
chrony_serves() {
  systemctl is-active --quiet chrony && ss -lun | grep -Eq ':123[[:space:]]' &&
    chronyc -n accheck "$(value NODE1_MAIN4)" | grep -q '208 ' && chronyc -n accheck "$(value NODE2_PRV4)" | grep -q '208 '
}
nts_listens() { ss -ltn | grep -Eq ':4460[[:space:]]'; }
hub_listens() { ss -ltn | grep -Eq ':9443[[:space:]]'; }
secrets_private() {
  [ "$(stat -c '%u %a' "$tree/secrets")" = "0 700" ] && [ "$(stat -c '%u %a %s' "$tree/secrets/kek_root")" = "0 400 32" ]
}
secrets_as_on_the_server() {
  have=$(ls -A "$tree/secrets" | sort)
  want=$(echo "$SECRET_NAMES" | tr ' ' '\n' | sort)
  [ "$have" = "$want" ]
}
env_one_resolver() {
  [ "$(stat -c %a "$compose_dir/.env")" = 600 ] && [ "$(grep -c '^CTRLZ_WORKER_DNS' "$compose_dir/.env")" = 1 ]
}
page() { [ "$(curl -sk --max-time 20 --resolve "$1:443:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$1/fa/login")" = 200 ]; }

check old-tree "the files of $tree are not those of the server's tree" tree_is_the_servers
check images "an image is missing or of another commit" images_built
check host-files "an installed file is not the server's" exact_files_are_the_servers
check firewall-closed "a table is missing or does not drop by policy" /usr/local/lib/ctrlz/fw-load verify
check firewall-units "the boot and load units are not active (exited) or the timer is not running" firewall_units
check firewall-drift "the drift check does not say ok (journal and /var/lib/ctrlz-host/firewall.json)" drift_check
check nftables-masked "nftables.service is not masked" nftables_masked
check docker-drop-in "docker.service has no ctrlz-firewall.conf drop-in" docker_drop_in
check chrony "chrony does not serve time to the node addresses" chrony_serves
check nts "nothing listens on TCP 4460" nts_listens
check hub-port "nothing listens on TCP 9443" hub_listens
for service in $services; do
  check "container-$service" "not running or not healthy" running "$service"
done
check secrets-modes "the secrets directory or kek_root has another owner, mode or size" secrets_private
check secrets-names "the secret files are not the 47 of the server" secrets_as_on_the_server
check dot-env "the .env is not private or does not hold exactly one resolver line" env_one_resolver
check page-panel "https://panel.localhost/fa/login does not answer 200" page "$(value PANEL_HOST)"
check page-admin "https://admin.localhost/fa/login does not answer 200" page "$(value ADMIN_HOST)"
two_tenants() {
  [ "$(count "SELECT count(*) FROM ctrlz.tenants WHERE id IN ($tenants)")" = 2 ] &&
    for table in users sessions webauthn_credentials api_tokens profiles endpoints; do
      [ "$(count "SELECT count(DISTINCT tenant_id) FROM ctrlz.$table WHERE tenant_id IN ($tenants)")" = 2 ] || return 1
    done
}
node_row() { [ "$(count "SELECT count(*) FROM ctrlz.nodes WHERE id = '00000000-0000-7000-8000-0000000c0001'")" = 1 ]; }
certificate_row() { [ "$(count "SELECT count(*) FROM ctrlz.certificates WHERE kind = 'panel' AND state = 'retired'")" -ge 1 ]; }
analytics_rows() {
  [ "$(ch_rows 00000000-0000-7000-8000-0000000a0001)" -gt 0 ] && [ "$(ch_rows 00000000-0000-7000-8000-0000000b0001)" -gt 0 ]
}
check seed-tenants "the rows of the two tenants are not all there" two_tenants
check seed-node "the node row is missing" node_row
check seed-certificate "the certificate row is missing" certificate_row
check seed-analytics "ClickHouse holds no rows of one of the two tenants" analytics_rows

# The VM lab wants the old panel alone: what follows takes it down and up again to prove the verbs, which job G has done.
if [ "${ADOPTLAB_VERB_CHECKS:-yes}" = no ]; then
  [ "$failed" -eq 0 ] || die "the old layout is not as the live server runs it"
  say "the old layout of $commit is up"
  exit 0
fi

# The reads of `ctrlz adopt check` (internal/hostops/adoptscript) against the real old stack. A stub cannot say whether docker, the
# database at the old schema, ClickHouse and the hub's namespace answer these words; each pattern is what the Go side parses.
adopt_verb() { sh "$repo/internal/hostops/adoptscript/host-adopt.sh" "$1"; }
adopt_stack() {
  out=$(adopt_verb stack) && echo "$out" | grep -Eq '^postgres\|running\|healthy\|' &&
    echo "$out" | grep -Eq '^clickhouse\|running\|healthy\|clickhouse/clickhouse-server:[^@]+@sha256:[0-9a-f]{64}$'
}
adopt_volumes() { [ "$(adopt_verb volumes | grep -Ec '^[a-z_]+\|[0-9]+\|/')" = 10 ]; }
adopt_nodes() { adopt_verb db-nodes | awk -F'|' 'NF == 10 && $1 == "00000000-0000-7000-8000-0000000c0001" { n++ } END { exit n != 1 }'; }
# A node's name is an admin's free text: the database sends one line a node, printable ASCII alone and no field separator in the name.
adopt_node_name() {
  printf '%s\n' "UPDATE ctrlz.nodes SET name = E'a\\nb|c\\x1b' WHERE slot = 4;" | pg || return 1
  rc=0
  out=$(adopt_verb db-nodes) || rc=$?
  printf '%s\n' "UPDATE ctrlz.nodes SET name = 'adoptlab-seed' WHERE slot = 4;" | pg || return 1
  [ "$rc" = 0 ] && [ "$(printf '%s\n' "$out" | wc -l)" = 1 ] &&
    printf '%s\n' "$out" | awk -F'|' 'NF == 10 && $10 == "a?b?c?" { n++ } END { exit n != 1 }'
}
# Nothing on a fresh install, and what is planted is named: the database reads its own files and its own list here.
adopt_db_foreign() {
  [ "$(adopt_verb db-foreign)" = "" ] || return 1
  printf '%s\n' "ALTER SYSTEM SET log_min_duration_statement = 5000;" "CREATE DATABASE adoptlab_other;" | pg || return 1
  rc=0
  out=$(adopt_verb db-foreign) || rc=$?
  printf '%s\n' "ALTER SYSTEM RESET log_min_duration_statement;" "DROP DATABASE adoptlab_other;" | pg || return 1
  [ "$rc" = 0 ] && [ "$out" = "$(printf '%s\n' 'database|adoptlab_other' 'setting|log_min_duration_statement')" ]
}
# The server's own files: nothing beside what access.sql made, and then two planted policies are named, one of them under the name of
# the tenant's on a single table. The migrator of the old stack holds the grants to make them, as the one who took its password would.
adopt_ch_access() {
  [ "$(adopt_verb ch-access)" = "" ] || return 1
  echo "CREATE ROW POLICY adoptlab_open ON ctrlz.* FOR SELECT USING 1 TO ctrlz_api;
CREATE ROW POLICY tenant_only ON ctrlz.dns_raw FOR SELECT USING 1 TO ctrlz_api;" | ch || return 1
  rc=0
  out=$(adopt_verb ch-access) || rc=$?
  echo "DROP ROW POLICY adoptlab_open ON ctrlz.*; DROP ROW POLICY tenant_only ON ctrlz.dns_raw;" | ch || return 1
  [ "$rc" = 0 ] && [ "$(printf '%s\n' "$out" | sort)" = "$(printf '%s\n' 'ROW POLICY adoptlab_open ON ctrlz.*' 'ROW POLICY tenant_only ON ctrlz.dns_raw')" ]
}
adopt_hold() { adopt_verb db-hold | grep -Eq '^[tf]\|[tf]\|[tf]$'; }
# The old tree's own count of ClickHouse migrations is the version its data is at.
adopt_ch_version() { [ "$(adopt_verb ch-version)" = "$(ls "$tree"/migrations/clickhouse/[0-9]*.sql | wc -l)" ]; }
# One connection to the node port from another container, held while the verb looks, so that a real `ss` in the hub's namespace gives a
# line to read: ADDRESS:PORT last, as adoptPeers parses it. Both gateways of the hub's network must be named.
adopt_hub_peers() {
  docker compose exec -T postgres bash -c 'exec 3<>/dev/tcp/hub/9443 && sleep 20' >/dev/null 2>&1 &
  dialer=$!
  sleep 5
  rc=0
  out=$(adopt_verb hub-peers) || rc=$?
  kill "$dialer" 2>/dev/null || true
  wait "$dialer" 2>/dev/null || true
  [ "$rc" = 0 ] && printf '%s\n' "$out" | grep -Eq '^gateway [0-9.]+$' && printf '%s\n' "$out" | grep -Eq '^gateway [0-9a-f]*:[0-9a-f:]+$' &&
    printf '%s\n' "$out" | awk '$1 != "gateway" && NF >= 4 && $NF ~ /^(\[[0-9a-f:.]+\]|[0-9.]+):[0-9]+$/ { n++ } END { exit n < 1 }'
}
adopt_hub_pin() {
  [ "$(adopt_verb hub-pin)" = "$(openssl pkey -in "$tree/secrets/hub_tls_key" -pubout -outform der | openssl dgst -sha256 -binary | base64)" ]
}
check adopt-stack "the verb stack does not list the running services" adopt_stack
check adopt-volumes "the verb volumes does not give the ten volumes with a size and a path" adopt_volumes
check adopt-db-nodes "the verb db-nodes does not read the node row of the old schema" adopt_nodes
check adopt-node-name "the verb db-nodes lets a line break, a separator or an escape of a node's name out" adopt_node_name
check adopt-db-foreign "the verb db-foreign does not name a setting of ALTER SYSTEM and a database of another name" adopt_db_foreign
check adopt-ch-access "the verb ch-access does not name exactly the planted row policies of ClickHouse" adopt_ch_access
check adopt-db-enrolments "the verb db-enrolments fails on the old schema" adopt_verb db-enrolments
check adopt-db-hold "the verb db-hold does not answer for the three rights" adopt_hold
check adopt-ch-version "the verb ch-version does not give the version of the data" adopt_ch_version
check adopt-hub-peers "the verb hub-peers does not reach the hub's namespace" adopt_hub_peers
check adopt-time-clients "the verb time-clients fails" adopt_verb time-clients
check adopt-hub-pin "the verb hub-pin does not give the pin of hub_tls_key" adopt_hub_pin

# The verbs of `prepare` that change the host, against a real docker and this stack: the tags of the way back, and the scratch of a
# rehearsal. Its database runs this repository's first-start hook and repair files, its one-off the old panel image, so the mounts,
# the limits, the socket and the two pipes are proved; what the release's own migrate does is asked by the unit tests of the migrations.
adopt_do() { sh "$repo/internal/hostops/adoptscript/host-adopt.sh" "$@"; }
# Its output is taken whole first: a `grep -q` on the pipe leaves at its first match, the verb then dies on its next line, and the
# images it had not reached stay without the tag (runs 51640442618 and 51645029395).
adopt_keep_images() {
  kept=$(adopt_do keep-images) || return 1
  for service in $services; do
    printf '%s\n' "$kept" | grep -q "^$service|sha256:" && docker image inspect "ctrlz/$service:pre-adopt" || return 1
  done
}
adopt_scratch() {
  image=$(docker inspect --format '{{.Image}}' "$(docker compose ps -q postgres)") &&
    adopt_do scratch-db "$1" "$image" "$repo"
}
count_rows='SELECT (SELECT count(*) FROM ctrlz.tenants), (SELECT count(*) FROM ctrlz.users), (SELECT count(*) FROM ctrlz.endpoints),
  (SELECT count(*) FROM ctrlz.profiles), (SELECT count(*) FROM ctrlz.nodes), (SELECT count(*) FROM ctrlz.sessions),
  (SELECT count(*) FROM ctrlz.webauthn_credentials), (SELECT count(*) FROM ctrlz.api_tokens);'
adopt_clean() {
  adopt_do scratch-remove && adopt_do scratch-make && printf 'CTRLZ_DB_NAME=ctrlz\n' | adopt_do scratch-env && adopt_scratch clean &&
    adopt_do scratch-migrate ctrlz/panel:dev "$repo" && [ "$(adopt_do scratch-counts)" = '0|0|0|0|0|0|0|0' ] &&
    adopt_do scratch-db-remove
}
adopt_copy() {
  live=$(printf '%s\n' "$count_rows" | pg) && adopt_scratch copy && adopt_do scratch-load && [ "$(adopt_do scratch-counts)" = "$live" ] &&
    adopt_do scratch-repair && adopt_do scratch-migrate ctrlz/panel:dev "$repo" && [ "$(adopt_do scratch-counts)" = "$live" ] &&
    adopt_do scratch-dump | grep -q '^CREATE TABLE ctrlz.tenants ' && adopt_do scratch-roles | grep -qx 'CREATE ROLE ctrlz_tenant;'
}
adopt_gone() {
  adopt_do scratch-remove && [ ! -e /run/ctrlz-adopt-scratch ] && [ -z "$(docker ps -aq --filter name=ctrlz-adopt-scratch)" ] &&
    ! docker volume inspect ctrlz-adopt-scratch && running postgres
}
check adopt-keep-images "an image of a running service is not tagged pre-adopt" adopt_keep_images
check adopt-scratch-clean "an empty scratch database is not made and migrated" adopt_clean
check adopt-scratch-copy "the live database is not copied to the scratch with its counts, repaired, migrated and dumped" adopt_copy
check adopt-scratch-remove "the scratch leaves a container, a volume or its directory, or the panel's database stopped" adopt_gone

# What adoptCHExpand of `adopt check` promises, with the old panel's own programs: migration 4 of this repository over the live data,
# then the old image's `migrate-analytics`, as a way back runs it, and a row as the old hub writes it, which the rollups must take.
# Undone at the end, because this script runs twice and the data is the old tree's again; the rows stay, of a tenant of their own.
adopt_ch_expand() {
  m="$repo/migrations/clickhouse/0004_p8_split_rollups.sql"
  id=00000000-0000-7000-8000-0000000c0009
  sum="SELECT sum(queries) FROM ctrlz.agg_domain WHERE tenant_id = toUUID('$id');
SELECT sum(queries) FROM ctrlz.agg_reason WHERE tenant_id = toUUID('$id');"
  sed -n '/^-- +goose Up$/,/^-- +goose Down$/p' "$m" | ch || return 1
  echo "INSERT INTO ctrlz_meta.schema_migrations (version_id, is_applied) VALUES (4, 1)" | ch || return 1
  rc=0
  docker compose run --rm -T --no-deps migrate-analytics || rc=1
  before=$(printf '%s\n' "$sum" | ch) || rc=1
  ch <<SQL || rc=1
INSERT INTO ctrlz.dns_raw (tenant_id, ts, row_id, endpoint_id, profile_id, qname_norm, qtype, action, decision_stage, ref_kind, protocol, ttl_days, ttl_months)
SELECT toUUID('$id'), now(), number, generateUUIDv4(), generateUUIDv4(), 'expand.example.test', 1, 'bypass', 'default', 'default', 'doh', 30, 1
FROM numbers(7);
SQL
  after=$(printf '%s\n' "$sum" | ch) || rc=1
  sed -n '/^-- +goose Down$/,$p' "$m" | ch || return 1
  echo "ALTER TABLE ctrlz_meta.schema_migrations DELETE WHERE version_id = 4 SETTINGS mutations_sync = 2" | ch || return 1
  [ "$rc" = 0 ] && [ "$(echo $before $after | awk '{ print ($3 - $1) " " ($4 - $2) }')" = "7 7" ] && adopt_ch_version
}
check adopt-ch-expand "the old panel does not go on over ClickHouse data with migration 4" adopt_ch_expand

# The renew script against this real tree, with no CA. The stubs of deploy/host/test cannot say that this tree is read as the old
# layout, that the helper container reads the real volume, that Compose's labels find this caddy, or that a start by its id
# brings it back. The script's output holds outcomes only, so it is shown when a check fails.
acme_log="$state/acme.log"
acme_timer() {
  systemctl is-enabled --quiet ctrlz-acme-renew.timer && systemctl is-active --quiet ctrlz-acme-renew.timer &&
    systemctl is-enabled --quiet ctrlz-acme-recover.service &&
    systemctl show -p NextElapseUSecRealtime --value ctrlz-acme-renew.timer | grep -q 2099
}
# No snippet of this script is on a fresh volume, so a run ends there, before the CA and before caddy is touched. The line names
# the three hosts, which it has only from the .env of the old layout.
acme_reads_the_old_layout() {
  rc=0
  /usr/local/sbin/ctrlz-acme-renew > "$acme_log" 2>&1 || rc=$?
  [ "$rc" = 1 ] &&
    grep -qF "a snippet of $(value PANEL_HOST), $(value ADMIN_HOST) or $(value CLAIM_HOST) is not one this script installed" "$acme_log" &&
    running caddy
}
# What a run that was killed between the stop and the start leaves behind.
acme_recovers() {
  cid=$(docker compose ps -q caddy) && [ -n "$cid" ] && docker stop -t 10 "$cid" && ! running caddy &&
    : > /var/lib/ctrlz-acme/caddy-stopped &&
    /usr/local/sbin/ctrlz-acme-renew --recover > "$acme_log" 2>&1 &&
    [ ! -e /var/lib/ctrlz-acme/caddy-stopped ] && ! grep -q 'cannot tell which layout' "$acme_log" &&
    running caddy && page "$(value PANEL_HOST)"
}
# check, and what the script said when it fails.
acme_check() {
  : > "$acme_log"
  before=$failed
  failed=0
  check "$@"
  if [ "$failed" -ne 0 ]; then cat "$acme_log" >&2; before=1; fi
  failed=$before
}
acme_check acme-timer "the renew units are not enabled, or the timer is off or could fire" acme_timer
acme_check acme-old-layout "a run does not read this tree as the old layout with its three hosts" acme_reads_the_old_layout
acme_check acme-recover "--recover did not start the stopped caddy and drop the marker" acme_recovers

# The verbs of the window that take the old stack down (6.3 steps 4 and 5), run last: what a stub cannot say is that these
# services stop within their grace, that PostgreSQL ends with 0 and pg_controldata says so, and that the old stack comes up again
# on the directories set aside and put back, as the way back does.
places='pgdata valkey_api_data valkey_admin_data caddy_data caddy_config hub_public api_spool artifacts'
place() {
  point=$(docker volume inspect --format '{{.Mountpoint}}' "ctrlz_$1") || return 1
  [ "$1" != pgdata ] || point="$point/18/docker"
  echo "$point"
}
stores_alone() {
  for service in postgres clickhouse valkey-api valkey-admin; do running "$service" || return 1; done
  for service in caddy api admin hub worker web-panel web-admin; do ! running "$service" || return 1; done
}
# The verb prints no line at all for an empty log, which this seed leaves: the head of a log with rows has its own form.
audit_head() {
  head=$(adopt_do audit-head) || return 1
  [ -z "$head" ] || printf '%s\n' "$head" | grep -Eqx '[0-9]+\|[0-9a-f]+'
}
adopt_window_stop() {
  adopt_do stop-writers && stores_alone && window_counts=$(adopt_do counts) &&
    [ "$window_counts" = "$(printf '%s\n' "$count_rows" | pg)" ] && audit_head &&
    adopt_do schema-dump | grep -q '^CREATE TABLE ctrlz.tenants ' && adopt_do schema-roles | grep -qx 'CREATE ROLE ctrlz_tenant;'
}
adopt_window_down() {
  adopt_do down && [ -z "$(docker ps -aq --filter label=com.docker.compose.project=ctrlz)" ] &&
    adopt_do pg-shutdown ctrlz/postgres:pre-adopt
}
# The plain files of a directory with their hashes; a socket or a FIFO left in a spool is not opened.
files_of() { (cd "$1" && find . -type f -exec sha256sum {} + | sort -k 2); }
adopt_window_aside() {
  for name in $places; do
    point=$(place "$name") && adopt_do set-aside "$name" && [ -d "$point" ] && [ -d "$point.pre-adopt" ] &&
      [ "$(files_of "$point.pre-adopt")" = "$(files_of "$point")" ] || return 1
  done
}
# The originals go back under their names whatever failed above, so that the stack of the next run is the old one.
adopt_window_back() {
  for name in $places; do
    point=$(place "$name") || return 1
    [ -d "$point.pre-adopt" ] || continue
    rm -rf -- "$point" && mv -- "$point.pre-adopt" "$point" || return 1
  done
  docker compose up -d --no-build || return 1
  waited=0
  until stack_is_up; do
    [ "$waited" -lt 600 ] || return 1
    sleep 5
    waited=$((waited + 5))
  done
  [ "$(printf '%s\n' "$count_rows" | pg)" = "$window_counts" ] && page "$(value PANEL_HOST)"
}
window_counts=
check adopt-window-stop "stop-writers does not leave the four stores alone, or the reads of the window do not answer" adopt_window_stop
check adopt-window-down "the old stack does not go down with PostgreSQL ended cleanly" adopt_window_down
check adopt-window-aside "a volume is not set aside with a whole copy under its name" adopt_window_aside
check adopt-window-back "the old stack does not come up on the originals put back" adopt_window_back

# The verbs of the way back (10) against a real docker. The volumes are set aside again and two stores are started on the copies,
# which stand for the new stack: a stub cannot say that new-down leaves nothing of the project, that the originals come back under
# their volumes, or that `up` from the old tree's own Compose file and .env gives the old stack with no build and no pull.
adopt_back_new_down() {
  adopt_do stop-writers && adopt_do down && adopt_window_aside && docker compose up -d --no-build postgres valkey-api &&
    adopt_do new-down && [ -z "$(docker ps -aq --filter label=com.docker.compose.project=ctrlz)" ] &&
    [ -z "$(docker network ls -q --filter label=com.docker.compose.project=ctrlz)" ]
}
# Each copy is marked, so that the original is what answers afterwards; one place goes by pre-remove, as `cleanup` takes it.
adopt_back_volumes() {
  [ "$(adopt_do pre-list | wc -l)" -eq 8 ] && [ "$(adopt_do pre-list whole | wc -l)" -eq 8 ] || return 1
  for name in $places; do
    point=$(place "$name") && : > "$point/adoptlab-copy" || return 1
    if [ "$name" = artifacts ]; then
      adopt_do pre-remove "$name" && [ -e "$point/adoptlab-copy" ] && rm -f "$point/adoptlab-copy" || return 1
    else
      adopt_do put-back "$name" && [ ! -e "$point/adoptlab-copy" ] && adopt_do put-back "$name" || return 1
    fi
    [ ! -e "$point.pre-adopt" ] || return 1
  done
  adopt_do pre-list whole > /dev/null && [ -z "$(adopt_do pre-list)" ]
}
# The tag the old file names is taken away, as a prune or a build would. The steps are taken as the tool takes them (oldUp and
# oldHealth of internal/hostops/adoptrevert.go): it goes on when the stores were not waited for, and asks for readiness again and
# again, since a service that is healthy may not be ready yet.
adopt_back_up() {
  docker rmi ctrlz/panel:dev || return 1
  adopt_do old-data "$compose_dir" || note "adopt-back-up: old-data did not end well, which the tool goes on from"
  adopt_do old-up "$compose_dir" || return 1
  waited=0
  until stack_is_up; do
    [ "$waited" -lt 600 ] || return 1
    sleep 5
    waited=$((waited + 5))
  done
  waited=0
  until adopt_do old-ready; do
    [ "$waited" -lt 120 ] || return 1
    sleep 5
    waited=$((waited + 5))
  done
  [ "$waited" = 0 ] || note "adopt-back-up: the old panel was ready $waited s after it was healthy"
  adopt_do old-health | grep -qx 'postgres running healthy 0' &&
    [ "$(printf '%s\n' "$count_rows" | pg)" = "$window_counts" ] && page "$(value PANEL_HOST)"
}
# 10 step 7: a view that a run cut in migrate-analytics left dropped is made again, against the old ClickHouse with its migrator's
# file password. The views go back to the old ones at the end, since the script runs twice.
adopt_back_views() {
  m="$repo/migrations/clickhouse/0004_p8_split_rollups.sql"
  echo 'DROP VIEW ctrlz.mv_domain' | ch || return 1
  rc=0
  [ "$(sed -n '/^-- +goose Up$/,/^-- +goose Down$/p' "$m" | adopt_do old-views)" = made ] || rc=1
  [ "$(echo "SHOW TABLES FROM ctrlz LIKE 'mv%'" | ch | grep -c '^mv_')" = 5 ] || rc=1
  sed -n '/^-- +goose Down$/,$p' "$m" | ch || return 1
  return "$rc"
}
# 10 step 3: with the tables as the release's firewall leaves them, the old unit loads its own again, and what nft then prints is
# read by the pattern of the tool.
adopt_back_firewall() {
  nft delete table inet ctrlz && nft delete table inet ctrlz_panel && nft add table inet ctrlz_panel &&
    systemctl reenable ctrlz-firewall.service && systemctl restart ctrlz-firewall.service || return 1
  for table in ctrlz ctrlz_panel; do
    listing=$(nft list chain inet "$table" input) && echo "$listing" | grep -q 'policy drop;' &&
      echo "$listing" | grep -Eq 'tcp dport[^;]*[^0-9]22([^0-9]|$)' || return 1
  done
}
check adopt-back-new-down "new-down leaves a container or a network of the project" adopt_back_new_down
check adopt-back-volumes "the originals do not come back under their volumes, or a copy stays" adopt_back_volumes
check adopt-back-up "the old stack does not come up from its own Compose file on its own data" adopt_back_up
check adopt-back-views "a view of ClickHouse that is missing is not made again" adopt_back_views
check adopt-back-firewall "the old firewall unit does not load tables that let SSH in and drop the rest" adopt_back_firewall

if [ "$failed" -ne 0 ]; then die "the old layout is not as the live server runs it"; fi
say "the old layout of $commit is up"
