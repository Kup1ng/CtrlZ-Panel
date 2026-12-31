#!/usr/bin/env bash
# Job G of spec p7-panel-convert 11: the whole window of `ctrlz adopt` on the old layout that old-layout.sh rebuilds on a CI
# runner, with the real Docker, PostgreSQL, ClickHouse, hub and nftables, and two made-up nodes in network namespaces that dial the
# hub as the real ones do. It converts a lab release built from this tree.
#
#   bash scripts/adoptlab/run.sh build TOOLS_DIR                  Go programs, as the runner's user (needs Go, nothing else)
#   sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT bash scripts/adoptlab/run.sh run GROUP OLD_REF LOG_DIR TOOLS_DIR SECRETS_FILE
#
# GROUP is one of
#   clean     the run without a fault, then what is only true of an adopted panel: a second start, the path unit, cleanup (F13, F16, F20)
#   faults-a  refusals, a killed prepare and runs killed before and in the window (F1, F2 at steps 4, 5, 8, F4, F11 back, F15, F17,
#             F18, F23); `adopt back` while the job is still at its checks
#   faults-b  a full disk, an unhealthy app, a hang until the deadline, a lost node, a broken way back, ClickHouse rows of both
#             sides, and a kill in the finish of a success (F2 at steps 6, 9, F3, F5, F6, F7, F11, F12, F14)
# A group is one runner: a way back leaves the old panel for the next case, a success ends the runner's use.
#
# It judges nothing. Each case writes what it saw under LOG_DIR/CASE and internal/adoptlab reads it, so a case that did not run is a
# failure there. The run ends with 0 when every case of the group was run, whatever it saw.
set -euo pipefail

die() { echo "adoptlab: $*" >&2; exit 1; }
say() { echo "adoptlab: $(date -u +%H:%M:%S) $*"; }

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)

cmd=${1:-}
[ $# -gt 0 ] && shift

if [ "$cmd" = build ]; then
  [ $# = 1 ] || die "usage: run.sh build TOOLS_DIR"
  mkdir -p "$1"
  tools=$(cd "$1" && pwd)
  cd "$repo"
  export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
  # ctrlz-host is both the host tool of the release (host/ctrlz) and the program the cases run: `adopt` refuses any other bytes.
  go build -trimpath -tags ctrlz_lab -o "$tools/ctrlz-host" ./cmd/ctrlz-host
  go build -trimpath -tags ctrlz_lab -o "$tools/ctrlz" ./cmd/ctrlz
  go build -trimpath -tags ctrlz_lab -o "$tools/ctrlz-release" ./cmd/ctrlz-release
  go build -trimpath -o "$tools/mkstub" ./internal/adoptlab/mkstub
  exit 0
fi

# The refusals, before anything of the machine is touched: old-layout.sh replaces its firewall and so does this run.
[ "$cmd" = run ] || die "usage: run.sh build|run ..."
if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ]; then
  die "this is not a GitHub-hosted runner; the run converts the machine and runs nowhere else"
fi
[ "$(id -u)" = 0 ] || die "it needs root"
[ $# = 5 ] || die "usage: run.sh run GROUP OLD_REF LOG_DIR TOOLS_DIR SECRETS_FILE"
group=$1 old_ref=$2 secrets_file=$5
case $group in clean | faults-a | faults-b) ;; *) die "no group $group" ;; esac
mkdir -p "$3"
log=$(cd "$3" && pwd)
tools=$(cd "$4" && pwd)
for t in ctrlz-host ctrlz ctrlz-release mkstub; do [ -x "$tools/$t" ] || die "$tools/$t is missing: run build first"; done

state=/var/lib/ctrlz-adoptlab
lab=$state/lab
rundir=/run/adoptlab
ops=/var/lib/ctrlz-ops
host=$tools/ctrlz-host
release=26.12.0
file=$lab/panel.ctrlz
a=00000000-0000-7000-8000-0000000a0001
b=00000000-0000-7000-8000-0000000b0001
marker=00000000-0000-7000-8000-00000000f001
rollup=00000000-0000-7000-8000-00000000f002
# The made-up nodes and the outsider of the gate probe, on the bridge that stands for the private wire of the old firewall.
net=198.51.100
node1=$net.101 node2=$net.103 outsider=$net.200 gw=$net.1
new_node=$net.105 extra_node=$net.109
echo "$group" > "$log/group"

# Setup --------------------------------------------------------------------------------------------------------------------------
say "making room on the disk"
rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc /usr/local/.ghcup /opt/hostedtoolcache/CodeQL
mkdir -p "$state" "$rundir" "$lab"

# The old panel. Its nodes are given the public addresses on both wires, so that they may come in by the private bridge.
printf 'NODE1_PRV4=%s\nNODE2_PRV4=%s\n' "$node1" "$node2" > "$state/lab-values"
say "building the old layout"
sh "$here/old-layout.sh" "$old_ref" "$state/lab-values" > "$log/old-layout.log" 2>&1 || { tail -n 60 "$log/old-layout.log" >&2; die "the old layout did not come up"; }

# What `adopt check` asks of a host that the runner does not have the same way: the packages by name (the runner's compose plugin
# is a downloaded binary) and an SSH server on 22.
installed() { dpkg-query -W -f '${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; }
stub_deb() { # NAME VERSION DIR
  local d
  d=$(mktemp -d "$lab/deb.XXXXXX")
  mkdir -p "$d/DEBIAN" "$3"
  printf 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: adoptlab <adoptlab@localhost>\nDescription: adoptlab stand-in, holds no file\n' "$1" "$2" > "$d/DEBIAN/control"
  chmod 0755 "$d" "$d/DEBIAN"
  dpkg-deb --root-owner-group --build "$d" "$3/$1_$2_all.deb" > /dev/null
  rm -rf "$d"
}
installed docker-ce || die "the runner's Docker is not the package docker-ce, which adopt asks for"
for p in docker.io podman-docker containerd runc; do
  if installed "$p"; then apt-get remove -y -q "$p" > /dev/null; fi
done
if ! installed docker-compose-plugin; then
  stub_deb docker-compose-plugin 5.8.0 "$lab/host-debs"
  dpkg -i "$lab/host-debs/docker-compose-plugin_5.8.0_all.deb" > /dev/null
fi
if ! ss -Hltn 'sport = :22' | grep -q .; then
  mkdir -p "$rundir/empty"
  systemd-run -q --unit=adoptlab-port22 python3 -m http.server 22 --bind 0.0.0.0 --directory "$rundir/empty"
fi

# The release of this tree, as a lab builds it: real images, stand-in packages and data bundles, and a root made over the old
# panel's own policy and catalog keys, installed where the live server holds its root.
build_release() {
  say "building the release $release"
  local r1 r2 cat_key kind version keys plan verb arg1 arg2 tag
  mkdir -p "$lab/images" "$lab/debs" "$lab/bundles" "$lab/keys" "$lab/stubs"
  docker build -q --network host -t "ctrlz/panel:$release" -f "$repo/deploy/docker/lab.Dockerfile" "$repo" > /dev/null
  docker build -q --network host -t "ctrlz/web-panel:$release" -t "ctrlz/web-admin:$release" -f "$repo/deploy/docker/web-placeholder.Dockerfile" "$repo" > /dev/null
  plan=$("$tools/ctrlz-release" images --compose "$repo/deploy/compose/docker-compose.yml" --version "$release")
  while read -r verb arg1 arg2; do
    case $verb in
      built) tag=$arg1 ;;
      pull)
        ref=$arg1 tag=$arg2
        docker pull -q --platform linux/amd64 "$ref" > /dev/null
        docker tag "$ref" "$tag"
        ;;
      *) die "an unknown line of the image plan" ;;
    esac
    docker save --platform linux/amd64 -o "$lab/images/$(printf '%s' "$tag" | tr '/:' '__').tar" "$tag"
    # Untagged again, so that `prepare` has to load it from the release as on the server.
    docker rmi "$tag" > /dev/null
  done <<< "$plan"
  docker builder prune -af > /dev/null

  # The four pinned packages and the two gathered ones, as stand-ins, with a registry that pins them: adopt installs none.
  {
    echo "inputs:"
    for p in docker-ce docker-ce-cli containerd.io docker-compose-plugin; do
      stub_deb "$p" 1.0.0 "$lab/debs"
      deb="$lab/debs/${p}_1.0.0_all.deb"
      printf '  - name: %s\n    kind: file\n    url: https://example.invalid/%s.deb\n    licence: Apache-2.0\n    size: %s\n    sha256: %s\n    feeds: panel debs/\n' \
        "$(echo "$p" | tr . -)" "$p" "$(stat -c %s "$deb")" "$(sha256sum "$deb" | cut -d' ' -f1)"
    done
  } > "$lab/sources.yaml"
  stub_deb chrony 1.0.0 "$lab/debs"
  stub_deb nftables 1.0.0 "$lab/debs"

  "$tools/ctrlz" root keygen --out "$lab/keys/catalog_offline.key" --i-understand-online > /dev/null
  "$tools/ctrlz" root init --out-dir "$lab/root" --policy-pub /opt/ctrlz/secrets/policy_key_pub \
    --catalog-pub /opt/ctrlz/secrets/catalog_key_pub --catalog-pub "$lab/keys/catalog_offline.key.pub" --i-understand-online > /dev/null
  install -m 0644 -o root -g root "$lab/root/root.json" /etc/ctrlz/trust/root.json
  r1=$lab/root/root-1.key r2=$lab/root/root-2.key cat_key=$lab/keys/catalog_offline.key
  while read -r kind version; do
    case $kind in node | xray) keys=(--key "$r1" --key "$r2") ;; *) keys=(--key "$cat_key") ;; esac
    "$tools/ctrlz" root sign-manifest --root "$lab/root/root.json" --kind "$kind" "${keys[@]}" --out "$lab/stubs/$kind/manifest.json" \
      --i-understand-online "$lab/stubs/$kind.manifest.unsigned.json" < /dev/null > /dev/null
    "$tools/ctrlz-release" pack --dir "$lab/stubs/$kind" --root "$lab/root/root.json" --out "$lab/bundles/$kind-$version.ctrlz" < /dev/null > /dev/null
  done < <("$tools/mkstub" --out "$lab/stubs")

  printf '{"release":"%s","min_from":"","secrets":[],"key_domains":[],"bootstrap":false,"min_free_gib":1}\n' "$release" > "$lab/release-info.json"
  echo "adoptlab: a lab release" > "$lab/notices"
  "$tools/ctrlz-release" build panel --info "$lab/release-info.json" --sources "$lab/sources.yaml" --repo "$repo" \
    --units "$repo/deploy/host/units" --host-tool "$host" --images "$lab/images" --debs "$lab/debs" --bundles "$lab/bundles" \
    --notices "$lab/notices" --root "$lab/root/root.json" --out "$lab/panel" > /dev/null
  "$tools/ctrlz" root sign-manifest --root "$lab/root/root.json" --kind panel --key "$r1" --key "$r2" --out "$lab/panel/manifest.json" \
    --i-understand-online "$lab/panel.manifest.unsigned.json" > /dev/null
  "$tools/ctrlz-release" pack --dir "$lab/panel" --root "$lab/root/root.json" --out "$file" > /dev/null
  rm -rf "$lab/images" "$lab/panel" "$lab/stubs"
}
build_release

# The operator's own way: the tool is taken out of FILE to the server and kept where an install has it, and `adopt` is run from
# there. The window copies it with the other host files, and it is far over their limit. faults-b goes without, so that the absent
# place is run too.
if [ "$group" != faults-b ]; then
  install -m 0755 -o root -g root "$host" /usr/local/sbin/ctrlz
  host=/usr/local/sbin/ctrlz
fi

# The panel's programs, found by their Compose labels, so that the same words reach the old stack and the new one.
cid() { docker ps -q --filter label=com.docker.compose.project=ctrlz --filter "label=com.docker.compose.service=$1" | head -n 1; }
pg() { docker exec -i -u postgres "$(cid postgres)" psql -X -d ctrlz -v ON_ERROR_STOP=1 -At -f -; }
# clickhouse-client as ctrlz_migrator, the password from its file into a config file in the container's memory (as old-layout.sh).
ch() {
  docker exec -i "$(cid clickhouse)" sh -c 'umask 077; d=$(mktemp -d /dev/shm/adoptlab.XXXXXX); trap "rm -rf $d" EXIT
    printf "<config><user>ctrlz_migrator</user><password>%s</password></config>\n" "$(cat /run/secrets/clickhouse_migrator_password)" > "$d/client.xml"
    clickhouse-client --config-file "$d/client.xml" --multiquery'
}
ch_count() { echo "SELECT count() FROM ctrlz.dns_raw WHERE tenant_id = toUUID('$1')" | ch 2>/dev/null || echo unknown; }
ch_insert() { # TENANT ROWS
  ch << SQL
INSERT INTO ctrlz.dns_raw (tenant_id, ts, row_id, endpoint_id, profile_id, qname_norm, qtype, action, decision_stage, ref_kind, protocol, ttl_days, ttl_months)
SELECT toUUID('$1'), now(), number, generateUUIDv4(), generateUUIDv4(), 'adoptlab.example.test', 1, 'bypass', 'default', 'default', 'doh', 30, 1
FROM numbers($2);
SQL
}

# The nodes -----------------------------------------------------------------------------------------------------------------------
say "starting the made-up nodes"
ip link add ctz-priv type bridge
ip addr add "$gw/24" dev ctz-priv
ip link set ctz-priv up
ns() { # NAME ADDRESS
  ip netns add "al-$1"
  ip link add "al-$1" type veth peer name eth0 netns "al-$1"
  ip link set "al-$1" master ctz-priv up
  ip -n "al-$1" addr add "$2/24" dev eth0
  ip -n "al-$1" link set lo up
  ip -n "al-$1" link set eth0 up
}
ns n1 "$node1"
ns n2 "$node2"
ns out "$outsider"
# A node holds a few connections to the hub and dials a new one every 3 s; a stop file ends them all.
cat > "$rundir/dial.py" << 'PY'
import os, socket, sys, time

host, port, stop = sys.argv[1], int(sys.argv[2]), sys.argv[3]
held = []
while True:
    stopped = os.path.exists(stop)
    if not stopped:
        try:
            held.append((time.time(), socket.create_connection((host, port), timeout=3)))
        except OSError:
            pass
    while held and (stopped or time.time() - held[0][0] > 12):
        held.pop(0)[1].close()
    time.sleep(3)
PY
for n in 1 2; do
  systemd-run -q --unit="adoptlab-node$n" ip netns exec "al-n$n" python3 "$rundir/dial.py" "$gw" 9443 "$rundir/stop-n$n"
done

# The rows of two active nodes at the addresses that dial, and their Heartbeats, which stop while a run is open: the run itself is
# to find a database that nobody writes.
pg > /dev/null << SQL
UPDATE ctrlz.nodes SET status = 'active', dns_advertised_ip = '$node1', spki_sha256 = pg_catalog.sha256('adoptlab-n1'), last_heartbeat_at = now()
  WHERE id = '00000000-0000-7000-8000-0000000c0001';
INSERT INTO ctrlz.nodes (id, slot, name, status) VALUES ('00000000-0000-7000-8000-0000000c0002', 3, 'adoptlab-node2', 'pending');
UPDATE ctrlz.nodes SET status = 'active', dns_advertised_ip = '$node2', spki_sha256 = pg_catalog.sha256('adoptlab-n2'), last_heartbeat_at = now()
  WHERE id = '00000000-0000-7000-8000-0000000c0002';
SQL
cat > "$rundir/heartbeat.sh" << 'SH'
#!/bin/sh
while :; do
  if ! grep -q '"result":""' /var/lib/ctrlz-ops/adopt.json 2>/dev/null; then
    c=$(docker ps -q --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=postgres | head -n 1)
    [ -z "$c" ] || echo "UPDATE ctrlz.nodes SET last_heartbeat_at = now() WHERE status = 'active'" | docker exec -i -u postgres "$c" psql -X -q -d ctrlz > /dev/null 2>&1
  fi
  sleep 5
done
SH
systemd-run -q --unit=adoptlab-heartbeat sh "$rundir/heartbeat.sh"

# The secret values, for the judge to look for in every log. A secret of binary bytes can not show up as text and is left out.
(
  umask 077
  for s in /opt/ctrlz/secrets/*; do
    case $s in *_pub) continue ;; esac
    if [ "$(stat -c %s "$s")" -le 256 ] && [ "$(wc -l < "$s")" -le 1 ] && LC_ALL=C grep -qI . "$s"; then
      cat "$s"
      echo
    fi
  done | grep -E '^.{12,}$' > "$secrets_file"
)
[ -z "${SUDO_UID:-}" ] || chown "$SUDO_UID" "$secrets_file"

# The fault shim, only in the groups that use it.
if [ "$group" != clean ]; then
  for prog in docker systemctl nft cp; do
    command -v "$prog" > "$rundir/real.$prog"
    install -m 0755 "$here/fault-shim.sh" "/usr/local/sbin/$prog"
  done
  hash -r
  trap 'rm -f /usr/local/sbin/docker /usr/local/sbin/systemctl /usr/local/sbin/nft /usr/local/sbin/cp' EXIT
fi

# Evidence --------------------------------------------------------------------------------------------------------------------------
# Every failure from here on is one case's: it is written down and the next case runs.
set +e

snapshot() { # FILE
  {
    # .ID, the name of the field: .Id is only a key of the raw JSON, and there a container without a health check is an error.
    docker ps -aq --filter label=com.docker.compose.project=ctrlz |
      xargs -r docker inspect --format 'container {{index .Config.Labels "com.docker.compose.service"}} {{.ID}} {{.Config.Image}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}-{{end}}' |
      sort
    {
      for t in users sessions webauthn_credentials api_tokens profiles endpoints; do
        echo "SELECT 'count a $t ' || count(*) FROM ctrlz.$t WHERE tenant_id = '$a';"
        echo "SELECT 'count b $t ' || count(*) FROM ctrlz.$t WHERE tenant_id = '$b';"
      done
      echo "SELECT 'count all tenants ' || count(*) FROM ctrlz.tenants;"
      echo "SELECT 'count all nodes ' || count(*) FROM ctrlz.nodes;"
    } | pg
    echo "ch a $(ch_count "$a")"
    echo "ch b $(ch_count "$b")"
    echo "current $(readlink /opt/ctrlz/current || echo none)"
    # The first node file of the release: the old panel has none, and the release's worker writes it again for as long as it runs.
    [ ! -e /srv/ctrlz/hostfw/nodes.json ] || echo "nodefile present"
    nft list tables | sed 's/^table /nft /'
    nft list set inet ctrlz nodes_pub4 2>/dev/null | grep -oE '([0-9]+\.){3}[0-9]+' | sed 's/^/oldnode /'
    for u in ctrlz-firewall.service ctrlz-firewall.timer ctrlz-acme-renew.timer ctrlz-adopt-back.timer ctrlz-adopt-job.service; do
      echo "unit $u $(systemctl is-active "$u")"
    done
  } > "$1" 2> "$1.err"
}

begin() { # CASE
  case_dir=$log/$1
  mkdir -p "$case_dir"
  since=$(date +%s)
  say "case $1"
  snapshot "$case_dir/before.txt"
}
fact() { echo "$1=$2" >> "$case_dir/facts.txt"; }
finish() {
  snapshot "$case_dir/after.txt"
  cp "$ops/adopt.json" "$case_dir/adopt.json" 2>/dev/null
  journalctl -u ctrlz-adopt-job.service -u ctrlz-adopt-back.service --since "@$since" --no-pager -o short-iso > "$case_dir/journal.txt" 2>&1
  [ ! -f "$rundir/fired.log" ] || cp "$rundir/fired.log" "$case_dir/fired.log"
  # An arm that was never used must not act in the next case.
  rm -f "$rundir"/arm.* "$rundir"/fired.* "$rundir/go" "$rundir/holding"
  : > "$case_dir/done"
}
tool() { # NAME ARGS...
  local name=$1 rc=0
  shift
  "$host" adopt "$@" > "$case_dir/$name.out" 2>&1 || rc=$?
  fact "${name}_exit" "$rc"
}
# `prepare` asks for nodes that have sent a Heartbeat within 60 s and hold a connection.
prepare() {
  sleep 10
  tool prepare prepare "$file"
}
start_and_wait() {
  tool start start "$file"
  tool status status --wait
}

# Faults ----------------------------------------------------------------------------------------------------------------------------
armed=0
arm() { # PROG UNIT STEP RESULT ARG ACTION
  armed=$((armed + 1))
  printf 'F_PROG=%s\nF_UNIT=%s\nF_STEP=%s\nF_RESULT=%s\nF_ARG=%s\nF_ACTION=%s\n' "$1" "$2" "$3" "$4" "$5" "$6" > "$rundir/arm.$((100 + armed))"
}
# wait_held waits for the run to stand at an armed hold, for at most 10 minutes; `verdict` lets it go.
wait_held() {
  local n=0 rc
  while [ ! -e "$rundir/holding" ]; do
    sleep 0.2
    n=$((n + 1))
    [ "$n" -lt 3000 ] || return 1
    # Every 10 s: a run that ended (status is no longer 30) will never come to the hold.
    if [ $((n % 50)) = 0 ]; then
      rc=0
      "$host" adopt status > /dev/null 2>&1 || rc=$?
      [ "$rc" = 30 ] || return 1
    fi
  done
}
verdict() { echo "$1" > "$rundir/go"; }
# How many of the armed faults acted: a case whose fault never came proves nothing.
fired() { fact fired "$(cat "$rundir/fired.log" 2>/dev/null | wc -l)"; }

# A killed run of the job at STEP, by the first call of PROG made in it.
killed_at() { # PROG STEP
  arm "$1" job "$2" open "" kill
  start_and_wait
  fired
}

# The cases ---------------------------------------------------------------------------------------------------------------------------
peers() {
  local pid
  pid=$(docker inspect --format '{{.State.Pid}}' "$(cid hub)")
  nsenter -t "$pid" -n ss -Htn state established '( sport = :9443 )' | grep -oE "$net\.(101|103)" | sort -u | tr '\n' ' '
}

adopted_checks() {
  sleep 20
  fact peers "$(peers)"
}

# F20: a link and a FIFO of the artifacts volume are copied as a link and a FIFO.
plant_artifacts() {
  local dir
  dir=$(docker volume inspect --format '{{.Mountpoint}}' ctrlz_artifacts)
  ln -sfn /etc/hostname "$dir/adoptlab-link"
  [ -p "$dir/adoptlab-fifo" ] || mkfifo "$dir/adoptlab-fifo"
}
artifacts_copied() {
  local dir
  dir=$(docker volume inspect --format '{{.Mountpoint}}' ctrlz_artifacts)
  if [ -L "$dir/adoptlab-link" ]; then fact link "symlink:$(readlink "$dir/adoptlab-link")"; else fact link no; fi
  if [ -p "$dir/adoptlab-fifo" ]; then fact fifo fifo; else fact fifo no; fi
}

# Whether a case ran with the tool at its place: the judge asks, so that a run without it proves nothing about it.
tool_at_place() { if [ -x /usr/local/sbin/ctrlz ]; then fact tool_at_place yes; else fact tool_at_place no; fi; }

group_clean() {
  begin clean
  tool_at_place
  prepare
  plant_artifacts
  start_and_wait
  artifacts_copied
  adopted_checks
  finish

  begin second-start
  local sum
  sum=$(sha256sum "$ops/adopt.json" | cut -d' ' -f1)
  tool start start "$file"
  if [ "$(sha256sum "$ops/adopt.json" | cut -d' ' -f1)" = "$sum" ]; then fact adopt_json_same yes; else fact adopt_json_same no; fi
  finish

  # F16: with the firewall's timer stopped, a changed node file is loaded by the path unit alone.
  begin path-unit
  systemctl stop ctrlz-firewall.timer
  echo "INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip) VALUES ('00000000-0000-7000-8000-0000000c0003', 2, 'adoptlab-node3', 'pending', '$new_node');" | pg > /dev/null
  local n=0 loaded=no
  while [ "$n" -lt 60 ]; do
    if nft list table inet ctrlz_panel 2>/dev/null | grep -qF "$new_node"; then loaded=yes; break; fi
    sleep 5
    n=$((n + 1))
  done
  fact reloaded "$loaded"
  echo "DELETE FROM ctrlz.nodes WHERE id = '00000000-0000-7000-8000-0000000c0003';" | pg > /dev/null
  systemctl start ctrlz-firewall.timer
  finish

  # Plan.md D109: the converted panel keeps the inbox root:65532 0750. The worker can read there and never remove, so the command that
  # fills it by hand refuses before it copies anything. Asked here because only a real host has these owners and modes. The file is the
  # release's own node bundle, which verifies on this host.
  begin held-inbox
  local listed rc=0
  fact inbox "$(stat -c '%u:%g %a' /srv/ctrlz/inbox)"
  listed=$(ls -A /srv/ctrlz/inbox)
  "$host" bundle import "$(ls /opt/ctrlz/current/bundles/node-*.ctrlz)" > "$case_dir/import.out" 2>&1 || rc=$?
  fact import_exit "$rc"
  if grep -q 'nothing was copied' "$case_dir/import.out"; then fact refused yes; else fact refused no; fi
  if [ "$(ls -A /srv/ctrlz/inbox)" = "$listed" ]; then fact inbox_same yes; else fact inbox_same no; fi
  finish

  begin cleanup
  tool cleanup cleanup
  fact pre_left "$(find /var/lib/docker/volumes -maxdepth 5 -name '*.pre-adopt' | wc -l)"
  adopted_checks
  finish
}

# A refusal: what BREAK plants is taken away again by UNDO, and nothing of the panel may have changed.
refused() { # CASE BREAK UNDO
  begin "$1"
  # Without the break `start` would run the window: the case then fails for what it lacks, and the next one still has its panel.
  if $2; then tool start start "$file"; fi
  $3
  finish
}
break_secret() { mv /opt/ctrlz/secrets/pg_superuser_password "$lab/held-secret"; }
undo_secret() { mv "$lab/held-secret" /opt/ctrlz/secrets/pg_superuser_password; }
break_env() { cp -p /opt/ctrlz/deploy/compose/.env "$lab/held-env" && echo 'CTRLZ_ADOPTLAB_UNKNOWN=1' >> /opt/ctrlz/deploy/compose/.env; }
undo_env() { cp -p "$lab/held-env" /opt/ctrlz/deploy/compose/.env && rm -f "$lab/held-env"; }
move_node2() { echo "UPDATE ctrlz.nodes SET dns_advertised_ip = '$1' WHERE id = '00000000-0000-7000-8000-0000000c0002';" | pg > /dev/null; }
break_node() { move_node2 "$extra_node"; }
undo_node() { move_node2 "$node2"; }

# F17: a prepare killed while its scratch holds the data leaves a timer that would remove it, and the next command removes it.
killed_prepare() {
  begin prepare-killed
  sleep 10
  setsid "$host" adopt prepare "$file" > "$case_dir/killed.out" 2>&1 &
  local pid=$! n=0
  while [ ! -e /run/ctrlz-adopt-scratch ] && kill -0 "$pid" 2>/dev/null && [ "$n" -lt 3000 ]; do sleep 0.2; n=$((n + 1)); done
  sleep 3
  if kill -KILL -- "-$pid" 2>/dev/null; then fact killed yes; else fact killed no; fi
  wait "$pid" 2>/dev/null
  if [ -e /run/ctrlz-adopt-scratch ]; then fact scratch_left yes; else fact scratch_left no; fi
  fact timer_armed "$(systemctl is-active ctrlz-adopt-scratch.timer)"
  prepare
  if [ -e /run/ctrlz-adopt-scratch ]; then fact scratch_after yes; else fact scratch_after no; fi
  fact scratch_containers "$(docker ps -aq --filter name=ctrlz-adopt-scratch | wc -l)"
  fact scratch_volumes "$(docker volume ls -q --filter name=ctrlz-adopt-scratch | wc -l)"
  finish
}

# F15: from outside the gate passes nothing to 80, 443 or 9443, not even on a connection that was open before, and SSH passes.
cat > "$rundir/probe.py" << 'PY'
import socket, sys, threading

host = sys.argv[1]


def probe(name, port):
    try:
        socket.create_connection((host, port), timeout=2).close()
        print("probe_%s=open" % name, flush=True)
    except ConnectionRefusedError:
        print("probe_%s=refused" % name, flush=True)
    except OSError:
        print("probe_%s=dropped" % name, flush=True)


threads = [threading.Thread(target=probe, args=(str(p), p)) for p in map(int, sys.argv[2:])]
for t in threads:
    t.start()
for t in threads:
    t.join()
PY
cat > "$rundir/held.py" << 'PY'
import os, socket, sys, time

host, go, out = sys.argv[1], sys.argv[2], sys.argv[3]
request = b"GET / HTTP/1.1\r\nHost: panel.localhost\r\n\r\n"
c = socket.create_connection((host, 80), timeout=5)
# One answered request first: caddy closes a connection that sends no head within 10 s, and a closed one would be silent too.
c.sendall(request)
c.recv(65536)
while not os.path.exists(go):
    time.sleep(0.2)
answer = "silent"
try:
    c.settimeout(2)
    c.sendall(request)
    answer = "answered" if c.recv(1) else "closed"
except socket.timeout:
    pass
except OSError:
    answer = "closed"
with open(out, "w") as f:
    f.write("probe_old=%s\n" % answer)
PY
probe_gate() {
  ip netns exec al-out python3 "$rundir/probe.py" "$gw" 80 443 22 >> "$case_dir/facts.txt" &
  local p1=$!
  ip netns exec al-n1 python3 "$rundir/probe.py" "$gw" 9443 >> "$case_dir/facts.txt" &
  local p2=$!
  : > "$rundir/probe-go"
  wait "$p1" "$p2"
}

# old_firewall puts FILE in the place of the old firewall as `fw-tools.sh confirm` leaves it: loaded, with its confirmed copy and
# its listings. The old host's own check runs every minute, and a file edited without the confirm makes it fail, which `adopt`
# rightly refuses to start on. It is one step under that check's lock, so no check sees half of it.
old_firewall() { # FILE
  /usr/bin/flock -w 60 -o /run/ctrlz-firewall.lock /bin/sh -c '
    set -e
    cat "$1" > /etc/ctrlz/firewall.nft
    CZFW_LOCKED=1 /usr/local/lib/ctrlz/fw-load main
    install -m 0600 "$1" /var/lib/ctrlz-host/firewall.good.nft
    for table in ctrlz ctrlz_panel; do
      nft -s list table inet "$table" > "/var/lib/ctrlz-host/firewall.$table.listing"
    done
  ' old_firewall "$1" >> "$case_dir/fw-load.out" 2>&1 || fact fw_load failed
}

# F2 at step 4 with F15, and F18: a node that stands in the old firewall alone is still there after the way back.
case_step4() {
  begin kill-step4
  tool_at_place
  prepare
  cp -p /etc/ctrlz/firewall.nft "$lab/held-firewall"
  sed "s/\(elements = { $node1, $node2\)\( }\)/\1, $extra_node\2/" "$lab/held-firewall" > "$lab/wider-firewall"
  old_firewall "$lab/wider-firewall"
  snapshot "$case_dir/before.txt"
  rm -f "$rundir/probe-go"
  ip netns exec al-out python3 "$rundir/held.py" "$gw" "$rundir/probe-go" "$rundir/held.out" &
  local held=$!
  sleep 2
  arm docker job 4 open "" hold
  tool start start "$file"
  if wait_held; then
    probe_gate
    wait "$held"
    cat "$rundir/held.out" >> "$case_dir/facts.txt"
    verdict kill
  else
    kill "$held" 2>/dev/null
  fi
  tool status status --wait
  fired
  finish
  old_firewall "$lab/held-firewall"
}

# F2 at `compose run --rm migrate` and F23: the way back makes a view again that a cut migrate-analytics left dropped, and a row
# written after it reaches the rollups. The view is dropped here: no hold can be put between the two statements of the migration.
case_step8_view() {
  begin kill-step8
  prepare
  arm docker job 8 open migrate hold
  tool start start "$file"
  if wait_held; then
    echo 'DROP VIEW ctrlz.mv_domain' | ch >> "$case_dir/ch.out" 2>&1
    verdict kill
  fi
  tool status status --wait
  fired
  fact views "$(echo "SELECT count() FROM system.tables WHERE database = 'ctrlz' AND engine = 'MaterializedView'" | ch 2>&1)"
  ch_insert "$rollup" 7 >> "$case_dir/ch.out" 2>&1
  fact rollup "$(echo "SELECT sum(queries) FROM ctrlz.agg_domain WHERE tenant_id = toUUID('$rollup')" | ch 2>&1)"
  finish
}

group_faults_a() {
  killed_prepare
  refused refused-secret break_secret undo_secret
  refused refused-env break_env undo_env
  refused refused-node break_node undo_node

  # `adopt back` while the job holds at its first call of Docker, at its checks and before adopt.json: the job is ended and no run
  # is ever opened.
  begin back-early
  prepare
  arm docker job "" "" "" hold
  tool start start "$file"
  if wait_held; then
    fact held yes
    tool back back
    if grep -q cancelled "$case_dir/back.out"; then fact cancelled yes; else fact cancelled no; fi
  else
    fact held no
  fi
  tool status status --wait
  fact job_after "$(systemctl is-active ctrlz-adopt-job.service)"
  if [ -e "$ops/adopt.json" ]; then fact adopt_json yes; else fact adopt_json no; fi
  fired
  finish

  # F1: a run killed before the old stack is touched leaves it as it is, and the next start needs no new prepare.
  begin kill-step2
  killed_at systemctl 2
  finish

  # F4: a migration fails half way through the release's, on a table that one of them makes (0178).
  begin migrate-fails
  # As the owner of the schema: the migrate of the old panel refuses at every start a table that belongs to anyone else, so a plant of
  # the superuser would stop the way back too.
  echo 'SET ROLE ctrlz_migrator; CREATE TABLE ctrlz.schema_compat (adoptlab int);' | pg > /dev/null
  snapshot "$case_dir/before.txt"
  start_and_wait
  finish
  echo 'DROP TABLE IF EXISTS ctrlz.schema_compat;' | pg > /dev/null

  case_step4

  # F2 at step 5, and F11 the way back's own direction: its finish is killed once after the result is written.
  begin kill-step5
  prepare
  arm docker job 5 open "" kill
  arm systemctl back "" reverted "" kill
  start_and_wait
  fired
  finish

  case_step8_view
}

group_faults_b() {
  # F3: the disk fills while a volume is copied.
  begin disk-full
  prepare
  arm cp job 5 open "" hold
  tool start start "$file"
  if wait_held; then
    avail=$(df --output=avail -B1 /var/lib/docker | tail -n 1 | tr -d ' ')
    fallocate -l $((avail - 20 * 1024 * 1024)) /var/lib/adoptlab-fill && fact filled yes
    (sleep 120; rm -f /var/lib/adoptlab-fill) &
    verdict continue
  fi
  tool status status --wait
  rm -f /var/lib/adoptlab-fill
  fired
  finish

  # F5: an app that does not stay healthy after every migration ran.
  begin app-unhealthy
  prepare
  arm docker job 10 open "" hold
  tool start start "$file"
  if wait_held; then
    docker stop -t 2 "$(cid web-admin)" > /dev/null && fact app_stopped yes
    verdict continue
  fi
  tool status status --wait
  fired
  finish

  # F6: a step that hangs, so that only the deadline timer ends the run.
  begin hang-deadline
  prepare
  arm docker job 8 open "" hold
  tool start start "$file"
  if wait_held; then verdict stop; fi
  tool status status --wait
  fired
  finish

  # F7: a node stops dialling from its address after the gate closed.
  begin node-lost
  prepare
  arm systemctl job 6 open "" hold
  tool start start "$file"
  if wait_held; then
    : > "$rundir/stop-n2"
    verdict continue
  fi
  tool status status --wait
  rm -f "$rundir/stop-n2"
  fired
  finish

  # F2 at step 6, F12: the way back finds Docker stopped. Its first try fails at the `up` of the whole old stack (the one of the old
  # stores, which comes first and may fail, is let through), its second hangs at its first look at a volume, and its third has to
  # restart Docker. The judge asks for both failed tries in the journal and for every arm to have fired.
  begin back-broken
  prepare
  arm systemctl job 6 open "" hold
  arm docker back "" "" up pass
  arm docker back "" "" up fail
  # `inspect` and not `volume`: the removal of a scratch, at the start of every try, asks Docker for its volumes too.
  arm docker back "" "" inspect hang
  # Two words, so the quotes go into the arm file; a `reset-failed` of the same unit comes before it.
  arm systemctl back "" "" "'restart docker.service'" pass
  tool start start "$file"
  if wait_held; then
    systemctl stop docker.socket docker.service && fact docker_down yes
    verdict kill
  fi
  tool status status --wait
  fired
  finish

  # F2 at step 9, F14: rows written to ClickHouse while the new side had it are there once after the way back, beside the old ones.
  begin kill-step9
  prepare
  arm docker job 9 open "" hold
  tool start start "$file"
  if wait_held; then
    ch_insert "$marker" 50 >> "$case_dir/ch.out" 2>&1
    verdict kill
  fi
  tool status status --wait
  fired
  fact marker_rows "$(ch_count "$marker")"
  finish

  # F11 the other direction: killed in the finish after the commit, the panel stays adopted and the finish is done.
  begin kill-finish
  prepare
  arm systemctl job "" adopted "" kill
  start_and_wait
  fired
  adopted_checks
  finish
}

case $group in
  clean) group_clean ;;
  faults-a) group_faults_a ;;
  faults-b) group_faults_b ;;
esac

systemctl stop adoptlab-heartbeat adoptlab-node1 adoptlab-node2 2>/dev/null
chmod -R a+rX "$log"
say "the cases of $group ran; internal/adoptlab judges $log"
exit 0
