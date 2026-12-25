#!/usr/bin/env bash
# What the scenario `adopt` (steps-adopt.sh) does inside its machines. It is one file that is copied to a machine and run there
# as root with a verb, so that the lines that act on the panel are not spread over quoted here-documents. It judges nothing.
set -Eeuo pipefail

LAB=/var/lib/adoptlab
RUN=/run/adoptlab
A=00000000-0000-7000-8000-0000000a0001
B=00000000-0000-7000-8000-0000000b0001

cid() { docker ps -q --filter label=com.docker.compose.project=ctrlz --filter "label=com.docker.compose.service=$1" | head -n 1; }
pg() { docker exec -i -u postgres "$(cid postgres)" psql -X -d ctrlz -v ON_ERROR_STOP=1 -At -f -; }
# As in scripts/adoptlab/run.sh: the password goes from its file into a config file in the container's memory.
ch() {
  docker exec -i "$(cid clickhouse)" sh -c 'umask 077; d=$(mktemp -d /dev/shm/adoptlab.XXXXXX); trap "rm -rf $d" EXIT
    printf "<config><user>ctrlz_migrator</user><password>%s</password></config>\n" "$(cat /run/secrets/clickhouse_migrator_password)" > "$d/client.xml"
    clickhouse-client --config-file "$d/client.xml" --multiquery'
}

# The release's own debs, with no source but the files: the machine has no route out, and apt must resolve chrony's conflict
# with systemd-timesyncd, which dpkg alone does not.
cmd_debs() { # DIR
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=/nonexistent "$1"/*.deb >/dev/null
  systemctl enable -q --now containerd docker
}

# old_commit TREE REPO: the old tree as a commit that has the same hash wherever it is made. The runner labels the old images with
# it and old-layout.sh, inside the panel, then finds them and builds nothing. Printed; it is also the branch `old` of REPO.
old_commit() {
  local tree=$1 repo=$2 t c
  git -c init.defaultBranch=main init -q "$repo"
  # From inside the tree: `add .` from outside the work tree adds nothing of it. REPO is absolute.
  t=$(cd "$tree" && export GIT_DIR="$repo/.git" GIT_WORK_TREE=. && git -c core.autocrlf=false -c core.excludesFile=/dev/null add -A -f . && git write-tree)
  c=$(GIT_AUTHOR_NAME=lab GIT_AUTHOR_EMAIL=lab@localhost GIT_AUTHOR_DATE='@0 +0000' GIT_COMMITTER_NAME=lab \
    GIT_COMMITTER_EMAIL=lab@localhost GIT_COMMITTER_DATE='@0 +0000' git -C "$repo" commit-tree "$t" -m old)
  git -C "$repo" update-ref refs/heads/old "$c"
  printf '%s\n' "$c"
}

# The old layout of the live panel, by the script job G uses. PACK is $1 of steps-adopt.sh's archive, unpacked.
cmd_old_layout() { # PACK VALUES
  local pack=$1 ref
  # What lets old-layout.sh run here: it refuses every machine that is neither a hosted runner nor marked as the lab's panel.
  echo adopt >/etc/vmlab-machine
  docker load -q -i "$pack/built.tar" >/dev/null
  local tar
  for tar in "$pack"/images/*.tar; do ctr -n moby images import --platform linux/amd64 "$tar" >/dev/null; done
  while read -r ref; do
    # A compose file that names a digest needs that name to resolve with no registry; a miss is said here and not by `up`.
    docker image inspect "$ref" >/dev/null || { echo "adopt-guest: the loaded images do not resolve $ref (containerd image store?)" >&2; return 1; }
  done <"$pack/refs"
  old_commit "$pack/oldtree" "$pack/repo" >/dev/null
  cd "$pack/repo"
  ADOPTLAB_VERB_CHECKS=no sh "$pack/repo/scripts/adoptlab/old-layout.sh" old "$2"
  # The sweep of the new worker deletes an idle session, and this scenario runs for longer than the seed's one hour.
  echo "UPDATE ctrlz.sessions SET idle_expires_at = now() + interval '24 hours', absolute_expires_at = now() + interval '24 hours';" | pg >/dev/null
}

# The secret values of the old panel, one per line, for the judge to search every log for (as run.sh does).
cmd_secrets() {
  local s
  for s in /opt/ctrlz/secrets/*; do
    case $s in *_pub) continue ;; esac
    if [ "$(stat -c %s "$s")" -le 256 ] && [ "$(wc -l <"$s")" -le 1 ] && LC_ALL=C grep -qI . "$s"; then cat "$s"; echo; fi
  done | grep -E '^.{12,}$' || true
}

# The two node rows, the Heartbeats and the fault shim. All of it has to be there again after a power cut: the units are enabled,
# and tmpfiles writes the shim's table of real programs before docker.service, whose boot rule calls `nft` through the shim.
cmd_prepare_lab() { # PACK NODE1 NODE2
  local pack=$1 n1=$2 n2=$3 prog
  install -d -m 0755 "$LAB"
  {
    echo "d $RUN 0755 root root -"
    for prog in docker systemctl nft cp; do echo "f $RUN/real.$prog 0644 root root - $(command -v "$prog")"; done
  } >/etc/tmpfiles.d/adoptlab.conf
  systemd-tmpfiles --create /etc/tmpfiles.d/adoptlab.conf
  for prog in docker systemctl nft cp; do install -m 0755 "$pack/repo/scripts/adoptlab/fault-shim.sh" "/usr/local/sbin/$prog"; done
  pg >/dev/null <<SQL
UPDATE ctrlz.nodes SET status = 'active', dns_advertised_ip = '$n1', spki_sha256 = pg_catalog.sha256('adoptlab-n1'), last_heartbeat_at = now()
  WHERE id = '00000000-0000-7000-8000-0000000c0001';
INSERT INTO ctrlz.nodes (id, slot, name, status) VALUES ('00000000-0000-7000-8000-0000000c0002', 3, 'adoptlab-node2', 'pending');
UPDATE ctrlz.nodes SET status = 'active', dns_advertised_ip = '$n2', spki_sha256 = pg_catalog.sha256('adoptlab-n2'), last_heartbeat_at = now()
  WHERE id = '00000000-0000-7000-8000-0000000c0002';
SQL
  # No Heartbeat while a run is open: the run itself is to find a database that nobody writes.
  cat >"$LAB/heartbeat.sh" <<'SH'
#!/bin/sh
while :; do
  if ! grep -q '"result":""' /var/lib/ctrlz-ops/adopt.json 2>/dev/null; then
    c=$(/usr/bin/docker ps -q --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=postgres | head -n 1)
    [ -z "$c" ] || echo "UPDATE ctrlz.nodes SET last_heartbeat_at = now() WHERE status = 'active'" | /usr/bin/docker exec -i -u postgres "$c" psql -X -q -d ctrlz >/dev/null 2>&1
  fi
  sleep 5
done
SH
  unit adoptlab-heartbeat "/bin/sh $LAB/heartbeat.sh"
  sync
}

unit() { # NAME COMMAND
  cat >"/etc/systemd/system/$1.service" <<UNIT
[Service]
ExecStart=$2
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable -q --now "$1.service"
}

# A made-up node on a real machine: it holds connections to the hub from its own address and dials a new one every 3 s. SOURCE
# binds another address of the machine, which is how a node "moves".
cmd_dialer() { # HUB [SOURCE]
  install -d -m 0755 "$LAB"
  cat >"$LAB/dial.py" <<'PY'
import socket, sys, time

host, source = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else ""
held = []
while True:
    try:
        held.append((time.time(), socket.create_connection((host, 9443), timeout=3, source_address=(source, 0) if source else None)))
    except OSError:
        pass
    while held and time.time() - held[0][0] > 12:
        held.pop(0)[1].close()
    time.sleep(3)
PY
  unit adoptlab-node "/usr/bin/python3 $LAB/dial.py $*"
  systemctl restart adoptlab-node.service
}

# What is compared before and after a case, in the form scripts/adoptlab/run.sh writes and more: the timers that run.
cmd_snapshot() {
  set +e
  docker ps -aq --filter label=com.docker.compose.project=ctrlz |
    xargs -r docker inspect --format 'container {{index .Config.Labels "com.docker.compose.service"}} {{.ID}} {{.Config.Image}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}-{{end}}' |
    sort
  local t u
  {
    for t in users sessions webauthn_credentials api_tokens profiles endpoints; do
      echo "SELECT 'count a $t ' || count(*) FROM ctrlz.$t WHERE tenant_id = '$A';"
      echo "SELECT 'count b $t ' || count(*) FROM ctrlz.$t WHERE tenant_id = '$B';"
    done
    echo "SELECT 'count all tenants ' || count(*) FROM ctrlz.tenants;"
    echo "SELECT 'count all nodes ' || count(*) FROM ctrlz.nodes;"
  } | pg
  for t in a:$A b:$B; do
    echo "ch ${t%%:*} $(echo "SELECT count() FROM ctrlz.dns_raw WHERE tenant_id = toUUID('${t#*:}')" | ch 2>/dev/null || echo unread)"
  done
  echo "current $(readlink /opt/ctrlz/current || echo none)"
  nft list tables | sed 's/^table /nft /'
  for u in ctrlz-firewall.service ctrlz-firewall.timer ctrlz-acme-renew.timer ctrlz-adopt-back.timer ctrlz-adopt-job.service; do
    echo "unit $u $(systemctl is-active "$u")"
  done
  systemctl list-units --type=timer --state=active --plain --no-legend 'ctrlz*' | awk '{ print "timer " $1 }'
}

# The fault shim of job G: one arm at a time, in the unit of the run it names.
cmd_arm() { # PROG STEP ARG
  printf 'F_PROG=%s\nF_UNIT=job\nF_STEP=%s\nF_RESULT=open\nF_ARG=%s\nF_ACTION=hold\n' "$1" "$2" "$3" >"$RUN/arm.101"
}
# Waits for the run to stand at the hold, at most SECONDS; a run that ended will never come to it.
cmd_wait_held() { # SECONDS
  local n=0 rc
  while [ ! -e "$RUN/holding" ]; do
    sleep 1
    n=$((n + 1))
    [ "$n" -lt "$1" ] || return 1
    if [ $((n % 10)) = 0 ]; then
      rc=0
      /usr/local/sbin/ctrlz adopt status >/dev/null 2>&1 || rc=$?
      [ "$rc" = 30 ] || return 1
    fi
  done
}
cmd_verdict() { echo "$1" >"$RUN/go"; }
cmd_disarm() { rm -f "$RUN"/arm.* "$RUN"/fired.* "$RUN/go" "$RUN/holding"; }

# F4: a table that one of the release's migrations makes, owned by the schema's owner (see run.sh, group faults-a).
cmd_plant_migration() { echo 'SET ROLE ctrlz_migrator; CREATE TABLE ctrlz.schema_compat (adoptlab int);' | pg >/dev/null; }
cmd_drop_migration() { echo 'DROP TABLE IF EXISTS ctrlz.schema_compat;' | pg >/dev/null; }
cmd_stop_app() { docker stop -t 2 "$(cid "$1")" >/dev/null; }

# F9: the gate file is written over and flushed, so that the next boot meets it. Docker must not start until the way back has
# written it again.
cmd_break_gate() {
  local f=/var/lib/ctrlz-host/adopt/gate.nft
  [ -s "$f" ] || { echo "adopt-guest: there is no gate file to break" >&2; return 1; }
  echo 'table inet ctrlz_gate { this is not nft' | dd of="$f" conv=fsync status=none
}

# F16: with the firewall's timer stopped, a changed node file is loaded by the path unit alone.
cmd_path_unit() { # NEW_ADDRESS
  local n=0 loaded=no
  systemctl stop ctrlz-firewall.timer
  echo "INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip) VALUES ('00000000-0000-7000-8000-0000000c0003', 2, 'adoptlab-node3', 'pending', '$1');" | pg >/dev/null
  while [ "$n" -lt 60 ]; do
    if nft list table inet ctrlz_panel 2>/dev/null | grep -qF "$1"; then loaded=yes; break; fi
    sleep 5
    n=$((n + 1))
  done
  echo "DELETE FROM ctrlz.nodes WHERE id = '00000000-0000-7000-8000-0000000c0003';" | pg >/dev/null
  systemctl start ctrlz-firewall.timer
  echo "$loaded"
}

# The node addresses that hold a connection to the hub now.
cmd_peers() { # NODE1 NODE2
  local pid
  pid=$(docker inspect --format '{{.State.Pid}}' "$(cid hub)")
  nsenter -t "$pid" -n ss -Htn state established '( sport = :9443 )' | grep -oE "(${1//./\\.}|${2//./\\.})" | sort -u | tr '\n' ' '
}

# The verb is the last thing on the line so that a self test can source this file for the functions alone.
if [ "${ADOPT_GUEST_SOURCE:-}" != yes ]; then
  verb=${1:?usage: adopt-guest.sh VERB ...}
  shift
  "cmd_${verb//-/_}" "$@"
fi
