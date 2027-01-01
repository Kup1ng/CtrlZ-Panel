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
  local t c tree=$1 repo=$2
  git -c init.defaultBranch=main init -q "$repo"
  # From inside the tree: `add .` from outside the work tree adds nothing of it. REPO is absolute.
  t=$(cd "$tree" && git --git-dir="$repo/.git" --work-tree=. -c core.autocrlf=false -c core.excludesFile=/dev/null add -A -f . &&
    git --git-dir="$repo/.git" write-tree)
  # The commit's own text and not commit-tree, which takes the author and the date from the environment or the clock.
  c=$(printf 'tree %s\nauthor lab <lab@localhost> 0 +0000\ncommitter lab <lab@localhost> 0 +0000\n\nold\n' "$t" |
    git -C "$repo" hash-object -t commit -w --stdin)
  git -C "$repo" update-ref refs/heads/old "$c"
  printf '%s\n' "$c"
}

# load_images PACK: the runner's images into this machine's Docker. The old compose file names its third-party images as
# name:tag@digest and `up` must find each with no registry: only the containerd image store (the default of a new Docker 29) keeps such
# a name for an image that was loaded and not pulled. Each images/N.ref is "REF FULL": the compose file's word and containerd's.
load_images() { # PACK
  local f ref full pack=$1
  case $(docker info --format '{{json .DriverStatus}}') in
    *io.containerd.snapshotter*) ;;
    *)
      echo "adopt-guest: Docker here does not use the containerd image store, so a loaded image cannot be found by its digest" >&2
      return 1
      ;;
  esac
  docker load -q -i "$pack/built.tar" >/dev/null
  for f in "$pack"/images/*.ref; do
    read -r ref full <"$f"
    # --digests under --base-name records repository@digest of the archive's own index beside whatever name the export wrote.
    ctr -n moby images import --platform linux/amd64 --digests --base-name "${full%@*}" "${f%.ref}.tar" >/dev/null || {
      local n list tar=${f%.ref}.tar
      n=$(stat -c %s "$tar" 2>/dev/null) || n=no
      list=$(tar -tf "$tar" 2>&1 | tail -n 3 | tr '\n' ' ') || true
      echo "adopt-guest: the import of $ref failed; its archive holds $n bytes, last entries: ${list:-none}" >&2
      return 1
    }
    # A miss is said here and not by `up`, which would try a registry that this machine cannot reach.
    docker image inspect "$ref" >/dev/null 2>&1 || {
      echo "adopt-guest: $ref does not resolve after the import; containerd holds: $(ctr -n moby images ls -q | tr '\n' ' ')" >&2
      return 1
    }
  done
  rm -rf "$pack/built.tar" "$pack/images"
}

# The old layout of the live panel, by the script job G uses. PACK is $1 of steps-adopt.sh's archive, unpacked.
cmd_old_layout() { # PACK VALUES
  local pack=$1
  # What lets old-layout.sh run here: it refuses every machine that is neither a hosted runner nor marked as the lab's panel.
  echo adopt >/etc/vmlab-machine
  load_images "$pack"
  old_commit "$pack/oldtree" "$pack/repo" >/dev/null
  cd "$pack/repo"
  ADOPTLAB_VERB_CHECKS=no sh "$pack/repo/scripts/adoptlab/old-layout.sh" old "$2"
  # The sweep of the new worker deletes an idle session, and this scenario runs for longer than the seed's one hour.
  echo "UPDATE ctrlz.sessions SET idle_expires_at = now() + interval '24 hours', absolute_expires_at = now() + interval '24 hours';" | pg >/dev/null
}

# free_targets FILE FREE1 FREE2 adds the two free addresses to hub_targets4 in both tables of the old firewall. That set is
# the only way past the drop of private destinations for the hub's container. The live nodes' free addresses are public and
# need no place in it; the lab's are private, and without one the hub's role check never gets an answer from them, never
# frees a node, and the node refuses all plain DNS (Node: internal/store/rolehold).
free_targets() { # FILE FREE1 FREE2
  sed -i "/set hub_targets4 {/,/}/ s/elements = { \(.*\) }/elements = { \1, $2, $3 }/" "$1"
  if [ "$(grep -c "elements = { .*, $2, $3 }" "$1")" != 2 ]; then
    echo "the old firewall's hub_targets4 was not found in both of its tables" >&2
    return 1
  fi
}
# The changed file becomes the confirmed copy and the listings too, or the drift check of the old host would put the
# file of before back.
cmd_admit_free() { # FREE1 FREE2
  local t f=/etc/ctrlz/firewall.nft
  free_targets "$f" "$1" "$2"
  nft -c -f "$f"
  install -m 0600 "$f" /var/lib/ctrlz-host/firewall.good.nft
  /usr/local/lib/ctrlz/fw-load main
  for t in ctrlz ctrlz_panel; do
    nft -s list table inet "$t" >"/var/lib/ctrlz-host/firewall.$t.listing"
  done
}

# The secret values in a directory, one per line, for the judge to search every log for (as run.sh does). The old panel's
# directory, or the release's, where the conversion copies them and makes one more.
cmd_secrets() { # [DIR]
  local s
  for s in "${1:-/opt/ctrlz/secrets}"/*; do
    case $s in *_pub) continue ;; esac
    [ -f "$s" ] || continue # no such directory yet, or an empty one
    if [ "$(stat -c %s "$s")" -le 256 ] && [ "$(wc -l <"$s")" -le 1 ] && LC_ALL=C grep -qI . "$s"; then cat "$s"; echo; fi
  done | grep -E '^.{12,}$' || true
}

# The markers and the fault shim. All of it has to be there again after a power cut: tmpfiles writes the shim's table of real
# programs before docker.service, whose boot rule calls `nft` through the shim.
cmd_prepare_lab() { # PACK
  local prog pack=$1
  install -d -m 0755 "$LAB"
  # The salt of the secret files' digests. It never leaves this machine, so a digest in a log says only equal or different, even
  # of a secret that is short enough to be guessed.
  (umask 077; head -c 32 /dev/urandom >"$LAB/salt")
  # A file of the lab's own in the two volumes whose files are data that no row count sees.
  local v d
  for v in artifacts caddy_data; do
    d=$(docker volume inspect --format '{{.Mountpoint}}' "ctrlz_$v")
    head -c 32 /dev/urandom | sha256sum >"$d/adoptlab-marker"
  done
  {
    echo "d $RUN 0755 root root -"
    for prog in docker systemctl nft cp; do echo "f $RUN/real.$prog 0644 root root - $(command -v "$prog")"; done
  } >/etc/tmpfiles.d/adoptlab.conf
  systemd-tmpfiles --create /etc/tmpfiles.d/adoptlab.conf
  for prog in docker systemctl nft cp; do install -m 0755 "$pack/repo/scripts/adoptlab/fault-shim.sh" "/usr/local/sbin/$prog"; done
  sync
}

# The first admin of the old panel, by the command the live panel's tool ran (scripts/host-compose.sh of 09ed8b57): a one-off
# container writes the one-time password into a directory of its own, and it goes to the file the lab's login reads.
cmd_admin_bootstrap() { # USER
  local tmp
  tmp=$(mktemp -d /run/adoptlab-bootstrap.XXXXXX)
  chown 65532:65532 "$tmp"
  chmod 0700 "$tmp"
  (cd "${COMPOSE_DIR:-/opt/ctrlz/deploy/compose}" &&
    docker compose run --rm --no-deps -T -v "$tmp:/out" admin ctrlz-admin bootstrap --username "$1" --out-file /out/otp >/dev/null)
  install -D -m 0600 "$tmp/otp" "${ETC:-/etc/ctrlz}/bootstrap-password"
  rm -rf "$tmp"
}

# The inbox of the hand-made layout is 0750 root:65532, as on the live panel (D109), so the admin cannot put an upload there.
cmd_inbox() { # open|close
  local d=${SRV:-/srv/ctrlz}/inbox
  case $1 in
    open) chown 65532:65532 "$d" && chmod 0700 "$d" ;;
    close) chown root:65532 "$d" && chmod 0750 "$d" ;;
    *) return 2 ;;
  esac
}

# The hold of D109 as it stands on the owner's panel, which the scenario firstcat puts on the old panel before it converts
# it: the three column grants the admin's role lacks there (migration 0117 gives them, so a clean database has them), the six
# update classes it switched off, and the inbox closed.
cmd_hold() {
  pg >/dev/null <<'SQL'
REVOKE INSERT (action, class, kind, version, created_by) ON ctrlz.bundle_requests FROM ctrlz_admin;
REVOKE INSERT (admin_id, size_bytes, sha256) ON ctrlz.bundle_uploads FROM ctrlz_admin;
REVOKE UPDATE (enabled) ON ctrlz.update_status FROM ctrlz_admin;
UPDATE ctrlz.update_status SET enabled = false WHERE class IN ('dnsroot', 'xray', 'unbound', 'node', 'panel', 'os');
SQL
  cmd_inbox close
}

# What of the hold stands, as facts: how many of the nine column rights the admin's role has, how many of the six classes
# there are and how many of them are on, and who owns the inbox with which mode. Under the hold: 0, 6, 0 and "root:65532 750".
cmd_hold_state() {
  pg <<'SQL'
SELECT 'hold_rights=' || count(*) FILTER (WHERE has_column_privilege('ctrlz_admin', 'ctrlz.' || t, c, p)) FROM (VALUES
  ('bundle_requests', 'action', 'INSERT'), ('bundle_requests', 'class', 'INSERT'), ('bundle_requests', 'kind', 'INSERT'),
  ('bundle_requests', 'version', 'INSERT'), ('bundle_requests', 'created_by', 'INSERT'), ('bundle_uploads', 'admin_id', 'INSERT'),
  ('bundle_uploads', 'size_bytes', 'INSERT'), ('bundle_uploads', 'sha256', 'INSERT'), ('update_status', 'enabled', 'UPDATE')) v(t, c, p);
SELECT 'hold_classes=' || count(*) FROM ctrlz.update_status WHERE class IN ('dnsroot', 'xray', 'unbound', 'node', 'panel', 'os');
SELECT 'hold_classes_on=' || count(*) FROM ctrlz.update_status WHERE enabled AND class IN ('dnsroot', 'xray', 'unbound', 'node', 'panel', 'os');
SQL
  echo "hold_inbox=$(stat -c '%U:%g %a' "${SRV:-/srv/ctrlz}/inbox")"
}

# F7 on a node that serves: its connections to the hub leave from ADDRESS from now on, and its DNS address stays. The rule is in
# a table of the lab's own, and the connection that stands is closed so that the agent dials again.
cmd_moved() { # ADDRESS PANEL
  ip addr add "$1/24" dev eth0
  nft -f - <<NFT
table ip adoptlab_moved {
  chain post {
    type nat hook postrouting priority 100;
    ip daddr $2 tcp dport 9443 snat to $1
  }
}
NFT
  ss -K dst "$2" dport = :9443 >/dev/null
}
cmd_unmoved() { # ADDRESS PANEL
  nft delete table ip adoptlab_moved
  ip addr del "$1/24" dev eth0
  ss -K dst "$2" dport = :9443 >/dev/null
}

# A node gets its snap daemon back before it is installed. The lab's seed masks it on every machine (infra.sh) so that the base
# image asks no store, but the owner's servers run it, and the node.sh of the live build ends the install with a failure when
# `snap refresh --hold` finds no daemon. With the daemon there its own install holds the refreshes, as on a real host. The
# wait is for the seeding, which a hold cannot be set before; the machine has no route out, and the run's judge of the outside
# link still sees anything the daemon sends.
cmd_snapd() {
  systemctl unmask -q snapd.service snapd.socket snapd.seeded.service
  systemctl start snapd.socket
  timeout 300 snap wait system seed.loaded
}

# Both nodes are active, sent a Heartbeat in the last 20 s and hold a connection to the hub.
cmd_wait_nodes() { # NODE1 NODE2
  local end=$((SECONDS + 180))
  until [ "$(echo "SELECT count(*) FROM ctrlz.nodes WHERE status = 'active' AND last_heartbeat_at > now() - interval '20 seconds'" | pg)" = 2 ] &&
    [ "$(cmd_peers "$1" "$2" | wc -w)" = 2 ]; do
    [ "$SECONDS" -lt "$end" ] || return 1
    sleep 3
  done
}
# The node's time from the panel, asked for from nothing. The conversion writes the panel's chrony anew and its hub signs the
# NTS certificate again, and either can leave a node with no source while the panel commits. chrony keeps the cookies of its
# last key exchange on disk and would go on with them, so they are removed while it is stopped (it writes them as it stops):
# the new start has to make a key exchange on 4460, which checks the certificate against the node CA. Printed once the source
# is selected, or after 120 s as it then is: chrony's own CSV of its sources and of their authentication, tab between fields.
cmd_node_time() {
  local src end=$((SECONDS + 120))
  systemctl stop chrony || true
  rm -f "${CHRONY_DUMP:-/var/lib/chrony}"/*.nts
  systemctl start chrony || true
  while :; do
    src=$(chronyc -c -n sources 2>/dev/null) || src=
    grep -q '^\^,\*,' <<<"$src" && break
    [ "$SECONDS" -lt "$end" ] || break
    sleep 3
  done
  [ -z "$src" ] || sed 's/^/source,/' <<<"$src" | tr ',' '\t'
  { chronyc -c -n authdata 2>/dev/null || true; } | sed 's/^/auth,/' | tr ',' '\t'
}

# The node addresses with a connection to the hub, once both are there or after 90 s: what is printed is what was there last.
cmd_wait_peers() { # NODE1 NODE2
  local p end=$((SECONDS + 90))
  while :; do
    p=$(cmd_peers "$1" "$2") || p=
    [ "$(wc -w <<<"$p")" -lt 2 ] && [ "$SECONDS" -lt "$end" ] || break
    sleep 3
  done
  echo "$p"
}

# The analytics rows of the names one case asked: name, tenant, how many times it is stored.
cmd_dns_rows() { # CASE SUFFIX
  echo "SELECT qname_norm, toString(tenant_id), count() FROM ctrlz.dns_raw WHERE qname_norm LIKE '%-$1.blk.$2' OR qname_norm LIKE '%-$1.ok.$2' OR qname_norm LIKE '%-$1.cat.$2' GROUP BY 1, 2 ORDER BY 1, 2 FORMAT TSV" | ch
}

# A catalogue of made-up names, on standard input, into the panel by its own lab command, which only a build with the lab
# tag takes on such a panel. The file goes where the worker reads it and is removed after.
cmd_load_catalogue() { # NAME
  local rc=0 f=/srv/ctrlz/catalog/$1
  (umask 022; cat >"$f")
  docker exec "$(cid worker)" /usr/local/bin/ctrlz catalog load-fixture "$f" || rc=$?
  rm -f "$f"
  return "$rc"
}

# What is compared before and after a case, in the form scripts/adoptlab/run.sh writes and more: the timers that run.
cmd_snapshot() {
  set +e
  docker ps -aq --filter label=com.docker.compose.project=ctrlz |
    xargs -r docker inspect --format 'container {{index .Config.Labels "com.docker.compose.service"}} {{.ID}} {{.Config.Image}} {{.Image}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}-{{end}}' |
    sort
  local t u
  {
    for t in users sessions webauthn_credentials api_tokens profiles endpoints; do
      echo "SELECT 'count a $t ' || count(*) FROM ctrlz.$t WHERE tenant_id = '$A';"
      echo "SELECT 'count b $t ' || count(*) FROM ctrlz.$t WHERE tenant_id = '$B';"
    done
    echo "SELECT 'count all tenants ' || count(*) FROM ctrlz.tenants;"
    echo "SELECT 'count all nodes ' || count(*) FROM ctrlz.nodes;"
    echo "SELECT 'certrows ' || count(*) FROM ctrlz.certificates;"
    echo "SELECT 'schema ' || max(version_id) FROM ctrlz.schema_migrations WHERE is_applied;"
  } | pg
  for t in a:$A b:$B; do
    echo "ch ${t%%:*} $(echo "SELECT count() FROM ctrlz.dns_raw WHERE tenant_id = toUUID('${t#*:}')" | ch 2>/dev/null || echo unread)"
  done
  echo "current $(readlink /opt/ctrlz/current || echo none)"
  echo "views $(echo "SELECT count() FROM system.tables WHERE database = 'ctrlz' AND engine LIKE '%View'" | ch 2>/dev/null || echo unread)"
  nft list tables | sed 's/^table /nft /'
  # The rules themselves: a table of the right name may be empty or accept by policy. -s leaves the counters out.
  for t in ctrlz ctrlz_panel; do nft -s list table inet "$t" 2>/dev/null | sed "s/^/rule $t /"; done
  snapshot_secrets
  local v d m
  for u in panel admin; do
    m=$(timeout 15 openssl s_client -connect 127.0.0.1:443 -servername "$u.localhost" </dev/null 2>/dev/null |
      openssl x509 -noout -fingerprint -sha256 2>/dev/null) || m=
    echo "cert $u ${m##*=}"
  done
  for v in artifacts caddy_data; do
    d=$(docker volume inspect --format '{{.Mountpoint}}' "ctrlz_$v" 2>/dev/null)
    m=$(sha256sum "$d/adoptlab-marker" 2>/dev/null | cut -d' ' -f1)
    echo "volume $v ${m:-gone}"
  done
  for u in ctrlz-firewall.service ctrlz-firewall.timer ctrlz-firewall.path ctrlz-acme-renew.timer ctrlz-adopt-back.timer ctrlz-adopt-job.service \
    docker.service docker.socket; do
    echo "unit $u $(systemctl is-active "$u")"
  done
  # A unit that failed is what the next `adopt prepare` refuses.
  systemctl list-units --state=failed --plain --no-legend 'ctrlz*' 'docker*' 'chrony*' | awk '{ print "failed " $1 }'
  # What a run that ended may have left behind: the unit that would go back at the next boot, the rule that would hold Docker, and
  # the files that only the release has.
  m=$(systemctl is-enabled ctrlz-adopt-back.service 2>/dev/null)
  echo "backunit ${m:-none}"
  for u in nodefile:/srv/ctrlz/hostfw/nodes.json bootrule:/etc/systemd/system/docker.service.d/ctrlz-adopt.conf \
    srvsecrets:/srv/ctrlz/secrets composeenv:/etc/ctrlz/compose.env; do
    if [ -e "${u#*:}" ]; then echo "file ${u%%:*} present"; else echo "file ${u%%:*} absent"; fi
  done
  systemctl list-units --type=timer --state=active --plain --no-legend 'ctrlz*' | awk '{ print "timer " $1 }'
}

# The secret files of the panel that stands: /srv/ctrlz/secrets once `current` names a release. Name and salted digest, never a byte
# of a file.
snapshot_secrets() {
  local f d dir=${OPT:-/opt/ctrlz}/secrets
  [ ! -e "${OPT:-/opt/ctrlz}/current" ] || dir=${SRV:-/srv/ctrlz}/secrets
  for f in "$dir"/*; do
    [ -f "$f" ] || continue
    d=unread
    [ ! -s "$LAB/salt" ] || d=$(cat "$LAB/salt" "$f" | sha256sum | cut -d' ' -f1) || d=unread
    echo "secret ${f##*/} $d"
  done
}

# The fault shim of job G: one arm at a time, in the unit of the run it names.
cmd_arm() { # PROG STEP ARG
  printf '%s=%s\n' F_PROG "$1" F_UNIT job F_STEP "$2" F_RESULT open F_ARG "$3" F_ACTION hold >"$RUN/arm.101"
}
# Waits for the run to stand at the hold, at most SECONDS; a run that ended will never come to it.
cmd_wait_held() { # SECONDS
  local rc n=0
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
  echo "INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip) VALUES ('00000000-0000-7000-8000-0000000c0003', 3, 'adoptlab-node3', 'pending', '$1');" | pg >/dev/null
  while [ "$n" -lt 60 ]; do
    if nft list table inet ctrlz_panel 2>/dev/null | grep -qF "$1"; then loaded=yes; break; fi
    sleep 5
    n=$((n + 1))
  done
  echo "DELETE FROM ctrlz.nodes WHERE id = '00000000-0000-7000-8000-0000000c0003';" | pg >/dev/null
  systemctl start ctrlz-firewall.timer
  echo "$loaded"
}

# After a boot Docker starts the containers in no order, so a slow panel is still starting long after ssh is back. This waits until
# every service is healthy and the way back has disabled itself, at most SECONDS; the snapshot that follows says what was not.
cmd_settle() { # SECONDS
  local s c state bad end=$((SECONDS + $1))
  while :; do
    bad=
    for s in admin api caddy clickhouse hub postgres valkey-admin valkey-api web-admin web-panel worker; do
      c=$(cid "$s" 2>/dev/null) || c=
      state=$(docker inspect --format '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}healthy{{end}}' "${c:-none}" 2>/dev/null) || state=
      [ "$state" = "running healthy" ] || bad="$s is ${state:-not there}"
    done
    [ "$(systemctl is-enabled ctrlz-adopt-back.service 2>/dev/null)" != enabled ] || bad="the way back is still enabled"
    [ -n "$bad" ] || return 0
    [ "$SECONDS" -lt "$end" ] || { echo "adopt-guest: not settled after $1 s: $bad" >&2; return 1; }
    sleep 5
  done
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
