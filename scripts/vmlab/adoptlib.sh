#!/usr/bin/env bash
# The setup of the hand-made old panel and of the live nodes on it, which the scenarios `adopt`, `nodesfirst` and `firstcat`
# share: the panel of the owner's commit built offline on the panel machine, the two nodes of the live build enrolled on it, one customer
# with an Endpoint, and the client that asks both nodes every second; and, at the end, the commands of the conversion, which
# `adopt` and `firstcat` run. Each of them sources it after faultlib.sh and adoptnodes.sh. It writes down and judges nothing.
# shellcheck disable=SC2034

# The old panel of the lab is under the names of scripts/adoptlab, and a node of the live panel has its DNS address on its main
# one, where the old firewall lets the hub probe it.
PANEL_HOST=panel.localhost
ADMIN_HOST=admin.localhost
CLAIM_HOST=verify.localhost
DNS_IP[node1]=${IP4[node1]}
DNS_IP[node2]=${IP4[node2]}

# The published snapshot of the live panel's commit, as job G uses it (p7-panel-convert 11).
ADOPT_OLD_REF=${VMLAB_ADOPT_OLD_REF:-03c8d5872a07c8a74232581ba961082f5d8a0653}
ADOPT_PACK=/var/lib/adoptlab/pack

# ag ROLE VERB ARGS...: a verb of adopt-guest.sh on a machine, as root.
ag() {
  local a r=$1
  shift
  a=$(printf '%q ' "$@")
  vm "$r" "sudo -n bash $RD/adopt-guest.sh $a"
}
put_guest() { # ROLE
  vm "$1" "mkdir -p $RD"
  vm_put "$1" "$HERE/adopt-guest.sh" "$RD/adopt-guest.sh"
}

# image_full REF: `name[:tag]@digest` of a compose file as containerd names it. Docker Hub alone is used.
image_full() {
  local name=${1%@*} digest=${1#*@}
  name=${name%%:*}
  case $name in
    */*) printf 'docker.io/%s@%s\n' "$name" "$digest" ;;
    *) printf 'docker.io/library/%s@%s\n' "$name" "$digest" ;;
  esac
}

# ---- setup -----------------------------------------------------------------------------------------------------------------
# adopt_lab_dockerfile FILE: the old Dockerfile with the lab tag on the build of ctrlz and nothing else changed, on standard
# output. A release build refuses a private address of a node (shared/netclass) and the lab's machines have only private ones,
# so it would enrol no node; the live panel is a release build, and its nodes have public addresses. The tree stays byte for
# byte what was published: its commit hash labels the images. Fails unless exactly one line took the tag, and on a line that
# has a -tags of its own, which would win over this one.
adopt_lab_dockerfile() {
  awk '/go build .*\.\/cmd\/ctrlz([ \t]|$)/ && !/ -tags/ { n += sub(/go build /, "go build -tags ctrlz_lab ") } { print } END { exit n != 1 }' "$1"
}

# adopt_tar_says FILE: what an image archive that failed holds: its size and its last entries, the evidence of where it was cut.
adopt_tar_says() {
  local n list
  n=$(stat -c %s "$1" 2>/dev/null) || n=no
  list=$(tar -tf "$1" 2>&1 | tail -n 3 | tr '\n' ' ') || true
  printf '%s bytes, last entries: %s' "$n" "${list:-none}"
}
# adopt_tar_whole FILE: the archive ends well and holds the three entries an import needs. The exporter writes the entries by
# name, the blobs first, so an archive that was cut lacks the last of them.
adopt_tar_whole() {
  local list
  list=$(tar -tf "$1" 2>/dev/null) || return 1
  grep -qx 'oci-layout' <<<"$list" && grep -qx 'index.json' <<<"$list" && grep -qx 'manifest.json' <<<"$list"
}
# adopt_export FILE FULL [FLAGS...]: one image out of the runner's containerd, and proof that the file is whole. An export has
# left a cut archive now and then, which only showed on the panel machine as "unrecognized image format" (run 52844284831), so a
# cut one is written again, at most three times, and every repeat is logged.
adopt_export() {
  local try file=$1 full=$2 says=
  shift 2
  for try in 1 2 3; do
    if $SUDO ctr -n vmadopt images export "$@" --platform linux/amd64 "$file" "$full" && adopt_tar_whole "$file"; then
      return 0
    fi
    says=$(adopt_tar_says "$file")
    log "the export of $full is not a whole archive (try $try of 3): $says"
    $SUDO rm -f "$file"
  done
  log "the export of $full was never a whole archive: $says"
  return 1
}

# What the panel machine cannot make with no route out, made on the runner: the old tree, its images, the third-party images its
# compose file pins (the same pulls job G makes) and the repository files old-layout.sh reads.
adopt_old_inputs() {
  local tree n ref full commit node_image help flags=() pack=$WORK/adopt-pack
  rm -rf "$pack" "$WORK/adopt-pack.tar"
  tree=$pack/oldtree
  mkdir -p "$tree" "$pack/images" "$pack/repo"
  git -C "$REPO" rev-parse -q --verify "$ADOPT_OLD_REF^{commit}" >/dev/null || git -C "$REPO" fetch -q --depth 1 origin "$ADOPT_OLD_REF"
  git -C "$REPO" -c tar.umask=0022 archive "$ADOPT_OLD_REF" | tar -x -C "$tree"
  # shellcheck source=adopt-guest.sh
  commit=$(ADOPT_GUEST_SOURCE=yes; . "$HERE/adopt-guest.sh"; old_commit "$tree" "$WORK/adopt-repo")
  # The host's network: the lab turns forwarding off before any step (host_sysctls_off), so the default bridge reaches nothing
  # and the Dockerfile's `go mod download` would fail.
  adopt_lab_dockerfile "$tree/deploy/docker/Dockerfile" >"$WORK/adopt-old.Dockerfile" ||
    { log "the old Dockerfile has no one build line of ./cmd/ctrlz to give the lab tag"; return 1; }
  docker build -q --network host --label "ctrlz.adoptlab.commit=$commit" -t ctrlz/panel:dev -f "$WORK/adopt-old.Dockerfile" "$tree" >/dev/null
  node_image=$(awk '$1 == "FROM" && $2 ~ /^node:.*@sha256:/ { print $2; exit }' "$tree/deploy/docker/web.Dockerfile")
  [ -n "$node_image" ] || { log "the old web.Dockerfile names no pinned node image"; return 1; }
  mkdir -p "$WORK/adopt-standin"
  cp "$REPO/scripts/adoptlab/web-standin.mjs" "$WORK/adopt-standin/server.mjs"
  printf 'FROM %s\nCOPY server.mjs /app/server.mjs\nUSER 65532:65532\nCMD ["node", "/app/server.mjs"]\n' "$node_image" >"$WORK/adopt-standin/Dockerfile"
  docker build -q --label "ctrlz.adoptlab.commit=$commit" -t ctrlz/web-panel:dev -t ctrlz/web-admin:dev "$WORK/adopt-standin" >/dev/null
  docker save -o "$pack/built.tar" ctrlz/panel:dev ctrlz/web-panel:dev ctrlz/web-admin:dev
  # The runner's disk holds four growing machine disks beside this pack: what is saved is not kept twice. Only on a runner, since a
  # server that stays may run its own panel from these names.
  if [ "${GITHUB_ACTIONS:-}" = true ]; then
    docker rmi ctrlz/panel:dev ctrlz/web-panel:dev ctrlz/web-admin:dev >/dev/null
    docker builder prune -af >/dev/null
  fi
  # containerd's own export keeps the index the digest names, which `docker save` of the runner's store does not.
  grep -oE 'image: [a-z0-9./_-]+(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}' "$tree/deploy/compose/docker-compose.yml" | awk '{ print $2 }' | sort -u >"$pack/refs"
  [ -s "$pack/refs" ] || { log "the old compose file pins no image"; return 1; }
  n=0
  log "the images are exported by $($SUDO ctr version 2>&1 | tr -s ' \t\n' ' ')"
  # The export through the transfer service may return before the last piece is written; --local, where ctr has it, writes the
  # archive in this process.
  help=$($SUDO ctr -n vmadopt images export --help 2>&1) || help=
  [[ $help != *--local* ]] || flags=(--local)
  while read -r ref; do
    full=$(image_full "$ref")
    n=$((n + 1))
    $SUDO ctr -n vmadopt images pull --platform linux/amd64 "$full" >/dev/null
    adopt_export "$pack/images/$n.tar" "$full" "${flags[@]}"
    $SUDO ctr -n vmadopt images rm --sync "$full" >/dev/null
    printf '%s %s\n' "$ref" "$full" >"$pack/images/$n.ref"
  done <"$pack/refs"
  $SUDO chown -R "$(id -u)" "$pack/images"
  mkdir -p "$pack/repo/scripts" "$pack/repo/deploy"
  cp -r "$REPO/scripts/adoptlab" "$pack/repo/scripts/"
  cp -r "$REPO/deploy/host" "$pack/repo/deploy/"
  tar -C "$pack" --remove-files -cf "$WORK/adopt-pack.tar" built.tar images oldtree refs repo
  rm -rf "$pack" "$WORK/adopt-repo" "$WORK/adopt-standin" "$WORK/adopt-old.Dockerfile"
}

# The steps install-panel and install-nodes are in every scenario; here they install the OLD panel and nodes on it, so they
# are functions of their own (the judge's frame knows, scenario.OldPanel).
adopt_old_layout() {
  put_guest panel
  vm_put panel "$WORK/adopt-pack.tar" "$RD/pack.tar"
  rm -f "$WORK/adopt-pack.tar"
  vms panel "$RD" "$ADOPT_PACK" <<'SH'
mkdir -p "$2/debs"
tar -C "$2" -xf "$1/pack.tar"
rm -f "$1/pack.tar"
SH
  tar -C "$REL/inputs/debs" -cf - . | vm panel "sudo -n tar -C $ADOPT_PACK/debs -xf -"
  ag panel debs "$ADOPT_PACK/debs"
  # The old firewall names each node's free address beside its main one; left out, the file holds a documentation address.
  local -a free=()
  [ "$SC_FREE" != 1 ] || free=(NODE1_FREE4 "${FREE_IP[node1]}" NODE2_FREE4 "${FREE_IP[node2]}")
  printf '%s=%s\n' NODE1_MAIN4 "${IP4[node1]}" NODE2_MAIN4 "${IP4[node2]}" NODE1_PROXY4 "${PROXY_IP[node1]}" \
    NODE2_PROXY4 "${PROXY_IP[node2]}" HUB_HOST "${IP4[panel]}" "${free[@]}" | vm panel "cat >$RD/values"
  # A layout that failed half way has secrets too, and its log goes out: they are listed either way.
  local rc=0
  ag panel old-layout "$ADOPT_PACK" "$RD/values" || rc=$?
  adopt_secrets
  [ "$rc" = 0 ] || return "$rc"
  [ "$SC_FREE" != 1 ] || ag panel admit-free "${FREE_IP[node1]}" "${FREE_IP[node2]}"
}

# The release of this tree under a root over the old panel's own policy and catalog keys, and that root installed where the
# server holds its own: the old panel takes the node bundle of the live build under it. Beside it goes catalog-keys.json, as
# on the server: the closed list of who may sign a data bundle. The conversion carries that file and does not make it, and a
# worker without it refuses every catalogue bundle as `signature`, with a line in its log and nothing else to see.
adopt_release_build() {
  local f panel offline
  rm -rf "$WORK/keys-pub"
  mkdir -p "$WORK/keys-pub"
  for f in policy_key_pub catalog_key_pub; do
    vm panel "sudo -n cat /opt/ctrlz/secrets/$f" >"$WORK/keys-pub/$f"
  done
  "$HERE/lab-release.sh" build --out "$REL" --host-pubs "$WORK/keys-pub" >&2
  vm panel "mkdir -p $RD"
  vm_put panel "$REL/root.json" "$RD/root.json"
  "$REL/tools/mkreserved" --keyid "$WORK/keys-pub/catalog_key_pub" --out "$WORK/keys-pub/catalog-keyid"
  panel=$(cat "$WORK/keys-pub/catalog-keyid")
  offline=$(cat "$REL/firstcat/catalog-keyid")
  jq -n --arg p "$panel" --arg o "$offline" '{panel: [$p], offline: [$o]}' >"$WORK/keys-pub/catalog-keys.json"
  vm_put panel "$WORK/keys-pub/catalog-keys.json" "$RD/catalog-keys.json"
  vms panel "$RD" <<'SH'
set -e
install -D -m 0644 -o root -g root "$1/root.json" /etc/ctrlz/trust/root.json
install -m 0644 -o root -g root "$1/catalog-keys.json" /etc/ctrlz/trust/catalog-keys.json
sync
SH
}

# The old panel's nodes and its customer, as the owner has them: the two nodes enrolled and serving, and behind them the lab's
# own DNS authority, since the lab has no internet.
step_old_nodes() {
  local r
  ag panel prepare-lab "$ADOPT_PACK"
  # Each node as a real host is before it is installed (cmd_snapd).
  for r in $SC_NODES; do
    put_guest "$r"
    ag "$r" snapd
  done
  adopt_node_bundle
  adopt_release_build
  adopt_admin
  adopt_domain
  adopt_import_node
  adopt_enrol
  step_fault_authority
  adopt_free_live
  adopt_customer
  adopt_dns_config
}

step_old_panel() {
  adopt_old_inputs
  adopt_old_layout
}

# adopt_secrets [DIR]: every secret value of the panel's directory goes on the list the judge searches every log for, and none is
# printed. ADOPT_SECRETS says how many values were read.
adopt_secrets() {
  local v
  ADOPT_SECRETS=0
  while read -r v; do
    ADOPT_SECRETS=$((ADOPT_SECRETS + 1))
    grep -qxF -f <(printf '%s\n' "$v") "$WORK/secrets.list" 2>/dev/null || secret_add "$v"
  done < <(ag panel secrets "${1:-/opt/ctrlz/secrets}")
}

# adopt_fact NAME VALUE: a fact of the case in ADOPT_CASE, for the judge.
adopt_fact() { printf '%s=%s\n' "$1" "$2" >>"$OUT/adopt/$ADOPT_CASE/facts.txt"; }
# The hub's port as a machine finds it. It is for the nodes alone: the client, which is none, must get no connection, and node1 must,
# or a port that nothing serves would read as closed. A machine that does not answer writes nothing, which the judge fails.
hub_port() { # ROLE
  vm "$1" "if timeout 5 bash -c 'exec 3<>/dev/tcp/${IP4[panel]}/9443' 2>/dev/null; then echo open; else echo closed; fi"
}
# adopt_settle: the panel is healthy again, or 300 s have passed and the snapshot shows what is not.
adopt_settle() { ag panel settle 300 || log "the panel did not settle"; }

# ---- the conversion, shared with the scenario firstcat ---------------------------------------------------------------------
# The release is put on the panel and the tool taken out to its place as an operator does.
step_release() {
  vm_put panel "$REL/panel.ctrlz" "$RD/panel.ctrlz"
  vm_put panel "$REL/ctrlz-host" "$RD/ctrlz-host"
  vms panel "$RD" <<'SH'
install -m 0755 -o root -g root "$1/ctrlz-host" /usr/local/sbin/ctrlz
sync
SH
}
# adopt_tool NAME ARGS...: a command of the operator; its words go to a file and its exit status is a fact.
adopt_tool() {
  local name=$1 rc=0
  shift
  vm panel "sudo -n /usr/local/sbin/ctrlz adopt $*" >"$OUT/adopt/$ADOPT_CASE/$name.out" 2>&1 || rc=$?
  adopt_fact "${name}_exit" "$rc"
}
adopt_prepare() {
  # Both nodes hold their connection and have sent a Heartbeat, which the check of prepare asks for.
  ag panel wait-nodes "${IP4[node1]}" "${IP4[node2]}" || log "the two nodes are not both there before prepare"
  adopt_tool prepare prepare "$RD/panel.ctrlz"
}
# The nodes come back by themselves after a case, within the pause of their own retries.
adopt_peers() { adopt_fact peers "$(ag panel wait-peers "${IP4[node1]}" "${IP4[node2]}")"; }
# The status can be asked through a lost connection, so a session that ssh drops is asked again.
adopt_wait() {
  local i rc=255
  for i in 1 2 3; do
    rc=0
    vm panel "sudo -n /usr/local/sbin/ctrlz adopt status --wait" >"$OUT/adopt/$ADOPT_CASE/status.out" 2>&1 || rc=$?
    [ "$rc" = 255 ] || break
    wait_ssh panel 300
  done
  adopt_fact status_exit "$rc"
}
