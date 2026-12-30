#!/usr/bin/env bash
# The scenario `adopt` (p7-panel-convert 11, lane VMLAB, scenario V): `ctrlz adopt` of the hand-made panel on a real machine,
# with what the container lab cannot do: a real systemd and boot, power cuts inside the window, an SSH session that dies, and a
# reboot after each of the two ends. The old panel is the one of scripts/adoptlab (old-layout.sh and its seed), built offline
# inside the panel machine from images the runner built. internal/vmlab/adopt_judge_test.go judges; this file only writes down.
# The two nodes run the live nodes build and serve a customer through every case (adoptnodes.sh). Sourced by vmlab.sh after
# steps.sh.
# shellcheck disable=SC2034

SC_NODES="node1 node2"
SC_FREE=0
# The panel of 11: 6 GiB and 50 GB.
MEM[panel]=6144
DISK[panel]=50G
# With the two nodes (1536 MiB each) and the client (1024 MiB) the machines take 10240 MiB, and 1024 MiB more is kept for the
# host: 11264 MiB of the runner of about 14.8 GiB.

. "$(dirname "${BASH_SOURCE[0]}")/faultlib.sh"
. "$(dirname "${BASH_SOURCE[0]}")/adoptnodes.sh"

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
ADOPT_PAGE=panel.localhost
ADOPT_MOVED=10.77.0.119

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
# What the panel machine cannot make with no route out, made on the runner: the old tree, its images, the third-party images its
# compose file pins (the same pulls job G makes) and the repository files old-layout.sh reads.
adopt_old_inputs() {
  local tree n ref full commit node_image pack=$WORK/adopt-pack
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
  while read -r ref; do
    full=$(image_full "$ref")
    n=$((n + 1))
    $SUDO ctr -n vmadopt images pull --platform linux/amd64 "$full" >/dev/null
    $SUDO ctr -n vmadopt images export --platform linux/amd64 "$pack/images/$n.tar" "$full"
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
  printf '%s=%s\n' NODE1_MAIN4 "${IP4[node1]}" NODE2_MAIN4 "${IP4[node2]}" NODE1_PROXY4 "${PROXY_IP[node1]}" \
    NODE2_PROXY4 "${PROXY_IP[node2]}" HUB_HOST "${IP4[panel]}" | vm panel "cat >$RD/values"
  # A layout that failed half way has secrets too, and its log goes out: they are listed either way.
  local rc=0
  ag panel old-layout "$ADOPT_PACK" "$RD/values" || rc=$?
  adopt_secrets
  return "$rc"
}

# The release of this tree under a root over the old panel's own policy and catalog keys, and that root installed where the
# server holds its own: the old panel takes the node bundle of the live build under it.
adopt_release_build() {
  local f
  rm -rf "$WORK/keys-pub"
  mkdir -p "$WORK/keys-pub"
  for f in policy_key_pub catalog_key_pub; do
    vm panel "sudo -n cat /opt/ctrlz/secrets/$f" >"$WORK/keys-pub/$f"
  done
  "$HERE/lab-release.sh" build --out "$REL" --host-pubs "$WORK/keys-pub" >&2
  vm panel "mkdir -p $RD"
  vm_put panel "$REL/root.json" "$RD/root.json"
  vms panel "$RD" <<'SH'
install -D -m 0644 -o root -g root "$1/root.json" /etc/ctrlz/trust/root.json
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
  adopt_customer
  adopt_dns_config
}

step_old_panel() {
  adopt_old_inputs
  adopt_old_layout
}

# The release is put on the panel and the tool taken out to its place as an operator does.
step_release() {
  vm_put panel "$REL/panel.ctrlz" "$RD/panel.ctrlz"
  vm_put panel "$REL/ctrlz-host" "$RD/ctrlz-host"
  vms panel "$RD" <<'SH'
install -m 0755 -o root -g root "$1/ctrlz-host" /usr/local/sbin/ctrlz
sync
SH
}

# ---- the probe from outside ------------------------------------------------------------------------------------------------
# The client asks the panel's page twice a second for as long as a case runs. `old` is the stand-in of the old web, `new` any
# other answer of HTTP below 500, `err` a 5xx and `none` no answer. It lives on the client, so a power cut of the panel does not end it.
probe_script() {
  cat <<'SH'
while :; do
  out=$(curl -sk --max-time 2 --resolve "$1:443:$2" -w '\n%{http_code}' "https://$1/fa/login" 2>/dev/null) || true
  code=${out##*$'\n'}
  case $out in
    *"adoptlab stand-in"*) who=old ;;
    *) case $code in 000 | "") who=none ;; 5??) who=err ;; *) who=new ;; esac ;;
  esac
  printf '%s\t%s\n' "$(date +%s)" "$who"
  sleep 0.5
done
SH
}
probe_start() {
  probe_script | vm client "cat >$RD/probe.sh"
  vm client "pkill -f '[p]robe.sh' || true"
  vm client "cd $RD; : >probe.tsv; setsid nohup bash probe.sh $ADOPT_PAGE ${IP4[panel]} >probe.tsv 2>/dev/null </dev/null &"
  sleep 3
  vm client "grep -q old $RD/probe.tsv || grep -q new $RD/probe.tsv" || { log "the panel answers nobody, so a probe would prove nothing"; return 1; }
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

# ---- what every case uses ---------------------------------------------------------------------------------------------------
adopt_fact() { printf '%s=%s\n' "$1" "$2" >>"$OUT/adopt/$ADOPT_CASE/facts.txt"; }
adopt_snapshot() { ag panel snapshot >"$OUT/adopt/$ADOPT_CASE/$1.txt" 2>>"$OUT/adopt/$ADOPT_CASE/snapshot.err"; }
adopt_begin() { # CASE
  ADOPT_CASE=$1
  mkdir -p "$OUT/adopt/$ADOPT_CASE"
  : >"$OUT/adopt/$ADOPT_CASE/facts.txt"
  ag panel disarm
  ADOPT_SINCE=$(vm panel date +%s)
  adopt_snapshot before
  adopt_dns_start "$ADOPT_CASE"
  probe_start
}
# The hub's port as a machine finds it. It is for the nodes alone: the client, which is none, must get no connection, and node1 must,
# or a port that nothing serves would read as closed. A machine that does not answer writes nothing, which the judge fails.
hub_port() { # ROLE
  vm "$1" "if timeout 5 bash -c 'exec 3<>/dev/tcp/${IP4[panel]}/9443' 2>/dev/null; then echo open; else echo closed; fi"
}
# adopt_settle: the panel is healthy again, or 300 s have passed and the snapshot shows what is not.
adopt_settle() { ag panel settle 300 || log "the panel did not settle"; }
adopt_end() {
  local n d=$OUT/adopt/$ADOPT_CASE
  adopt_settle
  adopt_snapshot after
  adopt_fact hub_client "$(hub_port client)"
  adopt_fact hub_node "$(hub_port node1)"
  vm client "pkill -f '[p]robe.sh' || true"
  vm client "cat $RD/probe.tsv" >"$d/probe.tsv"
  adopt_dns_stop "$d/dns.tsv"
  # The nodes' own words beside the lost questions: run 3 lost one over DoT and nothing said why.
  for n in $SC_NODES; do
    vm "$n" "sudo -n journalctl -u ctrlz-dns -u ctrlz-agent --since @$ADOPT_SINCE --no-pager -o short-iso-precise" >"$d/journal-$n.txt" 2>&1 || true
  done
  adopt_fact closed_s "$(adopt_closed "$d/probe.tsv")"
  vm panel "sudo -n cat /var/lib/ctrlz-ops/adopt.json 2>/dev/null || true" >"$d/adopt.json"
  vm panel "sudo -n journalctl -u ctrlz-adopt-job.service -u ctrlz-adopt-back.service --since @$ADOPT_SINCE --no-pager -o short-iso" >"$d/journal.txt" 2>&1 || true
  ag panel disarm
}
# adopt_closed FILE: the longest stretch of the probe with no page of the old or the new panel, in seconds. The judge measures
# it again; the fact is for whoever reads the log.
adopt_closed() {
  awk -F'\t' 'NR == 1 { last = $1 } $2 == "old" || $2 == "new" { if ($1 - last > max) max = $1 - last; last = $1 } { t = $1 }
    END { if (t - last > max) max = t - last; print max + 0 }' "$1"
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
# adopt_hold_at PROG STEP ARG: arm, start, and wait for the run to stand there. Fails when it never does: a fault that did not
# come proves nothing, and the case must not go on as if it had.
adopt_hold_at() {
  ag panel arm "$1" "$2" "$3"
  adopt_tool start start "$RD/panel.ctrlz"
  if ag panel wait-held 900; then
    adopt_fact held yes
    # A run that goes back removes the release's directory again, with the secret it made there.
    adopt_secrets /srv/ctrlz/secrets
    return 0
  fi
  adopt_fact held no
  adopt_wait
  return 1
}

boot_id() { vm panel cat /proc/sys/kernel/random/boot_id 2>/dev/null; }
adopt_reboot() {
  local was now_id end=$(($(now) + 900))
  was=$(boot_id)
  [ -n "$was" ] || { log "no boot id was read before the reboot"; return 1; }
  vm panel 'sudo -n systemctl reboot' >/dev/null 2>&1 || true
  while :; do
    sleep 5
    now_id=$(boot_id) || now_id=
    [ -n "$now_id" ] && [ "$now_id" != "$was" ] && return 0
    [ "$(now)" -lt "$end" ] || { log "the panel did not come back from the reboot"; return 1; }
  done
}

# adopt_power_cut CASE PROG STEP ARG [break-gate]: a cut of the power while the run stands at STEP, then what the boot alone does.
adopt_power_cut() {
  local case=$1
  adopt_begin "$case"
  adopt_prepare
  adopt_hold_at "$2" "$3" "$4" || { adopt_end; return 1; }
  if [ "${5-}" = break-gate ]; then
    ag panel break-gate
    adopt_fact gate_broken yes
  fi
  local was now_id
  was=$(boot_id) || was=
  vm_kill panel
  vm_start panel
  wait_ssh panel 900
  # A machine that answers with the boot id it had was never off.
  now_id=$(boot_id) || now_id=
  if [ -n "$was" ] && [ -n "$now_id" ] && [ "$was" != "$now_id" ]; then adopt_fact power_cut yes; else adopt_fact power_cut no; fi
  adopt_wait
  if [ "${5-}" = break-gate ]; then
    adopt_fact docker_failed_at_boot "$(vm panel "sudo -n journalctl -b -u docker.service --no-pager | grep -c 'Control process exited' || true")"
  fi
  adopt_settle
  adopt_peers
  adopt_end
}

# ---- the cases --------------------------------------------------------------------------------------------------------------
# adopt_release_secret: whether the secret the release makes in the window, which a run that goes back removes again, is on the
# list the judge searches every log for. Only the word goes out.
adopt_release_secret() {
  local v
  v=$(vm panel 'sudo -n cat /srv/ctrlz/secrets/clickhouse_backup_password') || v=
  if [ -n "$v" ] && grep -qxF -f <(printf '%s\n' "$v") "$WORK/secrets.list"; then
    adopt_fact release_secret listed
  else
    adopt_fact release_secret missing
  fi
}
step_migrate_fails() { # F4: the run is held just before the migration fails, so that what it made is still there to be listed
  adopt_begin migrate-fails
  adopt_prepare
  ag panel plant-migration
  adopt_snapshot before
  adopt_hold_at docker 8 migrate || { adopt_end; ag panel drop-migration; return 1; }
  adopt_release_secret
  ag panel verdict continue
  adopt_wait
  adopt_end
  ag panel drop-migration
}
step_app_unhealthy() { # F5: the way back that is looked at as the customer sees it
  adopt_session_before
  adopt_begin app-unhealthy
  adopt_prepare
  adopt_hold_at docker 10 "" || { adopt_end; return 1; }
  ag panel stop-app web-admin
  ag panel verdict continue
  adopt_wait
  adopt_end
  adopt_after
}
step_node_moved() { # F7: node2 had dialled from its own address; after the gate closed it dials from another
  adopt_begin node-moved
  adopt_prepare
  adopt_hold_at systemctl 6 "" || { adopt_end; return 1; }
  # Its connections to the hub leave from another address; its DNS address stays, so it goes on serving.
  ag node2 moved "$ADOPT_MOVED" "${IP4[panel]}"
  adopt_fact moved yes
  ag panel verdict continue
  adopt_wait
  ag node2 unmoved "$ADOPT_MOVED" "${IP4[panel]}"
  adopt_end
}
step_reboot_reverted() {
  adopt_begin reboot-reverted
  adopt_reboot
  adopt_fact rebooted yes
  adopt_settle
  adopt_peers
  adopt_end
}
step_cut_step5() { adopt_power_cut cut-step5 cp 5 ""; }
step_cut_step8() { adopt_power_cut cut-step8 docker 8 migrate break-gate; }
step_cut_step10() { adopt_power_cut cut-step10 docker 10 ""; }

# The clean run, and F8: the session that typed `adopt start` dies the moment the command has answered.
step_clean_ssh_cut() {
  local d pid n=0
  adopt_session_before
  adopt_begin clean
  d=$OUT/adopt/clean
  adopt_prepare
  : >"$d/start.out"
  ssh "${SSH_OPTS[@]}" -tt "ubuntu@${IP4[panel]}" \
    "sudo -n /usr/local/sbin/ctrlz adopt start $RD/panel.ctrlz; echo ADOPT-START-RC=\$?; exec sleep 3600" >"$d/start.out" 2>&1 </dev/null &
  pid=$!
  until grep -q 'ADOPT-START-RC=' "$d/start.out"; do
    sleep 0.2
    n=$((n + 1))
    [ "$n" -lt 900 ] && kill -0 "$pid" 2>/dev/null || { log "the session ended before start answered"; adopt_end; return 1; }
  done
  kill -9 "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  adopt_fact start_exit "$(sed -n 's/.*ADOPT-START-RC=\([0-9]*\).*/\1/p' "$d/start.out" | head -n 1)"
  sleep 3
  adopt_fact session_left "$(vm panel "pgrep -fc '^sleep 3600' || true")"
  adopt_wait
  adopt_secrets /srv/ctrlz/secrets
  adopt_fact new_secrets_listed "$ADOPT_SECRETS"
  adopt_settle
  adopt_peers
  adopt_end
  adopt_after
}
step_second_start() { # F13
  adopt_begin second-start
  adopt_tool start start "$RD/panel.ctrlz"
  adopt_end
}
step_path_unit() { # F16
  adopt_begin path-unit
  adopt_fact reloaded "$(ag panel path-unit 10.77.0.105)"
  adopt_end
}
step_reboot_adopted() {
  adopt_begin reboot-adopted
  adopt_reboot
  adopt_fact rebooted yes
  adopt_settle
  adopt_peers
  adopt_end
}

scenario_adopt() {
  run_step boot crit step_boot
  run_step canary-start soft step_canary_start
  run_step install-panel crit step_old_panel
  run_step install-nodes crit step_old_nodes
  run_step release crit step_release
  run_step migrate-fails soft step_migrate_fails
  run_step app-unhealthy soft step_app_unhealthy
  run_step node-moved soft step_node_moved
  run_step reboot-reverted soft step_reboot_reverted
  run_step cut-step5 soft step_cut_step5
  run_step cut-step8 soft step_cut_step8
  run_step cut-step10 soft step_cut_step10
  run_step clean soft step_clean_ssh_cut
  run_step second-start soft step_second_start
  run_step path-unit soft step_path_unit
  run_step reboot-adopted soft step_reboot_adopted
  run_step canary-end soft step_canary_end
}
