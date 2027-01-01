#!/usr/bin/env bash
# The steps of p6-ops 11.6, in its order. Each step_* function runs inside run_step (a subshell with errexit, output to
# steps/NAME.log) and writes the files of the log directory that internal/vmlab judges. A step records what it saw, good or
# bad, and fails only when the harness itself cannot go on; it never decides a verdict.
#
# Every command that the product's own CLI or API answers is written from its spec and its code as of Panel main after int-22,
# and none of this file has run yet (the first full run is the orchestrator's vmlab job). Lines marked FIRST-RUN are guesses
# about a shape the first run will confirm or correct. shellcheck disable=SC2155,SC2086

RD=/var/tmp/vmlab # a directory on each machine for what the lab puts there

# The steps of `base` beside 11.6's own: install --check, the fingerprint line, the sign-in pages, the repeated install and the
# admins' commands.
. "$(dirname "${BASH_SOURCE[0]}")/basesteps.sh"

host_sha() { cut -d' ' -f1 <"$REL/ctrlz-host.sha256"; }

# panel_script runs a script on the panel as root; see vms in lib.sh. cat_remote prints one file of a machine as root.
cat_remote() { vms "$1" "$2" <<'EOF'
cat "$1"
EOF
}

put_tools() { # ROLE: the tool of the host, the two scripts and the client helper
  local r=$1
  vm "$r" "mkdir -p $RD"
  vm_put "$r" "$REL/ctrlz-host" "$RD/ctrlz-host"
  vm_put "$r" "$REL/server.sh" "$RD/server.sh"
  vm "$r" "chmod +x $RD/ctrlz-host"
}

# ---- boot, canaries --------------------------------------------------------------------------------------------------
step_boot() {
  local r
  for r in $ROLES; do wait_ssh "$r" 600; done
  for r in $ROLES; do
    vm "$r" 'cloud-init status --wait >/dev/null 2>&1 || true'
    vm "$r" "mkdir -p $RD"
  done
  sleep 30 # the window of 11.5 opens when this step ends, after the base image has settled
}

# The canary is a packet of the client (of the panel, in a run with no client) to a documentation address nothing routes. It must appear in the log of the outside
# link, at the start and at the end: a log that is empty because its capture died would otherwise look like a clean run.
step_canary_start() {
  vm "$CANARY_ROLE" 'for i in 1 2 3; do echo x >/dev/udp/192.0.2.1/9; sleep 1; done'
  sleep 3
}
step_canary_end() {
  vm "$CANARY_ROLE" 'for i in 1 2 3; do echo x >/dev/udp/192.0.2.1/10; echo x >/dev/udp/2001:db8::1/10; sleep 1; done'
  sleep 5
}

# ---- install --check on fake systems ---------------------------------------------------------------------------------------
snap() { # ROLE: one hash of the files an install would touch
  vms "$1" <<'EOF'
find /etc /opt /srv /usr/local /var/lib/ctrlz /var/lib/ctrlz-host /var/lib/ctrlz-ops \
  \( -path /etc/resolv.conf -o -path /etc/ssl -o -path /etc/mtab -o -path /etc/machine-id -o -path /etc/ld.so.cache \) -prune \
  -o -printf '%p %y %s %m %U %G %T@\n' 2>/dev/null | sort | sha256sum | cut -d' ' -f1
EOF
}

step_check_fake_os() {
  local c id ver
  put_tools panel
  for c in "os22 ubuntu 22.04" "os26 ubuntu 26.04" "debian debian 12"; do
    set -- $c; c=$1; id=$2; ver=$3
    snap panel | out_put "check/$c.before"
    vms panel "$id" "$ver" "$RD" <<'EOF'
set +e
{ echo "ID=$1"; echo "VERSION_ID=\"$2\""; } >"$3/fake-os-release"
mount --bind "$3/fake-os-release" /etc/os-release
"$3/ctrlz-host" install --check --root-hash 0000000000000000000000000000000000000000000000000000000000000000 "$3/none.ctrlz" >"$3/check.out" 2>&1
echo $? >"$3/check.rc"
umount /etc/os-release
EOF
    cat_remote panel "$RD/check.rc" | out_put "check/$c.rc"
    cat_remote panel "$RD/check.out" | out_put "check/$c.out"
    snap panel | out_put "check/$c.after"
  done
  # The two real images (22.04 and 26.04) of 11.6 need two more cloud images fetched and announced: a later extension.
}

# ---- the panel -------------------------------------------------------------------------------------------------------------
# Docker's debug log names every request of its API. An attempt to fetch an image is `POST /images/create` whether or not it succeeds, so
# the log of a panel installed this way says whether anything tried (p6-ops 9.2): on a host with no route out a pull that fails could
# otherwise pass unseen. The drop-in is read when the install first starts Docker.
# journald must not drop lines: a request lost to its rate limit would read as one that was never made.
docker_debug_log() {
  vms panel <<'EOF'
mkdir -p /etc/systemd/system/docker.service.d
printf '[Service]\nLogRateLimitIntervalSec=0\nExecStart=\nExecStart=/usr/bin/dockerd -D -H fd:// --containerd=/run/containerd/containerd.sock\n' \
  >/etc/systemd/system/docker.service.d/zz-vmlab-debug.conf
EOF
}

# The image requests in a Docker debug log on standard input, one "POST <path>" a line. Docker 29 (the version sources.yaml pins)
# writes each request as
#   level=debug msg="handling POST request" method=POST module=api request-url=/v1.51/images/load vars="..."
# with the URL in quotes when it has a query. It runs on the panel and prints method and path only: other lines of the same log
# carry bodies of requests (a container's environment), which must never leave the machine. A request with no API version in its
# path counts too, so no pull can pass unseen.
image_requests_filter() {
  grep -F 'msg="handling POST request"' | sed -nE 's/^.* request-url="?((\/v[0-9.]+)?\/images\/(create|load))([?" ].*)?$/POST \1/p'
}

record_image_requests() {
  { declare -f image_requests_filter; echo 'journalctl -u docker.service --no-pager -o cat | image_requests_filter || true'; } |
    vms panel | out_put install/images-api.txt
}

# A server that a security update moved past the release's copy of a package: the Compose plugin of the release, rebuilt with a higher
# version and installed, before the install runs again. apt refuses a downgrade, so an install that asks for one fails here (T-363).
hold_newer_package() {
  vms panel <<'EOF'
set -e
f=$(ls /opt/ctrlz/current/debs/docker-compose-plugin*.deb)
d=$(mktemp -d)
dpkg-deb -R "$f" "$d/p"
sed -i 's/^Version: .*/&+vmlab1/' "$d/p/DEBIAN/control"
dpkg-deb --root-owner-group -b "$d/p" "$d/newer.deb" >/dev/null
dpkg -i "$d/newer.deb" >/dev/null
rm -rf "$d"
EOF
}

record_held_package() { # PHASE
  local v
  v=$(vms panel <<'EOF'
dpkg-query -W -f='${Version}' docker-compose-plugin
EOF
) || v=missing
  printf '%s\t%s\n' "$1" "$v" | out_append install/held.tsv
}

# The daily certificate unit of the install, run once by hand: its exit code, how often it gave up because it saw no running Caddy
# (which is also how a Compose call without the release files would look), and how often it went through to its end. The last is
# needed beside the exit code: the unit ends 0 when it does nothing, as it does when the install left the hosts not applied.
record_cert_apply() {
  local rc n applied
  rc=0
  vms panel <<'EOF' >&2 || rc=$?
systemctl start ctrlz-cert-apply.service
EOF
  n=$(vms panel <<'EOF'
journalctl -u ctrlz-cert-apply.service --no-pager -o cat | grep -c 'caddy is not running' || true
EOF
) || n=unknown
  applied=$(vms panel <<'EOF'
journalctl -u ctrlz-cert-apply.service --no-pager -o cat | grep -c 'certificates applied' || true
EOF
) || applied=unknown
  printf 'ctrlz-cert-apply\t%s\t%s\t%s\n' "$rc" "$n" "$applied" | out_put install/cert-apply.tsv
}

# The four backup timers of p7-admin-ops 9.1 as systemd holds them after the installs: name, is-enabled, is-active. Both are asked,
# since a timer that is enabled and was never started would leave a new panel with no backup until its next boot.
record_backup_timers() {
  vms panel <<'EOF' | out_put install/backup-timers.tsv
for k in wal base clickhouse nightly; do
  t=ctrlz-backup-$k.timer
  printf '%s\t%s\t%s\n' "$t" "$(systemctl is-enabled "$t" 2>/dev/null || true)" "$(systemctl is-active "$t" 2>/dev/null || true)"
done
EOF
}

# make_root_offline OUT: the root ceremony of p6-ops 4.2 on the client machine, which stands for the owner's offline machine
# (lab-root.sh). It runs the release set's ctrlz-root, checked against its .sha256 as the owner checks it, in a network
# namespace with no interface and with no --i-understand-online: the machine has no Docker and no deploy/compose/.env, so
# the program has no reason to refuse it. The panel's two public halves go there. The files the lab needs come back into
# OUT, because the runner signs the bundles and the rotation step installs the later roots; the client keeps no key.
make_root_offline() {
  local f
  local d=$RD/offline
  vm client "rm -rf $d && mkdir -p $d/pubs"
  for f in ctrlz-root ctrlz-root.sha256; do vm_put client "$REL/release-set/$f" "$d/$f"; done
  vm_put client "$HERE/lab-root.sh" "$d/lab-root.sh"
  for f in policy_key_pub catalog_key_pub; do vm_put client "$WORK/keys-pub/$f" "$d/pubs/$f"; done
  vms client "$d" <<'EOF'
set -e
cd "$1"
sha256sum -c ctrlz-root.sha256
chmod 0755 ctrlz-root
unshare --net setpriv --reuid=ubuntu --regid=ubuntu --init-groups -- bash lab-root.sh ./ctrlz-root pubs root
EOF
  rm -rf "$1"; mkdir -p "$1"
  for f in root.json root-2.json root-nohostkey.json root-1.key root-2.key catalog_offline.key catalog_offline.key.pub; do
    vm_get client "$d/root/$f" "$1/$f"
  done
  vm client "rm -rf $d"
}

step_install_panel() {
  local sha rc ph
  sha=$(host_sha)
  put_tools panel
  docker_debug_log
  # 1. keys first: the root that grants them is made from their public halves (9.3).
  vms panel "$RD" "$sha" <<'EOF'
rm -rf "$1/keys-pub"
sh "$1/server.sh" panel --host-bin "$1/ctrlz-host" --host-sha256 "$2" keys --out "$1/keys-pub"
chmod -R a+rX "$1/keys-pub"
EOF
  rm -rf "$WORK/keys-pub"; mkdir -p "$WORK/keys-pub"
  local f
  for f in $(vm panel "ls $RD/keys-pub"); do vm_get panel "$RD/keys-pub/$f" "$WORK/keys-pub/$f"; done
  # The program of the offline machine refuses this server from now on: `keys` made /srv/ctrlz, which tells it apart
  # before the release has brought Docker (p4-nodes 3.3).
  vm_put panel "$REL/release-set/ctrlz-root" "$RD/ctrlz-root"
  vms panel "$RD" <<'EOF'
cd "$1"
chmod 0755 ctrlz-root
if out=$(./ctrlz-root keygen --out must-not-exist.key 2>&1); then echo "ctrlz-root made a key on the panel server" >&2; exit 1; fi
case $out in *"looks like the panel server"*) ;; *) echo "$out" >&2; exit 1 ;; esac
[ ! -e must-not-exist.key ] && rm ctrlz-root
EOF
  # 2. the lab release, signed by a root made for this host: on the client, which stands for the offline machine, or, in a run with
  # no client, on the runner itself (lab-release.sh without --root-dir).
  if [[ " $ROLES " == *" client "* ]]; then
    make_root_offline "$WORK/root-offline"
    "$HERE/lab-release.sh" build --out "$REL" --host-pubs "$WORK/keys-pub" --root-dir "$WORK/root-offline" >&2
  else
    "$HERE/lab-release.sh" build --out "$REL" --host-pubs "$WORK/keys-pub" >&2
  fi
  ph=$(cat "$REL/ROOTHASH")
  state_set root_hash "$ph"
  vm_put panel "$REL/panel.ctrlz" "$RD/panel.ctrlz"
  vm_put panel "$REL/root.json" "$RD/root.json"
  # Before anything is installed, and only in `base`: `install --check` must change nothing (T-362). It never ends this step.
  [ "${LAB_BASE:-}" != 1 ] || check_install "$sha" "$ph" || log "the install --check part did not run to its end"
  # 3. the install, with the first admin's name on standard input: the prompt path of --admin-username (10.10.1). The repeat runs below give it with
  # the flag, so both ways of giving the name are run by the lab.
  rc=0
  # In `base` the first install also names the client as a time source (it serves none), so that the repeated install without
  # --ntp has sources to keep.
  vms panel "$RD" "$sha" "$ph" "$PANEL_HOST" "$ADMIN_HOST" "${IP4[panel]}" "$ADMIN_USER" "$PANEL_PROFILE" "${LAB_BASE:+${IP4[client]}}" <<'EOF' || rc=$?
printf '%s\n' "$7" | sh "$1/server.sh" panel --host-bin "$1/ctrlz-host" --host-sha256 "$2" install \
  --root-hash "$3" --root "$1/root.json" --hub-host "$6" --panel-host "$4" --admin-host "$5" --profile "$8" ${9:+--ntp "$9"} "$1/panel.ctrlz"
EOF
  printf 'panel\t%s\n' "$rc" | out_append install/first.tsv
  [ "$rc" = 0 ] # exit 3 here would be a nil `ImportBundle`; ctrlz-host fills it with the real import (hostcli.opsEnv), so a non-zero exit is the import's own refusal
}

# wait_fingerprint ID SECONDS: the key_fingerprint of an enrolment record, once the node's first Enroll has set it (the panel sets it
# nowhere else). Prints it; fails when the time is out. At least one read is made, whatever SECONDS is.
wait_fingerprint() {
  local fp
  local end=$(( $(now) + $2 ))
  while :; do
    fp=$(api_ok GET /node-enrollments 2>/dev/null | jq -r --arg id "$1" '.items[]? | select(.id==$id) | .key_fingerprint // empty' | sed -n 1p) || fp=
    [ -z "$fp" ] || { printf '%s' "$fp"; return 0; }
    [ "$(now)" -lt "$end" ] || return 1
    sleep "${ENROL_POLL:-5}"
  done
}

# fetch9443 ROLE [SOURCE]: the exit status of curl on that machine fetching node.sh from the hub, from SOURCE when given: 0
# when the panel's host firewall lets the address in, 28 when it drops it.
fetch9443() {
  local rc=0
  vm "$1" "curl -sk --connect-timeout 8 --max-time 20 ${2:+--interface $2} -o /dev/null 'https://${IP4[panel]}:9443/install/node.sh'" >/dev/null 2>&1 || rc=$?
  echo "$rc"
}
wait_fetch9443() { # ROLE [SOURCE]: fetch until it answers, for 90 s at most; prints the last status
  local rc end
  end=$(( $(now) + 90 ))
  while :; do
    rc=$(fetch9443 "$@")
    if [ "$rc" = 0 ] || [ "$(now)" -ge "$end" ]; then break; fi
    sleep 5
  done
  echo "$rc"
}

# 9443 opens for the address written on the enrolment and for no other (owner decision 9). The enrolment is bound to the
# node's DNS address when this starts, which the node can dial from on request: once that answers, the firewall holds the
# token, so the timeouts of the node's own address and of the client show a closed port and not a late one. Then the
# address is changed to the node's own, which is the one server.sh will dial from.
prove_bound() { # ROLE ENROLMENT
  local r=$1 id=$2
  : >"$OUT/enrolip.tsv"
  printf 'before\tfirst\t%s\n' "$(wait_fetch9443 "$r" "${DNS_IP[$r]}")" | out_append enrolip.tsv
  printf 'before\town\t%s\n' "$(fetch9443 "$r")" | out_append enrolip.tsv
  printf 'before\tclient\t%s\n' "$(fetch9443 client)" | out_append enrolip.tsv
  api_ok POST "/node-enrollments/$id:source" "$(jq -cn --arg s "${IP4[$r]}" '{bound_ip:$s}')" >/dev/null
  printf 'after\town\t%s\n' "$(wait_fetch9443 "$r")" | out_append enrolip.tsv
  printf 'after\tfirst\t%s\n' "$(fetch9443 "$r" "${DNS_IP[$r]}")" | out_append enrolip.tsv
  printf 'after\tclient\t%s\n' "$(fetch9443 client)" | out_append enrolip.tsv
}

# enrol_body ROLE BOUND: the body of POST /node-enrollments, with the FREE_IP pair when the scenario has one (SC 5.2b: both
# or neither).
enrol_body() {
  local r=$1 free=""
  [ "$SC_FREE" != 1 ] || free=${FREE_IP[$r]}
  jq -cn --arg s "$2" --arg d "${DNS_IP[$r]}" --arg p "${PROXY_IP[$r]}" --arg f "$free" \
    '{bound_ip:$s,dns_bind_ip:$d,dns_advertised_ip:$d,proxy_bind_ip:$p,proxy_advertised_ip:$p} + (if $f == "" then {} else {free_bind_ip:$f,free_advertised_ip:$f} end)'
}

enrol_node() { # ROLE: make the token, run server.sh on the node, confirm, approve. Prints the node id.
  local body resp id cmd hash token opts fp node tok
  # ENROL_PROVE is the role held to the proof of the bound address. A panel with no route to move it (the old one of the
  # scenario adopt) is given none.
  local bound r=$1 rc=0 prove=${ENROL_PROVE-node1}
  # The node dials the panel from the first address of its interface. The proved one is bound to its DNS address first (prove_bound).
  bound=${IP4[$r]}
  [ "$r" != "$prove" ] || bound=${DNS_IP[$r]}
  body=$(enrol_body "$r" "$bound")
  resp=$(api_ok POST /node-enrollments "$body")
  id=$(jq -r .id <<<"$resp"); cmd=$(jq -r .install_command <<<"$resp")
  hash=$(sed -n "s/.*echo '\([0-9a-f]\{64\}\)  \/tmp\/ctrlz-node.sh'.*/\1/p" <<<"$cmd")
  token=$(sed -n "s/.*printf %s '\([^']*\)' |.*/\1/p" <<<"$cmd")
  opts=$(sed -n 's/.*sudo sh \/tmp\/ctrlz-node.sh \(.*\)$/\1/p' <<<"$cmd")
  secret_add "$token"
  [ -n "$hash" ] && [ -n "$token" ] && [ -n "$opts" ] || { log "the install command has a shape the lab does not know"; return 1; }
  put_tools "$r"
  if [ "$r" = "$prove" ]; then prove_bound "$r" "$id"; fi
  printf '%s' "$token" | vm "$r" "umask 077; cat >$RD/token"
  vms "$r" "$RD" "$hash" "$opts" <<'EOF' || rc=$?
cd "$1"
sh ./server.sh node --script-sha256 "$2" $3 <"$1/token"
rc=$?
shred -u "$1/token" 2>/dev/null || rm -f "$1/token"
exit $rc
EOF
  printf '%s\t%s\n' "$r" "$rc" | out_append install/first.tsv
  [ "$rc" = 0 ] || return 1
  # The record waits for the admin to type the fingerprint the host showed. The field is `key_fingerprint` (NodeEnrollmentRow).
  # The agent is only started when server.sh ends and sends its Enroll on its own schedule, so the field is polled for.
  fp=$(wait_fingerprint "$id" "${ENROL_WAIT:-180}") || { log "no fingerprint on the enrolment record"; return 1; }
  admin_fresh # the install and the two waits above can outlast the step-up of the create
  node=$(api_ok POST "/node-enrollments/$id:confirm" "$(jq -cn --arg f "$fp" --arg n "lab-$r" '{fingerprint:$f,name:$n}')" | jq -r .node_id)
  tok=$(admin_stepup POST "/nodes/$node:approve")
  api_stepup "$tok"
  api_ok POST "/nodes/$node:approve" '{}' >/dev/null
  API_EXTRA=()
  state_set "node_id_$r" "$node"
  echo "$node"
}

wait_heartbeat() { # ROLE SECONDS
  local id
  local r=$1 end=$(( $(now) + $2 ))
  id=$(state_get "node_id_$r")
  until [ "$(api GET "/nodes/$id" | jq -r '.last_heartbeat_at // empty')" != "" ]; do
    [ "$(now)" -lt "$end" ] || { log "$r sent no Heartbeat in $2 s"; return 1; }
    sleep 10
  done
}

# The positive checks of 11.5's panel row that a green step does not already show (login, enrolment and Heartbeat are what
# install-nodes does, and it fails when one of them does): the status the client gets for the sign-in page of a host of the panel
# (`/` of a real dashboard redirects there), and whether the first publish reached a node.
dashboard_status() { # HOST
  vm client "curl -sk --max-time 20 -o /dev/null -w '%{http_code}' --resolve '$1:443:${IP4[panel]}' https://$1/fa/login" 2>/dev/null || true
}
node_published() { # ROLE: ok when the node applied a config and has none left to apply
  local id; id=$(state_get "node_id_$1")
  api GET "/nodes/$id" | jq -r 'if ((.applied_seq // 0) > 0 and ((.applied_seq_lag // 1) == 0)) then "ok" else "fail" end' 2>/dev/null || echo fail
}
wait_published() { # ROLE SECONDS: prints ok, or fail when the time is out
  local end v=fail
  end=$(( $(now) + $2 ))
  until [ "$v" = ok ]; do
    v=$(node_published "$1")
    [ "$v" = ok ] || { [ "$(now)" -lt "$end" ] || break; sleep 10; }
  done
  echo "$v"
}
record_positive() {
  local r h
  : >"$OUT/positive.tsv"
  for r in $SC_NODES; do printf 'publish-%s\t%s\n' "$r" "$(wait_published "$r" 300)" | out_append positive.tsv; done
  for h in panel:$PANEL_HOST admin:$ADMIN_HOST; do
    printf 'dashboard-%s\t%s\n' "${h%%:*}" "$([ "$(dashboard_status "${h#*:}")" = 200 ] && echo ok || echo fail)" | out_append positive.tsv
  done
}

step_install_nodes() {
  local r a b tok
  admin_session
  tok=$(admin_stepup PUT /settings/domain)
  api_stepup "$tok"
  api_ok PUT /settings/domain "$(jq -cn --arg z "$ZONE" --arg p "$PANEL_HOST" --arg a "$ADMIN_HOST" '{dns_zone:$z,panel_host:$p,admin_host:$a}')" >/dev/null
  API_EXTRA=()
  # node1 first: it takes slot 1, and ns1.<zone> answers with its DNS_IP, which is EXPECT_ANSWER of meta.env.
  for r in $SC_NODES; do admin_fresh; enrol_node "$r" >/dev/null; done
  for r in $SC_NODES; do wait_heartbeat "$r" 600; done
  # node1 and node2 are the global pair in every scenario. A third node joins no pair here: what it is for is its scenario's.
  a=$(state_get node_id_node1); b=$(state_get node_id_node2)
  admin_fresh
  api_ok POST /pairs "$(jq -cn --arg a "$a" --arg b "$b" '{primary_node_id:$a,fallback_node_id:$b,make_global:true}')" >/dev/null
  sleep 60 # the first publish reaches both nodes
  record_positive
}

# typed_run CMD...: a host command as an operator types it waits ten seconds for the host lock and ends 31, and then it has done
# nothing. The certificate timer may hold that lock at any time after the install (5.6: 04:30 and up to ten minutes later), and
# from `backup init` on the backup timers hold it too (9.2; the minute run also starts a base of its own after `backup init`), so
# the command is typed again at that exit and no other, thirty times at the most. The function is sent to the panel with the script
# that uses it (`declare -f`).
typed_run() {
  local n rc
  n=0
  while :; do
    rc=0
    "$@" || rc=$?
    if [ "$rc" != 31 ] || [ "$n" -ge 30 ]; then return "$rc"; fi
    n=$((n + 1))
    sleep 10
  done
}

# panel_healthy: 1 when the panel serves and its whole stack runs. The GET is the way in, asked of the user API through Caddy: the
# services serve /healthz inside their containers only, so no /healthz is reachable from outside and asking one said 0 always.
# The GET alone is not enough: /api/v1/auth/config is answered from a cache that may be ten minutes old
# (internal/api/config_cache.go), so it says nothing about postgres, the hub or the worker now. So each long-running service of
# the compose file must also be running, and healthy where it has a check; a test holds the list to that file.
PANEL_SERVICES="caddy api admin worker hub web-panel web-admin postgres clickhouse valkey-api valkey-admin"
panel_services_up() {
  # shellcheck disable=SC2086
  vms panel $PANEL_SERVICES <<'EOF' >&2
docker ps -a --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.oneoff=False \
  --format '{{.Label "com.docker.compose.service"}}|{{.State}}|{{.Status}}' |
  awk -F'|' -v want="$*" '
    $2 == "running" && $3 !~ /[(](unhealthy|health: starting)[)]/ { up[$1] = 1; next }
    { bad[$1] = 1 }
    END { n = split(want, w, " "); for (i = 1; i <= n; i++) if (!up[w[i]] || bad[w[i]]) { print "not up: " w[i]; exit 1 } }'
EOF
}
# The GET comes first: a panel without power answers neither, and curl gives up sooner than ssh.
panel_healthy() {
  [ "$(curl -sk --max-time 20 --resolve "$PANEL_HOST:443:${IP4[panel]}" -o /dev/null -w '%{http_code}' "https://$PANEL_HOST/api/v1/auth/config")" = 200 ] &&
    panel_services_up && echo 1 || echo 0
}

# panel_healthy_soon: the same with up to 180 s for services that still start, as they do after a boot or an install over a stopped one.
panel_healthy_soon() {
  local end; end=$(( $(now) + 180 ))
  until [ "$(panel_healthy)" = 1 ]; do [ "$(now)" -lt "$end" ] || { echo 0; return; }; sleep 5; done
  echo 1
}

# panel_dump NAME: the state of every container of the stack and the last 80 lines of each that is not healthy, in
# health/NAME.txt. Without it a panel that does not come back leaves only a login that answered 503. The file is part of a
# public artifact, so every line is cut at 300 characters, and of the two dashboards, whose compiled code holds HeroUI Pro, a
# longer line is dropped whole. The worker's log copies elsewhere (firstcat) name that one service and so hold no such code.
panel_dump() {
  { vms panel <<'EOF' || echo "the panel could not be read"; } 2>&1 | out_redact | out_put "health/$1.txt"
docker ps -a --filter label=com.docker.compose.project=ctrlz --format '{{.Names}} {{.Status}}'
for c in $(docker ps -aq --filter label=com.docker.compose.project=ctrlz); do
  s=$(docker inspect -f '{{.Name}} {{.State.Status}} exit={{.State.ExitCode}} restarts={{.RestartCount}} oom={{.State.OOMKilled}} health={{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$c")
  case $s in
    *' running '*health=healthy | *' running '*health=none | *' exited exit=0 '*) continue ;;
  esac
  printf '== %s\n' "$s"
  case $(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$c") in
    web-panel | web-admin)
      # A Node process that throws prints the source line of the throw, and in the compiled dashboards one line can be a
      # large part of HeroUI Pro. A cut would still publish its first part, so a long line goes whole.
      docker logs --tail 80 "$c" 2>&1 | awk '{ if (length($0) > 300) printf "[line of %d characters left out]\n", length($0); else print }' ;;
    *) docker logs --tail 80 "$c" 2>&1 | cut -c1-300 ;;
  esac
done
EOF
}

# step_failed NAME (run_step calls it): a step that failed with the panel unhealthy leaves the containers' own words.
step_failed() { [ "$(panel_healthy)" = 1 ] || panel_dump "$1"; }

# 11.6: install again over a killed run, and over a stopped service.
step_install_repeat() {
  local sha ph rc
  sha=$(host_sha); ph=$(state_get root_hash)
  hold_newer_package
  record_held_package before
  # A run killed in the middle: the install of the same release is started and ended with SIGKILL after 20 s.
  vms panel "$RD" "$sha" "$ph" "$PANEL_HOST" "$ADMIN_HOST" "${IP4[panel]}" "$ADMIN_USER" <<'EOF' || true
sh "$1/server.sh" panel --host-bin "$1/ctrlz-host" --host-sha256 "$2" install --root-hash "$3" --root "$1/root.json" \
  --hub-host "$6" --panel-host "$4" --admin-host "$5" --profile small --admin-username "$7" "$1/panel.ctrlz" </dev/null >/dev/null 2>&1 &
pid=$!
sleep 20
kill -9 "$pid" 2>/dev/null
pkill -9 -f 'ctrlz-host install' 2>/dev/null
exit 0
EOF
  rc=0
  { declare -f typed_run; cat <<'EOF'; } | vms panel "$RD" "$sha" "$ph" "$PANEL_HOST" "$ADMIN_HOST" "${IP4[panel]}" "$ADMIN_USER" >&2 || rc=$?
typed_run sh "$1/server.sh" panel --host-bin "$1/ctrlz-host" --host-sha256 "$2" install --root-hash "$3" --root "$1/root.json" \
  --hub-host "$6" --panel-host "$4" --admin-host "$5" --profile small --admin-username "$7" "$1/panel.ctrlz" </dev/null
EOF
  local h
  h=$(panel_healthy_soon)
  [ "$h" = 1 ] || panel_dump install-killed-run
  printf 'killed-run\t%s\t%s\n' "$rc" "$h" | out_append install/repeat.tsv
  # A stopped service: the worker is stopped, and the install must bring it back.
  vms panel <<'EOF'
for c in $(docker ps --format '{{.Names}}' | grep -i worker); do docker stop "$c"; done
EOF
  rc=0
  { declare -f typed_run; cat <<'EOF'; } | vms panel "$RD" "$sha" "$ph" "$PANEL_HOST" "$ADMIN_HOST" "${IP4[panel]}" "$ADMIN_USER" >&2 || rc=$?
typed_run sh "$1/server.sh" panel --host-bin "$1/ctrlz-host" --host-sha256 "$2" install --root-hash "$3" --root "$1/root.json" \
  --hub-host "$6" --panel-host "$4" --admin-host "$5" --profile small --admin-username "$7" "$1/panel.ctrlz" </dev/null
EOF
  # panel_healthy asks for the worker too, running and healthy: a name in `docker ps` is also there for one that crash-loops.
  h=$(panel_healthy_soon)
  [ "$h" = 1 ] || panel_dump install-stopped-service
  printf 'stopped-service\t%s\t%s\n' "$rc" "$h" | out_append install/repeat.tsv
  record_held_package after
  record_cert_apply
  record_backup_timers
  record_image_requests
  admin_relogin
}

# ---- IPv6 -----------------------------------------------------------------------------------------------------------------
# The panel's page answers the client over IPv6, and 9443 drops it: the client is no node, and 9443 is never open to
# everybody (owner decision 9).
step_ipv6_fetch() {
  local n
  local v6=${IP6[panel]}
  fetch() { # phase
    local r1=0 r2=0
    vm client "curl -sk --max-time 20 -o /dev/null -w '%{http_code}' --resolve '$PANEL_HOST:443:[$v6]' https://$PANEL_HOST/fa/login" >"$WORK/c1" 2>/dev/null || r1=$?
    vm client "curl -sk --max-time 20 -o /dev/null -w '%{http_code}' 'https://[$v6]:9443/install/node.sh'" >"$WORK/c2" 2>/dev/null || r2=$?
    echo "$r1" >"$WORK/r1"; echo "$r2" >"$WORK/r2"
    printf '%s\tpanel\t%s\t%s\n%s\t9443\t%s\t%s\n' "$1" "$(cat "$WORK/r1")" "$(cat "$WORK/c1")" "$1" "$(cat "$WORK/r2")" "$(cat "$WORK/c2")" | out_append ipv6.tsv
  }
  fetch fresh
  # The neighbour entries are removed and shown gone, so the second fetch needs a new solicitation. A flush is what expiry does.
  vm client 'sudo ip -6 neigh flush all; sudo ip neigh flush all' || true
  n=$(vm client "ip -6 neigh show to $v6 | wc -l")
  printf 'neighbours\texpired\t0\t%s\n' "$n" | out_append ipv6.tsv
  fetch after-expiry
}

# ---- L13, protocols ----------------------------------------------------------------------------------------------------------
put_client_tools() {
  vm_put client "$HERE/client-tools.py" "$RD/client-tools.py"
  [ -f "$REL/ctrlz-probe" ] && vm_put client "$REL/ctrlz-probe" "$RD/ctrlz-probe" && vm client "chmod +x $RD/ctrlz-probe"
  return 0
}

# ---- L13 end to end (SC 8a.11) -----------------------------------------------------------------------------------------------
# A node that server.sh installed (node1), one test Endpoint with Legacy DNS, and real resolvers that are linked to it by the
# claim link, pressed on the claim host the install wrote (CLAIM_HOST). Run A floods with spoofed UDP queries that carry the test
# resolver's address, run B with addresses of its /24 that no resolver has, and the last part floods spoofed TCP SYNs and QUIC
# Initials that carry the addresses of the client and of the hub. The traffic is internal/vmlab/l13tool; the node's limits are
# compiled in, so the rates are chosen against them
# (per address 100/s, per /24 1000/s, TCP 53 new 2000/s and open 20000 node-wide, encrypted per source new 10/s).
L13_UDP_RATE=90         # ordinary UDP queries a second from each source: just below the per-address rate
L13_DIRECT_RATE=300     # one source over TCP only, each connection held: far over every source-keyed rate and open count
L13_SECONDS=25          # longer than 10 s and than twice the 10 s TCP idle time
L13_FLOOD_RATE=5000     # spoofed UDP queries a second

l13_network() { # the sources on the client, and the way to them from the node and the panel
  local r
  vm client 'for i in $(seq 20 30) ; do sudo ip addr add 11.77.0.$i/24 dev eth0 2>/dev/null || true; done'
  for r in node1 panel; do
    vms "$r" "$L13_NET" "${IP4[client]}" <<'EOF'
ip route replace "$1" via "$2"
EOF
  done
}

# l13_endpoint: a customer with one Endpoint, linked from every source. Prints nothing; the resolver id goes to the state
# directory. Every password, code and link is recorded as a secret the log directory must never hold.
l13_endpoint() {
  local otp pw profile resp id link a code rid
  local phone=09120000013
  admin_fresh
  otp=$(api_ok POST /users "$(jq -cn --arg p "$phone" '{phone:$p}')" | jq -r .one_time_password)
  secret_add "$otp"
  pw=$(head -c 24 /dev/urandom | base64 -w0 | tr -d '/+=')A9z
  secret_add "$pw"
  rm -f "$WORK/tjar"
  local API_HOST=$PANEL_HOST API_JAR="$WORK/tjar"
  api_ok POST /auth/login/password "$(jq_secret '{phone: input, password: input}' "$phone" "$otp")" >/dev/null
  api_ok POST /account/password "$(jq_secret '{new_password: input}' "$pw")" >/dev/null
  profile=$(api_ok POST /profiles '{"name":"l13","kind":"custom"}' | jq -r .profile.id)
  API_EXTRA=(-H "Idempotency-Key: vmlab-l13")
  resp=$(api_ok POST /endpoints "$(jq -cn --arg p "$profile" '{type:"linux",names:["l13"],profile_id:$p,legacy_dns:true,expose_ip:true}')")
  API_EXTRA=()
  id=$(jq -r '.endpoints[0].id' <<<"$resp")
  # The resolver ID names the Endpoint: it is on the list the judge searches the log directory for.
  rid=$(jq -r '.endpoints[0].resolver_id' <<<"$resp")
  [ -n "$rid" ] && [ "$rid" != null ] || { log "the Endpoint has no resolver ID"; return 1; }
  secret_add "$rid"
  state_set l13_rid "$rid"
  # The DoH URL of this Endpoint, for the DoH and DoH3 probes: a node answers a DoH path with no token 404 (SC 3.3), so those two
  # cannot be asked without an identity. The host and the path name the Endpoint and are secrets of the run.
  local url
  url=$(api_ok GET "/endpoints/$id/resolvers" | jq -r '.doh_url // empty')
  url=${url#https://}
  [[ $url == */* ]] || { log "the Endpoint has no DoH URL"; return 1; }
  secret_add "/${url#*/}"
  secret_add "${url#*/}" # the token alone: a JSON field carries it without the slash
  state_set doh_host "${url%%/*}"
  state_set doh_path "/${url#*/}"
  link=$(api_ok POST "/endpoints/$id/claim-link:rotate" '{}' | jq -r .url)
  link=${link##*/}
  secret_add "$link"
  for a in $(seq 20 30); do
    code=$(printf '{"link":"%s","confirm":true}' "$link" |
      vm client "curl -4 -sk --max-time 20 --interface 11.77.0.$a --resolve $CLAIM_HOST:443:${IP4[panel]} -H 'Content-Type: application/json' --data-binary @- -o /dev/null -w '%{http_code}' https://$CLAIM_HOST/api/v1/public/claim-link") || code=000
    printf '11.77.0.%s\t%s\n' "$a" "$code" | out_append l13/claims.tsv
  done
}

# l13_identified waits until the node answers myip.<zone> to each source with its own address, which it does only for an
# identified Endpoint with expose_ip. It asks over TCP, which also proves the address to the node (D55): an unproven claim
# gets TC=1 over UDP, and run A could not tell that from the limiter.
l13_identified() {
  local a got end
  end=$(( $(now) + 600 ))
  for a in $(seq 20 30); do
    while :; do
      got=$(vm client "python3 $RD/client-tools.py query plain-tcp ${DNS_IP[node1]} myip.$ZONE --source 11.77.0.$a" | cut -f2) || got=-
      [ "$got" = "11.77.0.$a" ] && break
      [ "$(now)" -lt "$end" ] || break
      sleep 10
    done
    printf '11.77.0.%s\t%s\n' "$a" "${got:--}" | out_append l13/identified.tsv
  done
}

# l13_flood LABEL RATE SECONDS OPTIONS...: spoofed packets from the lab's host to node1. The row is what the judge checks to
# know that the flood really left this host.
l13_flood() {
  local out
  local label=$1 rate=$2 secs=$3
  shift 3
  out=$($SUDO "$REL/l13tool" spoof --dst "${DNS_IP[node1]}" --rate "$rate" --duration "${secs}s" "$@") || out="sent=0 failed=0"
  printf '%s\t%s\t%s\t%s\n' "$label" "$rate" "$secs" "$out" | out_append l13/spoof.tsv
}

l13_load() { # RUN SOURCES [OPTIONS]: the real resolvers, one row per query
  local run=$1 sources=$2 extra=${3-}
  # The Endpoint's name holds its resolver ID, so it goes on standard input and not on the command line.
  vm client "$RD/l13tool load --server ${DNS_IP[node1]} --zone $ZONE --run $run --sources $sources --udp-rate $L13_UDP_RATE --duration ${L13_SECONDS}s --endpoint - --unknown aaaaaaaaaaaaaaaaaaaaaaaaaa.$ZONE $extra" <<<"$(state_get l13_rid).$ZONE" | out_append l13.tsv
}

# l13_udp_errors RUN PHASE: what node1's kernel says it could not deliver over UDP (InErrors, and of those RcvbufErrors, a full
# socket buffer). The judge puts no lost query of a run during which InErrors moved down to the network.
l13_udp_errors() {
  vms node1 "$1" "$2" <<'EOF' | out_append l13/udp.tsv
awk -v run="$1" -v phase="$2" '$1 == "Udp:" { if (!named) { for (i = 2; i <= NF; i++) name[i] = $i; named = 1 } else for (i = 2; i <= NF; i++) v[name[i]] = $i }
  END { printf "%s\t%s\t%s\t%s\n", run, phase, v["InErrors"], v["RcvbufErrors"] }' /proc/net/snmp
EOF
}

# l13_capture PROTO PORT: the Initials of 200 connections of the QUIC probe, caught by a sink on the client, so that the flood
# replays real ones. The probes get no answer and time out, which xargs reports and nobody needs.
l13_capture() {
  vm client "$RD/l13tool capture --listen 127.0.0.1:$2 --connections 200 --wait 90s --out $RD/$1.pkts >/dev/null & sink=\$!; sleep 1
seq 200 | xargs -P 20 -I{} $RD/ctrlz-probe --proto $1 --server 127.0.0.1 --port $2 --sni $ZONE --ca $RD/zone-ca.pem --name $PROBE_NAME --timeout 300ms >/dev/null 2>&1
wait \$sink"
  vm_get client "$RD/$1.pkts" "$WORK/$1.pkts"
}

# doh_url_in: the host and the path of the l13 Endpoint's DoH URL, two lines for a remote `read`. Both name the Endpoint, so
# they go over standard input and never on a command line of the runner.
doh_url_in() { printf '%s\n%s\n' "$(state_get doh_host)" "$(state_get doh_path)"; }

l13_hub_probe() { # PROTO: one probe from the panel host, whose address the hub probes nodes from. Prints the rcode.
  local out=""
  local n=${DNS_IP[node1]} tls="--sni $ZONE --ca $RD/zone-ca.pem"
  case $1 in
    dot) out=$(vm panel "python3 $RD/client-tools.py query dot $n $PROBE_NAME $tls") || out="" ;;
    doh) out=$(vm panel "read -r h; read -r u; python3 $RD/client-tools.py query doh $n $PROBE_NAME --sni \"\$h\" --ca $RD/zone-ca.pem --path \"\$u\"" <<<"$(doh_url_in)") || out="" ;;
    doq) out=$(vm panel "$RD/ctrlz-probe --proto doq --server $n $tls --name $PROBE_NAME") || out="" ;;
  esac
  [ -n "$out" ] || out=FAIL
  printf '%s\n' "${out%%$'\t'*}"
}

step_l13() {
  local rid names i flood round p n
  n=${DNS_IP[node1]}
  put_client_tools
  vm_put client "$REL/l13tool" "$RD/l13tool"
  vm client "chmod +x $RD/l13tool"
  fetch_zone_ca
  l13_network
  l13_endpoint
  l13_identified
  vms node1 <<'EOF' | out_put l13/ruleset.nft
nft list ruleset
EOF
  : >"$OUT/l13.tsv"; : >"$OUT/l13/spoof.tsv"; : >"$OUT/l13/accept.tsv"; : >"$OUT/l13/udp.tsv"
  rid=$(state_get l13_rid)
  # The spoofed queries ask what the real resolvers ask: the Endpoint's name, an unknown one, the apex NS, ns1 and the
  # ordinary names of l13tool (q0 to q49.l13.invalid).
  names="$rid.$ZONE,aaaaaaaaaaaaaaaaaaaaaaaaaa.$ZONE,$ZONE/NS,ns1.$ZONE"
  for i in $(seq 0 49); do names="$names,q$i.l13.invalid"; done

  # Run A: the flood carries the test resolver's own address. It starts before the load and ends after its last query.
  l13_udp_errors a before
  l13_flood a "$L13_FLOOD_RATE" $((L13_SECONDS + 8)) --mode dns --ports 53 --src 11.77.0.20 --names - <<<"$names" &
  flood=$!
  sleep 3
  l13_load a 11.77.0.20
  wait "$flood"
  l13_udp_errors a after
  sleep 15 # the buckets refill and the held connections of run A are gone

  # Run B: other addresses of the /24, ten real resolvers below the per-address rate and just below the prefix rate together,
  # and one more that uses TCP only.
  l13_udp_errors b before
  l13_flood b "$L13_FLOOD_RATE" $((L13_SECONDS + 8)) --mode dns --ports 53 --src 11.77.0.100-199 --names - <<<"$names" &
  flood=$!
  sleep 3
  l13_load b 11.77.0.20-29 "--direct 11.77.0.30 --direct-rate $L13_DIRECT_RATE"
  wait "$flood"
  l13_udp_errors b after

  # Spoofed SYNs and Initials with the addresses the probes come from.
  vm panel "mkdir -p $RD"
  vm_put panel "$HERE/client-tools.py" "$RD/client-tools.py"
  vm_put panel "$REL/ctrlz-probe" "$RD/ctrlz-probe"
  vm panel "chmod +x $RD/ctrlz-probe"
  vm_get client "$RD/zone-ca.pem" "$WORK/zone-ca.pem"
  vm_put panel "$WORK/zone-ca.pem" "$RD/zone-ca.pem"
  l13_capture doq 8853
  l13_capture doh3 8443
  l13_flood syn 1000 60 --mode syn --ports 53,853,443 --src "${IP4[client]},${IP4[panel]}" &
  l13_flood doq 100 60 --mode udp --ports 853 --src "${IP4[client]},${IP4[panel]}" --packets "$WORK/doq.pkts" &
  l13_flood doh3 100 60 --mode udp --ports 443 --src "${IP4[client]},${IP4[panel]}" --packets "$WORK/doh3.pkts" &
  sleep 5
  for round in 1 2 3 4; do
    for p in dot doh doq; do
      printf 'client\t%s\t%s\n' "$p" "$(probe_one "$p" "$n" | cut -f2)" | out_append l13/accept.tsv
      printf 'hub\t%s\t%s\n' "$p" "$(l13_hub_probe "$p")" | out_append l13/accept.tsv
    done
  done
  wait
}

# fetch_zone_ca: the zone's certificate chain as the node presents it on 853, the last certificate of it. The node sends the whole chain
# it holds (internal/dnsrole setZoneKey), and the hub builds that chain as the leaf followed by the zone CA (hubctl certs.go), so the last
# certificate is the CA the client must trust.
# `s_client -showcerts` prints the chain and then a "Server certificate" section that repeats the leaf, so the awk keeps only the
# blocks between the two headings: the last block of the whole output would always be the leaf (P6O15-r1-6). A block ends at its
# END line: openssl prints "---" after the chain, and ctrlz-linux.sh refuses a CA file with anything after END. Old chain files
# are removed first, so a longer chain of an earlier call cannot be picked up.
fetch_zone_ca() {
  vm client "rm -f $RD/chain*.pem $RD/zone-ca.pem; openssl s_client -connect ${DNS_IP[node1]}:853 -servername $ZONE -showcerts </dev/null 2>/dev/null | awk '/^Certificate chain/{c=1} /^Server certificate/{c=0} c && /BEGIN CERT/{n++; p=1} p{print > (\"$RD/chain\" n \".pem\")} /END CERT/{p=0}' ; ls $RD/chain*.pem | sort -V | tail -n1 | xargs -I{} cp {} $RD/zone-ca.pem; test -s $RD/zone-ca.pem"
}

probe_one() { # PROTO SERVER: prints "proto<TAB>rcode<TAB>answer". A query that cannot be run is a row that says FAIL, never an abort:
  # the soak and the power cases call this for an hour, and the judge reads the row.
  local out
  local p=$1 s=$2
  case $p in
    plain) out=$(vm client "python3 $RD/client-tools.py query plain $s $PROBE_NAME") || out=$(printf 'FAIL\t-') ;;
    dot) out=$(vm client "python3 $RD/client-tools.py query dot $s $PROBE_NAME --sni $ZONE --ca $RD/zone-ca.pem") || out=$(printf 'FAIL\t-') ;;
    doh) out=$(vm client "read -r h; read -r u; python3 $RD/client-tools.py query doh $s $PROBE_NAME --sni \"\$h\" --ca $RD/zone-ca.pem --path \"\$u\"" <<<"$(doh_url_in)") || out=$(printf 'FAIL\t-') ;;
    doq|doh3)
      # QUIC needs ctrlz-probe, which lab-inputs.sh builds from the Node checkout into the lab release. NOPROBE is the answer of a release
      # without it and nothing else: the probe's own row (FAIL<TAB>- with exit 1 when no answer came) must stay the only row, so the test for
      # the binary is its own step and the probe's exit status is swallowed on the client (`test -x && probe || printf` made two rows).
      # DoQ is asked on the zone, DoH3 on the Endpoint's DoH URL.
      local ask="--sni $ZONE"
      [ "$p" != doh3 ] || ask='--sni "$h" --path "$u"'
      out=$(vm client "test -x $RD/ctrlz-probe || { printf 'NOPROBE\\t-\\n'; exit 0; }; read -r h; read -r u; $RD/ctrlz-probe --proto $p --server $s $ask --ca $RD/zone-ca.pem --name $PROBE_NAME || true" <<<"$(doh_url_in)" 2>/dev/null) || out=''
      # A usage error (exit 2) and an unreachable client both print nothing: the row says FAIL, like the python branches.
      [ -n "$out" ] || out=$(printf 'FAIL\t-') ;;
  esac
  printf '%s\t%s\n' "$p" "$out"
}

step_protocols() {
  local p
  put_client_tools
  fetch_zone_ca
  : >"$OUT/protocols.tsv"
  for p in plain dot doh doq doh3; do probe_one "$p" "${DNS_IP[node1]}" | out_append protocols.tsv; done
}

# ---- listeners (T-005) ------------------------------------------------------------------------------------------------------
step_listeners() {
  local n port a addrs
  : >"$OUT/listeners/expect.tsv"
  for n in node1 node2; do
    for port in 53 443 853 9444; do printf '%s\ttcp\t%s\t%s\n' "$n" "${DNS_IP[$n]}" "$port" | out_append listeners/expect.tsv; done
    for port in 53 443 853; do printf '%s\tudp\t%s\t%s\n' "$n" "${DNS_IP[$n]}" "$port" | out_append listeners/expect.tsv; done
    # P4b's listeners on PROXY_IP are 80 and 443 (internal/proxy binds both, Ports defaulting to the logical port); the Xray slots
    # listen on loopback only, so the scan from the client must find these two and nothing else on that address.
    printf '%s\ttcp\t%s\t80\n' "$n" "${PROXY_IP[$n]}" | out_append listeners/expect.tsv
    printf '%s\ttcp\t%s\t443\n' "$n" "${PROXY_IP[$n]}" | out_append listeners/expect.tsv
    vms "$n" <<'EOF' | out_put "listeners/$n.ss"
ss -lntuH
EOF
    addrs="${IP4[$n]} ${DNS_IP[$n]} ${PROXY_IP[$n]}"
    vm client "python3 $RD/client-tools.py scan $addrs" | out_put "listeners/scan-$n.tsv"
  done
}

# ---- host filter (T-005, 7.5) --------------------------------------------------------------------------------------------------
host_filter_alerts() { # prints how many open host_filter alerts name node1; fails when the alert list could not be read
  local id; id=$(state_get node_id_node1)
  # An alert of a node is keyed by the node's id in its params (`params.key`, migration 0105), and an open one has no resolved_at.
  # A page that did not come is no zero: the caller must not read "no alert" from a broken session (P6O15-r1-4).
  api GET /alerts >"$WORK/alerts.json"
  [[ $(cat "$WORK/api.code") =~ ^2 ]] || return 1
  jq --arg id "$id" '[.items[]? | select(.kind=="host_filter" and .resolved_at==null and ((.params.key // "")==$id))] | length' "$WORK/alerts.json"
}

wait_alerts() { # WANT_PRESENT(0|1): prints the seconds it took, or 99999
  local start n
  local want=$1
  start=$(now)
  while [ $(( $(now) - start )) -lt 900 ]; do
    n=$(host_filter_alerts) || n=-1
    if { [ "$want" = 1 ] && [ "$n" -ge 1 ]; } || { [ "$want" = 0 ] && [ "$n" -eq 0 ]; }; then echo $(( $(now) - start )); return; fi
    sleep 20
  done
  echo 99999
}

# Which detector the node has, read from its binary, since the lab is also run against an older NODE_REF: `new` names the chain of
# the rule it found in the journal and leaves alone rules that cannot touch the node's traffic, `old` does neither. A binary
# with neither code is `unknown`, which the judge refuses: a wrong path must not read as an old node.
host_filter_detector() {
  vms node1 /usr/local/bin/ctrlz-node <<'EOF'
if grep -qa host_filter_found "$1"; then echo new
elif grep -qa host_filter_unread "$1"; then echo old
else echo unknown
fi
EOF
}

step_host_filter() {
  local before secs node found=- harmless=- kept=0
  admin_relogin
  before=$(host_filter_alerts)
  [ "$before" -gt 0 ] && before=1
  printf 'before\t%s\t0\n' "$before" | out_put hostfilter.tsv
  node=$(host_filter_detector) || node=unknown
  printf 'node\t%s\t0\n' "${node:-unknown}" | out_append hostfilter.tsv
  # A foreign rule that raises the fault on both detectors and cuts no traffic of the lab: it drops the queries to DNS_IP of a
  # source that sends none (a documentation address), in a table that is not the agent's.
  vms node1 "${DNS_IP[node1]}" <<'EOF'
set -e
nft add table inet labforeign
nft add chain inet labforeign input '{ type filter hook input priority 0; policy accept; }'
nft add rule inet labforeign input ip daddr "$1" ip saddr 192.0.2.1 udp dport 53 drop
EOF
  secs=$(wait_alerts 1)
  printf 'rule\t%s\t%s\n' "$([ "$secs" -lt 99999 ] && echo 1 || echo 0)" "$secs" | out_append hostfilter.tsv
  if [ "$node" = new ]; then
    # Step 1 of the runbook, as the operator types it: the journal names the table, the chain and the hook of the rule.
    found=0
    vms node1 <<'EOF' && found=1
journalctl -u ctrlz-agent --no-pager | grep host_filter_ | grep -F 'table inet labforeign chain input at hook input' >/dev/null
EOF
    # The rules the runbook says do not count, and one on a port no process of the node has. They are loaded in the command
    # that takes the raising table away, so the alert can only end by a reading that saw them and let them be. An older node
    # raises on some of them and is not given any.
    kept=1
    vms node1 "${DNS_IP[node1]}" <<'EOF'
set -e
nft add table inet labharmless
nft add chain inet labharmless input '{ type filter hook input priority 0; policy accept; }'
nft add rule inet labharmless input ip daddr "$1" udp dport 5353 drop
nft add rule inet labharmless input tcp dport 22 ip saddr 192.0.2.1 drop
nft add rule inet labharmless input ct state invalid drop
nft add rule inet labharmless input icmp type echo-request drop
nft delete table inet labforeign
EOF
  else
    vms node1 <<'EOF'
nft delete table inet labforeign
EOF
  fi
  printf 'found\t%s\t0\n' "$found" | out_append hostfilter.tsv
  secs=$(wait_alerts 0)
  printf 'removed\t%s\t%s\n' "$([ "$secs" -lt 99999 ] && echo 0 || echo 1)" "$secs" | out_append hostfilter.tsv
  if [ "$kept" = 1 ]; then
    harmless=$([ "$secs" -lt 99999 ] && echo 0 || echo 1)
    vms node1 <<'EOF'
nft delete table inet labharmless
EOF
  else
    secs=0
  fi
  printf 'harmless\t%s\t%s\n' "$harmless" "$secs" | out_append hostfilter.tsv
}

# ---- ctrlz-linux.sh in DoT on the client -------------------------------------------------------------------------------------------
step_linux_dot() {
  local code ok
  : >"$OUT/linux-dot.tsv"
  vm_put client "$REL/ctrlz-linux.sh" "$RD/ctrlz-linux.sh"
  fetch_zone_ca
  vm client "cat $RD/zone-ca.pem" >"$WORK/zone-ca.pem"
  # The setup code of 9.9: base64url of one line of JSON with only the known keys.
  code=$(jq -cn --arg h "lab1.$ZONE" --arg p "${DNS_IP[node1]}" --arg f "${DNS_IP[node2]}" --rawfile ca "$WORK/zone-ca.pem" \
    '{v:1,host:$h,primary:$p,fallback:$f,ca_pem:$ca}' | base64 -w0 | tr '+/' '-_' | tr -d '=')
  secret_add "$code"
  printf '%s\n' "$code" | vm client "umask 077; cat >$RD/code.txt"
  ok=ok; vm client "sudo sh $RD/ctrlz-linux.sh install --trust-ca <$RD/code.txt" >&2 || ok=fail
  printf 'install\t%s\n' "$ok" | out_append linux-dot.tsv
  ok=ok; vm client "resolvectl status | grep -q '+DNSOverTLS' && resolvectl status | grep -q '${DNS_IP[node1]}' && resolvectl status | grep -q '${DNS_IP[node2]}'" || ok=fail
  printf 'resolvectl\t%s\n' "$ok" | out_append linux-dot.tsv
  # The answer itself is wanted, the address of one of the two nodes (9.9): resolvectl ends 1 for every failure to resolve, so
  # its exit code says nothing by itself.
  # A verify name is a label of 26 base32 characters [a-z2-7] (SC step 4a, as rand_label of the script draws it): the node
  # answers any other label under verify.<zone> with NXDOMAIN, as a malformed name.
  ok=ok; vm client "resolvectl query --legend=no \$(tr -dc a-z2-7 </dev/urandom | head -c 26).verify.$ZONE | grep -qwF -e ${DNS_IP[node1]} -e ${DNS_IP[node2]}" || ok=fail
  printf 'verify\t%s\n' "$ok" | out_append linux-dot.tsv
  ok=ok; vm client "sudo sh $RD/ctrlz-linux.sh uninstall && ! test -e /etc/systemd/resolved.conf.d/zz-ctrlz.conf" >&2 || ok=fail
  printf 'uninstall\t%s\n' "$ok" | out_append linux-dot.tsv
  vm client "shred -u $RD/code.txt" || true
}

# ---- bundles: import of each kind from a file ---------------------------------------------------------------------------------
# A file goes the way an operator would send it (p6-ops 10.2): the page's upload route, in chunks of 1 MiB, up to 256 MiB, and above
# that the host command `ctrlz bundle import`. The os_debs set is above it, and the page route answers 413 upload_too_large.
# Either way the worker takes the file from the inbox.
IMPORT_PAGE_MAX=$((256 * 1048576)) # adminapi's maxUpload

# bundle_top KIND: "version<TAB>state<TAB>code" of the newest row of the kind in the panel's list, 0 and none when it has none.
bundle_top() {
  api GET "/bundles?kind=$1" | jq -r '[.items[]?] | sort_by(.version) | last | "\(.version // 0)\t\(.state // "none")\t\(.error_code // "-")"' 2>/dev/null || printf '0\tnone\t-\n'
}

# import_file FILE KIND [WAIT_SECONDS]: prints "version<TAB>state<TAB>code" of what the panel did with the file. A failure of the
# harness's own calls is a state of none and a code that names the call and its HTTP status (start_000, chunk_413, finish_401,
# timeout), never the panel's refusal: only the worker's own answer on the upload (state failed, its error_code) is that
# (P6O15-r1-3). It never ends the step, since the caller records the row either way.
import_file() {
  local size sha id code up before end total
  local f=$1 kind=$2 n=0
  size=$(stat -c %s "$f")
  before=$(bundle_top "$kind" | cut -f1)
  if [ "$size" -gt "$IMPORT_PAGE_MAX" ]; then import_by_host "$f" "$kind" "$before" "${3:-600}"; return 0; fi
  sha=$(sha256sum "$f" | cut -d' ' -f1)
  admin_fresh
  id=$(api POST /bundle-uploads "$(jq -cn --argjson s "$size" --arg h "$sha" '{size_bytes:$s,sha256:$h}')" | jq -r '.id // empty' 2>/dev/null) || id=""
  code=$(cat "$WORK/api.code")
  if [[ ! $code =~ ^2 ]] || [ -z "$id" ]; then printf '0\tnone\tstart_%s\n' "$code"; return 0; fi
  total=$(( (size + 1048575) / 1048576 ))
  while [ "$n" -lt "$total" ]; do
    code=$(dd if="$f" bs=1048576 skip="$n" count=1 status=none | curl -sS -k --max-time 120 --resolve "$ADMIN_HOST:443:${IP4[panel]}" -b "$WORK/jar" -c "$WORK/jar" \
      -X PUT -H 'Content-Type: application/octet-stream' -H "Origin: https://$ADMIN_HOST" --data-binary @- -o /dev/null -w '%{http_code}' \
      "https://$ADMIN_HOST/api/v1/bundle-uploads/$id/chunks/$n") || code=000
    if [[ ! $code =~ ^2 ]]; then printf '0\tnone\tchunk_%s\n' "$code"; return 0; fi
    n=$((n + 1))
  done
  api POST "/bundle-uploads/$id:finish" '{}' >/dev/null
  code=$(cat "$WORK/api.code")
  if [[ ! $code =~ ^2 ]]; then printf '0\tnone\tfinish_%s\n' "$code"; return 0; fi
  end=$(( $(now) + ${3:-600} ))
  up=""
  while [ "$(now)" -lt "$end" ]; do
    # GET /bundle-uploads is the admin's newest upload (204 with no body when there is none); it must be this one.
    up=$(api GET /bundle-uploads | jq -r --arg id "$id" 'select(.id==$id) | "\(.state)\t\(.error_code // "-")"' 2>/dev/null) || up=""
    case $up in
      failed*) printf '0\tfailed\t%s\n' "$(cut -f2 <<<"$up")"; return 0 ;;
      taken*) break ;;
    esac
    sleep 10
  done
  case $up in taken*) ;; *) printf '0\tnone\ttimeout\n'; return 0 ;; esac
  wait_bundle_row "$kind" "$before" "$end"
}

# wait_bundle_row KIND VERSION_BEFORE END: the worker took the file, and the row it made is the newest version of the kind; a
# version no higher than the one that was there before is an earlier import, not this one.
wait_bundle_row() {
  local v
  while [ "$(now)" -lt "$3" ]; do
    v=$(bundle_top "$1")
    if [ "$(cut -f1 <<<"$v")" -gt "${2:-0}" ] && [[ $(cut -f2 <<<"$v") =~ ^(staged|active|failed)$ ]]; then printf '%s\n' "$v"; return 0; fi
    sleep 10
  done
  printf '0\tnone\ttimeout\n'
}

# import_by_host FILE KIND VERSION_BEFORE WAIT_SECONDS: copy the file to the panel and import it with the installed host command.
# A failure keeps a code that names the call, like the page route's (copy_000, host_<exit code>).
import_by_host() {
  local rf rc=0
  rf=$RD/$(basename "$1")
  vm_put panel "$1" "$rf" || { printf '0\tnone\tcopy_000\n'; return 0; }
  { declare -f typed_run; cat <<'EOF'
rc=0
typed_run /usr/local/sbin/ctrlz bundle import "$1" || rc=$?
rm -f "$1"
exit "$rc"
EOF
  } | vms panel "$rf" >&2 || rc=$?
  if [ "$rc" != 0 ]; then printf '0\tnone\thost_%s\n' "$rc"; return 0; fi
  wait_bundle_row "$2" "$3" "$(( $(now) + $4 ))"
}

step_import_kinds() {
  local k f v ver st why
  : >"$OUT/import.tsv"
  # The glob wants a number after the kind: unbound-new and unbound-bad of the next step are files of the same kind and must
  # not be taken for the newest version of it.
  for k in filters services geoip dnsroot node xray unbound os_debs; do
    f=$(ls "$REL"/bundles/"$k"-[0-9]*.ctrlz 2>/dev/null | sort -V | tail -n1 || true)
    if [ -z "$f" ]; then printf '%s\t0\tmissing\t-\n' "$k" | out_append import.tsv; continue; fi
    v=$(import_file "$f" "$k")
    printf '%s\t%s\n' "$k" "$v" | out_append import.tsv
  done
  # certs and images are reserved: an import of either is refused (1.2). The lab release carries a file of each, made with the
  # kind field set, so the refusal is the panel's own. It counts as refused only when the worker's answer on the upload is the
  # code kind_refused; a call of the harness that failed before the panel saw the file keeps its own state and code.
  for k in certs images; do
    f=$(ls "$REL"/bundles/reserved-"$k".ctrlz 2>/dev/null | head -n1 || true)
    if [ -z "$f" ]; then printf '%s\t0\tmissing\t-\n' "$k" | out_append import.tsv; continue; fi
    v=$(import_file "$f" "$k" 90)
    ver=$(cut -f1 <<<"$v"); st=$(cut -f2 <<<"$v"); why=$(cut -f3 <<<"$v")
    if [ "$st" = failed ] && [ "$why" = kind_refused ]; then st=refused; fi
    printf '%s\t%s\t%s\t%s\n' "$k" "$ver" "$st" "$why" | out_append import.tsv
  done
}

# ---- root rotation -----------------------------------------------------------------------------------------------------------
trust_hash() { vms panel <<'EOF'
find /etc/ctrlz/trust -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1
EOF
}
root_version_of() { # ROLE: prints the version of the root the host holds, 0 when unknown. root.json is protojson, so a uint64 `version` is a JSON string.
  case $1 in
    panel) vms panel <<'EOF' ;;
python3 -c 'import json,sys; print(int(json.load(open(sys.argv[1])).get("version", 0) or 0))' /etc/ctrlz/trust/root.json
EOF
    *) api GET "/nodes/$(state_get "node_id_$1")/bundles" | jq -r '(.root_version // 0) | tonumber' ;;
  esac
}

step_root_rotation() {
  local t0 t1 rc b1 bn1 bn2 an1 an2 e why a1
  b1=$(root_version_of panel); bn1=$(root_version_of node1); bn2=$(root_version_of node2)
  : >"$OUT/rotation-refusals.tsv"
  # A refusal is two facts and not one: the exit code the tool gives for exactly that refusal, and its own words. A harness
  # slip (an unknown flag, a missing tool, a file that is not there) also ends non-zero and is not the refusal (P6O15-r1-3).
  # Refusal 1, offline: a rotation with one option left out (no --key) is a wrong use (exit 2) and changes nothing.
  rc=0; rm -f "$WORK/rot-never.json"
  "$REL/release-set/ctrlz-root" rotate --root "$REL/root.json" --out "$WORK/rot-never.json" --i-understand-online >"$WORK/rot1.out" 2>&1 || rc=$?
  e=0; [ -e "$WORK/rot-never.json" ] && e=1
  why=0; grep -q 'at least one --key FILE are required' "$WORK/rot1.out" && why=1
  printf 'rotate-missing-option\t%s\t%s\t%s\n' "$rc" "$e" "$why" | out_append rotation-refusals.tsv
  # Refusal 2: a version-2 root whose policy grant lacks this host's key is refused (exit 1) and nothing is written. There is
  # no --yes, so a root that were accepted would stop at the question and change nothing either: the exit code and the words
  # are what tell the refusal from that.
  vm_put panel "$REL/root-nohostkey.json" "$RD/root-nohostkey.json"
  t0=$(trust_hash); rc=0
  { declare -f typed_run; cat <<'EOF2'; } | vms panel "$RD" >"$WORK/rot2.out" 2>&1 || rc=$?
typed_run /var/tmp/vmlab/ctrlz-host root install "$1/root-nohostkey.json"
EOF2
  t1=$(trust_hash)
  why=0; grep -q "lacks the public half of this host's" "$WORK/rot2.out" && why=1
  printf 'install-without-host-key\t%s\t%s\t%s\n' "$rc" "$([ "$t0" = "$t1" ] && echo 0 || echo 1)" "$why" | out_append rotation-refusals.tsv
  # The rotation: root install on the panel, which recreates the hub; the nodes get the chain in NodeConfig. --yes answers the
  # question, which would read the end of the script on standard input and say no.
  vm_put panel "$REL/root-2.json" "$RD/root-2.json"
  { declare -f typed_run; cat <<'EOF2'; } | vms panel "$RD"
typed_run /var/tmp/vmlab/ctrlz-host root install --yes "$1/root-2.json"
EOF2
  local end=$(( $(now) + 900 ))
  an1=0; an2=0
  while [ "$(now)" -lt "$end" ]; do
    an1=$(root_version_of node1); an2=$(root_version_of node2)
    [ "${an1:-0}" -gt "${bn1:-0}" ] && [ "${an2:-0}" -gt "${bn2:-0}" ] && break
    sleep 20
  done
  a1=$(root_version_of panel)
  printf 'panel\t%s\t%s\nnode1\t%s\t%s\nnode2\t%s\t%s\n' "$b1" "$a1" "$bn1" "${an1:-0}" "$bn2" "${an2:-0}" | out_put rotation.tsv
  admin_relogin
}

# ---- upgrade unbound, with rollback ------------------------------------------------------------------------------------------------
# The panel's node page gives the number of the bundle the node installed (`installed`) and, per fetch, `fetch_state`,
# `fetched` and `fetch_code`; the install and its rollback are the node's own root command `ctrlz-node upgrade unbound N`,
# which the lab runs on node1 once the node holds the file (p4-nodes 7.1, internal/upgrade/debs.go on the Node).
unbound_version() { api GET "/nodes/$(state_get node_id_node1)/bundles" | jq -r '[.items[]? | select(.kind=="unbound")][0].installed // "none"'; }
node_answers() { probe_one plain "${DNS_IP[node1]}" | awk -F'\t' '$2=="NOERROR"{f=1} END{print f ? 1 : 0}'; }

# wait_node_fetched VERSION SECONDS: prints ok when node1 reports that version ready, fail when it reports a failure or the time is out.
wait_node_fetched() {
  local st end
  end=$(( $(now) + $2 ))
  while [ "$(now)" -lt "$end" ]; do
    st=$(api GET "/nodes/$(state_get node_id_node1)/bundles" | jq -r --argjson v "$1" '[.items[]? | select(.kind=="unbound")][0] | if (.fetch_state=="ready" and .fetched==$v) then "ok" elif .fetch_state=="failed" then "fail" else "wait" end' 2>/dev/null) || st=wait
    case $st in ok|fail) echo "$st"; return 0 ;; esac
    sleep 15
  done
  echo fail
}

# fetch_unbound FILE VERSION_BEFORE: import the bundle, have node1 fetch it, run the node's upgrade, and print
# "imported<TAB>accepted<TAB>fetched<TAB>rc<TAB>rolled<TAB>version": whether the panel took the file, whether it accepted the
# fetch, whether the node reported the file ready, the exit code of the upgrade command ("-" when it was never run), whether
# the command said the previous set is back, and the version the panel shows afterwards. A step that was not reached is a
# 0 and a "-", so a lab that never got as far as the node cannot show a rollback (P6O15-r1-2).
fetch_unbound() {
  local r v st
  local f=$1 before=$2 imported=0 accepted=0 fetched=0 rc=- rolled=0 end=0
  r=$(import_file "$f" unbound)
  v=$(cut -f1 <<<"$r"); st=$(cut -f2 <<<"$r")
  if [ "${v:-0}" -gt 0 ] && [[ $st =~ ^(staged|active)$ ]]; then imported=1; fi
  if [ "$imported" = 1 ]; then
    admin_fresh
    if api_ok POST "/nodes/$(state_get node_id_node1)/bundles:fetch" "$(jq -cn --argjson v "$v" '{kind:"unbound",version:$v}')" >/dev/null; then accepted=1; fi
  fi
  if [ "$accepted" = 1 ] && [ "$(wait_node_fetched "$v" 900)" = ok ]; then fetched=1; fi
  if [ "$fetched" = 1 ]; then
    rc=0
    # --serving: node1 is the advertised node of the pair, and the command refuses it without the flag.
    vms node1 "$v" <<'EOF2' >"$WORK/upgrade.out" 2>&1 || rc=$?
/usr/local/bin/ctrlz-node upgrade unbound "$1" --serving
EOF2
    tail -n 40 "$WORK/upgrade.out" | out_put "upgrade/unbound-$v.txt"
    if grep -Eq 'previous set (was put back|is back)' "$WORK/upgrade.out"; then rolled=1; fi
    # The Heartbeat carries the installed number to the panel; a rollback must show no change, so it waits as long as a change would.
    end=$(( $(now) + 180 ))
    while [ "$(now)" -lt "$end" ]; do
      [ "$rc" = 0 ] && [ "$(unbound_version)" != "$before" ] && break
      sleep 15
    done
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$imported" "$accepted" "$fetched" "$rc" "$rolled" "$(unbound_version)"
}

# unbound_procs PHASE: the Unbound package of node1 and the processes of both resolvers, so that "upgraded" and "put back" are
# read on the machine and not only from the number the panel shows.
unbound_procs() {
  vms node1 "$1" <<'EOF' | out_append upgrade/unbound-procs.tsv
v=$(dpkg-query -W -f='${Version}' unbound 2>/dev/null) || v=none
for u in ctrlz-unbound ctrlz-unbound-free; do
  pid=$(systemctl show -p MainPID --value "$u.service" 2>/dev/null) || pid=0
  exe=none
  if [ "${pid:-0}" -gt 0 ] && t=$(readlink "/proc/$pid/exe"); then
    case $t in *' (deleted)') exe=deleted ;; *) exe=ok ;; esac
  fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$u" "$v" "${pid:-0}" "$exe"
done
EOF
}

step_upgrade_unbound() {
  local v0 v1 r answers
  put_client_tools
  : >"$OUT/unbound.tsv"
  unbound_procs before
  v0=$(unbound_version)
  r=$(fetch_unbound "$REL/bundles/unbound-new.ctrlz" "$v0")
  unbound_procs upgrade
  v1=$(cut -f6 <<<"$r"); answers=$(node_answers)
  printf 'upgrade\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$(cut -f4 <<<"$r")" "$v0" "$v1" "$answers" "$(cut -f1 <<<"$r")" "$(cut -f2 <<<"$r")" "$(cut -f3 <<<"$r")" "$(cut -f5 <<<"$r")" | out_append unbound.tsv
  # A package that does not start: the node must put the older packages back, and still answer.
  r=$(fetch_unbound "$REL/bundles/unbound-bad.ctrlz" "$v1")
  unbound_procs rollback
  printf 'rollback\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$(cut -f4 <<<"$r")" "$v1" "$(cut -f6 <<<"$r")" "$(node_answers)" "$(cut -f1 <<<"$r")" "$(cut -f2 <<<"$r")" "$(cut -f3 <<<"$r")" "$(cut -f5 <<<"$r")" | out_append unbound.tsv
}

# ---- power-off, reboot -------------------------------------------------------------------------------------------------------------
# A probe runs from the client every 10 seconds the whole time, against the primary and, once it is off, against the fallback.
power_probe_loop() { # NAME SERVER_PRIMARY SERVER_FALLBACK: runs until the file $WORK/probe-stop appears
  local s
  local name=$1
  while [ ! -e "$WORK/probe-stop" ]; do
    s=$2; [ -e "$WORK/probe-failover" ] && s=$3
    printf '%s\tplain\t%s\n' "$(now)" "$(probe_one plain "$s" | cut -f2-3)" | out_append "power/$name.series"
    sleep 10
  done
}

# wait_withdrawn ROLE SECONDS OFF: prints the seconds after OFF at which the hub's own view of the node says its DNS is withdrawn
# (F1, the decision of the hub that a dead primary leaves the answer), or never. The panel is up while a node is off.
wait_withdrawn() {
  local id w end
  id=$(state_get "node_id_$1"); end=$(( $3 + $2 ))
  while [ "$(now)" -lt "$end" ]; do
    w=$(api GET "/nodes/$id" | jq -r '.dns_withdrawn // false' 2>/dev/null) || w=false
    if [ "$w" = true ]; then echo $(( $(now) - $3 )); return 0; fi
    sleep 3
  done
  echo never
}

# hub_withdrawn ROLE: `true` or `false`, the hub's flag of the node now, or `unread`.
hub_withdrawn() {
  local w
  w=$(api GET "/nodes/$(state_get "node_id_$1")" | jq -r 'if has("dns_withdrawn") then .dns_withdrawn else "unread" end' 2>/dev/null) || w=unread
  [[ $w == true || $w == false ]] || w=unread
  printf '%s' "$w"
}

# advertise_primary: node1 in the answer again, before its power is cut. A node that had no peer starts withdrawn when it
# becomes a primary (SC 8a.6 F0) and returns by F3 only while it is fit, and no node of `base` is ever fit: with no path to an
# authority each one reports Isolated. So node1 has been withdrawn since install-nodes made the pair, and a cut of its power
# moved nothing. Without an authority one row brings it back: F1 of the fallback, which withdraws node2 and clears node1. So
# node2's probed ports are shut to everybody until node1 is back, then opened, and node2 is given the time to be seen up,
# which F1 of node1 needs. node2 stays withdrawn, and F1 of node1 clears it in turn.
advertise_primary() {
  local end w=true
  [ "$(hub_withdrawn node1)" = true ] || return 0
  log "node1 is withdrawn (a new primary starts so): node2 is made to look dead once, so that node1 takes the answer"
  vms node2 <<'EOF'
set -e
nft delete table inet vmlab_probecut 2>/dev/null || true
nft -f - <<NFT
table inet vmlab_probecut {
  chain in { type filter hook input priority -10; policy accept; tcp dport { 853, 443 } drop; }
}
NFT
EOF
  end=$(( $(now) + 120 ))
  while [ "$(now)" -lt "$end" ]; do
    w=$(hub_withdrawn node1)
    [ "$w" != false ] || break
    sleep 3
  done
  vms node2 <<'EOF'
nft delete table inet vmlab_probecut
EOF
  # A node1 that stayed out is not an error of this function: the flag read at the cut says so, and the judge is red.
  [ "$w" = false ] || { log "node1 is still withdrawn after node2 was cut off for 120 s"; return 0; }
  sleep 30
}

power_case() { # NAME VICTIM FAILOVER(0|1)
  local off on pl rest w before
  local name=$1 victim=$2 failover=$3
  # A node that is already out of the answer shows no failover when its power goes. The judge reads what was so at the cut.
  if [ "$failover" = 1 ]; then advertise_primary; fi
  rm -f "$WORK/probe-stop" "$WORK/probe-failover"
  : >"$OUT/power/$name.series"
  ( power_probe_loop "$name" "${DNS_IP[node1]}" "${DNS_IP[node2]}" ) &
  pl=$!
  sleep 30
  if [ "$failover" = 1 ]; then before=$(hub_withdrawn "$victim"); fi
  off=$(now); vm_kill "$victim"
  if [ "$failover" = 1 ]; then
    # The client moves to the fallback when the hub says the primary is withdrawn, not at a time the script chose: a hub that
    # never withdraws a dead node leaves the prober on the dead primary, and the availability verdict fails (P6O15-r1-4).
    w=$(wait_withdrawn "$victim" 100 "$off")
    if [ "$w" != never ]; then touch "$WORK/probe-failover"; fi
    printf 'before\t%s\nwithdrawn\t%s\n' "$before" "$w" | out_put "power/$name.f1"
    rest=$(( off + 180 - $(now) ))
    if [ "$rest" -gt 0 ]; then sleep "$rest"; fi
  else
    sleep 120
  fi
  vm_start "$victim"; on=$(now)
  wait_ssh "$victim" 600 || true
  sleep 90
  touch "$WORK/probe-stop"; wait "$pl" 2>/dev/null || true
  printf 'off\t%s\non\t%s\n' "$off" "$on" | out_put "power/$name.marks"
}

step_power_off_panel() { power_case panel panel 0; admin_session; }
step_power_off_primary() { admin_relogin; power_case primary node1 1; }

# reboot_machine ROLE: reboot it, wait for it and for what it runs, and add its row to reboot.tsv (role, boot id before and after,
# seconds until ssh, services up).
reboot_machine() {
  local r b0 b1 t0 up ok
  r=$1
  b0=$(vm "$r" cat /proc/sys/kernel/random/boot_id); t0=$(now)
  vm "$r" 'sudo systemctl reboot' || true
  sleep 20
  wait_ssh "$r" 600 || true
  up=$(( $(now) - t0 ))
  b1=$(vm "$r" cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo "")
  ok=0
  case $r in
    # The stack comes up service by service after a boot, so it gets a bounded wait and not one look.
    panel) sleep 60; if [ "$(panel_healthy_soon)" = 1 ]; then ok=1; else panel_dump reboot-panel; fi ;;
    # The node has no ctrlz-node unit: its long-running units are ctrlz-agent, ctrlz-dns and ctrlz-proxy (apply.sh ENABLED_UNITS).
    node*) sleep 30; vm "$r" 'for u in ctrlz-agent ctrlz-dns ctrlz-proxy; do systemctl is-active --quiet $u || exit 1; done' && ok=1 ;;
    client) ok=1 ;;
  esac
  printf '%s\t%s\t%s\t%s\t%s\n' "$r" "$b0" "$b1" "$up" "$ok" | out_append reboot.tsv
}

step_reboot() {
  local r
  : >"$OUT/reboot.tsv"
  for r in panel node1 node2 client; do reboot_machine "$r"; done
  # After every reboot all five protocols must answer again. The nodes are asked before the panel's login: a dead panel fails
  # the step and must not hide what the nodes did.
  : >"$OUT/reboot-after.tsv"
  put_client_tools
  fetch_zone_ca
  for r in plain dot doh doq doh3; do probe_one "$r" "${DNS_IP[node1]}" | out_append reboot-after.tsv; done
  admin_session
}

step_doctor() {
  local rc=0
  vms panel <<'EOF' >"$WORK/doctor.out" 2>&1 || rc=$?
/usr/local/sbin/ctrlz doctor
EOF
  echo "$rc" | out_put doctor.rc
  cp "$WORK/doctor.out" "$OUT/doctor.txt"
}

# record_alerts: the kinds of the alerts that are open now, one row each (kind, count). The table of 11.5 says SMS, ACME and the
# fetches fail with their alert and nothing else does; the judge reads this file for "nothing else". A list that could not be
# read fails the step, so an empty file always means that no alert was open.
record_alerts() {
  admin_relogin
  api_ok GET /alerts | jq -r '[.items[]? | select(.resolved_at == null)] | group_by(.kind)[] | "\(.[0].kind)\t\(length)"' | out_put alerts.tsv
}

# ---- the backup an upgrade needs ------------------------------------------------------------------------------------------
# The panel upgrade itself is the scenario `upgrade` (steps-upgrade.sh). This stays here: `base` runs it as its step backup, so that
# its soak has the backups of an initialised panel and ends with backup_no_offsite and not backup_no_recipient, and internal/lint
# holds its keygen line in this file.
#
# upgrade_backup: the preflight of an upgrade wants a repository, a wal line under ten minutes old and a base (p7-admin-ops 10.9).
# The keys are made on the client, which is the lab's offline machine; only the public recipients reach the panel. Nothing here
# decrypts, so the identities are deleted as soon as they are made (internal/lint holds this line word for word).
upgrade_backup() {
  put_tools client
  vm client "rm -rf $RD/bk && $RD/ctrlz-host backup keygen --out-dir $RD/bk >/dev/null && rm -f $RD/bk/identity-*.txt"
  vm_get client "$RD/bk/recipients.txt" "$WORK/recipients.txt"
  vm_put panel "$WORK/recipients.txt" "$RD/recipients.txt"
  { declare -f typed_run; cat <<'EOF'; } | vms panel "$RD"
set -e
# `backup init` makes the account of the off-site pull itself (9.5), so every exit but 0 is a failure, though no machine pulls here.
typed_run /usr/local/sbin/ctrlz backup init --recipients "$1/recipients.txt" >/dev/null
sleep 70 # archive_timeout is 60 s: a segment is closed and waits for the run
# `base` takes the host lock, and so does a `wal` that owes a base, while the first base of the minute timer may be running.
typed_run /usr/local/sbin/ctrlz backup run wal
typed_run /usr/local/sbin/ctrlz backup run base
typed_run /usr/local/sbin/ctrlz backup run wal
EOF
}

# ---- a renewed certificate ----------------------------------------------------------------------------------------------------
# The daily unit must bring a renewed certificate of the panel host to Caddy on a release install (5.6). Only a real Docker says
# what becomes of the script's calls while Caddy runs, so the lab applies the hosts by hand once (which starts the api and admin
# again with its CA), uploads a certificate of a CA of its own as a renewal would bring one, starts the unit, and asks 443 for the
# serial it serves. It comes after the L13 step: this step replaces the release.yml of the panel and starts its services again.
#
# lab_roots_yml: release.yml on standard input, with the lab's CA file given to the two services that judge an uploaded
# certificate. Their lab build adds the file's roots to the embedded ones (internal/certcheck/lab.go); a release build does not.
lab_roots_yml() {
  awk '
    { print }
    /^  [a-z0-9-]+:$/ { svc = substr($1, 1, length($1) - 1) }
    /^      CTRLZ_VERSION:/ && (svc == "admin" || svc == "domain-apply") {
      print "      CTRLZ_LAB_ROOTS_FILE: /lab-roots.pem"
      print "    volumes:"
      print "      - /etc/ctrlz/lab-roots.pem:/lab-roots.pem:ro"
    }'
}

cert_serial() { openssl x509 -noout -serial | cut -d= -f2; }
served_serial() { openssl s_client -connect "${IP4[panel]}:443" -servername "$PANEL_HOST" </dev/null 2>/dev/null | cert_serial; }
cert_pending() { api_ok GET /settings/domain | jq -r .apply_pending; }

# lab_certificate DIR: a CA (ca.pem) and a leaf of the panel host under it (leaf.pem, leaf.key), with the claim host's name too.
lab_certificate() {
  local d=$1
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 60 -subj '/CN=vmlab CA' -keyout "$d/ca.key" -out "$d/ca.pem"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$PANEL_HOST" -keyout "$d/leaf.key" -out "$d/leaf.csr"
  cat >"$d/ext" <<EXT
subjectAltName=DNS:$PANEL_HOST,DNS:$CLAIM_HOST
extendedKeyUsage=serverAuth
basicConstraints=CA:FALSE
EXT
  openssl x509 -req -in "$d/leaf.csr" -CA "$d/ca.pem" -CAkey "$d/ca.key" -CAcreateserial -days 30 -extfile "$d/ext" -out "$d/leaf.pem"
}

step_cert_renew() {
  local d full unit before want got after tok line end
  d="$WORK/cert"
  full=0
  unit=0
  admin_relogin
  rm -rf "$d"; mkdir -p "$d"
  lab_certificate "$d"
  for line in $(grep -v '^-' "$d/leaf.key"); do secret_add "$line"; done # base64: no space or glob in a line

  vm_put panel "$d/ca.pem" "$RD/lab-roots.pem"
  { declare -f lab_roots_yml; cat <<'EOF'; } | vms panel "$RD" >&2
set -e
install -m 0644 "$1/lab-roots.pem" /etc/ctrlz/lab-roots.pem
y=$(readlink -f /opt/ctrlz/current)/deploy/compose/release.yml
lab_roots_yml <"$y" >"$y.vmlab"
mv "$y.vmlab" "$y"
EOF

  # The hosts by hand, which also starts the api and admin again with the CA.
  vms panel <<'EOF' >&2 || full=$?
sh /opt/ctrlz/current/scripts/domain-apply.sh --lock-wait=600 # a host command still running is waited for
EOF
  end=$(( $(now) + 180 ))
  until [ "$(panel_healthy)" = 1 ] || [ "$(now)" -ge "$end" ]; do sleep 3; done

  admin_relogin
  tok=$(admin_stepup POST /certificates)
  api_stepup "$tok"
  api_ok POST /certificates "$(jq -cn --rawfile c "$d/leaf.pem" --rawfile k "$d/leaf.key" '{kind:"panel",chain_pem:$c,key_pem:$k}')" >/dev/null
  API_EXTRA=()
  before=$(cert_pending)

  vms panel <<'EOF' >&2 || unit=$?
rc=0
systemctl start ctrlz-cert-apply.service || rc=$?
journalctl -u ctrlz-cert-apply.service --no-pager -o cat | tail -n 30
exit $rc
EOF
  want=$(cert_serial <"$d/leaf.pem")
  got=$(served_serial) || got=none
  after=$(cert_pending)
  printf 'ctrlz-cert-apply\t%s\t%s\t%s\t%s\t%s\t%s\n' "$full" "$before" "$unit" "$want" "$got" "$after" | out_put install/cert-renew.tsv
  rm -rf "$d"
}

# ---- a stopped reset ---------------------------------------------------------------------------------------------------------------
# p7-admin-ops 10.10.8 (AVS3-1): a `kill -TERM` of a running `ctrlz admin reset-password` from another process leaves no one-off admin
# container, no password file and no run directory. It runs after the soak because a reset that reached its commit ends the lab admin's
# password, and nothing after it signs in. The row is: case, whether the one-off was seen up, the tool's exit code, one-off containers
# left, password files newer than the start, run directories left.
step_admin_term() {
  vms panel "$ADMIN_USER" <<'EOF' | out_put admin-term.tsv
# The one-offs run in the service admin-cli; those of a release before it ran in admin.
ids() { docker ps "$@" --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.oneoff=True --format '{{.ID}} {{.Label "com.docker.compose.service"}}' | awk '$2 == "admin-cli" || $2 == "admin" { print $1 }'; }
mark=$(mktemp)
# The reset takes the host lock, which a backup timer may hold by now, and a reset that ends 31 starts no one-off. It runs in
# the background to be stopped, so it cannot be typed again: the lock is waited for first.
flock -w 600 /run/ctrlz-host.lock true >&2
/usr/local/sbin/ctrlz admin reset-password --user "$1" >&2 &
pid=$!
seen=0
i=0
while [ "$i" -lt 600 ] && kill -0 "$pid" 2>/dev/null; do
  if [ -n "$(ids)" ]; then seen=1; break; fi
  sleep 0.1
  i=$((i + 1))
done
kill -TERM "$pid" 2>/dev/null
rc=0
wait "$pid" || rc=$?
left=$(ids -a | wc -l)
files=$(find /run/ctrlz/admin-otp -type f -newer "$mark" 2>/dev/null | wc -l)
dirs=$(find /run -maxdepth 1 -name 'ctrlz-otp.*' 2>/dev/null | wc -l)
rm -f "$mark"
printf 'reset-term\t%s\t%s\t%s\t%s\t%s\n' "$seen" "$rc" "$left" "$files" "$dirs"
EOF
}

# ---- the soak ----------------------------------------------------------------------------------------------------------------------
# For SOAK_MINUTES a probe goes out every 15 seconds and each node is checked at the panel once a minute. The log of the outside
# link runs the whole time; it is the part of the soak that matters (11.6).
step_soak() {
  local end s m n id alive t
  s=$(now)
  end=$(( s + SOAK_MINUTES * 60 ))
  : >"$OUT/soak/probes.tsv"; : >"$OUT/soak/heartbeat.tsv"
  put_client_tools
  fetch_zone_ca
  m=0
  while [ "$(now)" -lt "$end" ]; do
    printf '%s\tplain\t%s\n' "$(now)" "$(probe_one plain "${DNS_IP[node1]}" | cut -f2-3)" | out_append soak/probes.tsv
    if [ $(( m % 4 )) -eq 0 ]; then
      t=$(now)
      for n in node1 node2; do
        id=$(state_get "node_id_$n")
        # An answer the panel could not give (a session that ran out, a page that is not JSON) is a 0, which the judge counts; it
        # must not end an hour of soak. The doubled backslashes are jq's own string escapes (the regex is \. and \+ once jq has
        # read the literal); a single one does not compile, and the fallback below would hide that as a 0 on every row (P6O15-r2-1).
        alive=$(api GET "/nodes/$id" | jq -r 'if .last_heartbeat_at then (((now - (.last_heartbeat_at | sub("\\.[0-9]+";"") | sub("\\+00:00$";"Z") | fromdateiso8601)) < 120) | if . then 1 else 0 end) else 0 end' 2>/dev/null) || alive=0
        printf '%s\t%s\t%s\n' "$t" "$n" "${alive:-0}" | out_append soak/heartbeat.tsv
      done
    fi
    m=$((m + 1))
    sleep 15
  done
  record_alerts
}

# ---- the scenario `base` -------------------------------------------------------------------------------------------------
# The run of p6-ops 11.6, in its order; internal/vmlab registers the same names. A further scenario has its own function of
# this kind in steps-WORD.sh, and begins and ends as this one does (p6-ops 11.6.1).
scenario_base() {
  LAB_BASE=1
  run_step boot crit step_boot
  run_step canary-start soft step_canary_start
  run_step check-fake-os soft step_check_fake_os
  run_step install-panel crit step_install_panel
  run_step install-nodes crit step_install_nodes
  # Read-only, and before cert-renew gives the panel a certificate of the lab: the first sign-in is against Caddy's own.
  run_step dashboards soft step_dashboards
  run_step fingerprint soft step_fingerprint
  run_step install-repeat soft step_install_repeat
  # Here, and not at the end: later steps change what a repeated install of this bundle compares (the root rotation, the release
  # file cert-renew edits), so it would repair those and not the damage it is given.
  run_step repeat-ways soft step_repeat_ways
  run_step ipv6-fetch soft step_ipv6_fetch
  run_step l13 soft step_l13
  run_step protocols soft step_protocols
  run_step listeners soft step_listeners
  run_step host-filter soft step_host_filter
  run_step linux-dot soft step_linux_dot
  run_step import-kinds soft step_import_kinds
  run_step root-rotation soft step_root_rotation
  run_step upgrade-unbound soft step_upgrade_unbound
  run_step power-off-panel soft step_power_off_panel
  run_step power-off-primary soft step_power_off_primary
  run_step reboot soft step_reboot
  run_step doctor soft step_doctor
  run_step backup soft upgrade_backup
  run_step cert-renew soft step_cert_renew
  run_step soak soft step_soak
  # Before admin-term: it stops a reset half way, which may or may not have changed the password this step starts from.
  run_step admin-verbs soft step_admin_verbs
  run_step admin-term soft step_admin_term
  run_step canary-end soft step_canary_end
}
