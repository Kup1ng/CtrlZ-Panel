#!/usr/bin/env bash
# The steps of p6-ops 11.6, in its order. Each step_* function runs inside run_step (a subshell with errexit, output to
# steps/NAME.log) and writes the files of the log directory that internal/vmlab judges. A step records what it saw, good or
# bad, and fails only when the harness itself cannot go on; it never decides a verdict.
#
# Every command that the product's own CLI or API answers is written from its spec and its code as of Panel main after int-22,
# and none of this file has run yet (the first full run is the orchestrator's vmlab job). Lines marked FIRST-RUN are guesses
# about a shape the first run will confirm or correct. shellcheck disable=SC2155,SC2086

RD=/var/tmp/vmlab # a directory on each machine for what the lab puts there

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

# The canary is a packet of the client to a documentation address nothing routes. It must appear in the log of the outside
# link, at the start and at the end: a log that is empty because its capture died would otherwise look like a clean run.
step_canary_start() {
  vm client 'for i in 1 2 3; do echo x >/dev/udp/192.0.2.1/9; sleep 1; done'
  sleep 3
}
step_canary_end() {
  vm client 'for i in 1 2 3; do echo x >/dev/udp/192.0.2.1/10; echo x >/dev/udp/2001:db8::1/10; sleep 1; done'
  sleep 5
}

# ---- install --check on fake systems ---------------------------------------------------------------------------------------
snap() { # ROLE: one hash of the files an install would touch
  vms "$1" <<'EOF'
find /etc /opt /srv /usr/local /var/lib/ctrlz /var/lib/ctrlz-host /var/lib/ctrlz-ops \
  \( -path /etc/resolv.conf -o -path /etc/ssl -o -path /etc/mtab -o -path /etc/machine-id -o -path /etc/ld.so.cache \) -prune \
  -o -printf '%p %y %s %m %U %G %T@\n' 2>/dev/null | LC_ALL=C sort | sha256sum | cut -d' ' -f1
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
printf 'ID=%s\nVERSION_ID="%s"\n' "$1" "$2" >"$3/fake-os-release"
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
step_install_panel() {
  local sha rc ph
  sha=$(host_sha)
  put_tools panel
  # 1. keys first: the root that grants them is made from their public halves (9.3).
  vms panel "$RD" "$sha" <<'EOF'
rm -rf "$1/keys-pub"
sh "$1/server.sh" panel --host-bin "$1/ctrlz-host" --host-sha256 "$2" keys --out "$1/keys-pub"
chmod -R a+rX "$1/keys-pub"
EOF
  rm -rf "$WORK/keys-pub"; mkdir -p "$WORK/keys-pub"
  local f
  for f in $(vm panel "ls $RD/keys-pub"); do vm_get panel "$RD/keys-pub/$f" "$WORK/keys-pub/$f"; done
  # 2. the lab release, signed by a root made for this host.
  "$HERE/lab-release.sh" build --out "$REL" --host-pubs "$WORK/keys-pub" >&2
  ph=$(cat "$REL/ROOTHASH")
  state_set root_hash "$ph"
  vm_put panel "$REL/panel.ctrlz" "$RD/panel.ctrlz"
  vm_put panel "$REL/root.json" "$RD/root.json"
  # 3. the install, with the first admin's name on standard input (ctrlz-admin bootstrap asks for it).
  rc=0
  vms panel "$RD" "$sha" "$ph" "$PANEL_HOST" "$ADMIN_HOST" "${IP4[panel]}" "$ADMIN_USER" <<'EOF' || rc=$?
printf '%s\n' "$7" | sh "$1/server.sh" panel --host-bin "$1/ctrlz-host" --host-sha256 "$2" install \
  --root-hash "$3" --root "$1/root.json" --hub-host "$6" --panel-host "$4" --admin-host "$5" --profile small "$1/panel.ctrlz"
EOF
  printf 'panel\t%s\n' "$rc" | out_append install/first.tsv
  [ "$rc" = 0 ] # exit 3 here is step 6 of the install: `ImportBundle` (O3b) is not wired in ctrlz-host yet
}

enrol_node() { # ROLE: make the token, run server.sh on the node, confirm, approve. Prints the node id.
  local r=$1 body resp id cmd hash token opts fp node tok rc=0
  body=$(jq -cn --arg d "${DNS_IP[$r]}" --arg p "${PROXY_IP[$r]}" '{dns_bind_ip:$d,dns_advertised_ip:$d,proxy_bind_ip:$p,proxy_advertised_ip:$p}')
  resp=$(api_ok POST /node-enrollments "$body")
  id=$(jq -r .id <<<"$resp"); cmd=$(jq -r .install_command <<<"$resp")
  hash=$(sed -n "s/.*echo '\([0-9a-f]\{64\}\)  \/tmp\/ctrlz-node.sh'.*/\1/p" <<<"$cmd")
  token=$(sed -n "s/.*printf %s '\([^']*\)' |.*/\1/p" <<<"$cmd")
  opts=$(sed -n 's/.*sudo sh \/tmp\/ctrlz-node.sh \(.*\)$/\1/p' <<<"$cmd")
  secret_add "$token"
  [ -n "$hash" ] && [ -n "$token" ] && [ -n "$opts" ] || { log "the install command has a shape the lab does not know"; return 1; }
  put_tools "$r"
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
  # The record waits for the admin to type the fingerprint the host showed.
  # FIRST-RUN: the name of the fingerprint field of the record is guessed as the first key that holds "fingerprint".
  fp=$(api_ok GET /node-enrollments | jq -r --arg id "$id" '.items[]? | select(.id==$id) | to_entries[] | select(.key|test("fingerprint")) | .value' | head -n1)
  [ -n "$fp" ] || { log "no fingerprint on the enrolment record"; return 1; }
  node=$(api_ok POST "/node-enrollments/$id:confirm" "$(jq -cn --arg f "$fp" --arg n "lab-$r" '{fingerprint:$f,name:$n}')" | jq -r .node_id)
  tok=$(admin_stepup POST "/nodes/$node:approve")
  API_EXTRA=(-H "X-Ctrlz-Step-Up: $tok")
  api_ok POST "/nodes/$node:approve" '{}' >/dev/null
  API_EXTRA=()
  state_set "node_id_$r" "$node"
  echo "$node"
}

wait_heartbeat() { # ROLE SECONDS
  local r=$1 end=$(( $(now) + $2 )) id
  id=$(state_get "node_id_$r")
  until [ "$(api GET "/nodes/$id" | jq -r '.last_heartbeat_at // empty')" != "" ]; do
    [ "$(now)" -lt "$end" ] || { log "$r sent no Heartbeat in $2 s"; return 1; }
    sleep 10
  done
}

step_install_nodes() {
  local r a b
  admin_session
  api_ok PUT /settings/domain "$(jq -cn --arg z "$ZONE" --arg p "$PANEL_HOST" --arg a "$ADMIN_HOST" '{dns_zone:$z,panel_host:$p,admin_host:$a}')" >/dev/null
  # node1 first: it takes slot 1, and ns1.<zone> answers with its DNS_IP, which is EXPECT_ANSWER of meta.env.
  for r in node1 node2; do admin_fresh; enrol_node "$r" >/dev/null; done
  for r in node1 node2; do wait_heartbeat "$r" 600; done
  a=$(state_get node_id_node1); b=$(state_get node_id_node2)
  admin_fresh
  api_ok POST /pairs "$(jq -cn --arg a "$a" --arg b "$b" '{primary_node_id:$a,fallback_node_id:$b,make_global:true}')" >/dev/null
  sleep 60 # the first publish reaches both nodes
}

# 11.6: install again over a killed run, and over a stopped service. healthy is the panel's own /healthz.
panel_healthy() { [ "$(curl -sk --max-time 20 --resolve "$ADMIN_HOST:443:${IP4[panel]}" -o /dev/null -w '%{http_code}' "https://$ADMIN_HOST/api/v1/healthz")" = 200 ] && echo 1 || echo 0; }

step_install_repeat() {
  local sha ph rc
  sha=$(host_sha); ph=$(state_get root_hash)
  # A run killed in the middle: the install of the same release is started and ended with SIGKILL after 20 s.
  vms panel "$RD" "$sha" "$ph" "$PANEL_HOST" "$ADMIN_HOST" "${IP4[panel]}" <<'EOF' || true
sh "$1/server.sh" panel --host-bin "$1/ctrlz-host" --host-sha256 "$2" install --root-hash "$3" --root "$1/root.json" \
  --hub-host "$6" --panel-host "$4" --admin-host "$5" --profile small "$1/panel.ctrlz" </dev/null >/dev/null 2>&1 &
pid=$!
sleep 20
kill -9 "$pid" 2>/dev/null
pkill -9 -f 'ctrlz-host install' 2>/dev/null
exit 0
EOF
  rc=0
  vms panel "$RD" "$sha" "$ph" "$PANEL_HOST" "$ADMIN_HOST" "${IP4[panel]}" <<'EOF' >&2 || rc=$?
sh "$1/server.sh" panel --host-bin "$1/ctrlz-host" --host-sha256 "$2" install --root-hash "$3" --root "$1/root.json" \
  --hub-host "$6" --panel-host "$4" --admin-host "$5" --profile small "$1/panel.ctrlz" </dev/null
EOF
  printf 'killed-run\t%s\t%s\n' "$rc" "$(panel_healthy)" | out_append install/repeat.tsv
  # A stopped service: the worker is stopped, and the install must bring it back.
  vms panel <<'EOF'
for c in $(docker ps --format '{{.Names}}' | grep -i worker); do docker stop "$c"; done
EOF
  rc=0
  vms panel "$RD" "$sha" "$ph" "$PANEL_HOST" "$ADMIN_HOST" "${IP4[panel]}" <<'EOF' >&2 || rc=$?
sh "$1/server.sh" panel --host-bin "$1/ctrlz-host" --host-sha256 "$2" install --root-hash "$3" --root "$1/root.json" \
  --hub-host "$6" --panel-host "$4" --admin-host "$5" --profile small "$1/panel.ctrlz" </dev/null
EOF
  local up; up=$(vms panel <<'EOF'
docker ps --format '{{.Names}}' | grep -ic worker
EOF
)
  local h=0; [ "$(panel_healthy)" = 1 ] && [ "${up:-0}" -ge 1 ] && h=1
  printf 'stopped-service\t%s\t%s\n' "$rc" "$h" | out_append install/repeat.tsv
  admin_relogin
}

# ---- IPv6 -----------------------------------------------------------------------------------------------------------------
step_ipv6_fetch() {
  local v6=${IP6[panel]} phase out n
  fetch() { # phase
    local r1=0 r2=0
    vm client "curl -sk --max-time 20 -o /dev/null -w '%{http_code}' --resolve '$PANEL_HOST:443:[$v6]' https://$PANEL_HOST/" >"$WORK/c1" 2>/dev/null || r1=$?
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

step_l13() {
  put_client_tools
  # "on a node that server.sh installed": node1 was installed through server.sh in install-nodes.
  vm client "python3 $RD/client-tools.py l13 ${DNS_IP[node1]} $ZONE 2>$RD/flood.txt" | out_put l13.tsv
  vm client "cat $RD/flood.txt" | out_put l13-flood.txt
}

# fetch_zone_ca: the zone's certificate chain as the node presents it on 853 (FIRST-RUN: this holds only when the node sends
# the CA beside the leaf; if it does not, the CA must come from the panel's database, and the line below fails the step).
fetch_zone_ca() {
  vm client "openssl s_client -connect ${DNS_IP[node1]}:853 -servername $ZONE -showcerts </dev/null 2>/dev/null | awk '/BEGIN CERT/{n++} n{print > (\"$RD/chain\" n \".pem\")}' ; ls $RD/chain*.pem | sort -V | tail -n1 | xargs -I{} cp {} $RD/zone-ca.pem; test -s $RD/zone-ca.pem"
}

probe_one() { # PROTO SERVER: prints "proto<TAB>rcode<TAB>answer"
  local p=$1 s=$2 out
  case $p in
    plain) out=$(vm client "python3 $RD/client-tools.py query plain $s $PROBE_NAME") ;;
    dot) out=$(vm client "python3 $RD/client-tools.py query dot $s $PROBE_NAME --sni $ZONE --ca $RD/zone-ca.pem") ;;
    doh) out=$(vm client "python3 $RD/client-tools.py query doh $s $PROBE_NAME --sni $ZONE --ca $RD/zone-ca.pem --path /dns-query") ;; # FIRST-RUN: the DoH path of a name-only query
    doq|doh3)
      # SEAM: QUIC needs ctrlz-probe in the lab release; until it exists these two rows say so and the judge fails them.
      out=$(vm client "test -x $RD/ctrlz-probe && $RD/ctrlz-probe --proto $p --server $s --sni $ZONE --ca $RD/zone-ca.pem --name $PROBE_NAME" 2>/dev/null || printf 'SEAM\t-') ;;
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
    # FIRST-RUN: P4b's ports are guessed as 443 on PROXY_IP; the first run shows what the node really opens.
    printf '%s\ttcp\t%s\t443\n' "$n" "${PROXY_IP[$n]}" | out_append listeners/expect.tsv
    vms "$n" <<'EOF' | out_put "listeners/$n.ss"
ss -lntuH
EOF
    addrs="${IP4[$n]} ${DNS_IP[$n]} ${PROXY_IP[$n]}"
    vm client "python3 $RD/client-tools.py scan $addrs" | out_put "listeners/scan-$n.tsv"
  done
}

# ---- host filter (T-005, 7.5) --------------------------------------------------------------------------------------------------
host_filter_alerts() { # prints how many open host_filter alerts name node1
  local id; id=$(state_get node_id_node1)
  # FIRST-RUN: the alert page's field names are guessed (items, kind, node_id).
  api GET /alerts | jq --arg id "$id" '[.items[]? | select(.kind=="host_filter" and ((.node_id // .subject // "")==$id))] | length' 2>/dev/null || echo 0
}

wait_alerts() { # WANT_PRESENT(0|1): prints the seconds it took, or 99999
  local want=$1 start=$(now) n
  while [ $(( $(now) - start )) -lt 900 ]; do
    n=$(host_filter_alerts)
    if { [ "$want" = 1 ] && [ "$n" -ge 1 ]; } || { [ "$want" = 0 ] && [ "$n" -eq 0 ]; }; then echo $(( $(now) - start )); return; fi
    sleep 20
  done
  echo 99999
}

step_host_filter() {
  local before secs
  admin_relogin
  before=$(host_filter_alerts)
  [ "$before" -gt 0 ] && before=1
  printf 'before\t%s\t0\n' "$before" | out_put hostfilter.tsv
  # A foreign rule that drops packets for the node's DNS_IP, in a table that is not the agent's.
  vms node1 "${DNS_IP[node1]}" <<'EOF'
nft add table inet labforeign
nft add chain inet labforeign input '{ type filter hook input priority 0; policy accept; }'
nft add rule inet labforeign input ip daddr "$1" udp dport 5353 drop
EOF
  secs=$(wait_alerts 1)
  printf 'rule\t%s\t%s\n' "$([ "$secs" -lt 99999 ] && echo 1 || echo 0)" "$secs" | out_append hostfilter.tsv
  vms node1 <<'EOF'
nft delete table inet labforeign
EOF
  secs=$(wait_alerts 0)
  printf 'removed\t%s\t%s\n' "$([ "$secs" -lt 99999 ] && echo 0 || echo 1)" "$secs" | out_append hostfilter.tsv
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
  ok=ok; vm client "resolvectl query --legend=no x$RANDOM.verify.$ZONE >/dev/null 2>&1 || test \$? -le 1" || ok=fail
  # FIRST-RUN: the verify name answers a TXT and an address; the script's own Verify (a part of install) is the stronger check.
  printf 'verify\t%s\n' "$ok" | out_append linux-dot.tsv
  ok=ok; vm client "sudo sh $RD/ctrlz-linux.sh uninstall && ! test -e /etc/systemd/resolved.conf.d/90-ctrlz.conf" >&2 || ok=fail
  printf 'uninstall\t%s\n' "$ok" | out_append linux-dot.tsv
  vm client "shred -u $RD/code.txt" || true
}

# ---- bundles: import of each kind from a file ---------------------------------------------------------------------------------
# The upload route of the admin API is the import of 6.2 that is built; `ctrlz-host bundle import` still answers "not built"
# (O3b), so this is also how the run imports. A file goes in chunks of 1 MiB and the worker takes it from the inbox.
import_file() { # FILE KIND [WAIT_SECONDS]: prints the version of the row that results
  local f=$1 kind=$2 size sha id n=0 total
  size=$(stat -c %s "$f"); sha=$(sha256sum "$f" | cut -d' ' -f1)
  admin_fresh
  id=$(api_ok POST /bundle-uploads "$(jq -cn --argjson s "$size" --arg h "$sha" '{size_bytes:$s,sha256:$h}')" | jq -r .id)
  total=$(( (size + 1048575) / 1048576 ))
  while [ "$n" -lt "$total" ]; do
    dd if="$f" bs=1048576 skip="$n" count=1 status=none | curl -sS -k --max-time 120 --resolve "$ADMIN_HOST:443:${IP4[panel]}" -b "$WORK/jar" -c "$WORK/jar" \
      -X PUT -H 'Content-Type: application/octet-stream' -H "Origin: https://$ADMIN_HOST" --data-binary @- -o /dev/null -w '' \
      "https://$ADMIN_HOST/api/v1/bundle-uploads/$id/chunks/$n"
    n=$((n + 1))
  done
  api_ok POST "/bundle-uploads/$id:finish" '{}' >/dev/null
  local end=$(( $(now) + ${3:-600} )) v
  while [ "$(now)" -lt "$end" ]; do
    v=$(api GET "/bundles?kind=$kind" | jq -r '[.items[]? | select(.state=="staged" or .state=="active" or .state=="failed")] | sort_by(.version) | last | "\(.version // 0)\t\(.state // "none")"')
    case $v in *staged|*active|*failed) printf '%s\n' "$v"; return ;; esac
    sleep 10
  done
  printf '0\tnone\n'
}

step_import_kinds() {
  local k f v
  : >"$OUT/import.tsv"
  for k in filters services geoip dnsroot node xray unbound os_debs; do
    f=$(ls "$REL"/bundles/"$k"-*.ctrlz 2>/dev/null | sort -V | tail -n1 || true)
    if [ -z "$f" ]; then printf '%s\t0\tmissing\n' "$k" | out_append import.tsv; continue; fi
    v=$(import_file "$f" "$k")
    printf '%s\t%s\n' "$k" "$v" | out_append import.tsv
  done
  # certs and images are reserved: an import of either is refused (1.2). The lab release carries a file of each, made with the
  # kind field set, so the refusal is the panel's own.
  for k in certs images; do
    f=$(ls "$REL"/bundles/reserved-"$k".ctrlz 2>/dev/null | head -n1 || true)
    if [ -z "$f" ]; then printf '%s\t0\tmissing\n' "$k" | out_append import.tsv; continue; fi
    v=$(import_file "$f" "$k" 90); printf '%s\t0\t%s\n' "$k" "$([ "${v#*$'\t'}" = failed ] || [ "${v#*$'\t'}" = none ] && echo refused || echo accepted)" | out_append import.tsv
  done
}

# ---- root rotation -----------------------------------------------------------------------------------------------------------
trust_hash() { vms panel <<'EOF'
find /etc/ctrlz/trust -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1
EOF
}
root_version_of() { # ROLE: FIRST-RUN: the field of root.json is guessed to be "version"
  case $1 in
    panel) vms panel <<'EOF' ;;
jq -r '.version // 0' /etc/ctrlz/trust/root.json
EOF
    *) api GET "/nodes/$(state_get "node_id_$1")/bundles" | jq -r '.root_version // 0' ;;
  esac
}

step_root_rotation() {
  local t0 t1 rc b1 b2 bn1 bn2 a1 a2 an1 an2 e
  b1=$(root_version_of panel); bn1=$(root_version_of node1); bn2=$(root_version_of node2)
  : >"$OUT/rotation-refusals.tsv"
  # Refusal 1, offline: a rotation with one option left out (no --key) changes nothing.
  rc=0; rm -f "$WORK/rot-never.json"
  "$REL/tools/ctrlz" root rotate --root "$REL/root.json" --out "$WORK/rot-never.json" --i-understand-online >/dev/null 2>&1 || rc=$?
  e=0; [ -e "$WORK/rot-never.json" ] && e=1
  printf 'rotate-missing-option\t%s\t%s\n' "$rc" "$e" | out_append rotation-refusals.tsv
  # Refusal 2: a root without this host's keys is refused and nothing is written.
  vm_put panel "$REL/root-nohostkey.json" "$RD/root-nohostkey.json"
  t0=$(trust_hash); rc=0
  vms panel "$RD" <<'EOF' >&2 || rc=$?
/var/tmp/vmlab/ctrlz-host root install "$1/root-nohostkey.json"
EOF
  t1=$(trust_hash)
  printf 'install-without-host-key\t%s\t%s\n' "$rc" "$([ "$t0" = "$t1" ] && echo 0 || echo 1)" | out_append rotation-refusals.tsv
  # The rotation: root install on the panel, which recreates the hub; the nodes get the chain in NodeConfig.
  vm_put panel "$REL/root-2.json" "$RD/root-2.json"
  vms panel "$RD" <<'EOF'
/var/tmp/vmlab/ctrlz-host root install "$1/root-2.json"
EOF
  local end=$(( $(now) + 900 ))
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
unbound_version() { api GET "/nodes/$(state_get node_id_node1)/bundles" | jq -r '[.items[]? | select(.kind=="unbound")][0].installed_version // "none"'; }
node_answers() { probe_one plain "${DNS_IP[node1]}" | awk -F'\t' '$2=="NOERROR"{f=1} END{print f ? 1 : 0}'; }

# fetch_unbound FILE: import the bundle, ask node1 for it, wait until the node settles, print "rc<TAB>version".
fetch_unbound() {
  local f=$1 v rc=0 end st=""
  v=$(import_file "$f" unbound | cut -f1)
  admin_fresh
  api_ok POST "/nodes/$(state_get node_id_node1)/bundles:fetch" "$(jq -cn --argjson v "$v" '{kind:"unbound",version:$v}')" >/dev/null || rc=1
  end=$(( $(now) + 900 ))
  while [ "$(now)" -lt "$end" ]; do
    # FIRST-RUN: the state words of a node's bundle row are guessed (installed, failed, rolled_back).
    st=$(api GET "/nodes/$(state_get node_id_node1)/bundles" | jq -r '[.items[]? | select(.kind=="unbound")][0].state // ""')
    case $st in installed|active|failed|rolled_back|refused) break ;; esac
    sleep 15
  done
  case $st in installed|active) ;; *) rc=1 ;; esac
  printf '%s\t%s\n' "$rc" "$(unbound_version)"
}

step_upgrade_unbound() {
  local v0 v1 r answers
  put_client_tools
  : >"$OUT/unbound.tsv"
  v0=$(unbound_version)
  r=$(fetch_unbound "$REL/bundles/unbound-new.ctrlz")
  v1=$(cut -f2 <<<"$r"); answers=$(node_answers)
  printf 'upgrade\t%s\t%s\t%s\t%s\n' "$(cut -f1 <<<"$r")" "$v0" "$v1" "$answers" | out_append unbound.tsv
  # A package that does not start: the node must put the older packages back, and still answer.
  r=$(fetch_unbound "$REL/bundles/unbound-bad.ctrlz")
  printf 'rollback\t%s\t%s\t%s\t%s\n' "$(cut -f1 <<<"$r")" "$v1" "$(cut -f2 <<<"$r")" "$(node_answers)" | out_append unbound.tsv
}

# ---- power-off, reboot -------------------------------------------------------------------------------------------------------------
# A probe runs from the client every 10 seconds the whole time, against the primary and, once it is off, against the fallback.
power_probe_loop() { # NAME SERVER_PRIMARY SERVER_FALLBACK OFF_FILE: runs until the file $WORK/probe-stop appears
  local name=$1 s
  while [ ! -e "$WORK/probe-stop" ]; do
    s=$2; [ -e "$WORK/probe-failover" ] && s=$3
    printf '%s\tplain\t%s\n' "$(now)" "$(probe_one plain "$s" | cut -f2-3)" | out_append "power/$name.series"
    sleep 10
  done
}

power_case() { # NAME VICTIM FAILOVER(0|1)
  local name=$1 victim=$2 failover=$3 off on
  rm -f "$WORK/probe-stop" "$WORK/probe-failover"
  : >"$OUT/power/$name.series"
  ( power_probe_loop "$name" "${DNS_IP[node1]}" "${DNS_IP[node2]}" ) &
  local pl=$!
  sleep 30
  off=$(now); vm_kill "$victim"
  [ "$failover" = 1 ] && { sleep 60; touch "$WORK/probe-failover"; } # the client's own fallback, when its primary is dead
  sleep 120
  vm_start "$victim"; on=$(now)
  wait_ssh "$victim" 600 || true
  sleep 90
  touch "$WORK/probe-stop"; wait "$pl" 2>/dev/null || true
  printf 'off\t%s\non\t%s\n' "$off" "$on" | out_put "power/$name.marks"
}

step_power_off_panel() { power_case panel panel 0; admin_session; }
step_power_off_primary() { power_case primary node1 1; }

step_reboot() {
  local r b0 b1 t0 up ok
  : >"$OUT/reboot.tsv"
  for r in panel node1 node2 client; do
    b0=$(vm "$r" cat /proc/sys/kernel/random/boot_id); t0=$(now)
    vm "$r" 'sudo systemctl reboot' || true
    sleep 20
    wait_ssh "$r" 600 || true
    up=$(( $(now) - t0 ))
    b1=$(vm "$r" cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo "")
    ok=0
    case $r in
      panel) sleep 60; [ "$(panel_healthy)" = 1 ] && ok=1 ;;
      node*) sleep 30; vm "$r" 'systemctl is-active --quiet ctrlz-node' && ok=1 ;; # FIRST-RUN: the node's unit name
      client) ok=1 ;;
    esac
    printf '%s\t%s\t%s\t%s\t%s\n' "$r" "$b0" "$b1" "$up" "$ok" | out_append reboot.tsv
  done
  admin_session
  # After every reboot all five protocols must answer again.
  : >"$OUT/reboot-after.tsv"
  put_client_tools
  fetch_zone_ca
  for r in plain dot doh doq doh3; do probe_one "$r" "${DNS_IP[node1]}" | out_append reboot-after.tsv; done
}

step_doctor() {
  local rc=0
  vms panel <<'EOF' >"$WORK/doctor.out" 2>&1 || rc=$?
/usr/local/sbin/ctrlz doctor
EOF
  echo "$rc" | out_put doctor.rc
  cp "$WORK/doctor.out" "$OUT/doctor.txt"
}

# ---- the soak ----------------------------------------------------------------------------------------------------------------------
# For SOAK_MINUTES a probe goes out every 15 seconds and each node is checked at the panel once a minute. The log of the outside
# link runs the whole time; it is the part of the soak that matters (11.6).
step_soak() {
  local end s=$(now) m
  end=$(( s + SOAK_MINUTES * 60 ))
  : >"$OUT/soak/probes.tsv"; : >"$OUT/soak/heartbeat.tsv"
  put_client_tools
  fetch_zone_ca
  m=0
  while [ "$(now)" -lt "$end" ]; do
    printf '%s\tplain\t%s\n' "$(now)" "$(probe_one plain "${DNS_IP[node1]}" | cut -f2-3)" | out_append soak/probes.tsv
    if [ $(( m % 4 )) -eq 0 ]; then
      local n id alive t; t=$(now)
      for n in node1 node2; do
        id=$(state_get "node_id_$n")
        alive=$(api GET "/nodes/$id" | jq -r 'if .last_heartbeat_at then (((now - (.last_heartbeat_at | sub("\\.[0-9]+";"") | sub("\\+00:00$";"Z") | fromdateiso8601)) < 120) | if . then 1 else 0 end) else 0 end')
        printf '%s\t%s\t%s\n' "$t" "$n" "${alive:-0}" | out_append soak/heartbeat.tsv
      done
    fi
    m=$((m + 1))
    sleep 15
  done
}
