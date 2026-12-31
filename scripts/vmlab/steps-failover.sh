#!/usr/bin/env bash
# The scenario `failover` (p6-ops 11.6.1): row T-540 and the fault tests of SC 8a.10 that need real machines. Three nodes,
# node1 and node2 the global pair, and hostname clients that resolve through a test resolver. The script acts and writes down
# what it did and read; internal/vmlab/failover_judge_test.go judges every time bound. Sourced by vmlab.sh after steps.sh.
# shellcheck disable=SC2034

SC_NODES="node1 node2 node3"

# shellcheck source=faultlib.sh
. "$(dirname "${BASH_SOURCE[0]}")/faultlib.sh"

FO_RUNS=10

# fo_dies CASE FLAPPED: the fallback dies after a failover, while node1, back again, is still inside S: not flapped in the
# first case, flapped in the second.
fo_dies() {
  local c=$1
  fault_clients_clear "$c"
  fault_start "$c"
  fault_node_off node1
  fault_wait_zone node2 node2 90
  sleep 30
  fault_node_on node1
  fault_heartbeat node1
  sleep 60 # node1 is fit and seen up, and still well inside its S of 300 s or more
  ev_mark "$c" 1 ready
  ev_fact "$c" 1 primary_flapped "$(fault_flapped node1)"
  sleep 10
  ev_fact "$c" 1 primary_flapped "$(fault_flapped node1)"
  ev_mark "$c" 1 kill
  fault_node_off node2
  sleep 95
  ev_mark "$c" 1 restart
  fault_node_on node2
  fault_heartbeat node2
  fault_force_back node2
  fault_collect "$c"
  ev_offset "$c" 1 client
}
# The first failover of the run that must not count as flapping: node1 was failed back when its pair was made, so the case
# waits out the flap window first. The cuts that withdraw nothing run before it and take part of that hour.
step_fo_dies_inside() {
  fault_home
  fault_flap_wait node1
  fo_dies dies-inside-s
}
step_fo_dies_flapping() { fo_dies dies-flapping; }

# The first fault test: the primary loses its power, ten times. F6 brings it back between two runs.
step_fo_primary_off() {
  local run c=primary-off
  fault_clients_clear $c
  for ((run = 1; run <= FO_RUNS; run++)); do
    fault_start $c
    ev_mark $c "$run" ready
    sleep 10
    ev_mark $c "$run" kill
    fault_node_off node1
    sleep 95
    ev_mark $c "$run" restart
    fault_node_on node1
    fault_heartbeat node1
    sleep 30
    ev_mark $c "$run" f6
    fault_force_back node1
    ev_offset $c "$run" client
  done
  fault_collect $c
}

# AF-5 (SC 8a.10, query flood without overload): the fallback takes verify queries, each of a new label, from 100 addresses
# that no Endpoint has, in the /24 of the lab's Endpoints, and the primary is killed while they go on. 500 a second are 5
# from each address, far under the node's 100 a second for one address and 1000 for a /24, and little for a node. The rate
# must stay under the /24 limit, which the Endpoints' own plain DNS addresses share. This is three minutes before the kill and not
# the hour a table that fills slowly needs, which stays with the scenario `flood`.
FO_FLOOD_RATE=500
FO_FLOOD_SECONDS=300
fo_flood() { # SECONDS: from the lab's host, as the flood of `base`
  $SUDO "$REL/l13tool" spoof --mode dns --dst "${DNS_IP[node2]}" --ports 53 --src 11.77.0.100-199 --rate "$FO_FLOOD_RATE" \
    --duration "${1}s" --names - <<<"{n}.verify.$ZONE"
}
fo_udp_in() { # ROLE: how many UDP datagrams the kernel of the node has given to sockets
  vms "$1" <<'EOF'
awk '$1 == "Udp:" && $2 ~ /^[0-9]+$/ { print $2 }' /proc/net/snmp
EOF
}
step_fo_flood() {
  local pid before after c=flooded-kill v=
  fault_clients_clear $c
  fault_start $c
  before=$(fo_udp_in node2)
  ev_mark $c 1 ready
  sleep 10
  fo_flood "$FO_FLOOD_SECONDS" >"$WORK/flood.txt" 2>&1 &
  pid=$!
  ev_mark $c 1 flood
  sleep 180
  after=$(fo_udp_in node2)
  if [[ $before =~ ^[0-9]+$ && $after =~ ^[0-9]+$ ]]; then
    v=no
    [ $((after - before)) -lt $((FO_FLOOD_RATE * 150)) ] || v=yes # what 150 of the 180 seconds send
  fi
  ev_fact $c 1 flood_hit "$v"
  ev_mark $c 1 kill
  fault_node_off node1
  sleep 95
  ev_mark $c 1 restart
  fault_node_on node1
  fault_heartbeat node1
  fault_force_back node1
  wait "$pid" || { log "the flood ended in an error: $(cat "$WORK/flood.txt")"; return 1; }
  log "the flood: $(cat "$WORK/flood.txt")"
  fault_collect $c
  ev_offset $c 1 client
}

# fo_push ROLE: the hash of the push the node holds on disk, or nothing. A node writes it only when it applies one.
fo_push() { vm "$1" 'sudo sha256sum /var/lib/ctrlz/push/push | cut -c1-64' || true; }
# fo_push_same CASE ROLE BEFORE: `same` while the node holds the push it held when the panel went off.
fo_push_same() {
  local got v=
  got=$(fo_push "$2")
  if [ -n "$got" ] && [ -n "$3" ]; then
    v=changed
    [ "$got" != "$3" ] || v=same
  fi
  ev_fact "$1" 1 "push_$2" "$v"
}
# AF-4: the primary dies while the panel is off, so only the nodes' own views can move the answer (SC 8a.5, local mode).
# node1 is powered on again before the panel returns, so the hub never sees it down, withdraws nothing, and the flap window
# that dies-inside-s waits out next is untouched.
step_fo_panel_off_kill() {
  local b2 b3 i c=panel-off-kill
  fault_clients_clear $c
  fault_start $c
  ev_mark $c 1 ready
  sleep 10
  fault_panel off
  ev_mark $c 1 cut
  sleep 45 # past the 30 s after which a node takes the panel for unreachable
  b2=$(fo_push node2)
  b3=$(fo_push node3)
  ev_mark $c 1 kill
  fault_node_off node1
  for ((i = 0; i < 19; i++)); do # past the 153 s by which the last client is on node2
    fo_push_same $c node2 "$b2"
    fo_push_same $c node3 "$b3"
    sleep 10
  done
  ev_mark $c 1 restart
  fault_node_on node1
  sleep 40 # node1 answers from its persisted push 30 s after its start, while the others still hold it down
  ev_mark $c 1 panel-on
  fault_panel on $c
  sleep 120
  ev_mark $c 1 end
  fault_heartbeat node1
  ev_fact $c 1 withdrawn_node1 "$(fault_field node1 .dns_withdrawn)"
  fault_collect $c
  ev_offset $c 1 client
}

step_fo_dies_held() {
  local before i c=dies-held
  fault_clients_clear $c
  fault_start $c
  fault_request hold node1
  fault_wait_zone node2 node2 60
  sleep 60 # two TTL of the zone's answer: no resolver still gives node1
  # A hold closes nothing. A held connection stays on node1 until node1's drain closes it, from 60 s after it applied the
  # table and spread over 300 s, which the drain case of `failback` judges. So new client processes are started: they open
  # their held connections on node2, the node that is then killed.
  fault_clients $c
  sleep 10
  before=$(fault_alerts failover_withdrawal node1 cleared_hold)
  ev_mark $c 1 ready
  ev_fact $c 1 primary_held "$(fault_field node1 .dns_hold)"
  sleep 10
  ev_fact $c 1 primary_held "$(fault_field node1 .dns_hold)"
  ev_mark $c 1 kill
  fault_node_off node2
  for ((i = 0; i < 32; i++)); do
    fault_alert_new $c 1 hold_cleared "$before" failover_withdrawal node1 cleared_hold
    ev_fact $c 1 held_after "$(fault_field node1 .dns_hold)"
    sleep 3
  done
  ev_mark $c 1 restart
  fault_node_on node2
  fault_heartbeat node2
  fault_force_back node2
  fault_collect $c
  ev_offset $c 1 client
}

# ---- F2: the primary cannot resolve --------------------------------------------------------------------------------------
# step_fo_unbound: Unbound is stopped. The agent starts it again on its 10 s tick, so a drop-in under /run gives the unit a
# condition that cannot hold: a start is then skipped and reports success. (`systemctl mask` cannot be used: the unit file is
# in /etc/systemd/system.)
step_fo_unbound() {
  local before i c=unbound-stopped
  fault_clients_clear $c
  fault_start $c
  sleep 20
  before=$(fault_alerts failover_withdrawal_resolve node1)
  ev_mark $c 1 ready
  sleep 10
  ev_mark $c 1 stop
  vms node1 <<'UNIT'
set -e
d=/run/systemd/system/ctrlz-unbound.service.d
mkdir -p "$d"
printf '[Unit]\nConditionPathExists=/nonexistent/vmlab\n' >"$d/vmlab.conf"
systemctl daemon-reload
systemctl stop ctrlz-unbound.service
UNIT
  for ((i = 0; i < 40; i++)); do
    ev_fact $c 1 unbound_state "$(vm node1 'systemctl is-active ctrlz-unbound.service || true')"
    fault_alert_new $c 1 resolve_alert "$before" failover_withdrawal_resolve node1
    sleep 3
  done
  ev_mark $c 1 restore
  fault_units node1
  fault_collect $c
  fault_force_back node1
  ev_offset $c 1 client
}
fo_resolver() { # JSON: node1's resolver document
  admin_fresh
  api_ok PUT "/nodes/$(state_get node_id_node1)/resolver" "$1" >/dev/null
}
fo_recursive() { fo_resolver '{"mode":"recursive","groups":[],"rules":[]}'; }
# fo_healthy: `true`, `false` or nothing, as the node's last Heartbeat reported its only upstream.
fo_healthy() {
  local v
  v=$(api_ok GET "/nodes/$(state_get node_id_node1)/resolver" | jq -r '.groups[0].upstreams[0].health.healthy') || v=
  case $v in true | false) echo "$v" ;; esac
}
# The upstream of the second F2 case is a root address: the lab's authority answers it for every name, NXDOMAIN included,
# which is what the node's health check asks for.
step_fo_upstream() {
  local before said n i end c=upstream-blocked rc=0
  fault_home
  fo_resolver '{"mode":"upstream","groups":[{"name":"lab","upstreams":[{"kind":"udp","address":"198.41.0.4:53","timeout_ms":1000,"health_interval_s":5}]}],"rules":[{"group":"lab","final_default":true}]}'
  end=$(( $(now) + 180 ))
  until [ "$(fo_healthy)" = true ]; do
    [ "$(now)" -lt "$end" ] || { log "node1 never reported its upstream healthy"; fo_recursive; return 1; }
    sleep 3
  done
  fault_clients_clear $c
  fault_start $c
  before=$(fault_alerts failover_withdrawal_resolve node1)
  said=$(fault_alerts node_cannot_resolve node1)
  ev_mark $c 1 ready
  sleep 10
  fault_drop node1 'output ip daddr 198.41.0.4 udp dport 53'
  ev_mark $c 1 cut
  # `down` is the moment the hub first hears that the node's own checks failed: its alert node_cannot_resolve, raised from the
  # latest Heartbeat within a second. Not the resolver page (fo_healthy): that reads nodes.version_info, which the hub writes
  # at most once per 30 s, so it can still say healthy long after F2 has acted on the Heartbeat.
  for ((i = 0; i < 45; i++)); do
    n=$(fault_alerts node_cannot_resolve node1)
    if [[ $n =~ ^[0-9]+$ && $said =~ ^[0-9]+$ ]] && [ "$n" -gt "$said" ]; then ev_mark $c 1 down; break; fi
    sleep 1
  done
  for ((i = 0; i < 30; i++)); do
    fault_alert_new $c 1 resolve_alert "$before" failover_withdrawal_resolve node1
    # `down` is not read from the page, so this alone shows that the page follows the node: it must turn `false` within the
    # 30 s of the hub's write pace after the report.
    ev_fact $c 1 upstream_healthy "$(fo_healthy)"
    sleep 3
  done
  ev_fact $c 1 cut_hit "$(fault_dropped node1)"
  ev_mark $c 1 restore
  fault_heal node1
  fo_recursive || rc=$?
  fault_collect $c
  fault_force_back node1
  ev_offset $c 1 client
  return $rc
}

# fo_roots ROLE...: Unbound's path to the authorities is cut: every root address, over UDP and TCP.
fo_roots() {
  local r all v4 v6
  all=$(vm client "$RD/faulttool addrs <$RD/root.hints")
  v4=$(grep -v : <<<"$all" | paste -sd, -)
  v6=$(grep : <<<"$all" | paste -sd, -)
  [ -n "$v4" ] || { log "no root address was read"; return 1; }
  for r in "$@"; do
    fault_drop "$r" "output ip daddr { $v4 } meta l4proto { tcp, udp } th dport 53" \
      ${v6:+"output ip6 daddr { $v6 } meta l4proto { tcp, udp } th dport 53"}
  done
}
step_fo_path() {
  local before i c=path-cut
  fault_clients_clear $c
  fault_start $c
  sleep 30 # the asked names are in the cache of node1
  before=$(fault_alerts failover_withdrawal_resolve node1)
  ev_mark $c 1 ready
  sleep 10
  ev_mark $c 1 cut
  fo_roots node1
  for ((i = 0; i < 40; i++)); do
    fault_alert_new $c 1 resolve_alert "$before" failover_withdrawal_resolve node1
    sleep 3
  done
  ev_fact $c 1 cut_hit "$(fault_dropped node1)"
  ev_mark $c 1 restore
  fault_heal node1
  fault_collect $c
  fault_force_back node1
  ev_offset $c 1 client
}
step_fo_both() {
  local b1 b2 i c=both-cut
  fault_clients_clear $c
  fault_start $c
  b1=$(fault_alerts node_cannot_resolve node1)
  b2=$(fault_alerts node_cannot_resolve node2)
  ev_mark $c 1 ready
  sleep 10
  ev_mark $c 1 cut
  fo_roots node1 node2
  for ((i = 0; i < 40; i++)); do
    fault_alert_new $c 1 alert_node1 "$b1" node_cannot_resolve node1
    fault_alert_new $c 1 alert_node2 "$b2" node_cannot_resolve node2
    sleep 3
  done
  ev_fact $c 1 cut_hit_node1 "$(fault_dropped node1)"
  ev_fact $c 1 cut_hit_node2 "$(fault_dropped node2)"
  ev_mark $c 1 restore
  fault_heal node1
  fault_heal node2
  fault_collect $c
  ev_offset $c 1 client
}

# ---- one-sided cuts, the split brain and the clock -----------------------------------------------------------------------
# fo_set ROLE...: the addresses of nodes, as an nft set.
fo_set() {
  local r out=""
  for r in "$@"; do out="$out${out:+, }${IP4[$r]}, ${DNS_IP[$r]}, ${PROXY_IP[$r]}"; done
  printf '{ %s }' "$out"
}
step_fo_panel_ports() {
  local c=panel-ports
  fault_clients_clear $c
  fault_start $c
  ev_mark $c 1 ready
  sleep 10
  fault_drop panel "forward ip daddr ${DNS_IP[node1]} meta l4proto { tcp, udp } th dport { 853, 443 }" \
    "output ip daddr ${DNS_IP[node1]} meta l4proto { tcp, udp } th dport { 853, 443 }"
  ev_mark $c 1 cut
  sleep 120
  ev_fact $c 1 cut_hit "$(fault_dropped panel)"
  ev_mark $c 1 heal
  fault_heal panel
  fault_collect $c
  ev_offset $c 1 client
}
step_fo_panel_cut() {
  local set1 c=panel-cut
  fault_clients_clear $c
  fault_start $c
  set1=$(fo_set node1)
  ev_mark $c 1 ready
  sleep 10
  fault_drop panel "prerouting ip saddr $set1" "prerouting ip daddr $set1" "output ip daddr $set1"
  ev_mark $c 1 cut
  sleep 600
  ev_fact $c 1 cut_hit "$(fault_dropped panel)"
  ev_mark $c 1 heal
  fault_heal panel
  fault_collect $c
  ev_offset $c 1 client
}
step_fo_dns_stopped() {
  local c=dns-stopped
  fault_clients_clear $c
  fault_start $c
  ev_mark $c 1 ready
  sleep 10
  ev_mark $c 1 stop
  vm node1 'sudo systemctl stop ctrlz-dns.service'
  sleep 95
  ev_fact $c 1 agent_state "$(vm node1 'systemctl is-active ctrlz-agent.service || true')"
  ev_mark $c 1 restore
  vm node1 'sudo systemctl start ctrlz-dns.service'
  fault_collect $c
  fault_heartbeat node1
  fault_force_back node1
  ev_offset $c 1 client
}
step_fo_split() {
  local s1 s2 c=split-brain
  fault_clients_clear $c
  fault_start $c
  s1=$(fo_set node1)
  s2=$(fo_set node2)
  ev_mark $c 1 ready
  sleep 10
  fault_drop node1 "input ip saddr $s2" "output ip daddr $s2"
  fault_drop node2 "input ip saddr $s1" "output ip daddr $s1"
  fault_panel off
  ev_mark $c 1 cut
  sleep 300
  ev_fact $c 1 cut_hit_node1 "$(fault_dropped node1)"
  ev_fact $c 1 cut_hit_node2 "$(fault_dropped node2)"
  ev_mark $c 1 heal
  fault_heal node1
  fault_heal node2
  fault_panel on $c
  sleep 120
  ev_mark $c 1 end
  fault_collect $c
  ev_offset $c 1 client
}
step_fo_clock() {
  local before i c=clock-ahead rc=0
  fault_clients_clear $c
  fault_start $c
  before=$(fault_alerts node_clock_skew node1)
  vm node1 'sudo timedatectl set-ntp false && sudo date -s "+30 min" >/dev/null'
  ev_mark $c 1 ahead
  sleep 30
  ev_fact $c 1 applied "$(fault_field node1 '.applied_seq // empty')"
  ev_mark $c 1 change
  # Nothing after the date is set may end the step before it is put back.
  fault_change 1 "clock-$(head -c 4 /dev/urandom | xxd -p)" || rc=$?
  for ((i = 0; i < 20; i++)); do
    ev_fact $c 1 applied "$(fault_field node1 '.applied_seq // empty')"
    fault_alert_new $c 1 skew_alert "$before" node_clock_skew node1
    sleep 3
  done
  fault_request hold node1 || rc=$?
  ev_mark $c 1 hold # after the request, which may wait a whole TOTP step for its code
  sleep 60
  ev_mark $c 1 release
  fault_force_back node1 || rc=$?
  vm node1 'sudo date -s "-30 min" >/dev/null && sudo timedatectl set-ntp true' || rc=$?
  fault_collect $c
  return $rc
}

scenario_failover() {
  run_step boot crit step_boot
  run_step canary-start soft step_canary_start
  run_step install-panel crit step_install_panel
  run_step install-nodes crit step_install_nodes
  run_step authority crit step_fault_authority
  run_step hosts crit step_fault_hosts
  # These four withdraw no node: they run inside the hour that dies-inside-s waits out.
  run_step panel-ports soft step_fo_panel_ports
  run_step panel-cut soft step_fo_panel_cut
  run_step both-cut soft step_fo_both
  run_step panel-off-kill soft step_fo_panel_off_kill
  run_step dies-inside-s soft step_fo_dies_inside
  run_step primary-off soft step_fo_primary_off
  run_step flooded-kill soft step_fo_flood
  run_step dies-flapping soft step_fo_dies_flapping
  run_step dies-held soft step_fo_dies_held
  run_step unbound-stopped soft step_fo_unbound
  run_step upstream-blocked soft step_fo_upstream
  run_step path-cut soft step_fo_path
  run_step dns-stopped soft step_fo_dns_stopped
  run_step split-brain soft step_fo_split
  run_step clock-ahead soft step_fo_clock
  run_step canary-end soft step_canary_end
}
