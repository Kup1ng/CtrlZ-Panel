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
  local c=primary-off run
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

step_fo_dies_held() {
  local c=dies-held before i
  fault_clients_clear $c
  fault_start $c
  fault_request hold node1
  fault_wait_zone node2 node2 60
  sleep 60 # every client has moved to node2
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
  local c=unbound-stopped before i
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
  local c=upstream-blocked before i end rc=0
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
  ev_mark $c 1 ready
  sleep 10
  fault_drop node1 'output ip daddr 198.41.0.4 udp dport 53'
  ev_mark $c 1 cut
  # `down` is the moment the node's own checks first report the upstream failed, as the panel is told it.
  for ((i = 0; i < 45; i++)); do
    [ "$(fo_healthy)" != false ] || { ev_mark $c 1 down; break; }
    sleep 1
  done
  for ((i = 0; i < 30; i++)); do
    fault_alert_new $c 1 resolve_alert "$before" failover_withdrawal_resolve node1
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
  local c=path-cut before i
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
  local c=both-cut b1 b2 i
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
  local c=panel-cut set1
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
  local c=split-brain s1 s2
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
  local c=clock-ahead before i rc=0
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
  # These three withdraw no node: they run inside the hour that dies-inside-s waits out.
  run_step panel-ports soft step_fo_panel_ports
  run_step panel-cut soft step_fo_panel_cut
  run_step both-cut soft step_fo_both
  run_step dies-inside-s soft step_fo_dies_inside
  run_step primary-off soft step_fo_primary_off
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
