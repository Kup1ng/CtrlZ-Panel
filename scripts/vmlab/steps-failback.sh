#!/usr/bin/env bash
# The scenario `failback` (p6-ops 11.6.1): rows T-540 and T-541, the tests of SC 8a.10 that run in real minutes: the failback
# test with flapping, the drain test and the kill during a membership rollout (SC 8a.11 L12). Three nodes, node1 and node2
# the global pair. internal/vmlab/failback_judge_test.go judges every time bound. Sourced by vmlab.sh after steps.sh.
# shellcheck disable=SC2034

SC_NODES="node1 node2 node3"

# shellcheck source=faultlib.sh
. "$(dirname "${BASH_SOURCE[0]}")/faultlib.sh"

# fb_dns_down SECONDS: an outage of node1's dns of that length, timed on the node itself.
fb_dns_down() {
  vm node1 "sudo systemctl stop ctrlz-dns.service; sleep $1; sudo systemctl start ctrlz-dns.service"
}
fb_alert_watch() { # CASE FACT BEFORE KIND ROUNDS
  local i
  for ((i = 0; i < $5; i++)); do
    fault_alert_new "$1" 1 "$2" "$3" "$4" node1
    sleep 10
  done
}

# ---- the membership rollout (L12) ----------------------------------------------------------------------------------------
fb_pair_id() { # the id of the global pair
  api_ok GET /pairs | jq -r '.items[] | select(.is_global) | .id'
}
fb_pair() { # PRIMARY FALLBACK: the global pair becomes these two
  local id
  id=$(fb_pair_id)
  admin_fresh
  api_ok PUT "/pairs/$id" "$(jq -cn --arg a "$(state_get "node_id_$1")" --arg b "$(state_get "node_id_$2")" \
    '{primary_node_id:$a,fallback_node_id:$b}')" >/dev/null
}
fb_global_pair() { # "PRIMARY_ID FALLBACK_ID" of the global pair
  api_ok GET /pairs | jq -r '.items[] | select(.is_global) | "\(.primary_node_id) \(.fallback_node_id)"'
}
# fb_want_pair PRIMARY FALLBACK: a case starts from the pair it is written for. An earlier case that failed may have left its
# machines or cuts as they were, and the pair changed or not: all of it is put back, so that one red case does not decide the
# next one's result (run 52858312551: `replace` waited for a node3 that `planned` had never made the primary). A step that
# cannot put it back fails here and its log says what did not come back. The answer is each case's own to wait for.
# The pair is in force once every node has applied the new table, and the lag alone does not say that: the request only writes
# the pair's rows, the compiler appends the entry afterwards (2 s of debounce, 10 s at the most), and the lag is
# config_head - applied_seq. Read at once it is 0 against the old head. So the head is read before the change, and a node has
# the pair when the head it reports is past that one and it has applied all of it.
fb_want_pair() {
  local have want r head
  fault_machines
  want="$(state_get "node_id_$1") $(state_get "node_id_$2")"
  have=$(fb_global_pair)
  [ "$have" != "$want" ] || return 0
  log "the global pair is not ($1, $2): an earlier step did not leave it so, and it is changed"
  head=$(fault_field "$1" '.config_head // empty')
  [[ $head =~ ^[0-9]+$ ]] || { log "the head of the log could not be read, so the pair is not changed"; return 1; }
  fb_pair "$1" "$2"
  for r in $SC_NODES; do fault_wait_field "$r" ".config_head > $head and .applied_seq_lag == 0" true 300 || return 1; done
  log "the global pair is ($1, $2)"
}
# The marks of the changes follow their requests, here and in the drain test: a request first waits up to a whole TOTP step
# for its code, and a bound counted from before that wait would hold the wait too.
#
# The order of the three primary changes is set by the flap rule, which is waited out once: `planned` comes first, so that
# node3, its new primary, has never been failed back; `replace` starts from its pair (node3,node2) and ends on
# (node1,node2), which the cases after it use.

# A planned change of the primary with one node held back: the old primary drains and loses its power, and the held node never
# answers it.
step_fb_planned() {
  local i c=planned
  fb_want_pair node1 node2
  fault_clients_clear $c
  fault_start $c
  fault_hold node2
  ev_mark $c 1 ready
  sleep 10
  fb_pair node3 node2
  ev_mark $c 1 planned
  # The drain is read every round: the judge holds the first `done` to its bound, and one reading after all 28 rounds would
  # be late by however slow the rounds were.
  for ((i = 0; i < 28; i++)); do
    fault_behind_watch $c node2 1
    ev_fact $c 1 old_drain "$(fault_field node1 '.drain_state // "none"')"
  done
  ev_mark $c 1 drained
  fault_node_off node1
  fault_behind_watch $c node2 7
  ev_mark $c 1 end
  fault_collect $c
  ev_offset $c 1 client
  fault_caught_up node2
  fault_node_on node1
}
# The dead primary is replaced while the old fallback is held back on the old entry: the new primary takes the answer only by
# F3. A reconnect push to node1 and the F7 refresh fall into the same window.
step_fb_replace() {
  local c=replace
  fb_want_pair node3 node2
  fault_wait_zone node3 node3 600
  sleep 35
  fault_clients_clear $c
  fault_clients $c
  sleep 10
  fault_node_off node3
  fault_wait_zone node1 node2 90
  # The zone has moved, but a client keeps the dead node3's address for the rest of the TTL (30 s) and one query timeout more.
  # The case judges every new client from the pair change on, so the change waits until all of them have moved.
  sleep 45
  fault_hold node2
  ev_mark $c 1 ready
  sleep 10
  fb_pair node1 node2
  ev_mark $c 1 replace
  fault_behind_watch $c node2 12
  vm node1 'sudo systemctl restart ctrlz-agent.service'
  fault_behind_watch $c node2 30
  ev_mark $c 1 end
  fault_collect $c
  ev_offset $c 1 client
  fault_caught_up node2
  fault_node_on node3
}

step_fb_flapping() {
  local w f i out c=flapping
  # node1 was failed back when `replace` made it the primary; within an hour of that its first outage here would be flapping.
  fb_want_pair node1 node2
  fault_home
  fault_flap_wait node1
  fault_clients_clear $c
  fault_start $c
  w=$(fault_alerts failover_withdrawal node1)
  ev_mark $c 1 ready
  sleep 10
  # An outage of 5 s: no withdrawal and no alert.
  ev_mark $c 1 blip
  fb_dns_down 5
  fb_alert_watch $c blip_withdrawal "$w" failover_withdrawal 9
  ev_mark $c 1 blip_end

  ev_mark $c 1 kill
  fault_node_off node1
  sleep 90
  ev_mark $c 1 gone
  ev_mark $c 1 up
  fault_node_on node1
  # S is 300 s of eligibility, then the drain of the node that stops being advertised: 360 s more.
  sleep 900
  ev_mark $c 1 settled
  ev_fact $c 1 flapped_before "$(fault_flapped node1)"

  # Within an hour of the failback, down for 30 s: one withdrawal, flapping, and S of 1800 s.
  w=$(fault_alerts failover_withdrawal node1)
  f=$(fault_alerts failover_flapping node1)
  ev_mark $c 1 down2
  fb_dns_down 30
  ev_mark $c 1 up2
  for ((i = 0; i < 6; i++)); do
    fault_alert_new $c 1 withdrawn_again "$w" failover_withdrawal node1
    fault_alert_new $c 1 flapping_alert "$f" failover_flapping node1
    ev_fact $c 1 flapped_after "$(fault_flapped node1)"
    sleep 10
  done
  sleep 540
  # Up 600 s and down 30 s again: no second withdrawal, S starts again. A second withdrawal would come while the dns is down,
  # so this outage is read from its start: it runs beside the readings, three of which take about as long as it does.
  w=$(fault_alerts failover_withdrawal node1)
  ev_mark $c 1 down3
  fb_dns_down 30 &
  out=$!
  fb_alert_watch $c second_withdrawal "$w" failover_withdrawal 3
  wait "$out"
  ev_mark $c 1 up3
  fb_alert_watch $c second_withdrawal "$w" failover_withdrawal 12
  ev_mark $c 1 watched
  # Up 1800 s: the failback.
  sleep 1900
  ev_mark $c 1 end
  fault_collect $c
  ev_offset $c 1 client
}

fb_drain_watch() { # CASE ROUNDS: node1's drain as the node page shows it
  local i
  for ((i = 0; i < $2; i++)); do
    ev_fact "$1" 1 drain_state "$(fault_field node1 '.drain_state // "none"')"
    sleep 5
  done
}
# fb_force_now ROLE: F6, back within seconds of its effect, so that the mark after it bounds what follows. fault_force_back
# would not do: its codes and requests take over a minute, and it then waits 20 s before it looks. F6 clears a hold with the
# withdrawal, so no release is sent. The hub refuses it while the node is not fit, and says so only by leaving the node
# withdrawn, so it is asked again.
fb_force_now() {
  local end i
  end=$(( $(now) + 600 ))
  while :; do
    fault_request force_failback "$1"
    for ((i = 0; i < 10; i++)); do
      [ "$(fault_field "$1" '.dns_withdrawn')" != false ] || return 0
      sleep 2
    done
    [ "$(now)" -lt "$end" ] || { log "$1 was never advertised again"; return 1; }
  done
}
step_fb_drain() {
  local c=drain
  fb_want_pair node1 node2
  fault_clients_clear $c
  fault_start $c
  ev_mark $c 1 ready
  sleep 10
  fault_request hold node1
  ev_mark $c 1 hold
  fb_drain_watch $c 90
  ev_mark $c 1 drained
  fault_force_back node1
  sleep 40
  # A drain that is pending when the node is advertised again is cancelled.
  fault_request hold node1
  ev_mark $c 1 hold2
  fb_drain_watch $c 18
  fb_force_now node1
  ev_mark $c 1 back2
  fb_drain_watch $c 18 # the 90 s of the bound
  ev_mark $c 1 end
  fault_collect $c
  ev_offset $c 1 client
}

# A switch of the global pair that moves no peer signs no event: the log entry alone changes which node is advertised, so only
# the hub's reading of the applied entry can show the drain on the node page (PROOF-1). The switch back ends it.
step_fb_switch() {
  local c=switch
  fb_want_pair node1 node2
  fault_clients_clear $c
  fault_start $c
  ev_mark $c 1 ready
  sleep 10
  fb_pair node2 node1
  ev_mark $c 1 switch
  fb_drain_watch $c 90
  ev_mark $c 1 switched
  fb_pair node1 node2
  ev_mark $c 1 back
  fb_drain_watch $c 18 # the 90 s of the bound
  ev_mark $c 1 end
  fault_collect $c
  ev_offset $c 1 client
}

# A kill during a rollout: node3 has not applied the new entry, a second pair that reverses the first and moves no peer.
step_fb_rollout_kill() {
  local extra c=rollout-kill
  fb_want_pair node1 node2
  fault_clients_clear $c
  fault_start $c
  fault_hold node3
  admin_fresh
  extra=$(api_ok POST /pairs "$(jq -cn --arg a "$(state_get node_id_node2)" --arg b "$(state_get node_id_node1)" \
    '{primary_node_id:$a,fallback_node_id:$b}')" | jq -r .id)
  state_set rollout_pair "$extra"
  ev_mark $c 1 ready
  sleep 10
  ev_mark $c 1 kill
  fault_node_off node1
  fault_behind_watch $c node3 7
  ev_mark $c 1 restart
  fault_collect $c
  ev_offset $c 1 client
  fault_caught_up node3
  admin_fresh
  api_ok DELETE "/pairs/$(state_get rollout_pair)" >/dev/null
  fault_node_on node1
  fault_heartbeat node1
  fault_force_back node1
}

scenario_failback() {
  run_step boot crit step_boot
  run_step canary-start soft step_canary_start
  run_step install-panel crit step_install_panel
  run_step install-nodes crit step_install_nodes
  run_step authority crit step_fault_authority
  run_step hosts crit step_fault_hosts
  run_step planned soft step_fb_planned
  run_step replace soft step_fb_replace
  run_step flapping soft step_fb_flapping
  run_step drain soft step_fb_drain
  run_step switch soft step_fb_switch
  run_step rollout-kill soft step_fb_rollout_kill
  run_step canary-end soft step_canary_end
}
