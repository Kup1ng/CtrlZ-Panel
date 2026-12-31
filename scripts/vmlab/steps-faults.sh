#!/usr/bin/env bash
# The scenario `faults` (p6-ops 11.6.1): row T-074 and the cases of p4-nodes 11.5 on real machines. node1 loses the panel, its
# power, its current config, both generations of its config, one profile file, both Unbounds and Xray, while clients ask it over
# every listener every two seconds. The script acts and writes down what it did and what it read; internal/vmlab/
# faults_judge_test.go judges every time bound. Sourced by vmlab.sh after steps.sh.
# shellcheck disable=SC2034

SC_NODES="node1 node2"
SC_FREE=1

# shellcheck source=faultlib.sh
. "$(dirname "${BASH_SOURCE[0]}")/faultlib.sh"

# ---- the tenant and the plan of the clients -------------------------------------------------------------------------------
fault_stream() { # CLIENT QUESTION PROTO SERVER NAME TYPE SNI PATH SOURCE
  printf '{"client":"%s","question":"%s","proto":"%s","server":"%s","name":"%s","type":"%s","sni":"%s","path":"%s","source":"%s"}' "$@"
}

# fault_plan CA_PEM: what the clients ask, on stdout. It holds the server name and the DoH path of each Endpoint, which
# identify it: it is piped to the client machine and never written to the log directory.
fault_plan() {
  local i q p name host path sni pa sep="" at=${DNS_IP[node1]}
  printf '{"ca":"'
  awk '{ printf "%s\\n", $0 }' <<<"$1"
  printf '","streams":['
  for i in 1 2; do
    host=$(state_get "fault_host_$i")
    path=$(state_get "fault_path_$i")
    for q in blocked allowed fresh; do
      case $q in
        blocked) name=$(fault_name "$i") ;;
        allowed) name=$(fault_name $((3 - i))) ;; # the other Endpoint's blocked name: another policy would block it
        fresh)
          [ "$i" = 1 ] || continue
          name="{n}.$FAULT_SUFFIX"
          ;;
      esac
      for p in udp tcp dot doh doq doh3; do
        sni="" pa=""
        case $p in
          dot | doq) sni=$host ;;
          doh | doh3) sni=$host pa=$path ;;
        esac
        printf '%s' "$sep"
        sep=,
        fault_stream "e$i" "$q" "$p" "$at" "$name" A "$sni" "$pa" "11.77.0.3$i"
      done
    done
  done
  printf ,
  fault_stream zone host udp "$at" "$(state_get fault_host_1)" A "" "" ""
  printf ,
  fault_stream zone apex udp "$at" "$ZONE" NS "" "" ""
  printf ,
  fault_stream zone ns1 udp "$at" "ns1.$ZONE" A "" "" ""
  for p in free-udp free-tcp; do
    printf ,
    fault_stream free fresh "$p" "${FREE_IP[node1]}" "{n}.$FAULT_SUFFIX" A "" "" 11.77.0.40
  done
  printf ']}\n'
}

# step_fault_tenant: the customer of fault_tenant, the plan of the clients, and a copy of node1's two healthy config generations.
step_fault_tenant() {
  local ca
  fault_tenant
  ca=$(vm client "cat $RD/zone-ca.pem")
  [ -n "$ca" ] || { log "no zone CA was fetched"; return 1; }
  fault_plan "$ca" | vm client "umask 077; cat >$RD/plan.json"

  # Both generations of the config as they are when healthy: the damage cases put them back first, so that a flip can never
  # undo an earlier one.
  vms node1 "$RD" "$FAULT_CONFIG" <<'EOF'
set -e
if [ ! -s "$2/previous" ]; then
  systemctl restart ctrlz-agent
  sleep 60
fi
test -s "$2/current"
test -s "$2/previous"
mkdir -p "$1/pristine"
cp -p "$2/current" "$2/previous" "$1/pristine/"
EOF
}

# ---- what every case uses -------------------------------------------------------------------------------------------------
# fault_fresh: the panel on, node1 with the config of now and advertised, the state every case starts from, whatever an earlier
# one left. A node that binds only plain DNS fails the probes, so the hub withdraws it, and row F3 brings it back only 300 s after
# it is fit again (SC 8a.6), a count that each restart of the panel starts again: the next case would begin withdrawn.
fault_fresh() {
  fault_panel on
  [ "$(wait_published node1 600)" = ok ] || { log "node1 did not take its config"; return 1; }
  fault_heartbeat node1
  fault_force_back node1
  fault_wait_zone node1 node1 300
}

fault_ask() { # CASE: the clients start asking; their rows stay on their machine until the case ends
  vm client "pkill -f '[f]aulttool clients' || true"
  vm client "cd $RD; rm -f series-$1.tsv; setsid nohup ./faulttool clients --for 30m <plan.json >series-$1.tsv 2>clients.log &"
  sleep 3
  vm client "pgrep -f '[f]aulttool clients' >/dev/null" || { log "the clients did not start"; return 1; }
}

# fault_end CASE: the last mark, the rows of the clients, and how far the clocks of the two machines are from the host's.
fault_end() {
  ev_mark "$1" 1 end
  vm client "pkill -f '[f]aulttool clients' || true"
  mkdir -p "$OUT/fault/series"
  vm client "cat $RD/series-$1.tsv" >"$OUT/fault/series/$1.tsv"
  ev_offset "$1" 1 node1
  ev_offset "$1" 1 client
}

fault_sha() { # FILE on node1: nothing when it cannot be read
  vms node1 "$1" <<'EOF' || true
test -s "$1" && sha256sum "$1" | cut -d' ' -f1
EOF
}

# fault_flip FILE: one byte in the middle of a file of node1 is inverted. The length, the owner and the mode stay, so only the
# content check of the product can tell.
fault_flip() {
  vms node1 "$1" <<'EOF'
python3 - "$1" <<'PY'
import os, sys
n = os.path.getsize(sys.argv[1])
with open(sys.argv[1], 'r+b') as f:
    f.seek(n // 2)
    b = f.read(1)
    f.seek(n // 2)
    f.write(bytes([b[0] ^ 0xff]))
PY
EOF
}

fault_pid() { # CASE FACT UNIT: the main process of a unit of node1; a unit with none is unread
  local p
  p=$(vm node1 "systemctl show -p MainPID --value $3") || p=
  [ "$p" != 0 ] || p=
  ev_fact "$1" 1 "$2" "$p"
}

# fault_journal CASE FACT SINCE TEXT: `yes` when the agent's journal holds TEXT. SINCE is the option of journalctl that names
# the window: -b for this boot, --since=@SECONDS.
fault_journal() {
  local n v=
  n=$(vm node1 "sudo journalctl $3 -u ctrlz-agent.service -o cat --no-pager | grep -c -F '$4' || true") || n=
  if [[ $n =~ ^[0-9]+$ ]]; then
    v=no
    [ "$n" -eq 0 ] || v=yes
  fi
  ev_fact "$1" 1 "$2" "$v"
}

fault_read_agent() { # CASE: what the agent said on this boot
  local line v=
  fault_journal "$1" hub_unreachable -b 'ctrlz-agent alert code=hub_unreachable '
  if line=$(vm node1 "sudo journalctl -b -u ctrlz-agent.service -o cat --no-pager | grep -F 'ctrlz-agent alert code=config_fallback ' | tail -n1 || true"); then
    case $line in
      *"from previous"*) v=previous ;;
      *"from plain-only"*) v=plain-only ;;
      *) v=none ;;
    esac
  fi
  ev_fact "$1" 1 config_fallback "$v"
}

# fault_listeners: "ENC FREE", the number of encrypted listeners on node1's DNS address (or on every address) and of listeners
# on its FREE_IP. Fails when the sockets could not be read: a count of an empty answer would read as "nothing is bound".
fault_listeners() {
  local out
  out=$(vm node1 'sudo ss -Hlntu') || return 1
  [ -n "$out" ] || return 1
  awk -v d="${DNS_IP[node1]}" -v f="${FREE_IP[node1]}" '
    { a = $5; p = a; sub(/.*:/, "", p); h = substr(a, 1, length(a) - length(p) - 1) }
    (p == "853" || p == "443") && (h == d || h == "0.0.0.0" || h == "*" || h == "[::]") { e++ }
    h == f { n++ }
    END { print e + 0, n + 0 }' <<<"$out"
}

fault_read_listeners() { # CASE: the two counts
  local v
  v=$(fault_listeners) || v=
  ev_fact "$1" 1 enc_listeners "${v% *}"
  ev_fact "$1" 1 free_listeners "${v#* }"
}

fault_read_listening() { # CASE: that the same count does see the listeners of a healthy node
  local v e= f=
  if v=$(fault_listeners); then
    e=no f=no
    [ "${v% *}" -eq 0 ] || e=yes
    [ "${v#* }" -eq 0 ] || f=yes
  fi
  ev_fact "$1" 1 enc_listening "$e"
  ev_fact "$1" 1 free_listening "$f"
}

# fault_dns_start CASE [SINCE]: the mark dns-start, the time node1's own journal gives the start of ctrlz-dns, on this boot or
# after SINCE. It is node1's clock, so its offset is read at once, while the clock has had no time to move: the judge needs it to
# put the mark on the host's.
fault_dns_start() {
  local i t= window=-b
  [ -z "${2-}" ] || window="--since=@$2"
  for ((i = 0; i < 60; i++)); do
    t=$(vm node1 "sudo journalctl $window -u ctrlz-dns.service -o short-unix --no-pager | awk '/ Started /{ print \$1; exit }'") || t=
    [ -n "$t" ] && break
    sleep 2
  done
  ev_mark_at "$1" 1 dns-start "$t"
  ev_offset "$1" 1 node1
}

# fault_reboot CASE: node1 restarts, and the new boot id is read when it is another than before.
fault_reboot() {
  local b0 i b=
  b0=$(vm node1 cat /proc/sys/kernel/random/boot_id) || b0=
  ev_fact "$1" 1 boot_id "$b0"
  vm node1 'sudo systemctl reboot' || true
  ev_mark "$1" 1 reboot
  for ((i = 0; i < 120; i++)); do
    sleep 5
    b=$(vm node1 cat /proc/sys/kernel/random/boot_id 2>/dev/null) || b=
    [ -n "$b" ] && [ "$b" != "$b0" ] && break
  done
  ev_fact "$1" 1 boot_id "$b"
}

# fault_restore_config: the two healthy generations back in their places, with the agent stopped so that it writes neither.
fault_restore_config() {
  vms node1 "$RD" "$FAULT_CONFIG" <<'EOF'
set -e
systemctl stop ctrlz-agent
cp -p "$1/pristine/current" "$1/pristine/previous" "$2/"
EOF
}

# ---- the cases ----------------------------------------------------------------------------------------------------------
step_fault_baseline() {
  fault_fresh
  fault_ask baseline
  ev_mark baseline 1 start
  fault_watch baseline 15 5 fault_read_listening
  fault_end baseline
}

step_fault_reboot() {
  local c=reboot-panel-off
  fault_fresh
  fault_panel off
  fault_ask $c
  sleep 10
  fault_reboot $c
  fault_dns_start $c
  fault_watch $c 18 5 fault_read_agent
  fault_end $c
}

step_fault_config_current() {
  local c=config-current
  fault_fresh
  fault_panel off
  fault_restore_config
  ev_fact $c 1 current_sha "$(fault_sha $FAULT_CONFIG/current)"
  fault_flip $FAULT_CONFIG/current
  ev_mark $c 1 damage
  ev_fact $c 1 current_sha "$(fault_sha $FAULT_CONFIG/current)"
  fault_ask $c
  fault_reboot $c
  fault_dns_start $c
  fault_watch $c 18 5 fault_read_agent
  fault_end $c
}

step_fault_config_both() {
  local c=config-both
  fault_fresh
  fault_panel off
  fault_restore_config
  ev_fact $c 1 current_sha "$(fault_sha $FAULT_CONFIG/current)"
  ev_fact $c 1 previous_sha "$(fault_sha $FAULT_CONFIG/previous)"
  fault_flip $FAULT_CONFIG/current
  fault_flip $FAULT_CONFIG/previous
  ev_mark $c 1 damage
  ev_fact $c 1 current_sha "$(fault_sha $FAULT_CONFIG/current)"
  ev_fact $c 1 previous_sha "$(fault_sha $FAULT_CONFIG/previous)"
  fault_ask $c
  fault_reboot $c
  fault_dns_start $c
  sleep 30
  ev_mark $c 1 settled
  fault_read_agent $c
  fault_watch $c 14 5 fault_read_listeners
  fault_read_agent $c
  ev_mark $c 1 panel-starts # what must hold without the panel is judged up to here: the hub may reach node1 before the panel answers
  fault_panel on $c
  # Nobody touches node1 from here on: it has to recover by what the panel sends it.
  sleep 140
  fault_end $c
}

step_fault_record() {
  local blob since c=record
  fault_fresh
  fault_panel off
  blob=$(vms node1 "$(fault_label 1)" <<'EOF'
grep -rl -F "$1" /var/lib/ctrlz/blobs | head -n1
EOF
  )
  [ -n "$blob" ] || { log "no profile file of node1 holds the rule of the first Endpoint"; return 1; }
  fault_ask $c
  sleep 5
  since=$(vm node1 'date +%s')
  # The agent is stopped too: while it runs it writes a damaged profile file again from its memory, and nothing is cut. A
  # started agent has only the disk.
  vm node1 'sudo systemctl stop ctrlz-agent ctrlz-dns'
  ev_fact $c 1 blob_sha "$(fault_sha "$blob")"
  fault_flip "$blob"
  ev_mark $c 1 damage
  ev_fact $c 1 blob_sha "$(fault_sha "$blob")"
  vm node1 'sudo systemctl start ctrlz-dns ctrlz-agent'
  fault_dns_start $c "$since"
  sleep 15
  ev_mark $c 1 settled
  fault_watch $c 14 5 fault_read_cut "$since"
  ev_mark $c 1 panel-starts # what must hold without the panel is judged up to here: the hub may reach node1 before the panel answers
  fault_panel on $c
  fault_watch $c 26 5 fault_read_cut "$since"
  fault_end $c
}

fault_read_cut() { # SINCE CASE: the alert of a cut Endpoint, raised and cleared
  fault_journal "$2" endpoint_cut "--since=@$1" 'ctrlz-agent alert code=endpoint_cut '
  fault_journal "$2" endpoint_cut_clear "--since=@$1" 'ctrlz-agent alert_clear code=endpoint_cut'
}

fault_read_unbound() { # SINCE CASE: both processes, what the hub holds, and the agent's alert
  local id v=
  fault_pid "$2" pid_unbound ctrlz-unbound.service
  fault_pid "$2" pid_unbound_free ctrlz-unbound-free.service
  id=$(state_get node_id_node1)
  api GET "/nodes/$id" >"$WORK/node.json"
  [[ $(cat "$WORK/api.code") =~ ^2 ]] && v=$(jq -r '.dns_withdrawn // false' "$WORK/node.json") || v=
  ev_fact "$2" 1 withdrawn "$v"
  fault_journal "$2" unbound_down "--since=@$1" 'ctrlz-agent alert code=unbound_down '
}

step_fault_unbound() {
  local since c=unbound-both
  fault_fresh
  fault_ask $c
  sleep 30 # the names that are asked every two seconds are in the cache of dns by now
  fault_pid $c pid_unbound ctrlz-unbound.service
  fault_pid $c pid_unbound_free ctrlz-unbound-free.service
  since=$(vm node1 'date +%s')
  vm node1 'sudo systemctl kill --kill-whom=main -s SIGKILL ctrlz-unbound.service ctrlz-unbound-free.service'
  ev_mark $c 1 kill
  fault_watch $c 30 2 fault_read_unbound "$since"
  fault_end $c
}

fault_read_xray_alert() { # CASE: whether the panel holds an open xray_down alert of node1
  local id v=
  id=$(state_get node_id_node1)
  api GET /alerts >"$WORK/alerts.json"
  if [[ $(cat "$WORK/api.code") =~ ^2 ]]; then
    v=$(jq --arg id "$id" '[.items[]? | select(.kind=="xray_down" and .resolved_at==null and ((.params.key // "")==$id))] | length > 0' "$WORK/alerts.json") || v=
  fi
  ev_fact "$1" 1 xray_down_open "$v"
}

step_fault_xray() {
  local unit c=xray
  fault_fresh
  fault_xray node1
  unit=$(fault_xray_slot node1)
  unit=${unit%% *}
  [ -n "$unit" ] || { log "no Xray slot of node1 is active, so there is nothing to kill"; fault_xray_units node1; return 1; }
  fault_ask $c
  sleep 10
  fault_pid $c pid_xray "$unit"
  vm node1 "sudo systemctl kill --kill-whom=main -s SIGKILL $unit"
  ev_mark $c 1 kill
  fault_watch $c 30 2 fault_read_xray_pid "$unit"
  ev_mark $c 1 after60
  fault_watch $c 8 5 fault_read_xray_alert
  fault_end $c
}

fault_read_xray_pid() { fault_pid "$2" pid_xray "$1"; } # UNIT CASE

# ---- the scenario -------------------------------------------------------------------------------------------------------
scenario_faults() {
  run_step boot crit step_boot
  run_step canary-start soft step_canary_start
  run_step install-panel crit step_install_panel
  run_step install-nodes crit step_install_nodes
  run_step authority crit step_fault_authority
  run_step tenant crit step_fault_tenant
  run_step baseline crit step_fault_baseline
  run_step reboot-panel-off soft step_fault_reboot
  run_step config-current soft step_fault_config_current
  run_step config-both soft step_fault_config_both
  run_step record soft step_fault_record
  run_step unbound-both soft step_fault_unbound
  run_step xray soft step_fault_xray
  run_step canary-end soft step_canary_end
}
