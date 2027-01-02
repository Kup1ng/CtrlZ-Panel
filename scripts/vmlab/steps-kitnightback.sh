#!/usr/bin/env bash
# The scenario `kitnightback` (branch tmp-kitnight, never merged). The way back of the bundle 7 kit by its own proof script
# (proof/linux/rollback-real.sh) on real nodes: by hand and by the timer, each after a half-applied and a completed upgrade,
# from floor 5 (node1, as installed) and from floor 6 (node2, after the way back of bundle 6): eight cases. A completed upgrade
# leaves the floor at 7, so each case starts from a disk snapshot of the node, taken before any of them.
# What is a stand-in, and what is real, is named at the head of kitnightlib.sh. internal/vmlab/kitnight_judge_test.go judges.
# shellcheck disable=SC2034

. "$(dirname "${BASH_SOURCE[0]}")/kitnightlib.sh"
# The old panel and its nodes (step_old_panel, step_old_nodes).
. "$(dirname "${BASH_SOURCE[0]}")/adoptlib.sh"

SC_NODES="node1 node2"
SC_FREE=1
# The old panel with its ClickHouse, and the kit's 3000 MB of free memory that the baseline asks of it.
MEM[panel]=7168
DISK[panel]=50G

# KN_SCRIPTS: the KITDIR rollback-real.sh wants.
KN_SCRIPTS="b7-lib.sh b7-timers.sh b7-rollback.sh b7-nodechk.sh b7-upgrade.sh b7-verify.sh"
KN_SNAP=before-kit7

# kn_gone ROLE: until the machine's qemu has ended after a power-off.
kn_gone() {
  local end pid
  end=$(($(now) + 300))
  while pid=$($SUDO cat "$WORK/$1.pid" 2>/dev/null) && $SUDO kill -0 "$pid" 2>/dev/null; do
    [ "$(now)" -lt "$end" ] || { log "$1 did not power off"; return 1; }
    sleep 2
  done
}
kn_up() { # ROLE
  vm_start "$1"
  wait_ssh "$1" 600
  nf_serving "$1" 600
}
step_kn_snapshot() {
  local r
  nf_case snapshot
  for r in node1 node2; do
    vm "$r" 'sudo -n systemctl poweroff' || true # the connection may end before the command does
    kn_gone "$r"
    $SUDO qemu-img snapshot -c "$KN_SNAP" "$WORK/$r.qcow2"
    kn_up "$r"
    adopt_fact "snapshot_$r" taken
  done
}

# kn_back_case NODE manual|timer full|half: one run of rollback-real.sh on a fresh NODE, with the prober asking both nodes all
# the way. Its exit status is a fact and not the step's end: what the node looks like after a failed way back is the evidence.
kn_back_case() {
  local r=$1 how=$2 what=$3 other=node1 rc=0 f
  [ "$r" != node1 ] || other=node2
  nf_case "back-$what-$how-$r"
  vm_kill "$r"
  $SUDO qemu-img snapshot -a "$KN_SNAP" "$WORK/$r.qcow2"
  kn_up "$r"
  nf_begin "back-$what-$how-$r"
  nf_put "$r" 7 "$REL/kit7-node/node-7.ctrlz"
  vm "$r" "rm -rf $RD/kit7 && mkdir -p $RD/kit7"
  for f in $KN_SCRIPTS; do vm_put "$r" "$KN_K/$f" "$RD/kit7/$f"; done
  vm_put "$r" "$KN_K/proof/linux/rollback-real.sh" "$RD/kit7/rollback-real.sh"
  nf_state "$r" before
  nf_state "$other" before
  sleep 15 # a few rounds of the prober with nothing happening
  adopt_fact started "$(nf_client_time)"
  vms "$r" "$RD/kit7" "$how" "$what" "${DNS_IP[$r]}" "ns1.$ZONE" <<'SH' 2>&1 | out_redact >"$OUT/adopt/$ADOPT_CASE/rollback-real.out" || rc=$?
set -e
rm -rf /root/kitnight
install -d -m 0700 /root/kitnight
install -m 0600 "$1"/*.sh /root/kitnight/
rm -rf "$1"
: >/root/ctrlz-lab-node
cd /root
rc=0
# Into a file first, so that a lost ssh does not lose it. Its standard input is closed: this script is bash's own.
CTRLZ_LAB_NODE=1 bash /root/kitnight/rollback-real.sh /root/kitnight "$2" "$3" "$4" "$5" </dev/null >/root/kitnight/real.out 2>&1 || rc=$?
cat /root/kitnight/real.out
exit "$rc"
SH
  adopt_fact done "$(nf_client_time)"
  adopt_fact real_rc "$rc"
  nf_serving "$r" 300 || log "$r did not answer by the customer's rule after the case"
  sleep 30 # the prober sees the node as it stays, and a pair that lost its node would show it
  vms "$r" <<'SH' 2>&1 | out_redact >"$OUT/adopt/$ADOPT_CASE/stage-logs.txt" || log "the kit's logs of $r could not be read"
ls -la /root/stage
for f in /root/stage/b7-rollback.*.log /root/stage/half-upgrade.log; do
  [ -e "$f" ] || continue
  echo "===== $f"
  cat "$f"
done
echo "===== journal"
journalctl -u 'ctrlz-b7-*' -u ctrlz-upgrade-7 --no-pager -o short-iso | tail -n 300 | cut -c1-300
SH
  for f in "$r" "$other"; do nf_state "$f" after || log "the state of $f could not be read"; done
  nf_end
  nf_gaps "$OUT/adopt/$ADOPT_CASE/dns.tsv" 2>"$OUT/adopt/$ADOPT_CASE/gaps.txt"
  [ "$rc" = 0 ]
}
step_kn_back_half_manual_node1() { kn_back_case node1 manual half; }
step_kn_back_half_timer_node1() { kn_back_case node1 timer half; }
step_kn_back_full_manual_node1() { kn_back_case node1 manual full; }
step_kn_back_full_timer_node1() { kn_back_case node1 timer full; }
step_kn_back_half_manual_node2() { kn_back_case node2 manual half; }
step_kn_back_half_timer_node2() { kn_back_case node2 timer half; }
step_kn_back_full_manual_node2() { kn_back_case node2 manual full; }
step_kn_back_full_timer_node2() { kn_back_case node2 timer full; }

scenario_kitnightback() {
  run_step boot crit step_boot
  run_step canary-start soft step_canary_start
  run_step install-panel crit step_old_panel
  run_step install-nodes crit step_old_nodes
  run_step features crit step_kn_features
  run_step xray crit step_kn_xray
  run_step prepare crit step_kn_prepare
  run_step live-node2 crit step_kn_live_node2
  run_step kit crit step_kn_kit
  run_step snapshot crit step_kn_snapshot
  run_step half-manual-node1 soft step_kn_back_half_manual_node1
  run_step half-timer-node1 soft step_kn_back_half_timer_node1
  run_step full-manual-node1 soft step_kn_back_full_manual_node1
  run_step full-timer-node1 soft step_kn_back_full_timer_node1
  run_step half-manual-node2 soft step_kn_back_half_manual_node2
  run_step half-timer-node2 soft step_kn_back_half_timer_node2
  run_step full-manual-node2 soft step_kn_back_full_manual_node2
  run_step full-timer-node2 soft step_kn_back_full_timer_node2
  run_step canary-end soft step_canary_end
}
