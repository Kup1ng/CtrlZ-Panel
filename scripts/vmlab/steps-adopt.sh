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
. "$(dirname "${BASH_SOURCE[0]}")/adoptlib.sh"

ADOPT_PAGE=panel.localhost
ADOPT_MOVED=10.77.0.119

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

# ---- what every case uses ---------------------------------------------------------------------------------------------------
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
