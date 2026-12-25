#!/usr/bin/env bash
# The scenario `upgrade` (p6-ops 11.6.1): `ctrlz upgrade` on real machines, its stop at a node that refuses the new bundle, its
# rollback, and a run that is cut twice. It is not part of `base`: no node there has a path to an authority, so every node is
# isolated, and the preflight of an upgrade refuses an isolated node (internal/hostops NodePreflight). Here the lab's own
# authority answers the nodes first. The script acts and writes down; internal/vmlab/upgrade_judge_test.go judges. Sourced by
# vmlab.sh after steps.sh.
# shellcheck disable=SC2034

SC_NODES="node1 node2"
SC_FREE=0

# shellcheck source=faultlib.sh
. "$(dirname "${BASH_SOURCE[0]}")/faultlib.sh"

# ---- the nodes, as the host tool sees them --------------------------------------------------------------------------------
# nodes_listing: `ctrlz-admin nodes` as `ctrlz upgrade` asks for it (internal/hostops ComposeNodeAdmin). It holds ids, names,
# versions, times, counts and flags, and no key, address or certificate (internal/admincli nodeState), so it may be logged.
nodes_listing() {
  vms panel <<'EOF'
sh /opt/ctrlz/current/scripts/host-compose.sh admin nodes
EOF
}

# nodes_log WHY: the listing in the step's log, so that whoever reads why an upgrade did not run sees each node's heartbeat
# age, isolated, applied_seq and head. On stderr: some callers print an exit code on stdout.
nodes_log() {
  log "$1; ctrlz-admin nodes:"
  nodes_listing >&2 || log "the listing of the nodes could not be read"
}

# ---- the names that move ----------------------------------------------------------------------------------------------------
# pair_moves: every alert of a name that went to the peer or came back, open or not: id, kind, node, opened, closed or "-".
# failover_failback is written already closed and a failback closes the withdrawal, so the alerts open at the end do not show a
# name that went and came back. The closed rows come after every open one, so the list is read to its last page.
pair_moves() {
  local page cursor=""
  while :; do
    page=$(api_ok GET "/alerts?limit=100${cursor:+&cursor=$cursor}") || return 1
    jq -r '.items[] | select(.kind | test("^failover_(withdrawal|withdrawal_resolve|failback)$")) |
      [.id, .kind, (.params.node // .params.key // "-"), .created_at, (.resolved_at // "-")] | @tsv' <<<"$page" || return 1
    cursor=$(jq -r '.next_cursor // empty' <<<"$page") || return 1
    [ -n "$cursor" ] || return 0
  done
}

# pair_moves_into FILE: pair_moves, asked again for a while when a read fails.
pair_moves_into() {
  local i
  for ((i = 0; i < 20; i++)); do
    pair_moves >"$1" && return 0
    sleep 15
  done
  log "the alerts could not be read"
  return 1
}

# step_nodes_ready: what the preflight asks of the nodes, waited for before the first upgrade: each of the two has a heartbeat
# under 60 s old, is not isolated, and has applied the log up to the head that the first read showed. Right after the authority
# step a node may still report all its paths as down. Neither may be withdrawn either: the reboots of that step move the names,
# and the way back comes 300 s after a node is fit again (failover row F3), which must not fall into an upgrade and be taken
# for its doing. What moved until now is remembered, so that the end of the run records only what moved later.
step_nodes_ready() {
  local end listing goal=""
  end=$(( $(now) + 900 ))
  while :; do
    listing=$(nodes_listing) || listing=""
    [ -n "$goal" ] || goal=$(jq -r '[.[].head] | max // empty' <<<"$listing" 2>/dev/null) || goal=""
    if [ -n "$goal" ] && [ -n "$listing" ] && jq --exit-status --argjson goal "$goal" '[.[] | select(.status == "active")] |
      length == 2 and all(.[]; .isolated == false and .dns_withdrawn == false and .heartbeat_age_s != null and
        .heartbeat_age_s < 60 and .applied_seq >= $goal and .applied_seq <= .head)' <<<"$listing" >/dev/null 2>&1; then
      break
    fi
    [ "$(now)" -lt "$end" ] || { nodes_log "nodes-ready: the two nodes are not fit for an upgrade after 900 s"; return 1; }
    sleep 10
  done
  log "nodes-ready: both nodes are fit for an upgrade:"
  printf '%s\n' "$listing" >&2
  sleep 10 # the hub writes an alert just after the change that the listing already shows
  pair_moves_into "$WORK/pair-before"
}

# ---- the panel upgrade (T-354) --------------------------------------------------------------------------------------------
# panel-next.ctrlz is a second lab release (lab-release.sh): the next release name, the same images, and a node bundle no node
# runs yet. node1, the global primary and so the last node raised, is told it failed that version before, so it refuses it: the
# upgrade must stop with node2 raised and the panel as it was. With the mark gone the same file goes through, and the rollback
# takes the panel back one release while the nodes stay on the new bundle. All along, the pair answers. upgrade_backup, which
# the preflight needs, is in steps.sh.

# panel_release: the name of the release the panel runs.
panel_release() {
  vms panel <<'EOF'
basename "$(readlink /opt/ctrlz/current)"
EOF
}

# upgrade_row CASE RC: the release the panel runs, the bundle each node runs, and whether the panel answers.
upgrade_row() {
  local release n r versions=""
  release=$(panel_release)
  for n in node1 node2; do
    r=$(vms "$n" <<'EOF'
cat /etc/ctrlz/versions/node.running
EOF
) || r=none
    versions="$versions$r	"
  done
  printf '%s\t%s\t%s\t%s%s\n' "$1" "$2" "$release" "$versions" "$(panel_healthy)" | out_append upgrade/panel.tsv
}

# upgrade_probes [FILE]: both nodes asked every two seconds, until the stop file appears.
upgrade_probes() {
  local a b
  while [ ! -e "$WORK/probe.stop" ]; do
    a=$(probe_one plain "${DNS_IP[node1]}" | cut -f2)
    b=$(probe_one plain "${DNS_IP[node2]}" | cut -f2)
    printf '%s\t%s\t%s\n' "$(now)" "$a" "$b" | out_append "${1:-upgrade/probes.tsv}"
    sleep 2
  done
}

# upgrade_run ARGS...: the host tool on the panel; prints its exit code and keeps its output in the log directory.
# A run that did not end with 0, refused or failed, also leaves the nodes' listing in the step's log.
upgrade_run() {
  local rc=0
  { declare -f typed_run; cat <<'EOF'; } | vms panel "$@" >"$WORK/upgrade-panel.out" 2>&1 || rc=$?
typed_run /usr/local/sbin/ctrlz "$@"
EOF
  tail -n 60 "$WORK/upgrade-panel.out" | out_put "upgrade/panel-$1-$rc.txt"
  [ "$rc" = 0 ] || nodes_log "ctrlz $1 ended with $rc"
  echo "$rc"
}

# upgrade_not_ok WHAT FILE WANT: a run of the host tool did not end with 0; the step's log says what the tool answered. The step
# ends only if the panel does not run release WANT: what comes next would measure a panel that was never switched. An exit code
# alone does not say that: 4 is a run that is done and has an audit note waiting (p7-admin-ops 10.9). The judge reports the code.
upgrade_not_ok() {
  log "$1; what the host tool said:"
  tail -n 20 "$2" | tr -d '\r' >&2
  [ "$(panel_release)" = "$3" ]
}

step_panel_upgrade() {
  local nv rc prober
  nv=$(cat "$REL/NODE.next")
  printf 'release\t%s\nnext\t%s\nnode\t%s\n' "$(cat "$REL/VERSION")" "$(cat "$REL/VERSION.next")" "$nv" | out_put upgrade/releases.tsv
  : >"$OUT/upgrade/panel.tsv"; : >"$OUT/upgrade/probes.tsv"
  put_client_tools
  upgrade_backup
  vm_put panel "$REL/panel-next.ctrlz" "$RD/panel-next.ctrlz"
  rm -f "$WORK/probe.stop"
  trap 'touch "$WORK/probe.stop"; wait "${prober:-}" 2>/dev/null || true' EXIT # a loop left behind would write into the next step's file
  upgrade_probes &
  prober=$!
  upgrade_row before -

  vms node1 "$nv" <<'EOF'
f=/etc/ctrlz/versions/node.failed
[ ! -e "$f" ] || cp -p "$f" "$f.vmlab"
echo "$1" >>"$f"
chmod 0644 "$f"
EOF
  rc=$(upgrade_run upgrade "$RD/panel-next.ctrlz" --yes)
  upgrade_row fail "$rc"
  vms node1 <<'EOF'
f=/etc/ctrlz/versions/node.failed
if [ -e "$f.vmlab" ]; then mv "$f.vmlab" "$f"; else rm -f "$f"; fi
EOF
  { declare -f typed_run; cat <<'EOF'; } | vms panel
typed_run /usr/local/sbin/ctrlz backup run wal
EOF
  rc=$(upgrade_run upgrade "$RD/panel-next.ctrlz" --yes)
  upgrade_row go "$rc"
  [ "$rc" = 0 ] || upgrade_not_ok "panel-upgrade: the upgrade ended with $rc" "$OUT/upgrade/panel-upgrade-$rc.txt" "$(cat "$REL/VERSION.next")"
  rc=$(upgrade_run rollback --yes)
  upgrade_row rollback "$rc"
  [ "$rc" = 0 ] || upgrade_not_ok "panel-upgrade: the rollback ended with $rc" "$OUT/upgrade/panel-rollback-$rc.txt" "$(cat "$REL/VERSION")"
  touch "$WORK/probe.stop"
  wait "$prober"
  admin_relogin
}

# ---- a run that is cut (T-569) ----------------------------------------------------------------------------------------------
# The run of `ctrlz upgrade` is in a unit of its own (p7-admin-ops 10.11). The same file goes up twice more, and both times the run is
# cut in step stack, where the apps are stopped: once the session that typed it is ended and the process of the unit is killed, once the
# panel loses its power. From there on nobody types anything but `upgrade --status`, which has to see the run end on the new release;
# a rollback then takes the panel back. All along, the pair answers.

# cut_state FILTER: what upgrade.json of the panel says.
cut_state() {
  vms panel <<'EOF' | jq -r "$1" 2>/dev/null || true
cat /var/lib/ctrlz-ops/upgrade.json
EOF
}

# cut_start: the upgrade typed in a session of its own, with a terminal; CUT_SSH is the client of that session. Its input is a pipe
# that nobody writes to and nobody closes: a session whose input has ended is another thing than a session that is lost.
cut_start() {
  { declare -f typed_run; cat <<'EOF'; } | vms panel "$RD"
set -e
typed_run /usr/local/sbin/ctrlz backup run wal
{ declare -f typed_run; echo "typed_run /usr/local/sbin/ctrlz upgrade $1/panel-next.ctrlz --yes"; } >"$1/cut.sh"
EOF
  rm -f "$WORK/cut.in"
  mkfifo "$WORK/cut.in"
  exec 9<>"$WORK/cut.in"
  ssh -tt "${SSH_OPTS[@]}" "ubuntu@${IP4[panel]}" "sudo -n bash $RD/cut.sh" <&9 >"$WORK/cut.out" 2>&1 &
  CUT_SSH=$!
}

# session_alive: the session that typed the upgrade has not ended. `builtin`, since the signal 0 only asks.
session_alive() { builtin kill -0 "$CUT_SSH" 2>/dev/null; }

# cut_wait: until the run that was just started is in step stack. A command that returned and left no open run was refused
# before the switch (or is over), so no later look would find it: its words go to the step's log and the wait ends.
cut_wait() {
  local end
  end=$(( $(now) + 1200 ))
  while [ "$(now)" -lt "$end" ]; do
    [ "$(cut_state 'select(.kind == "upgrade" and .ended != true) | .steps.stack // "none"')" = running ] && return 0
    if ! session_alive && [ -z "$(cut_state 'select(.kind == "upgrade" and .ended != true) | .kind')" ]; then
      log "upgrade-cut: the upgrade ended before step stack; what it said:"
      tail -n 20 "$WORK/cut.out" | tr -d '\r' >&2
      nodes_log "upgrade-cut: no upgrade to cut"
      return 1
    fi
    sleep 2
  done
  nodes_log "upgrade-cut: the run never reached step stack"
  return 1
}

# cut_end CASE RC TRIES: the exit code, the release in use, how often the unit took the run up, whether the unit would start at a boot,
# and whether the panel answers.
cut_end() {
  local release unit
  release=$(vms panel <<'EOF'
basename "$(readlink /opt/ctrlz/current)"
EOF
)
  # `is-enabled` ends with 1 for a unit that is not, so its word is read and not its code.
  unit=$(vms panel <<'EOF'
systemctl is-enabled ctrlz-upgrade-run.service || true
EOF
)
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$release" "$3" "$unit" "$(panel_healthy)" | out_append upgrade/cut.tsv
}

# cut_follow CASE: waits for the run to end by itself, as an operator who comes back looks, and writes the row of the case. 31 is an
# open run and 255 an ssh that did not reach the panel.
cut_follow() {
  local rc end
  end=$(( $(now) + 1800 ))
  while :; do
    rc=0
    vms panel <<'EOF' >"$WORK/cut-status.out" 2>&1 || rc=$?
/usr/local/sbin/ctrlz upgrade --status
EOF
    { [ "$rc" = 31 ] || [ "$rc" = 255 ]; } && [ "$(now)" -lt "$end" ] || break
    sleep 15
  done
  tail -n 60 "$WORK/cut-status.out" | out_put "upgrade/cut-$1.txt"
  [ "$rc" = 0 ] || nodes_log "upgrade-cut: ctrlz upgrade --status ended with $rc"
  cut_end "$1" "$rc" "$(cut_state '.tries // 0')"
}

step_upgrade_cut() {
  local prober rc
  : >"$OUT/upgrade/cut.tsv"
  : >"$OUT/upgrade/cut-probes.tsv"
  put_client_tools
  rm -f "$WORK/probe.stop"
  trap 'touch "$WORK/probe.stop"; wait "${prober:-}" 2>/dev/null || true' EXIT # a loop left behind would write into the next step's file
  upgrade_probes upgrade/cut-probes.tsv &
  prober=$!

  # The session is lost and the process of the unit is killed.
  cut_start
  # A run that cannot be cut fails the step here: there is nothing to follow and the second case would be refused the same way.
  cut_wait || { kill "$CUT_SSH" 2>/dev/null || true; false; } # not return 1: the EXIT trap would no longer see $prober
  kill "$CUT_SSH" 2>/dev/null || true
  vms panel <<'EOF'
pid=$(systemctl show ctrlz-upgrade-run.service --property=MainPID --value)
[ "$pid" -gt 1 ] && kill -9 "$pid"
EOF
  cut_follow kill
  rc=$(upgrade_run rollback --yes)
  cut_end kill-back "$rc" -

  # The panel loses its power.
  cut_start
  cut_wait || { kill "$CUT_SSH" 2>/dev/null || true; false; } # not return 1: the EXIT trap would no longer see $prober
  vm_kill panel
  kill "$CUT_SSH" 2>/dev/null || true
  vm_start panel
  wait_ssh panel 600 || true
  cut_follow power
  rc=$(upgrade_run rollback --yes)
  cut_end power-back "$rc" -

  touch "$WORK/probe.stop"
  wait "$prober"
  admin_relogin
}


# ---- the end ----------------------------------------------------------------------------------------------------------------
# record_pair_moves: the movements since nodes-ready that are closed by now; an open one is in alerts.tsv.
record_pair_moves() {
  pair_moves_into "$WORK/pair-after"
  { printf '# kind\tnode\topened\tclosed\n'
    awk -F'\t' -v OFS='\t' 'FILENAME == ARGV[1] { seen[$1] = 1; next } !($1 in seen) && $5 != "-" { print $2, $3, $4, $5 }' \
      "$WORK/pair-before" "$WORK/pair-after"; } | out_put upgrade/pair-moves.tsv
}

# step_upgrade_alerts: the alerts open once the last rollback has settled. What a restart of the nodes or of the hub opens for
# a moment gets a bounded time to close; whatever is open then is recorded, and the judge says what it makes of it.
step_upgrade_alerts() {
  local end open
  sleep 120 # what the last rollback raises has time to appear
  end=$(( $(now) + 900 ))
  while [ "$(now)" -lt "$end" ]; do
    # A read that failed says nothing about what is open, so it is asked again and never ends the step before the record.
    if open=$(api_ok GET /alerts | jq -r '.items[]? | select(.resolved_at == null) | .kind |
      select(test("^(node_cannot_resolve|node_stream_lost|catalog_node_lag|failover_withdrawal|failover_withdrawal_resolve|upgrade_failed)$"))'); then
      [ -n "$open" ] || break
    fi
    sleep 15
  done
  record_alerts
  record_pair_moves
}

# ---- the scenario -----------------------------------------------------------------------------------------------------------
scenario_upgrade() {
  run_step boot crit step_boot
  run_step canary-start soft step_canary_start
  run_step install-panel crit step_install_panel
  run_step install-nodes crit step_install_nodes
  run_step authority crit step_fault_authority
  run_step nodes-ready crit step_nodes_ready
  run_step panel-upgrade soft step_panel_upgrade
  run_step upgrade-cut soft step_upgrade_cut
  run_step alerts soft step_upgrade_alerts
  run_step canary-end soft step_canary_end
}
