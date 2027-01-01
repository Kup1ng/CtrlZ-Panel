#!/usr/bin/env bash
# The scenario `osupgrade` (p6-ops 11.6.1; T-360): the Debian packages of a running installation are updated offline with the product's
# own commands, `ctrlz-node upgrade os` on each node, the fallback first, and `ctrlz os upgrade` on the panel host with a set that moves
# Docker. Then a set with a postinst that fails is run and repaired, and then the power is cut while dpkg holds a package, on a node and
# on the panel host, and what the operator is told is kept. A client asks both nodes and the panel all the way through. The script acts
# and writes down; internal/vmlab/osupgrade_judge_test.go judges. Sourced by vmlab.sh after steps.sh.
# shellcheck disable=SC2034

SC_NODES="node1 node2"
SC_FREE=0

# shellcheck source=faultlib.sh
. "$(dirname "${BASH_SOURCE[0]}")/faultlib.sh"

# A node answers plain DNS only to a source it knows (Node internal/dns noIdentity), so the probe asks as the first customer of
# fault_tenant, from the source that customer claimed.
OS_SOURCE=11.77.0.31
# What must run at the end on each kind of server.
OS_NODE_UNITS="ctrlz-agent ctrlz-dns ctrlz-proxy ctrlz-block ctrlz-xrayctl ctrlz-unbound chrony"
OS_PANEL_UNITS="docker containerd ctrlz-panel"
OS_IMPORT_SECONDS=900
OS_FETCH_SECONDS=900
OS_HELD_SECONDS=600
OS_PANEL_BOOT_SECONDS=600
# Where the added postinsts of the lab's sets look (scripts/release-os-lab.sh); a test moves them.
OS_ETC=/etc
OS_RUN=/run

# ---- the three sets ------------------------------------------------------------------------------------------------------

# os_file SET: the bundle of the set on the lab's host.
os_file() {
  case $1 in
    good) ls "$REL"/bundles/os_debs-[0-9]*.ctrlz | sort -V | tail -n1 ;;
    *) echo "$REL/bundles/os-$1.ctrlz" ;;
  esac
}
# os_version SET: its number, which lab-release.sh writes for the three.
os_version() { awk -F'\t' -v s="$1" '$1 == s { print $2 }' "$REL/bundles/os-versions.tsv"; }
os_kind() { case $1 in good) echo os_debs ;; *) echo "os-$1" ;; esac; }
# os_list SET: "package version" of every package the set holds.
os_list() { awk '{ print $1, $2 }' "${VMLAB_INPUTS:-$REL/inputs}/kinds/$(os_kind "$1")/packages.txt"; }
# os_put_list ROLE SET: that list on a machine, where a reading takes it from. /var/tmp outlives a power cut.
os_put_list() { os_list "$2" | vm "$1" "cat >$RD/os-$2.list"; }
# os_put_file SET: the operator's copy of the file on the panel host. The import removes its own copy.
os_put_file() { vm_put panel "$(os_file "$1")" "$RD/os-$1.ctrlz"; }

# ---- what is read --------------------------------------------------------------------------------------------------------

# os_reading CASE MOMENT ROLE SET MENDED: every package of the set that the machine has, with dpkg's state and whether dpkg orders it
# at the set's version or above, and what dpkg says is unfinished. dpkg compares the versions: its order, not one of ours.
os_reading() {
  vms "$3" "$1" "$2" "$3" "$5" "$RD/os-$4.list" >"$WORK/os-reading" <<'EOF'
c=$1 m=$2 r=$3 mended=$4
while read -r p want; do
  # A name dpkg does not know, and a removed package of which the settings are left, are not on the machine.
  got=$(dpkg-query -W -f='${db:Status-Status} ${Version}' "$p" 2>/dev/null) || continue
  state=${got%% *}
  have=${got#* }
  case $state in not-installed | config-files) continue ;; esac
  ge=0
  dpkg --compare-versions "$have" ge "$want" && ge=1
  printf 'P\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$c" "$m" "$r" "$p" "$have" "$state" "$want" "$ge"
done <"$5"
audit=$(dpkg --audit | grep -c .) || true
broken=$(dpkg-query -W -f='${db:Status-Status} ${Package}\n' | awk '$1 != "installed" && $1 != "config-files" && $1 != "not-installed" { print $2 }' | paste -sd, -)
printf 'A\t%s\t%s\t%s\t%s\t%s\t%s\n' "$c" "$m" "$r" "$audit" "${broken:--}" "$mended"
EOF
  sed -n 's/^P\t//p' "$WORK/os-reading" | out_append osupgrade/packages.tsv
  sed -n 's/^A\t//p' "$WORK/os-reading" | out_append osupgrade/audit.tsv
}

# os_installed ROLE: the number of the set the host records as installed, 0 for none.
os_installed() {
  if [ "$1" = panel ]; then
    vms panel <<'EOF'
sed -n 's/.*"os_debs"[^0-9]*\([0-9][0-9]*\).*/\1/p' /etc/ctrlz/trust/versions.json | grep . || echo 0
EOF
  else
    vms "$1" <<'EOF'
cat /etc/ctrlz/versions/os_debs 2>/dev/null || echo 0
EOF
  fi
}

# os_docker CASE MOMENT HEALTHY: the run of the Docker daemon (another InvocationID is a restart), the panel's unit, and whether
# the panel answers.
os_docker() {
  vms panel "$1" "$2" "$3" <<'EOF' | out_append osupgrade/docker.tsv
printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$(systemctl show -p InvocationID --value docker.service)" "$(systemctl is-active ctrlz-panel.service)" "$3"
EOF
}

# os_state MOMENT ROLE: what runs and what dpkg says on a machine, read before the cases and at the end.
os_state() {
  local units=$OS_NODE_UNITS healthy=-
  if [ "$2" = panel ]; then units=$OS_PANEL_UNITS; healthy=$(panel_healthy_soon); fi
  vms "$2" "$1" "$2" "$units" "$healthy" <<'EOF' | out_append osupgrade/end.tsv
audit=$(dpkg --audit | grep -c .) || true
broken=$(dpkg-query -W -f='${db:Status-Status} ${Package}\n' | awk '$1 != "installed" && $1 != "config-files" && $1 != "not-installed" { print $2 }' | paste -sd, -)
failed=$(systemctl list-units --state=failed --plain --no-legend | awk '{ print $1 }' | paste -sd, -)
states=
for u in $3; do states="$states$u=$(systemctl is-active "$u"),"; done
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$audit" "${broken:--}" "${failed:--}" "${states%,}" "$4"
EOF
}

# The probes are stamped by the client's clock and the marks by the host's, so the judge needs how far they are apart.
os_clock() {
  clock_measure client
  printf '%s\tclient\t%s\n' "$(date +%s.%N)" "${CLOCK_OFF:-unread}" | out_append osupgrade/clock.tsv
}

os_boot_id() { vm "$1" 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null || echo -; }
os_mark_at() { # CASE MARK ROLE TIME BOOT
  printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "${5:--}" | out_append osupgrade/marks.tsv
}
os_mark() { os_mark_at "$1" "$2" "$3" "$(date +%s.%N)" "$(os_boot_id "$3")"; } # CASE MARK ROLE

# ---- a case starts -------------------------------------------------------------------------------------------------------

# os_whole ROLE: a case starts on a machine an earlier step may have left off, broken or unfinished, and it is made whole first, so
# that one red step does not decide the next. Prints 1 when it had to: the mend is in the evidence and is red on its own, since it
# says that an earlier repair did not do its work.
os_whole() {
  local got r=$1 mended=0
  if ! vm "$r" true 2>/dev/null; then
    log "$r does not answer: its power is turned off and on"
    vm_kill "$r"
    vm_start "$r"
    wait_ssh "$r" 600
    mended=1
  fi
  got=$(vms "$r" "$OS_ETC" "$OS_RUN" <<'EOF'
mended=0
: >"$1/ctrlzlab-ready"
rm -f "$2"/ctrlzlab-hold.* "$2"/ctrlzlab-held.*
if [ -n "$(dpkg --audit)" ] || dpkg-query -W -f='${db:Status-Status}\n' | grep -qvxE 'installed|config-files|not-installed'; then
  mended=1
  # The script itself comes on this shell's input: a maintainer script must not read it.
  DEBIAN_FRONTEND=noninteractive dpkg --force-confold --configure -a </dev/null >&2 || true
fi
echo "$mended"
EOF
  )
  [ "$got" = 0 ] || mended=1
  echo "$mended"
}

# os_begin CASE SET ROLE...: every machine of the case is made whole, gets the set's list, and is read before anything runs. A panel
# that does not answer is started again: every case needs it, and that too is a mend.
os_begin() {
  local r mended c=$1 set=$2 down=0
  shift 2
  if [ "$(panel_healthy_soon)" != 1 ]; then
    log "the panel does not answer: its unit is started again"
    vms panel <<'EOF' >&2 || true
systemctl restart ctrlz-panel.service
EOF
    down=1
    panel_healthy_soon >/dev/null
  fi
  for r in "$@"; do
    mended=$(os_whole "$r")
    [ "$down" = 0 ] || mended=1
    os_put_list "$r" "$set"
    os_reading "$c" before "$r" "$set" "$mended"
  done
  os_mark "$c" start "$1"
}

# os_offer SET ROLE...: the set is imported into the panel and offered to each node, which fetches it.
os_offer() {
  local v got r set=$1
  shift
  v=$(os_version "$set")
  got=$(import_file "$(os_file "$set")" os_debs "$OS_IMPORT_SECONDS")
  if [ "$(cut -f1 <<<"$got")" != "$v" ] || ! [[ $(cut -f2 <<<"$got") =~ ^(staged|active)$ ]]; then
    log "the panel did not take the $set set of version $v: $got"
    return 1
  fi
  for r in "$@"; do
    admin_fresh
    api_ok POST "/nodes/$(state_get "node_id_$r")/bundles:fetch" "$(jq -cn --argjson v "$v" '{kind:"os_debs",version:$v}')" >/dev/null
    os_wait_fetched "$r" "$v"
  done
}
os_wait_fetched() { # ROLE VERSION
  local end st
  end=$(( $(now) + OS_FETCH_SECONDS ))
  while :; do
    st=$(api GET "/nodes/$(state_get "node_id_$1")/bundles" | jq -r --argjson v "$2" '[.items[]? | select(.kind=="os_debs")][0] | if (.fetch_state=="ready" and .fetched==$v) then "ok" elif .fetch_state=="failed" then "fail" else "wait" end' 2>/dev/null) || st=wait
    case $st in
      ok) return 0 ;;
      fail) log "$1 failed to fetch the set $2"; return 1 ;;
    esac
    [ "$(now)" -lt "$end" ] || { log "$1 did not fetch the set $2 in $OS_FETCH_SECONDS s"; return 1; }
    sleep 10
  done
}

# ---- the commands --------------------------------------------------------------------------------------------------------

# os_record CASE RUN ROLE SET RC START VERSION INSTALLED_BEFORE: the row of a run, what the operator read, and what the machine holds.
os_record() {
  local end after c=$1 run=$2 r=$3 set=$4
  end=$(now)
  after=$(os_installed "$r")
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$c" "$run" "$r" "$5" "$6" "$end" "$7" "$8" "$after" | out_append osupgrade/runs.tsv
  out_redact <"$WORK/os-said" | out_put "osupgrade/said-$c-$r-$run.txt"
  log "$c: the $run run on $r ended with $5"
  os_reading "$c" "after-$run" "$r" "$set" 0
  [ "$r" != panel ] || os_docker "$c" "after-$run" "$(panel_healthy)"
}

# os_node_run CASE RUN ROLE SET [FLAG...]: `sudo ctrlz-node upgrade os N [FLAG...]` on a node, as the operator types it.
os_node_run() {
  local v before start c=$1 run=$2 r=$3 set=$4 rc=0
  shift 4
  v=$(os_version "$set")
  before=$(os_installed "$r")
  start=$(now)
  vms "$r" "$v" "$@" >"$WORK/os-said" 2>&1 <<'EOF' || rc=$?
/usr/local/bin/ctrlz-node upgrade os "$@" </dev/null
EOF
  os_record "$c" "$run" "$r" "$set" "$rc" "$start" "$v" "$before"
}

# os_panel_run CASE RUN SET [FLAG...]: `sudo ctrlz os upgrade FILE [FLAG...]` on the panel host. Its input is closed: a question that
# comes without --yes is answered by nobody and the run ends 32, so the judge sees it.
os_panel_run() {
  local v before start c=$1 run=$2 set=$3 rc=0
  shift 3
  v=$(os_version "$set")
  before=$(os_installed panel)
  start=$(now)
  { declare -f typed_run; cat <<'EOF'; } | vms panel "$RD/os-$set.ctrlz" "$@" >"$WORK/os-said" 2>&1 || rc=$?
typed_run /usr/local/sbin/ctrlz os upgrade "$@" </dev/null
EOF
  os_record "$c" "$run" panel "$set" "$rc" "$start" "$v" "$before"
}

# ---- the power cut -------------------------------------------------------------------------------------------------------

# session_alive of `upgrade` is in its step file, which this one does not source. `builtin`, since the signal 0 only asks.
os_session_alive() { builtin kill -0 "$OS_SSH" 2>/dev/null; }

# os_cut_start ROLE: $WORK/os-cut.sh typed in a session of its own, with a terminal, as cut_start of `upgrade` does. Its input is a
# pipe that nobody writes to and nobody closes.
os_cut_start() {
  vm_put "$1" "$WORK/os-cut.sh" "$RD/os-cut.sh"
  rm -f "$WORK/os-cut.in"
  mkfifo "$WORK/os-cut.in"
  exec 9<>"$WORK/os-cut.in"
  ssh -tt "${SSH_OPTS[@]}" "ubuntu@${IP4[$1]}" "sudo -n bash $RD/os-cut.sh" <&9 >"$WORK/os-cut.out" 2>&1 &
  OS_SSH=$!
}

# os_held ROLE PKG: dpkg holds PKG half-configured and its postinst says that it waits. Both: the state is written before the
# script runs, and the marker alone says nothing of what dpkg has written down.
os_held() {
  vms "$1" "$2" "$OS_RUN" <<'EOF'
[ "$(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null)" = half-configured ] && [ -e "$2/ctrlzlab-held.$1" ]
EOF
}

# os_cut_end CASE ROLE: the session of a cut is over, whether the power went or the wait was given up; what it showed is kept, above
# all when the case fails.
os_cut_end() {
  kill "$OS_SSH" 2>/dev/null || true
  wait "$OS_SSH" 2>/dev/null || true
  exec 9>&-
  out_redact <"$WORK/os-cut.out" | tr -d '\r' | out_put "osupgrade/said-$1-$2-cut.txt"
}

# os_cut CASE ROLE PKG SET: the command of $WORK/os-cut.sh is typed, the power is cut when dpkg holds PKG, and the machine is started
# again. The moment is dpkg's state and never a clock. Nothing is typed between the boot and the reading after it.
os_cut() {
  local end t c=$1 r=$2 pkg=$3 set=$4
  # What the lab itself put there (the operator's file, the lists) is flushed first, as files an operator copied a while ago are:
  # the cut is to hit what the command writes, not leave the lab's own copy empty.
  vms "$r" "$pkg" "$OS_RUN" <<'EOF'
rm -f "$2/ctrlzlab-held.$1"
: >"$2/ctrlzlab-hold.$1"
sync
EOF
  os_cut_start "$r"
  end=$(( $(now) + OS_HELD_SECONDS ))
  until os_held "$r" "$pkg"; do
    if ! os_session_alive; then
      log "$c: the command ended before dpkg held $pkg; its words are in osupgrade/said-$c-$r-cut.txt"
      os_cut_end "$c" "$r"
      return 1
    fi
    [ "$(now)" -lt "$end" ] || { log "$c: dpkg never held $pkg"; os_cut_end "$c" "$r"; return 1; }
    sleep 2
  done
  os_reading "$c" held "$r" "$set" 0
  os_mark "$c" held "$r"
  vm_kill "$r"
  os_mark_at "$c" cut "$r" "$(date +%s.%N)" -
  os_cut_end "$c" "$r"
  vm_start "$r"
  t=$(date +%s.%N)
  wait_ssh "$r" 600
  os_mark_at "$c" boot "$r" "$t" "$(os_boot_id "$r")"
  os_reading "$c" boot "$r" "$set" 0
}

# ---- the probes ----------------------------------------------------------------------------------------------------------

os_dns_stream() { # SERVER
  printf '{"client":"e1","question":"fresh","proto":"udp","server":"%s","name":"{n}.%s","type":"A","sni":"","path":"","source":"%s"}' \
    "$1" "$FAULT_SUFFIX" "$OS_SOURCE"
}

# os_probes_start: every second a fresh name of the lab's authority is asked of each node, so that each answer is a resolution and
# not a cached one; every two seconds the panel is asked from the client, which outlives the cut of the panel.
os_probes_start() {
  local end r
  { printf '{"streams":['; os_dns_stream "${DNS_IP[node1]}"; printf ,; os_dns_stream "${DNS_IP[node2]}"; printf ']}\n'; } |
    vm client "cat >$RD/os-plan.json"
  vm client "cat >$RD/os-panel.sh" <<'EOF'
# /api/v1/auth/config of the panel's host name, at most 2 s each: it needs Caddy and the API.
while [ ! -e os-panel.stop ]; do
  t=$(date +%s.%N)
  c=$(curl -sk --max-time 2 --resolve "$1:443:$2" -o /dev/null -w '%{http_code}' "https://$1/api/v1/auth/config") || c=000
  printf '%.3f\t%s\n' "$t" "$c"
  # The panel answers one address about once a second and gives 429 above that: a faster probe reads its own limit as an outage.
  sleep 2
done
EOF
  vm client "cd $RD; rm -f os-panel.stop; setsid nohup ./faulttool clients --interval 1s --for 5h <os-plan.json >os-dns.tsv 2>os-clients.log &"
  vm client "cd $RD; setsid nohup bash os-panel.sh $PANEL_HOST ${IP4[panel]} >os-panel.tsv 2>os-panel.log </dev/null &"
  end=$(( $(now) + 60 ))
  for r in $SC_NODES; do
    until vm client "awk -F'\t' -v s=${DNS_IP[$r]} -v a=$FAULT_ANSWER '\$4 == s && \$6 == \"NOERROR\" && \$7 == a { f = 1 } END { exit !f }' $RD/os-dns.tsv"; do
      [ "$(now)" -lt "$end" ] || { log "the DNS probe got no right answer from $r"; return 1; }
      sleep 3
    done
  done
  until vm client "awk -F'\t' '\$2 == 200 { f = 1 } END { exit !f }' $RD/os-panel.tsv"; do
    [ "$(now)" -lt "$end" ] || { log "the panel probe got no answer"; return 1; }
    sleep 3
  done
}
os_probes_collect() {
  vm client "pkill -f '[f]aulttool clients' || true; touch $RD/os-panel.stop"
  sleep 3
  vm client "cat $RD/os-dns.tsv" | out_put osupgrade/dns.tsv
  vm client "cat $RD/os-panel.tsv" | out_put osupgrade/panel-probe.tsv
}

# os_wait_resolves ROLE: the claimed source gets the authority's answer from this node, over TCP, which also proves the address to it.
os_wait_resolves() {
  local end got
  end=$(( $(now) + 600 ))
  while :; do
    got=$(vm client "python3 $RD/client-tools.py query plain-tcp ${DNS_IP[$1]} os-ready.$FAULT_SUFFIX --source $OS_SOURCE") || got=
    [ "$got" = "$(printf 'NOERROR\t%s' "$FAULT_ANSWER")" ] && return 0
    [ "$(now)" -lt "$end" ] || { log "$1 never resolved a name for the claimed source"; return 1; }
    sleep 5
  done
}

# os_serving ROLE: what the node's agent last wrote for `upgrade os`: 1 on the advertised node of the pair, which refuses the
# command without --serving, 0 on the fallback.
os_serving() { vm "$1" 'sudo -n cat /var/lib/ctrlz/serving 2>/dev/null' || true; }

# os_home: node1 is the advertised node and node2 the fallback. A case that types the command without --serving starts here: a
# node1 withdrawn in an earlier case leaves node2 advertised, where the product is right to refuse the command.
os_home() {
  local r end
  for r in $SC_NODES; do fault_force_back "$r"; done
  end=$(( $(now) + 600 ))
  until [ "$(os_serving node1)" = 1 ] && [ "$(os_serving node2)" = 0 ]; do
    [ "$(now)" -lt "$end" ] || { log "node1 never became the advertised node of the pair, or node2 its fallback"; return 1; }
    sleep 5
  done
}

# ---- the steps -----------------------------------------------------------------------------------------------------------

step_os_ready() {
  local r
  admin_relogin
  for r in $SC_NODES; do fault_heartbeat "$r"; done
  # The authority step rebooted both nodes, and node1 may have given its name to node2 meanwhile. The run wants node1 advertised,
  # so that `upgrade os` without --serving is refused there, and node2 the fallback.
  os_home
  fault_tenant
  for r in $SC_NODES; do os_wait_resolves "$r"; done
  os_probes_start
  os_clock
  os_state ready panel
  for r in $SC_NODES; do os_state ready "$r"; done
  os_mark os-ready ready panel
}

# The fallback first, then the advertised node, which refuses the command without --serving.
step_os_nodes() {
  admin_relogin
  os_begin os-nodes good node2 node1
  os_offer good node2 node1
  os_node_run os-nodes first node2 good
  os_node_run os-nodes refused node1 good
  os_node_run os-nodes first node1 good --serving
  os_mark os-nodes end node1
}

step_os_panel() {
  os_begin os-panel good panel
  os_put_file good
  os_docker os-panel before "$(panel_healthy)"
  os_panel_run os-panel first good --yes
  os_docker os-panel end "$(panel_healthy_soon)"
  os_mark os-panel end panel
}

# A postinst that fails until /etc/ctrlzlab-ready is made: the run, the same run again, the file, then the repair.
step_os_fail_node() {
  admin_relogin
  os_begin os-fail-node bad node1
  vms node1 "$OS_ETC" <<'EOF'
rm -f "$1/ctrlzlab-ready"
EOF
  os_offer bad node1
  os_node_run os-fail-node first node1 bad --serving
  os_node_run os-fail-node again node1 bad --serving
  vms node1 "$OS_ETC" <<'EOF'
: >"$1/ctrlzlab-ready"
EOF
  os_node_run os-fail-node repair node1 bad --serving --repair
  os_mark os-fail-node end node1
}

# The same three runs on the panel host, without --yes: a set that moves no Docker asks nothing.
step_os_fail_panel() {
  os_begin os-fail-panel bad panel
  os_put_file bad
  vms panel "$OS_ETC" <<'EOF'
rm -f "$1/ctrlzlab-ready"
EOF
  os_docker os-fail-panel before "$(panel_healthy)"
  os_panel_run os-fail-panel first bad
  os_panel_run os-fail-panel again bad
  vms panel "$OS_ETC" <<'EOF'
: >"$1/ctrlzlab-ready"
EOF
  os_panel_run os-fail-panel repair bad --repair
  os_docker os-fail-panel end "$(panel_healthy_soon)"
  os_mark os-fail-panel end panel
}

step_os_cut_node() {
  admin_relogin
  os_begin os-cut-node cut node2
  os_offer cut node2
  # The command below, and the two runs after the boot, come without --serving. Asked here, as late as it can be before the
  # cut: the panel's restarts of the cases before restart the 300 s a withdrawn node1 needs to come back by itself.
  os_home
  printf '/usr/local/bin/ctrlz-node upgrade os %s\n' "$(os_version cut)" >"$WORK/os-cut.sh"
  os_cut os-cut-node node2 less cut
  os_node_run os-cut-node first node2 cut
  os_node_run os-cut-node repair node2 cut --repair
  os_mark os-cut-node end node2
}

# The panel host is cut inside containerd.io, so that Docker itself is half updated.
step_os_cut_panel() {
  local end up
  os_begin os-cut-panel cut panel
  os_put_file cut
  { declare -f typed_run; echo "typed_run /usr/local/sbin/ctrlz os upgrade $RD/os-cut.ctrlz --yes"; } >"$WORK/os-cut.sh"
  os_cut os-cut-panel panel containerd.io cut
  end=$(( $(now) + OS_PANEL_BOOT_SECONDS ))
  until up=$(panel_healthy); [ "$up" = 1 ]; do
    [ "$(now)" -lt "$end" ] || break
    sleep 5
  done
  os_docker os-cut-panel boot "$up"
  os_panel_run os-cut-panel first cut --yes
  os_panel_run os-cut-panel repair cut --repair --yes
  # The panel did not answer after the boot and the repair named the command: the operator types it (7.3).
  if [ "$up" != 1 ] && grep -qF 'sudo systemctl restart ctrlz-panel.service' "$WORK/os-said"; then
    vms panel <<'EOF' >&2
systemctl restart ctrlz-panel.service
EOF
    os_docker os-cut-panel restarted "$(panel_healthy_soon)"
  fi
  os_docker os-cut-panel end "$(panel_healthy_soon)"
  os_mark os-cut-panel end panel
}

step_os_end() {
  local r
  os_state end panel
  for r in $SC_NODES; do os_state end "$r"; done
  os_mark os-end end panel
  os_probes_collect
  os_clock
}

scenario_osupgrade() {
  run_step boot crit step_boot
  run_step canary-start soft step_canary_start
  run_step install-panel crit step_install_panel
  run_step install-nodes crit step_install_nodes
  run_step authority crit step_fault_authority
  run_step os-ready crit step_os_ready
  run_step os-nodes soft step_os_nodes
  run_step os-panel soft step_os_panel
  run_step os-fail-node soft step_os_fail_node
  run_step os-fail-panel soft step_os_fail_panel
  run_step os-cut-node soft step_os_cut_node
  run_step os-cut-panel soft step_os_cut_panel
  run_step os-end soft step_os_end
  run_step canary-end soft step_canary_end
}
