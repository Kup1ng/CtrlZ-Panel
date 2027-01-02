#!/usr/bin/env bash
# s01-baseline.sh - step 2, READ-ONLY. The state every later step starts from, written to
# state/baseline.env, and the first gate: if the test servers are not healthy and quiet, nothing
# else runs. Rows: all 11 (precondition); T-026 and T-017 read the zone and the unit pids from it.
#
# Reads only: systemctl is-active/show, ss -l (listening sockets, no client lines), nft list,
# ctrlz-node grants-stats and version, docker compose ps, df, /proc. No client address is read.
#
# state/baseline.env is the FIRST reading and is never overwritten by a later run (R1-06): a later run
# (after a step) writes state/baseline-now.env and compares the units that no test may restart with the
# first one. Why: z99 judges "nothing restarted" against baseline.env, and a baseline rewritten after a
# crash would hide the crash. Step 3 starts the series with --rebase, which is the only way to replace it.
# The update hold is NOT read here: it lives in the panel database, whose read needs docker exec, which
# the read-only rule of the plan does not allow; the plan states it as an owner-confirmed assumption.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
REBASE=0; [ "${1:-}" = "--rebase" ] && REBASE=1
gate_begin BASELINE 44 --ro
# bundle 7 kit: `--rebase n1|n2` replaces only that node's lines of the first baseline (its new process ids after an upgrade or a way back). The other node and
# the panel are still judged against the first reading, and the file from before is kept.
RNODE=''; [ "$REBASE" = 1 ] && RNODE=${2:-}
case $RNODE in ''|n1|n2) ;; *) fail_now BAD_ARGUMENT ;; esac
[ -z "$RNODE" ] || { [ -s "$STATE/baseline.env" ] || fail_now NO_FIRST_BASELINE; REBASE=0; }
OUTENV="$STATE/baseline.env"; LATER=0
if [ -s "$STATE/baseline.env" ] && [ "$REBASE" = 0 ]; then OUTENV="$STATE/baseline-now.env"; LATER=1; fi

read -r -d '' SNAP <<'REMOTE'
for u in ctrlz-agent ctrlz-dns ctrlz-proxy ctrlz-block ctrlz-unbound ctrlz-unbound-free ctrlz-xrayctl; do
  echo "unit.$u=$(systemctl is-active $u) pid=$(systemctl show -p MainPID --value $u) nrestart=$(systemctl show -p NRestarts --value $u)"
done
echo "listen_tcp=$(ss -H -lnt | awk '{print $4}' | sort -u | tr '\n' ' ')"
echo "listen_udp=$(ss -H -lnu | awk '{print $4}' | sort -u | tr '\n' ' ')"
echo "nft_lines=$(nft list table inet ctrlz_agent | wc -l)"
echo "xray_files=$(ls /usr/local/lib/ctrlz/xray 2>/dev/null | wc -l)"
echo "xray_slot_a=$(systemctl is-active ctrlz-xray@a)"
echo "node_version=$(ctrlz-node version)"
echo "node_bundle=$(cat /etc/ctrlz/versions/node.running 2>/dev/null || cat /etc/ctrlz/versions/node 2>/dev/null)"
echo "syncookies=$(cat /proc/sys/net/ipv4/tcp_syncookies)"
echo "failed_units=$(systemctl --failed --no-legend | wc -l)"
REMOTE

lineof() { printf '%s\n' "$1" | sed -n "s/^$2=//p" | head -1; }
: >"$OUTENV"
for n in n1 n2; do
  note_agent_restart "$n"   # SRV-P6-R4-01: an Xray rollback that the node timer ran while nobody was here has recorded its agent restart on the node; read it home before the pid is judged
  rxo S "$n" "$SNAP"
  chk "$n ssh and snapshot read" eq "$RC" 0
  for u in ctrlz-agent ctrlz-dns ctrlz-proxy ctrlz-block ctrlz-unbound ctrlz-unbound-free ctrlz-xrayctl; do
    l=$(lineof "$S" "unit.$u")
    chk "$n $u active" re "$l" '^active pid=[0-9]+ nrestart=[0-9]+$'
    printf '%s_%s_pid=%s\n' "$n" "${u//-/_}" "$(printf '%s' "$l" | sed -E 's/.*pid=([0-9]+).*/\1/')" >>"$OUTENV"
  done
  tcp=$(lineof "$S" listen_tcp); udp=$(lineof "$S" listen_udp)
  d=$(dns_ip "$n"); p=$(px_ip "$n"); f=$(free_ip "$n")
  chk "$n tcp 53/853/443/9444 on DNS_IP" bash -c "for x in 53 853 443 9444; do case ' $tcp ' in *' $d:'\$x' '*) ;; *) exit 1;; esac; done"
  chk "$n udp 53/853/443 on DNS_IP" bash -c "for x in 53 853 443; do case ' $udp ' in *' $d:'\$x' '*) ;; *) exit 1;; esac; done"
  chk "$n tcp 80/443 on PROXY_IP" bash -c "for x in 80 443; do case ' $tcp ' in *' $p:'\$x' '*) ;; *) exit 1;; esac; done"
  chk "$n nothing on PROXY_IP udp" bash -c "case ' $udp ' in *' $p:'*) exit 1;; esac"
  chk "$n FREE_IP 53 tcp and udp" bash -c "case ' $tcp ' in *' $f:53 '*) ;; *) exit 1;; esac; case ' $udp ' in *' $f:53 '*) ;; *) exit 1;; esac"
  chk "$n both Unbound on loopback only" bash -c "case ' $tcp ' in *' 127.0.0.10:5300 '*127.0.0.11:5300*) ;; *) exit 1;; esac"
  chk "$n guard table present" ge "$(lineof "$S" nft_lines)" 30
  # A1-R2-01: the release this plan started on (1.14.0 bundle 4) until v6d-rebase.sh took the new one after the fixed node bundle of D121 V6D
  want_rel=$(node_release_want "$n")
  chk "$n node ${want_rel%/*} bundle ${want_rel#*/}" eq "$(lineof "$S" node_version)/$(lineof "$S" node_bundle)" "$want_rel"
  chk "$n syn cookies on" eq "$(lineof "$S" syncookies)" 1
  chk "$n no failed unit" eq "$(lineof "$S" failed_units)" 0
  # the first reading expects no Xray at all (the plan's starting state); a later reading expects what the first one saw,
  # unless step 16 kept an install on THIS node on purpose: state/xray-kept-NODE.env says so (a file, because an environment variable does not carry
  # from one orchestrator command to the next, R3-02); S01_ALLOW_XRAY=1 still works as a manual override. What a kept install must still satisfy is
  # judged by x01-xray-install.sh state, not here.
  if [ "$LATER" = 1 ]; then wx=$(sed -n "s/^${n}_xray_files=//p" "$STATE/baseline.env"); ws=$(sed -n "s/^${n}_slot_a=//p" "$STATE/baseline.env"); else wx=0; ws=inactive; fi
  if [ "${S01_ALLOW_XRAY:-0}" = 1 ] || xray_kept "$n"; then
    note "$n Xray files and slot a are not judged here (step 16 kept an install on this node; x01 state judges it)"
    chk "$n Xray files are readable (a number)" num "$(lineof "$S" xray_files)"; chk "$n slot a state is readable" re "$(lineof "$S" xray_slot_a)" '^[a-z]+$'
  else
    chk "$n Xray files under /usr/local/lib/ctrlz/xray: $(lineof "$S" xray_files), expected ${wx:-0}" eq "$(lineof "$S" xray_files)" "${wx:-0}"
    chk "$n Xray slot a is $ws" eq "$(lineof "$S" xray_slot_a)" "${ws:-inactive}"
  fi
  if [ "$LATER" = 1 ] && [ "$n" != "$RNODE" ]; then   # the units no test may restart keep the pids of the first baseline
    for u in ctrlz-agent ctrlz-dns ctrlz-proxy ctrlz-block ctrlz-xrayctl; do
      k="${n}_${u//-/_}_pid"
      want=$(sed -n "s/^$k=//p" "$STATE/baseline.env"); [ "$u" = ctrlz-agent ] && want=$(agent_pid_ref "$n")   # R3-03: an Xray rollback that had to restart the agent recorded the new pid
      chk "$n $u has the pid of the first baseline" eq "$(sed -n "s/^$k=//p" "$OUTENV")" "$want"
    done
  fi
  printf '%s_xray_files=%s\n%s_slot_a=%s\n' "$n" "$(lineof "$S" xray_files)" "$n" "$(lineof "$S" xray_slot_a)" >>"$OUTENV"
  c=$(counters "$n")
  for k in holders open_proxy open_block; do chk "$n grants-stats $k is a number" num "$(stat_of "$c" $k)"; done
  printf '%s_holders=%s\n' "$n" "$(stat_of "$c" holders)" >>"$OUTENV"
  r=$(res "$n")
  chk "$n load below 2.5 and 3 GB free" bash -c "awk -v l=$(echo "$r" | cut -d' ' -f1) -v m=$(echo "$r" | cut -d' ' -f2) 'BEGIN{exit !(l<2.5 && m>__LAB_NODE_MEM_MIN__)}'"
done

rxo C panel 'cd /opt/ctrlz/deploy/compose && docker compose -p ctrlz ps --format "{{.Service}} {{.State}} {{.Health}}"'
chk "panel compose has 11 services" eq "$(printf '%s\n' "$C" | grep -c .)" 11
chk "panel every service running" eq "$(printf '%s\n' "$C" | grep -c ' running')" 11
chk "panel nothing unhealthy or starting" eq "$(printf '%s\n' "$C" | grep -c -E 'unhealthy|starting')" 0
rxo D panel "df -BG --output=avail / | tail -1 | tr -dc 0-9"
chk "panel root disk has 10 GB free" ge "$D" 10
rxo R panel "awk '/MemAvailable/{print int(\$2/1024)}' /proc/meminfo"
chk "panel 3 GB available" ge "$R" 3000
printf 'panel_disk_free_gb=%s\npanel_mem_avail_mb=%s\n' "$D" "$R" >>"$OUTENV"

if zone_detect; then chk "a served zone was found" eq 1 1; else chk "a served zone was found" eq 0 1; fi
chk "both nodes answer ns1 of the zone, three times" pair_ok
printf 'ZONE=%s\n' "$ZONE" >>"$OUTENV"
note "zone=$ZONE"
# the rebase of one node is written only when no check of THAT node failed; the other node's failures are reported and change nothing
if [ -n "$RNODE" ]; then
  mine=0; for b in "${BADS[@]:-}"; do case $b in "$RNODE "*) mine=1 ;; esac; done
  if [ "$mine" = 0 ] && grep -q "^${RNODE}_" "$OUTENV"; then
    ts=$(date -u +%Y%m%dT%H%M%S)
    cp "$STATE/baseline.env" "$STATE/baseline.env.before-b7-$RNODE-$ts"
    { grep -v "^${RNODE}_" "$STATE/baseline.env"; grep "^${RNODE}_" "$OUTENV"; } >"$STATE/baseline.env.new" && mv "$STATE/baseline.env.new" "$STATE/baseline.env"
    [ ! -e "$STATE/agent-pid-$RNODE.env" ] || mv "$STATE/agent-pid-$RNODE.env" "$STATE/agent-pid-$RNODE.env.before-b7-$ts"
    note "$RNODE lines of the first baseline replaced; the file from before is kept"
  else
    note "$RNODE has a failing check: its lines of the first baseline are not replaced"
  fi
fi
finish
