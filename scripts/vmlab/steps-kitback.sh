#!/usr/bin/env bash
# The scenario `kitback`, run once (branch tmp-kitback, never merged): the way back of the node bundle 6 kit, run by the kit's
# own scripts on real machines. The panel at the owner's commit and two nodes on the live build (node bundle 5, with Xray
# installed and no config, as the live nodes are) are those of `nodesfirst`. On each node kitback/rollback-real.sh then takes
# it to bundle 6 with the kit's upgrade script and back with the kit's rollback script. Four cases: by hand and by the timer,
# each after a completed and after a half-applied upgrade. internal/vmlab/kitback_judge_test.go judges; this file only writes
# down. Each case's evidence is under adopt/CASE.
#
# kitback/ holds the kit's rollback-real.sh and its six node scripts byte for byte, but for one line: b6-nodechk.sh names the
# panel's address, which the copy holds as a placeholder and kb_put_kit fills with the lab panel's at run time.
#
# A completed upgrade leaves the floor at 6 and the node takes bundle 6 no more; a half-applied one leaves it at 5. So each
# node runs its half case first and its full case after it, and the kit's staging directory of the first is moved aside in
# between (kb_fresh): rollback-real.sh reads every log of a way back there, and b6-nodechk.sh `pre` refuses old baselines. The
# way back also leaves some of what bundle 6 added, and the live nodes have none of it when the night upgrades them: kb_fresh
# takes that away too. It is still not the fresh node that the kit asks for.
# shellcheck disable=SC2034

# The recorders, the prober's plan, the features and the Xray step of `nodesfirst`.
. "$(dirname "${BASH_SOURCE[0]}")/steps-nodesfirst.sh"
. "$(dirname "${BASH_SOURCE[0]}")/faultlib.sh"
. "$(dirname "${BASH_SOURCE[0]}")/adoptnodes.sh"
. "$(dirname "${BASH_SOURCE[0]}")/adoptlib.sh"

SC_NODES="node1 node2"
SC_FREE=1

# The kit's scripts, in the order rollback-real.sh says them, and rollback-real.sh itself.
KB_SCRIPTS="b6-lib.sh b6-timers.sh b6-rollback.sh b6-nodechk.sh b6-upgrade.sh b6-verify.sh rollback-real.sh"

# The kit asks for bundle 5 and bundle 6 by number.
ADOPT_NODE_VERSION=5
ADOPT_MORE_BUNDLES=kb_night_bundle

# kb_night_bundle: the night's release as the lab can make it: the Node commit of this run, numbered 6 with min_version 5,
# from the tools and packages of the lab's inputs. The packaging comes from the source again, since a built bundle's node.sh is
# already stamped with its own number. The runner has the internet; the machines have none.
kb_night_bundle() {
  local t commit src=$WORK/night-node in=${VMLAB_INPUTS:-$REL/inputs}
  commit=$(cat "$REL/NODE_COMMIT")
  rm -rf "$src" "$in/prebuilt/node-night" "$in/prebuilt/node-night.version" "$in/prebuilt/node-night.manifest.unsigned.json"
  mkdir -p "$src"
  git -C "$src" init -q
  git -C "$src" fetch -q --depth 1 "$ADOPT_NODE_REPO" "$commit"
  git -C "$src" checkout -q FETCH_HEAD
  [ "$(git -C "$src" rev-parse HEAD)" = "$commit" ] || { log "the Node checkout is not at $commit"; return 1; }
  t=$(now)
  "$in/tools/ctrlz-bundle" build --out "$in/prebuilt/node-night" --version 6 --min-version 5 --created "$((t - 3600))" \
    --expires "$((t + 31536000))" --packaging "$src/packaging" --node-bin "$in/tools/ctrlz-node" \
    --verify-bin "$in/tools/ctrlz-verify" --debs "$in/gather/node-debs"
  echo 6 >"$in/prebuilt/node-night.version"
}

# kb_put_kit ROLE: the KITDIR that rollback-real.sh wants, root's alone, and the marker without which it refuses to start.
kb_put_kit() {
  local f
  vm "$1" "rm -rf $RD/kit && mkdir -p $RD/kit"
  for f in $KB_SCRIPTS; do vm_put "$1" "$HERE/kitback/$f" "$RD/kit/$f"; done
  vms "$1" "$RD/kit" "${IP4[panel]}" <<'SH'
set -eu
rm -rf /root/kitback
install -d -m 0700 /root/kitback
install -m 0600 "$1"/*.sh /root/kitback/
rm -rf "$1"
sed -i "s/__LAB_PANEL_IP__/$2/" /root/kitback/b6-nodechk.sh
grep -q -F "$2" /root/kitback/b6-nodechk.sh # the placeholder was there to be filled
: >/root/ctrlz-lab-node
SH
}

# kb_fresh ROLE: the second case of a node starts as its first did. The kit's staging directory of the first case (logs,
# markers, baselines) is moved aside, and what systemd still counts of it is forgotten. What bundle 6 added and its way back
# leaves is removed: node.running, the upgrade's request directory and units, and the memory limit of ctrlz-dns (apply.sh and
# the lists of bundle 6; bundle 5 makes none of them). Only on a node that reads bundle 5 with floor 5, so that a node left
# half way stays as it is for whoever reads it. What it found and removed goes to fresh.txt, and how much of it is still
# there to the facts.
kb_fresh() {
  vms "$1" "$ADOPT_CASE" <<'SH' 2>&1 | out_redact >"$OUT/adopt/$ADOPT_CASE/fresh.txt"
echo "--- the kit's units before this case"
systemctl list-units --all --plain --no-legend 'ctrlz-b6-*' 'ctrlz-upgrade-6*'
systemctl reset-failed 'ctrlz-b6-*' 'ctrlz-upgrade-6*' 2>/dev/null
echo "--- the kit's staging directory before this case"
if [ -e /root/stage ]; then
  ls -la /root/stage
  mv /root/stage "/root/stage-before-$1"
else
  echo none
fi
if [ -e /var/lib/ctrlz/bundles/node/6 ]; then echo 'the store holds bundle 6 already'; exit 1; fi
# The live nodes came to bundle 5 by an upgrade, so their agent's store holds it, and the kit's check after the upgrade wants it
# still there. The lab's node was installed with it and has only root's kept copy, which is put where the agent would have it.
if [ ! -e /var/lib/ctrlz/bundles/node/5 ]; then
  cp -r /var/lib/ctrlz-upgrade/node/5 /var/lib/ctrlz/bundles/node/5 && chown -R ctrlz-agent:ctrlz /var/lib/ctrlz/bundles/node/5 &&
    find /var/lib/ctrlz/bundles/node/5 -type d -exec chmod 0700 {} + && echo 'bundle 5 put into the store'
fi
ls -ld /var/lib/ctrlz/bundles/node/5 || exit 1
echo "--- what bundle 6 added and its way back left"
added='/etc/ctrlz/versions/node.running /var/lib/ctrlz/upgrade /etc/systemd/system/ctrlz-upgrade.path
  /etc/systemd/system/ctrlz-upgrade.service /etc/systemd/system/ctrlz-dns.service.d/10-limits.conf'
floor=$(sed -n 1p /etc/ctrlz/versions/node)
running=$(sed -n 1p /etc/ctrlz/versions/node.running 2>/dev/null)
if [ "$floor" = 5 ] && [ "${running:-5}" = 5 ]; then
  systemctl disable ctrlz-upgrade.path ctrlz-upgrade.service 2>/dev/null
  for p in $added; do
    [ -e "$p" ] || continue
    ls -ld "$p"
    rm -rf "$p" && echo "removed $p"
  done
  rmdir /etc/systemd/system/ctrlz-dns.service.d 2>/dev/null
  systemctl daemon-reload
else
  echo "left alone: the floor is $floor and node.running says ${running:--}"
fi
n=0
for p in $added; do [ ! -e "$p" ] || n=$((n + 1)); done
echo "FRESH_LEFT $n"
SH
  adopt_fact fresh_left "$(sed -n 's/^FRESH_LEFT //p' "$OUT/adopt/$ADOPT_CASE/fresh.txt")"
}

# kb_snapshot ROLE WHEN: ROLE-WHEN.txt, what a person reads to believe a case: the two version files, the two binaries, every
# unit and its restarts, the upgrade units, the kit's units and files, and owners and modes under the node's two directories
# (names only).
kb_snapshot() {
  vms "$1" "$NF_UNITS" <<'SH' 2>&1 | out_redact >"$OUT/adopt/$ADOPT_CASE/$1-$2.txt" || log "the state of $1 could not be written down"
date -u +%FT%TZ
for f in node node.running; do echo "versions/$f $(cat "/etc/ctrlz/versions/$f" 2>/dev/null || echo -)"; done
sha256sum /usr/local/bin/ctrlz-node /usr/local/sbin/ctrlz-verify
for u in $1; do
  echo "unit $u $(systemctl is-active "$u") restarts=$(systemctl show -p NRestarts --value "$u") result=$(systemctl show -p Result --value "$u")"
done
for u in ctrlz-upgrade.path ctrlz-upgrade.service; do
  echo "upgrade $u enabled=$(systemctl is-enabled "$u" 2>/dev/null | head -n 1) active=$(systemctl is-active "$u" 2>/dev/null | head -n 1)"
done
echo "--- the kit's units and timers"
systemctl list-units --all --plain --no-legend 'ctrlz-b6-*'
systemctl list-timers --all --no-legend 'ctrlz-b6-*'
find /etc/systemd/system -name 'ctrlz-b6-*'
echo "--- owners and modes"
find /var/lib/ctrlz-upgrade /var/lib/ctrlz -maxdepth 4 -printf '%M %u:%g %p\n' | sort -k3
SH
}

# kb_left ROLE: what the kit's way back may leave behind, as facts: its timers still waiting, its services still running,
# the boot guard's unit files, whether the guard is enabled and whether its marker stands. A timer that has elapsed and is
# still listed runs no more, and the kit does not count it either (b6_pending).
kb_left() {
  local line timers services files enabled armed
  line=$(vms "$1" <<'SH'
t=$(systemctl list-units --all --plain --no-legend 'ctrlz-b6-*.timer' | awk '$4 == "waiting"' | wc -l)
s=$(systemctl list-units --all --plain --no-legend 'ctrlz-b6-*.service' | awk '$3 == "active" || $3 == "activating" || $3 == "deactivating"' | wc -l)
g=$(find /etc/systemd/system -name 'ctrlz-b6-guard*' | wc -l)
e=$(systemctl is-enabled ctrlz-b6-guard.timer 2>/dev/null | head -n 1)
a=no
[ ! -e /root/stage/b6-guard.armed ] || a=yes
echo "$t $s $g ${e:--} $a"
SH
) || line=
  read -r timers services files enabled armed <<<"$line"
  adopt_fact left_timers "${timers:-unread}"
  adopt_fact left_services "${services:-unread}"
  adopt_fact left_guard_files "${files:-unread}"
  adopt_fact left_guard_enabled "${enabled:-unread}"
  adopt_fact left_guard_armed "${armed:-unread}"
}

# kb_logs ROLE: the kit's own logs of the case, which rollback-real.sh prints only in part, and the journal of its units.
kb_logs() {
  vms "$1" <<'SH' 2>&1 | out_redact >"$OUT/adopt/$ADOPT_CASE/stage-logs.txt" || log "the kit's logs of $1 could not be read"
ls -la /root/stage
for f in /root/stage/b6-rollback.*.log /root/stage/half-upgrade.log; do
  [ -e "$f" ] || continue
  echo "===== $f"
  cat "$f"
done
echo "===== journal"
journalctl -u 'ctrlz-b6-*' -u ctrlz-upgrade-6 --no-pager -o short-iso | tail -n 300 | cut -c1-300
SH
}

# kb_case ROLE manual|timer full|half: one run of the kit's rollback-real.sh on ROLE, with the prober asking both nodes all
# the way. Its exit status is a fact and not the step's end: what the node looks like after a failed way back is the evidence.
kb_case() {
  local r=$1 how=$2 what=$3 other=node1 rc=0
  local n
  [ "$r" != node1 ] || other=node2
  nf_begin "$what-$how-$r"
  kb_fresh "$r"
  kb_put_kit "$r"
  nf_put "$r" 6 "$REL/night-node/node-6.ctrlz"
  nf_state "$r" before
  nf_state "$other" before
  kb_snapshot "$r" before
  kb_snapshot "$other" before
  sleep 15 # a few rounds of the prober with nothing happening
  adopt_fact started "$(nf_client_time)"
  vms "$r" "$how" "$what" "${DNS_IP[$r]}" "ns1.$ZONE" <<'SH' 2>&1 | out_redact >"$OUT/adopt/$ADOPT_CASE/rollback-real.out" || rc=$?
cd /root
command -v dig >/dev/null || echo 'KB_NO_DIG this node has no dig, which rollback-real.sh asks with'
# Into a file first, so that a lost ssh does not lose it. Its standard input is closed: this script is bash's own.
CTRLZ_LAB_NODE=1 bash /root/kitback/rollback-real.sh /root/kitback "$1" "$2" "$3" "$4" </dev/null >/root/kitback/real.out 2>&1
rc=$?
cat /root/kitback/real.out
exit "$rc"
SH
  adopt_fact done "$(nf_client_time)"
  adopt_fact real_rc "$rc"
  nf_serving "$r" 300 || log "$r did not answer by the customer's rule after the case"
  sleep 30 # the prober sees the node as it stays, and a pair that lost its node would show it
  kb_left "$r"
  kb_logs "$r"
  for n in "$r" "$other"; do
    nf_state "$n" after || log "the state of $n could not be read"
    kb_snapshot "$n" after
  done
  nf_end
  # nf_end says the longest gaps in the step's log; they are evidence of the case too.
  nf_gaps "$OUT/adopt/$ADOPT_CASE/dns.tsv" 2>"$OUT/adopt/$ADOPT_CASE/gaps.txt"
  [ "$rc" = 0 ]
}

# ---- the steps ------------------------------------------------------------------------------------------------------------------
step_kb_features() { step_nf_features; }
step_kb_xray() { step_nf_xray; }
step_kb_half_manual_node2() { kb_case node2 manual half; }
step_kb_full_timer_node2() { kb_case node2 timer full; }
step_kb_half_timer_node1() { kb_case node1 timer half; }
step_kb_full_manual_node1() { kb_case node1 manual full; }

scenario_kitback() {
  run_step boot crit step_boot
  run_step canary-start soft step_canary_start
  run_step install-panel crit step_old_panel
  run_step install-nodes crit step_old_nodes
  run_step features crit step_kb_features
  run_step xray crit step_kb_xray
  # node2 first, as the night does.
  run_step half-manual-node2 soft step_kb_half_manual_node2
  run_step full-timer-node2 soft step_kb_full_timer_node2
  run_step half-timer-node1 soft step_kb_half_timer_node1
  run_step full-manual-node1 soft step_kb_full_manual_node1
  run_step canary-end soft step_canary_end
}
