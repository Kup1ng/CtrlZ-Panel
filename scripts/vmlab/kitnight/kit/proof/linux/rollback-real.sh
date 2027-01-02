#!/bin/bash
# rollback-real.sh KITDIR manual|timer full|half DNS_IP DNS_NAME: the way back of the bundle 7 kit, run for real. The stand-in proofs replace systemd, apply.sh
# and ctrlz-verify, and the machine they run on enforces neither the execute bit nor ownership; this is the run that does not: a real node with bundle 5
# installed, the real upgrade to bundle 7, then the kit's own b7-rollback.sh with the real `ctrlz-verify kept` and the real `apply.sh rollback`.
#
# For a CI job on a Linux VM of a lab, as root, on the node. NEVER on a live node: it upgrades and rolls back without asking, and it refuses to start without the
# lab's marker. What the job has to set up first:
#   - a node installed from the lab's build of bundle 5 (Node a7a5d8d), in one of the two starting states of the night: as installed (versions/node 5, node1), or as
#     after the way back from bundle 6 (versions/node 6, node.running 5, /var/lib/ctrlz/upgrade and the ctrlz-dns drop-in 10-limits.conf there, node2). The kit's
#     Plan.md row D224 wants it green from both. /var/lib/ctrlz-upgrade/node/5 exists in both;
#   - the bundle built from the night's commit with `--version 7 --min-version 5` in the store, /var/lib/ctrlz/bundles/node/7, with the owner and modes b7-ship.sh
#     gives it;
#   - KITDIR: a copy of the six node scripts of this kit (b7-lib, -timers, -rollback, -nodechk, -upgrade, -verify);
#   - the file /root/ctrlz-lab-node and CTRLZ_LAB_NODE=1 in the environment;
#   - a FRESH node for each of the four runs: after the way back of a completed upgrade the floor stays 7 and bundle 7 cannot be installed again.
# DNS_IP and DNS_NAME: the node's DNS address and a name it answers without an Endpoint (ns1 of the lab's zone).
#
# full: the upgrade runs to its end. half: it is killed as soon as the new ctrlz-node is in place and before the versions are written (apply.sh writes them last).
# manual: the way back as the driver starts it. timer: the driver's timer is armed before the upgrade, as at night, and left to elapse.
# Ends in B7_REAL_ROLLBACK_OK or B7_REAL_ROLLBACK_FAILED <why>.
set -u
export LC_ALL=C
umask 077
KIT=${1:-}; HOW=${2:-}; WHAT=${3:-}; DNS_IP=${4:-}; DNS_NAME=${5:-}
R=${B7_ROOT:-}; S=${B7_STAGE:-$R/root/stage}
USAGE='usage: rollback-real.sh KITDIR manual|timer full|half DNS_IP DNS_NAME'
die() { echo "B7_REAL_ROLLBACK_FAILED $*"; exit 1; }
case $HOW in manual|timer) ;; *) echo "$USAGE"; exit 2;; esac
case $WHAT in full|half) ;; *) echo "$USAGE"; exit 2;; esac
[ -d "$KIT" ] && [ -n "$DNS_IP" ] && [ -n "$DNS_NAME" ] || { echo "$USAGE"; exit 2; }
[ "${CTRLZ_LAB_NODE:-}" = 1 ] && [ -e "$R/root/ctrlz-lab-node" ] || die 'this is not marked as a lab node; nothing was done'

sha() { sha256sum "$1" 2> /dev/null | cut -c1-64; }
asks() { local o; o=$(dig +time=2 +tries=5 +short "$DNS_NAME" A "@$DNS_IP" 2> /dev/null) && printf '%s\n' "$o" | grep -q -E '^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+$'; }

# the node scripts as the driver stages them, with the four binary hashes of THIS lab build in place of the live ones (b7-pins-gen.sh writes them the same way)
mkdir -p "$S" && chmod 700 "$S" || die 'no staging directory'
for f in b7-lib.sh b7-timers.sh b7-rollback.sh b7-nodechk.sh b7-upgrade.sh b7-verify.sh; do cp "$KIT/$f" "$S/$f" || die "KITDIR has no $f"; done
ON=$(sha "$R/usr/local/bin/ctrlz-node"); OV=$(sha "$R/usr/local/sbin/ctrlz-verify")
NN=$(sha "$R/var/lib/ctrlz/bundles/node/7/bin/ctrlz-node"); NV=$(sha "$R/var/lib/ctrlz/bundles/node/7/bin/ctrlz-verify")
for h in "$ON" "$OV" "$NN" "$NV"; do [ ${#h} = 64 ] || die 'a binary of bundle 5 or of the shipped bundle 7 is missing'; done
[ "$ON" != "$NN" ] || die 'the store holds the running binary'
sed -i -e "s/^: \"\${B7_OLD_NODE:=.*}\"\$/: \"\${B7_OLD_NODE:=$ON}\"/" -e "s/^: \"\${B7_OLD_VERIFY:=.*}\"\$/: \"\${B7_OLD_VERIFY:=$OV}\"/" \
  -e "s/^: \"\${B7_NEW_NODE:=.*}\"\$/: \"\${B7_NEW_NODE:=$NN}\"/" -e "s/^: \"\${B7_NEW_VERIFY:=.*}\"\$/: \"\${B7_NEW_VERIFY:=$NV}\"/" "$S/b7-lib.sh"
for h in "$ON" "$OV" "$NN" "$NV"; do grep -q -F "$h" "$S/b7-lib.sh" || die 'the hashes were not written into b7-lib.sh'; done
. "$S/b7-lib.sh"

FLOOR=$(b7_ver node)
[ "$(b7_pair)" = 5/old ] && case $FLOOR in 5|6) true;; *) false;; esac || die "the node is not on bundle 5 with floor 5 or 6 ($(b7_pair), floor $FLOOR)"
echo "STARTING_STATE floor=$FLOOR"
[ -d "$KEEP/5" ] || die 'there is no kept copy of bundle 5'
asks || die 'the node does not answer DNS before the upgrade'
on_node() { local s=$1; shift; bash "$S/$s" "$@" 2>&1; }
o=$(on_node b7-nodechk.sh pre); printf '%s\n' "$o"; printf '%s\n' "$o" | grep -q '^NODECHK_PRE_B7' || die 'the baselines were refused'
# The night takes its baselines before b7-ship.sh puts bundle 7 into the store; here it has to be there from the start, for its hashes. So its directory is taken out
# of the baseline, and the check after the upgrade sees the same two new directories as at night.
sed -i '\#^/var/lib/ctrlz/bundles/node/7 #d' "$S/dirs-pre-b7.txt" || die 'the baseline of the directories could not be set to the state before the ship'
o=$(on_node b7-nodechk.sh kept5); printf '%s\n' "$o"; printf '%s\n' "$o" | grep -q '^KEPT5_OK' || die 'the kept copy of bundle 5 was refused'
b7_sleep 2   # the bound of the upgrade must be proven after the baselines
o=$(on_node b7-upgrade.sh preflight); printf '%s\n' "$o"; printf '%s\n' "$o" | grep -q '^UPGRADE_BOUND_PROVEN' || die 'the bound of the upgrade unit was not proven'
o=$(on_node b7-timers.sh pin "$(sha "$S/b7-rollback.sh")" "$(sha "$S/b7-lib.sh")" "$(sha "$S/b7-nodechk.sh")"); printf '%s\n' "$o"
printf '%s\n' "$o" | grep -q '^PIN_WRITTEN' || die 'the rollback pin was not written'
if [ "$HOW" = timer ]; then
  o=$(on_node b7-timers.sh arm 45); printf '%s\n' "$o"; printf '%s\n' "$o" | grep -q '^ROLLBACK_TIMER_ARMED' || die 'the timer was not armed'
fi

if [ "$WHAT" = full ]; then
  on_node b7-upgrade.sh || die 'the upgrade failed'
  [ "$(b7_pair)" = 7/b7 ] && [ "$(b7_ver node.running)" = 7 ] || die "the upgrade did not complete ($(b7_pair))"
  o=$(on_node b7-nodechk.sh post b7 7 "$("$R/usr/local/bin/ctrlz-node" version | head -1 | awk '{print $NF}')"); printf '%s\n' "$o"
  printf '%s\n' "$o" | grep -q '^NODECHK_OK' || echo 'NOTE the node check of bundle 7 has findings (the way back is run all the same)'
else
  on_node b7-upgrade.sh > "$S/half-upgrade.log" & up=$!
  while kill -0 "$up" 2> /dev/null; do
    if [ "$(sha "$R/usr/local/bin/ctrlz-node")" = "$NN" ]; then systemctl kill --signal=SIGKILL ctrlz-upgrade-7.service; break; fi
    sleep 0.05
  done
  wait "$up" 2> /dev/null
  cat "$S/half-upgrade.log"
  [ "$(b7_pair)" = 5/b7 ] || die "HALF_STATE_NOT_REACHED the node reads $(b7_pair): the run proves nothing, take a fresh node and repeat"
fi

started=$(b7_now)
if [ "$HOW" = manual ]; then
  systemd-run --unit=ctrlz-b7-rollback-manual --wait --collect --property=Type=oneshot --property=TimeoutStartSec=40min --property=TimeoutStopSec=120 /bin/bash "$S/b7-rollback.sh" manual
  echo "manual unit rc=$?"
else
  o=$(on_node b7-timers.sh rearm 1); printf '%s\n' "$o"; printf '%s\n' "$o" | grep -q '^REARMED ' || die 'the timer was not set again'
fi
end=$(( started + 2700 )); log=''
while :; do
  for f in "$S"/b7-rollback.*.log; do [ -e "$f" ] || continue; grep -q "^ROLLBACK_START mode=$([ "$HOW" = manual ] && echo manual || echo auto) " "$f" && log=$f; done
  [ -n "$log" ] && grep -q '^ROLLBACK_EXIT ' "$log" && [ -z "$(b7_rb_services)" ] && break
  [ "$(b7_now)" -lt "$end" ] || break
  b7_sleep 5
done
[ -n "$log" ] || die 'no log of the way back: it never ran'
cat "$log"
grep -q -x 'ROLLBACK_RESTORED' "$log" && grep -q -x 'ROLLBACK_EXIT rc=0' "$log" || die 'the way back did not end in ROLLBACK_RESTORED'
[ "$(b7_pair)" = 5/old ] && [ "$(sha "$R/usr/local/sbin/ctrlz-verify")" = "$OV" ] || die "the node reads $(b7_pair), not bundle 5"
for u in $B7_HEALTH_UNITS; do [ "$(systemctl is-active "$u" 2> /dev/null)" = active ] || die "$u is not active"; done
[ ! -e "$S/b7-rollback.restoring" ] && [ "$(b7_guard_state)" = off ] && [ -z "$(b7_pending)" ] || die "something of the way back is left: $(b7_truth)"
asks || die 'the node does not answer DNS after the way back'
b7_truth
echo "B7_REAL_ROLLBACK_OK $HOW $WHAT floor=$FLOOR"
