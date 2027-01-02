#!/bin/bash
# b7-verify.sh BV: the verify step on the node after the upgrade. It does not stop at the first failure: every check runs, every failure prints
# GATE_FAIL <P|A|E> <WORD>: text, and the closing line is NODE_B7_VERIFY_OK or NODE_B7_VERIFY_FAILED <strongest class>. An exit without a closing line is an A.
# b7-verify.sh journal: the journal scan alone, over the window from the upgrade, ending in NODE_B7_JOURNAL_OK or NODE_B7_JOURNAL_FAILED <class>. The driver
# runs it again after the soak: an alert raised during those ten minutes would otherwise leave an unhealthy node kept with nobody watching. That second run also
# judges unbound_down, counted from the start of the soak only: a dead Unbound is started again by the agent and reads active a moment later, and before the soak
# the restart of the upgrade may raise it on a healthy node.
#
# The journal split: JOURNAL_HARD_P are trust, certificates, state and serving (bundle 7 adds the codes that cut an endpoint's DNS, a certificate it cannot read,
# Unbound it refuses, short disk or /run and a spool overrun); JOURNAL_HARD_A are hub-side data a rollback would not cure. The matched lines stay on the node.
# host_filter_unread is in neither: the agent raises it after three reads ten minutes apart, about 20 minutes after its start and later than this kit decides, so a
# pattern for it would look like a check and could never fail. The morning read of the runbook looks for it.
set -u
export LC_ALL=C
umask 077
. "$(dirname "$0")/b7-lib.sh"
HERE=$(cd "$(dirname "$0")" && pwd)
R=$B7_ROOT
BV=${1:?binary version, or: journal}
rank=0; CLOSED=0
JOURNAL_HARD_P='did not validate|NodeConfig (below|with other)|could not be stored|push_refused|cert_bundle_refused|chain_mismatch|state_damaged|dns_restart_failed|quarantine|nft_failed|endpoint_cut|cert_bundle_unreadable|unbound_refused|state_disk_short|run_short|spool_overrun'
JOURNAL_HARD_A='image_publish_failed|spool_bad_file|spool_off|catalog_refused|catalog_dns_refused|cert_bundle_unstored|spool_stuck|cert_bundles_dropped'
gf() { local c=$1 w=$2; shift 2; echo "GATE_FAIL $c $w: $*"; case $c in P) rank=3;; A) [ "$rank" -ge 2 ] || rank=2;; *) [ "$rank" -ge 1 ] || rank=1;; esac; }
WORD=NODE_B7_VERIFY; [ "$BV" != journal ] || WORD=NODE_B7_JOURNAL
closing() {
  CLOSED=1
  if [ "$rank" = 0 ]; then echo "${WORD}_OK"; exit 0; fi
  local c=E; [ "$rank" = 3 ] && c=P; [ "$rank" = 2 ] && c=A
  echo "${WORD}_FAILED $c"; exit 1
}
trap '[ "$CLOSED" = 1 ] || { echo "GATE_FAIL A VERIFY_SCRIPT_ERROR: the script ended without a closing line"; echo "${WORD}_FAILED A"; }' EXIT

E=$(cat "$S/upgrade7.epoch" 2> /dev/null || echo 0)
case $E in ''|*[!0-9]*|0) gf A NO_BASELINE 'upgrade7.epoch is missing'; E=0;; esac

# With the epoch unread there is no window (`--since @0` would be the whole journal), and the A above is the hold.
journal_scan() {
  local JF jo jrc np na n
  [ "$E" -gt 0 ] || return 0
  JF=$S/b7-journal-$E$1.txt
  jo=$(journalctl -u ctrlz-agent -u ctrlz-dns -u ctrlz-proxy -u ctrlz-block -u ctrlz-xrayctl --since "@$E" --no-pager -o short-iso 2> /dev/null); jrc=$?
  # the agent writes `alert_clear code=X` on every success of a step, whether or not X was ever raised: it says the opposite of the words the patterns look for
  jo=$(printf '%s\n' "$jo" | grep -v ' alert_clear ' || true)
  if [ "$jrc" != 0 ]; then : > "$JF"; gf A JOURNAL_UNREAD "journalctl failed (exit $jrc): the journal since the upgrade was not judged"
  else printf '%s\n' "$jo" | grep -E "$JOURNAL_HARD_P|$JOURNAL_HARD_A" | cut -c1-300 > "$JF" || true; fi
  np=$(grep -c -E "$JOURNAL_HARD_P" "$JF" || true); na=$(grep -c -E "$JOURNAL_HARD_A" "$JF" || true)
  echo "journal hard hits since the upgrade: trust/serving=$np hub-data=$na (matched lines stay on the node in $(basename "$JF"))"
  [ "$np" = 0 ] || gf P JOURNAL_HARD_P "patterns: $(grep -o -E "$JOURNAL_HARD_P" "$JF" | sort -u | tr '\n' ' ')"
  [ "$na" = 0 ] || gf A JOURNAL_HARD_A "patterns: $(grep -o -E "$JOURNAL_HARD_A" "$JF" | sort -u | tr '\n' ' ')"
  n=$(printf '%s\n' "$jo" | grep -c -E 'spool_bad|spool_full' || true)
  [ "$n" = 0 ] || gf A SPOOL_LINES "$n spool_bad or spool_full lines since the upgrade"
  # New in this release: the host check names a packet filter that reaches the node. A filter the upgrade added would already differ in the nft compare, so a line
  # here is about the host as it was; serving is judged by the probe and s05. A note, never a way back.
  n=$(printf '%s\n' "$jo" | grep -c 'alert code=host_filter_found' || true)
  [ "$n" = 0 ] || echo "NOTE_HOST_FILTER_FOUND lines=$n (read them on the node: journalctl -u ctrlz-agent)"
}

# soak_unbound: unbound_down since `pids save` took the node's time at the start of the soak
soak_unbound() {
  local se jo n
  se=$(cat "$S/soak-b7.epoch" 2> /dev/null || echo 0)
  case $se in ''|*[!0-9]*|0) gf A NO_BASELINE 'soak-b7.epoch is missing: unbound_down during the soak was not judged'; return 0;; esac
  jo=$(journalctl -u ctrlz-agent --since "@$se" --no-pager 2> /dev/null) || { gf A JOURNAL_UNREAD 'journalctl failed: the soak was not judged for unbound_down'; return 0; }
  n=$(printf '%s\n' "$jo" | grep -c 'alert code=unbound_down' || true)
  [ "$n" = 0 ] || gf A UNBOUND_DOWN "the agent found an Unbound unit not running during the soak ($n lines)"
}

if [ "$BV" = journal ]; then journal_scan -soak; soak_unbound; closing; fi

# 1. the node check of mode b7 (it settles first); its GATE_FAIL lines carry their classes
o=$(bash "$HERE/b7-nodechk.sh" post b7 7 "$BV" 2>&1); rc=$?
printf '%s\n' "$o"
while IFS= read -r l; do
  case $l in
  GATE_FAIL\ P\ *) [ "$rank" -ge 3 ] || rank=3;;
  GATE_FAIL\ A\ *) [ "$rank" -ge 2 ] || rank=2;;
  GATE_FAIL\ E\ *) [ "$rank" -ge 1 ] || rank=1;;
  esac
done <<EOT
$o
EOT
if [ "$rc" != 0 ] && ! printf '%s\n' "$o" | grep -q '^GATE_FAIL '; then gf A VERIFY_UNCLASSIFIED "b7-nodechk.sh exited $rc with no GATE_FAIL line"; fi

# 2. the journal since the upgrade
journal_scan ''

# 3. the node's own parser reads a copy of root.json and must print 2; the real root.json is never written by this check
T=$(mktemp -d "$S/rootchk.XXXXXX" 2> /dev/null) || T=''
if [ -n "$T" ] && cp "$R/etc/ctrlz/root.json" "$T/root.json" 2> /dev/null && mkdir "$T/chain"; then
  v=$("$R/usr/local/sbin/ctrlz-verify" root --root "$T/root.json" --chain "$T/chain" 2> /dev/null); vrc=$?
  if [ "$vrc" = 0 ] && [ "$v" = 2 ] && [ -e "$R/etc/ctrlz/roots/2.json" ]; then echo ROOT_JSON_V2; else gf E ROOT_NOT_V2 "ctrlz-verify root rc=$vrc printed '$v', or roots/2.json is missing"; fi
else
  gf E ROOT_NOT_V2 'the root.json copy could not be made'
fi
[ -z "$T" ] || rm -rf "$T"
closing
