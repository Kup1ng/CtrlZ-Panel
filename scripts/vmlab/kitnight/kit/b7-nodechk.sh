#!/bin/bash
# b7-nodechk.sh: read-only look at a node. Writes only under /root/stage (pre alone also clears away what a stopped run left, see clear_stopped_run).
#
#   pre                      the baselines before anything is shipped; a stopped run's files are moved aside first, else BASELINE_EXISTS
#   kept5                    after the ship, before the upgrade: the way back is proved on a root-only copy of the kept bundle 5 with bundle 7's `ctrlz-verify kept`
#   post b7 7 BV             after the upgrade
#   post old 5 BV            back on bundle 5, every difference judged
#   post old 5 BV rollback   the rollback read: judged on its CORE only, every other difference is a ROLLBACK_NOTE (a completed upgrade leaves files behind on purpose)
#   pair | units | guard | nts | pids save|check | spool EPOCH
#
# Every failure carries its class: GATE_FAIL <P|A|E> <WORD>: text. The closing line is NODECHK_OK or NODECHK_FAILED <strongest class>.
# Why so much is read from the binary and from systemd and not from the journal: the units of bundle 7 have StandardError=null, so a crash leaves no line.
set -u
export LC_ALL=C
umask 077
. "$(dirname "$0")/b7-lib.sh"
M=${1:?mode}
R=$B7_ROOT
bad=0; rank=0; notes=0; ROLLBACK=0
PANEL_IP=__LAB_PANEL__
CORE=' NOT_SETTLED VERSION_NOT_B5 BINARY_NOT_B5 UNIT_DOWN LISTEN_CHANGED NO_BASELINE UNBOUND_CONF '
BASES='units-pre-b7.txt listen-pre-b7.txt dirs-pre-b7.txt cfg-pre-b7.txt dnsunit-pre-b7.txt xray-state-pre-b7.txt extra-pre-b7.txt pre-b7.epoch'

fail() { # fail CLASS WORD text
  local c=$1 w=$2; shift 2
  if [ "$ROLLBACK" = 1 ]; then case "$CORE" in *" $w "*) ;; *) echo "ROLLBACK_NOTE $c $w: $*"; notes=$((notes + 1)); return 0;; esac; fi
  echo "GATE_FAIL $c $w: $*"; bad=1
  case $c in P) rank=3;; A) [ "$rank" -ge 2 ] || rank=2;; *) [ "$rank" -ge 1 ] || rank=1;; esac
  return 0
}
closing() {
  if [ "$bad" = 0 ]; then
    if [ "$ROLLBACK" = 1 ]; then echo "NODECHK_ROLLBACK_OK notes=$notes"; else echo NODECHK_OK; fi; exit 0
  fi
  local c=E; [ "$rank" = 3 ] && c=P; [ "$rank" = 2 ] && c=A
  echo "NODECHK_FAILED $c"; exit 1
}

units() { local u; for u in $B7_HEALTH_UNITS; do echo "$u $(systemctl is-active "$u" 2> /dev/null) $(systemctl show -p NRestarts --value "$u" 2> /dev/null)"; done; }
# `ss -l` also lists a UDP CLIENT socket that is not connected (the node's own DoQ upstream holds one, on a new random port after every start of dns). It is not a
# listener, and compared line for line it would read as LISTEN_CHANGED on a healthy node, before and after a rollback. Only exactly those are dropped: udp, bound to
# a wildcard address, a port of the kernel's ephemeral range. Every line of an address of the node or of loopback, every fixed port and every tcp line is kept.
listen() {
  local lo=32768 hi=60999 a='' b=''
  read -r a b 2> /dev/null < "$R/proc/sys/net/ipv4/ip_local_port_range" || true
  case $a in ''|*[!0-9]*) ;; *) case $b in ''|*[!0-9]*) ;; *) lo=$a; hi=$b;; esac;; esac
  ss -lntupH | awk -v lo="$lo" -v hi="$hi" '$1 == "udp" && $5 ~ /^(0[.]0[.]0[.]0|[*]|\[::\]):[0-9]+$/ { p = $5; sub(/.*:/, "", p); if (p + 0 >= lo + 0 && p + 0 <= hi + 0) next } { print $1, $5 }' | sort
}
dirs() { if [ -n "${B7_DIRS_NOW:-}" ]; then cat "$B7_DIRS_NOW"; else find "$R/var/lib/ctrlz" -maxdepth 3 -type d -printf '%p %u:%g %m\n' | b7_unroot | sort; fi; }
cfg() { stat -c '%n %s %Y' "$R/var/lib/ctrlz/config/current" "$R/var/lib/ctrlz/config/previous" 2> /dev/null | b7_unroot; }
dnsunit() { systemctl show ctrlz-dns -p MemoryMax -p Environment -p OOMScoreAdjust; }
xstate() { stat -c '%n %a %U:%G' "$R/var/lib/ctrlz/xray/state.json" "$R/var/lib/ctrlz/xray/wanted.json" 2> /dev/null | b7_unroot; }
# what the upgrade must not change at all: the Xray slots, the allow list, the packages of the deb set (the same debs as bundle 5) and the node users
extra() {
  local u p
  for u in ctrlz-xray@a ctrlz-xray@b; do echo "$u $(systemctl is-active "$u" 2> /dev/null)"; done
  echo "xray_allow $(b7_sha etc/ctrlz/versions/xray.allow)"
  for p in unbound chrony nftables polkitd; do echo "pkg $p $(dpkg-query -W -f='${Version}' "$p" 2> /dev/null)"; done
  for u in ctrlz-agent ctrlz-dns ctrlz-proxy ctrlz-unbound ctrlz-unbound-free ctrlz-block ctrlz-xray; do echo "id $(id "$u" 2> /dev/null || echo "$u missing")"; done
}
# the directory is emptied first, so that it holds exactly the tables this run saw
nftsave() { local f n; rm -rf "$S/nft-$1"; install -d -m 700 "$S/nft-$1"; nft list tables | awk '{print $2,$3}' | while read -r f n; do nft -s list table $f $n | sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/g' > "$S/nft-$1/${f}_${n}.txt"; done; }
handles() { nft -a list table inet ctrlz_agent 2> /dev/null | grep -o 'handle [0-9]*' | sha256sum | cut -c1-64; }
stateless() { nft -s list table inet ctrlz_agent 2> /dev/null | sha256sum | cut -c1-64; }
slots_now() { local u; for u in ctrlz-xray@a ctrlz-xray@b; do echo "$u $(systemctl is-active "$u" 2> /dev/null)"; done; }

# settle: at most 90 s. Both Unbounds active, the agent's table there with stable handles, the Xray slots as before (the agent starts them again after the restart), and
# the listeners as before (a unit reads active before its sockets are bound, and the listener gate below rolls back at once).
settle() {
  local t0 end why u h1 h2
  t0=$(b7_now); end=$((t0 + 90))
  while :; do
    why=''
    for u in ctrlz-unbound ctrlz-unbound-free; do [ "$(systemctl is-active $u 2> /dev/null)" = active ] || why="$why $u-not-active"; done
    nft list table inet ctrlz_agent > /dev/null 2>&1 || why="$why no-agent-table"
    listen | diff -q "$S/listen-pre-b7.txt" - > /dev/null 2>&1 || why="$why listeners-differ"
    [ "$(slots_now)" = "$(grep '^ctrlz-xray@' "$S/extra-pre-b7.txt" 2> /dev/null)" ] || why="$why xray-slots-differ"
    if [ -z "$why" ]; then
      h1=$(handles); b7_sleep 5; h2=$(handles)
      [ "$h1" = "$h2" ] && { echo "SETTLED $(( $(b7_now) - t0 ))"; return 0; }
      why=' nft-handles-moving'
    fi
    if [ "$(b7_now)" -ge "$end" ]; then echo "NOT_SETTLED$why"; return 1; fi
    b7_sleep 5
  done
}

# the image directories are compared by shape, not by name (a healthy node under a hub that wrote one more entry shows one image directory gone and one new)
IMG='^/var/lib/ctrlz/image/[0-9]{20}(\.[0-9]+)? '
SEQ_OF_DIR='s#^/var/lib/ctrlz/image/0*([0-9]+)(\.[0-9]+)?( .*)?$#\1#'
IMGTMP='^/var/lib/ctrlz/image/\.[0-9]{20}(\.[0-9]+)?\.tmp-[0-9a-f]{12}([ /]|$)'
dirs_gate() { # dirs_gate BASELINE_FILE DIFF_OUT
  local now ni top top0 cur st
  now=$(dirs)
  printf '%s\n' "$now" | grep -v -E "$IMG" | grep -v -E "$IMGTMP" | diff <(grep -v -E "$IMG" "$1" | grep -v -E "$IMGTMP") - > "$2" || true
  st=$(find "${NODECHK_IMGDIR:-$R/var/lib/ctrlz/image}" -mindepth 1 -maxdepth 1 -type d -name '.*.tmp-*' -mmin +10 2> /dev/null | head -3)
  [ -z "$st" ] || fail E IMAGE_DIRS "a temporary image directory is older than 10 minutes"
  ni=$(printf '%s\n' "$now" | grep -c -E "$IMG" || true)
  { [ "$ni" -ge 1 ] && [ "$ni" -le 3 ]; } || { fail E IMAGE_DIRS "there are $ni image directories, expected 1 to 3"; return 0; }
  if printf '%s\n' "$now" | grep -E "$IMG" | grep -q -v ' ctrlz-agent:ctrlz 2750$'; then fail E IMAGE_DIRS 'an image directory is not ctrlz-agent:ctrlz 2750'; fi
  top=$(printf '%s\n' "$now" | grep -E "$IMG" | sed -E "$SEQ_OF_DIR" | sort -n | tail -1)
  top0=$(grep -E "$IMG" "$1" | sed -E "$SEQ_OF_DIR" | sort -n | tail -1)
  case $top0 in ''|*[!0-9]*) fail E IMAGE_DIRS 'the baseline holds no image directory'; return 0;; esac
  [ "$top" -ge "$top0" ] || fail E IMAGE_DIRS "the newest image directory ($top) is older than the baseline's newest ($top0)"
  cur=$(printf '%s' "${NODECHK_IMGCUR_VALUE:-$(readlink "$R/var/lib/ctrlz/image/current" 2> /dev/null)}" | sed -E 's#.*/##; s/^0*([0-9]+)(\.[0-9]+)?$/\1/' || true)
  [ "$cur" = "$top" ] || fail E IMAGE_DIRS "image/current points at '${cur:-nothing}', the newest image directory is $top"
}

# The nft compare is exact. Bundle 7 leaves the nftables package alone and adds the panel's addresses to Xray's deny set, which holds them already, so on a node
# without locations and without an Xray config not one line of the table differs (proof/nft-render.sh). Any difference is a finding.
nft_post() {
  local t b
  nftsave b7-post
  [ -n "$(ls "$S/nft-b7-pre" 2> /dev/null)" ] || { fail A NO_BASELINE 'nft-b7-pre is empty or missing'; return 0; }
  diff <(ls "$S/nft-b7-pre") <(ls "$S/nft-b7-post") > /dev/null || fail A NFT_TABLES_DIFF "the nft tables are not the baseline's"
  for t in "$S"/nft-b7-pre/*.txt; do
    b=$(basename "$t")
    [ -f "$S/nft-b7-post/$b" ] || continue
    if diff -q "$t" "$S/nft-b7-post/$b" > /dev/null 2>&1; then echo "NFT_SAME_$b"; else echo "NFT_DIFF_$b"; diff "$t" "$S/nft-b7-post/$b" 2>&1 | head -20; fail A NFT_DIFF "nft table $b changed"; fi
  done
}
need_baselines() {
  local f ok=1
  for f in $BASES; do [ -s "$S/$f" ] || { fail A NO_BASELINE "$f"; ok=0; }; done
  [ -n "$(ls "$S/nft-b7-pre" 2> /dev/null)" ] || { fail A NO_BASELINE nft-b7-pre/; ok=0; }
  [ "$ok" = 1 ]
}
# The two Unbounds and chrony are read without their process id: the agent restarts them on purpose (a changed chrony file, a replaced library), and such a restart
# is no reason to go back. What shows that one of them failed is NRestarts, Result, the units read and, for Unbound, the agent's unbound_down in the journal.
pids_now() {
  local u p
  for u in $B7_HEALTH_UNITS; do
    case $u in ctrlz-unbound*|chrony) p=-;; *) p=$(systemctl show -p MainPID --value $u 2> /dev/null);; esac
    echo "$u $p $(systemctl show -p NRestarts --value $u 2> /dev/null) $(systemctl show -p Result --value $u 2> /dev/null)"
  done
}
# agent_copy FILE MAXBYTES: a root-only copy, in $S/agent-file.read, of a file in a directory the agent account writes. What stands there is not trusted: a link or
# anything but a plain file is refused, and a FIFO swapped in after that test must not hold a root process for ever, so head opens the file itself inside `timeout`
# (as in kept5) and reads one byte more than allowed, so that an oversize file is seen.
agent_copy() {
  rm -f "$S/agent-file.read"
  [ -f "$1" ] && [ ! -L "$1" ] || return 1
  timeout 30 head -c $(($2 + 1)) -- "$1" > "$S/agent-file.read" 2> /dev/null && [ "$(wc -c < "$S/agent-file.read")" -le "$2" ]
}
# both Unbound configs say extended-statistics yes (bundle 7 renders them) or no (bundle 5 refuses "yes" as a changed pinned setting)
unbound_conf() { # unbound_conf yes|no
  local c n=0
  for c in identified free; do
    agent_copy "$R/etc/ctrlz/unbound/$c.conf" 1048576 && grep -q -E "^[[:space:]]*extended-statistics:[[:space:]]+$1[[:space:]]*$" "$S/agent-file.read" || { fail P UNBOUND_CONF "$c.conf is not a plain file that says extended-statistics: $1"; n=1; }
  done
  rm -f "$S/agent-file.read"
  return "$n"
}
kept_ok() { "$1" kept --dir "$2" --version "$3" > /dev/null 2>&1; }

# What a run that stopped left behind (an UNTOUCHED end, a lost read, a clock stop) would block every later run of the same signed bundle: pre refused its own old
# baselines, and arm read the old ROLLED_BACK marker as a rollback of this run. It is moved aside only on a node that is as it was before that run: bundle 5, floor
# 5 or 6 (node2 has 6 from bundle 6), no timer waiting, no rollback running or half done, every unit up. Anywhere else nothing is touched and a person looks.
# The files of the bundle 6 run carry b6 in their names and are left where they are.
clear_stopped_run() {
  local f u old t
  old=''
  for f in $BASES nft-b7-pre nft-b7-post b7-bound.ok upgrade7.epoch b7-timer.env b7-rollback.retries pids-b7.txt soak-b7.epoch; do [ -e "$S/$f" ] && old="$old $f"; done
  for f in "$S"/b7-ROLLED_BACK.* "$S"/b7-ROLLBACK-*; do [ -e "$f" ] && old="$old ${f##*/}"; done
  [ -n "$old" ] || return 0
  [ "$(b7_pair)" = 5/old ] && case $(b7_ver node) in 5|6) true;; *) false;; esac && [ -z "$(b7_pending)" ] && [ -z "$(b7_rb_services)" ] && [ ! -e "$S/b7-rollback.restoring" ] || return 1
  for u in $B7_HEALTH_UNITS; do [ "$(systemctl is-active "$u" 2> /dev/null)" = active ] || return 1; done
  t=$S/before-$(b7_now); while [ -e "$t" ]; do t=$t.1; done
  mkdir -m 700 "$t" || return 1
  for f in $old; do mv "$S/$f" "$t/$f" || return 1; done
  for f in $(b7_loaded); do systemctl stop "$f" > /dev/null 2>&1; done
  b7_guard_off || return 1
  # a shipped bundle 7 still in the store would be part of the new dirs baseline, and the ship makes that directory itself
  if [ -d "$R/var/lib/ctrlz/bundles/node/7" ]; then runuser -u ctrlz-agent -g ctrlz -- rm -rf "$R/var/lib/ctrlz/bundles/node/7" || return 1; fi
  rm -rf "$R/var/lib/ctrlz-stage" || return 1     # the ship's scratch, left when it stopped half way (b7-rollback.sh does the same)
  echo "STOPPED_RUN_CLEARED moved:$old"
}

case $M in
pre)
  clear_stopped_run || { echo 'BASELINE_EXISTS the files of an earlier run are there and the node is not as it was before it: read it'; exit 1; }
  for f in $BASES nft-b7-pre; do [ ! -e "$S/$f" ] || { echo "BASELINE_EXISTS $f"; exit 1; }; done
  units > "$S/units-pre-b7.txt"; listen > "$S/listen-pre-b7.txt"; dirs > "$S/dirs-pre-b7.txt"; cfg > "$S/cfg-pre-b7.txt"
  dnsunit > "$S/dnsunit-pre-b7.txt"; xstate > "$S/xray-state-pre-b7.txt"; extra > "$S/extra-pre-b7.txt"; nftsave b7-pre; b7_now > "$S/pre-b7.epoch"
  cat "$S/units-pre-b7.txt"; wc -l "$S/listen-pre-b7.txt" "$S/dirs-pre-b7.txt" | sed "s#$S/##"; grep -v '^id ' "$S/extra-pre-b7.txt"
  [ "$(grep -c ' active ' "$S/units-pre-b7.txt" || true)" = 8 ] || fail P NODE_NOT_HEALTHY 'not all eight units are active'
  # every read baseline must hold something: an empty one compares equal to an empty post read and the gate then judges nothing (bundle 5, B5I-02)
  e=''; for f in $BASES; do [ -s "$S/$f" ] || e="$e $f"; done
  [ -z "$e" ] || fail P NODE_NOT_HEALTHY "a baseline file is empty:$e"
  [ "$(grep -c -E "$IMG" "$S/dirs-pre-b7.txt" || true)" -ge 1 ] || fail P NODE_NOT_HEALTHY 'the dirs baseline holds no image directory'
  [ -s "$S/nft-b7-pre/inet_ctrlz_agent.txt" ] || fail P NODE_NOT_HEALTHY 'the nft baseline has no table inet ctrlz_agent'
  unbound_conf no || true
  [ "$bad" = 0 ] && echo NODECHK_PRE_B7
  closing
  ;;
kept5)
  # the kept copy of bundle 5 is what the rollback installs from, and bundle 7 verifies it first. This proves on a copy, before anything changes, that it will pass.
  # The store belongs to ctrlz-agent: it can swap the file at any moment, so root never runs or judges that path. The file is copied into a root-only directory,
  # and the COPY is hashed and run (R16 of the upgrade design: nothing the agent wrote is trusted). The read is bounded in size and time, so a huge file or a
  # FIFO put there cannot hold the run. head opens the file itself, inside `timeout`: with a `<` redirect this shell would open it, and an open of a FIFO that
  # was swapped in after the test above blocks for ever before timeout has started.
  V=$R/var/lib/ctrlz/bundles/node/7/bin/ctrlz-verify
  [ -d "$KEEP/5" ] && [ ! -L "$KEEP/5" ] || { echo 'KEPT5_BAD there is no kept copy of bundle 5'; exit 1; }
  T=$(mktemp -d "$S/kept.XXXXXX") || { echo KEPT5_BAD mktemp; exit 1; }
  trap 'rm -rf "$T"' EXIT
  mkdir "$T/5" && cp -a "$KEEP/5/." "$T/5/" && rm -f "$T/5/chrony.conf.prev" || { echo 'KEPT5_BAD the copy failed'; exit 1; }
  [ -f "$V" ] && [ ! -L "$V" ] || { echo 'KEPT5_BAD the shipped ctrlz-verify is not a plain file'; exit 1; }
  timeout 60 head -c 104857601 -- "$V" > "$T/verify" && [ "$(wc -c < "$T/verify")" -le 104857600 ] && chmod 700 "$T/verify" || { echo 'KEPT5_BAD the shipped ctrlz-verify could not be copied'; exit 1; }
  [ "$(sha256sum "$T/verify" 2> /dev/null | cut -c1-64)" = "$B7_NEW_VERIFY" ] || { echo 'KEPT5_BAD the shipped ctrlz-verify is not the built one'; exit 1; }
  "$T/verify" kept --dir "$T/5" --version 5; rc=$?
  [ "$rc" = 0 ] || { echo "KEPT5_BAD ctrlz-verify kept rc=$rc"; exit 1; }
  [ "$(sha256sum "$T/5/bin/ctrlz-node" 2> /dev/null | cut -c1-64)" = "$B7_OLD_NODE" ] || { echo 'KEPT5_BAD the kept ctrlz-node is not the running bundle 5'; exit 1; }
  echo KEPT5_OK
  ;;
pair)
  echo "PAIR $(b7_pair | tr '/' ' ')"
  ;;
units)
  d=''; for u in $B7_HEALTH_UNITS; do [ "$(systemctl is-active "$u" 2> /dev/null)" = active ] || d="$d $u"; done
  if [ -z "$d" ]; then echo UNITS_ACTIVE; else echo "UNIT_DOWN$d"; exit 1; fi
  ;;
guard)
  # 7 reads 5 s apart. A change at read i is a different handle hash; it is same-text when the stateless listing is equal across it (the heal loop).
  E=$(cat "$S/upgrade7.epoch" 2> /dev/null || echo 0)
  case $E in ''|*[!0-9]*|0) echo "NFT_GUARD_E_UNREAD upgrade7.epoch is missing or zero"; exit 1;; esac
  window() { # prints "<changes> <same-text changes>"
    local i hs=() ss=() ch=0 same=0
    for i in 0 1 2 3 4 5 6; do hs[$i]=$(handles); ss[$i]=$(stateless); [ "$i" = 6 ] || b7_sleep 5; done
    for i in 1 2 3 4 5 6; do
      if [ "${hs[$i]}" != "${hs[$((i - 1))]}" ]; then ch=$((ch + 1)); [ "${ss[$i]}" = "${ss[$((i - 1))]}" ] && same=$((same + 1)); fi
    done
    echo "$ch $same"
  }
  isloop() { [ "$2" -ge 2 ] || [ "$1" -ge 3 ]; }
  nf=$(b7_nft_alerts "$E")
  [ "$nf" != '?' ] || { echo 'NFT_GUARD_UNREAD journalctl failed'; exit 1; }
  [ "$nf" = 0 ] || { echo "NFT_FAILED $nf"; exit 1; }
  nft list table inet ctrlz_agent > /dev/null 2>&1 || { echo 'NFT_GUARD_UNREAD nft could not list table inet ctrlz_agent'; exit 1; }
  set -- $(window); ch=$1; same=$2
  if isloop "$ch" "$same"; then echo "NFT_HEAL_LOOP changes=$ch same-text=$same"; exit 1; fi
  if [ "$ch" = 0 ]; then echo NFT_GUARD_STEADY; exit 0; fi
  set -- $(window); ch2=$1; same2=$2
  if isloop "$ch2" "$same2"; then echo "NFT_HEAL_LOOP changes=$ch2 same-text=$same2 (second window)"; exit 1; fi
  if [ "$ch2" = 0 ]; then echo "NFT_REAPPLIED first-window-changes=$ch"; exit 2; fi
  echo "NFT_NOT_STEADY second-window-changes=$ch2"; exit 2
  ;;
nts)
  # until the NTS source is back: mode NTS with cookies, and the panel as the selected source (^*). At most 10 minutes.
  end=$(( $(b7_now) + 600 ))
  while :; do
    a=$(chronyc -N authdata 2> /dev/null | awk -v p="$PANEL_IP" '$1 == p && $2 == "NTS" && $9 + 0 > 0 {f = 1} END {print f + 0}')
    s=$(chronyc -N sources 2> /dev/null | awk -v p="$PANEL_IP" '$1 == "^*" && $2 == p {f = 1} END {print f + 0}')
    [ "$a" = 1 ] && [ "$s" = 1 ] && { echo NTS_BACK; exit 0; }
    [ "$(b7_now)" -lt "$end" ] || { echo "NTS_NOT_BACK authdata=$a selected=$s"; exit 1; }
    b7_sleep 10
  done
  ;;
pids)
  case ${2:-} in
  save) pids_now > "$S/pids-b7.txt"; b7_now > "$S/soak-b7.epoch"; echo PIDS_SAVED;;
  check)
    [ -s "$S/pids-b7.txt" ] || { echo PIDS_UNREAD; exit 1; }
    now=$(pids_now)
    d=$(printf '%s\n' "$now" | diff "$S/pids-b7.txt" - | grep '^>' | tr '\n' ';')
    n=$(printf '%s\n' "$now" | awk '$3 != 0 || $4 != "success" {print $1}' | tr '\n' ' ')
    if [ -z "$d" ] && [ -z "$n" ]; then echo PIDS_STEADY; else echo "PIDS_CHANGED restarted=[$d] not-clean=[$n]"; exit 1; fi;;
  *) echo 'usage: b7-nodechk.sh pids save|check'; exit 2;;
  esac
  ;;
spool)
  # the upload check, node side: query logs and counters leave the spool once the panel accepted them, so nothing stays older than 10 minutes and nothing lands in bad/
  E=${2:?epoch}
  old=$(find "$R/var/lib/ctrlz/spool/log" "$R/var/lib/ctrlz/spool/cnt" -type f -mmin +10 2> /dev/null | wc -l)
  all=$(find "$R/var/lib/ctrlz/spool/log" "$R/var/lib/ctrlz/spool/cnt" -type f 2> /dev/null | wc -l)
  sbad=$(find "$R/var/lib/ctrlz/spool/bad" -type f 2> /dev/null | wc -l)
  jo=$(journalctl -u ctrlz-agent --since "@$E" --no-pager 2> /dev/null) || { echo 'SPOOL_UNREAD journalctl failed'; exit 1; }
  al=$(printf '%s\n' "$jo" | grep -c -E 'alert code=(spool_stuck|spool_bad_file|spool_off|spool_overrun)' || true)
  if [ "$old" = 0 ] && [ "$sbad" = 0 ] && [ "$al" = 0 ]; then echo "SPOOL_DRAINED files=$all"; else echo "SPOOL_STUCK old=$old bad=$sbad alerts=$al files=$all"; exit 1; fi
  ;;
post)
  MODE=${2:?b7 or old}; VF=${3:?version}; BV=${4:?binary version}
  [ "${5:-}" = rollback ] && ROLLBACK=1
  if ! need_baselines; then closing; fi
  # wait for the node to settle before it is compared: the kernel keeps the old table until the new agent applied its own
  settle > "$S/settle.out"; sr=$?
  cat "$S/settle.out"; [ "$sr" = 0 ] || fail P NOT_SETTLED "$(cat "$S/settle.out")"
  floor=$(b7_ver node); run=$(b7_running)
  bn=$(b7_sha usr/local/bin/ctrlz-node); bv=$(b7_sha usr/local/sbin/ctrlz-verify)
  bver=$("$R/usr/local/bin/ctrlz-node" version 2>&1 | head -1); echo "binary: $bver floor=$floor running=$run"
  case $MODE in
  b7)
    [ "$floor" = "$VF" ] && [ "$(b7_ver node.running)" = "$VF" ] || fail P VERSION_NOT_B7 "versions/node is '$floor', node.running '$(b7_ver node.running)', not $VF"
    case "$bver" in *"$BV"*) ;; *) fail P VERSION_NOT_B7 "the binary version is not $BV";; esac
    [ "$bn" = "$B7_NEW_NODE" ] || fail P BINARY_NOT_B7 "ctrlz-node is not the built bundle 7"
    [ "$bv" = "$B7_NEW_VERIFY" ] || fail P BINARY_NOT_B7 "ctrlz-verify is not the built bundle 7"
    ;;
  old)
    [ "$run" = "$VF" ] || fail P VERSION_NOT_B5 "the running version is '$run', not $VF"
    [ "$bn" = "$B7_OLD_NODE" ] || fail P BINARY_NOT_B5 "ctrlz-node is not the bundle 5 binary"
    [ "$bv" = "$B7_OLD_VERIFY" ] || fail P BINARY_NOT_B5 "ctrlz-verify is not the bundle 5 binary"
    ;;
  *) fail P USAGE "unknown mode $MODE";;
  esac
  for u in $B7_HEALTH_UNITS; do [ "$(systemctl is-active "$u" 2> /dev/null)" = active ] || fail P UNIT_DOWN "$u is not active"; done
  for u in $B7_HEALTH_UNITS; do
    n=$(systemctl show -p NRestarts --value "$u" 2> /dev/null); r=$(systemctl show -p Result --value "$u" 2> /dev/null)
    [ "${n:-0}" = 0 ] && [ "${r:-success}" = success ] || fail P UNITS_RESTARTED "$u NRestarts=$n Result=$r"
  done
  listen | diff "$S/listen-pre-b7.txt" - > /dev/null || fail P LISTEN_CHANGED 'listeners changed'
  dirs_gate "$S/dirs-pre-b7.txt" "$S/dirs.diff"
  grep '^[<>]' "$S/dirs.diff" | LC_ALL=C sort > "$S/dirs.changed" || true
  # the agent's upgrade directory is new on node1 and was there before on node2 (bundle 6 made it, and its way back kept it): the baseline says which
  upg_dir='/var/lib/ctrlz/upgrade ctrlz-agent:ctrlz 700'; had_upg=0; grep -q '^/var/lib/ctrlz/upgrade ' "$S/dirs-pre-b7.txt" && had_upg=1
  if [ "$MODE" = b7 ]; then
    { echo '> /var/lib/ctrlz/bundles/node/7 ctrlz-agent:ctrlz 700'; [ "$had_upg" = 1 ] || echo "> $upg_dir"; } | LC_ALL=C sort > "$S/dirs.expect"
    dirs | grep -q -x -F "$upg_dir" || fail E DIRS_DIFF "$upg_dir is not there"
  else
    : > "$S/dirs.expect"
    # after a way back node1 keeps the directory this bundle made; only that exact line is not a difference
    if [ "$had_upg" = 0 ]; then grep -v -x -F "> $upg_dir" "$S/dirs.changed" > "$S/dirs.changed.new" || true; mv "$S/dirs.changed.new" "$S/dirs.changed"; fi
  fi
  diff "$S/dirs.expect" "$S/dirs.changed" > /dev/null || fail E DIRS_DIFF "the changed directories are not the expected ones: $(tr '\n' ';' < "$S/dirs.changed")"
  if [ "$MODE" = b7 ]; then
    unbound_conf yes || true
    # the dns unit of bundle 7 has a memory ceiling (75 % of RAM) and apply.sh writes GOMEMLIMIT (60 % of RAM) into a drop-in
    kb=$(sed -n 's/^MemTotal:[[:space:]]*\([0-9][0-9]*\) kB$/\1/p' "$R/proc/meminfo" 2> /dev/null)
    mm=$(systemctl show ctrlz-dns -p MemoryMax --value 2> /dev/null); envl=$(systemctl show ctrlz-dns -p Environment --value 2> /dev/null)
    oom=$(systemctl show ctrlz-dns -p OOMScoreAdjust --value 2> /dev/null); oom0=$(sed -n 's/^OOMScoreAdjust=//p' "$S/dnsunit-pre-b7.txt")
    want=$(( ${kb:-0} * 1024 / 4 * 3 ))
    case $mm in ''|*[!0-9]*) fail A DNS_UNIT_CHANGED "MemoryMax is '$mm', not a number";;
    *) awk -v a="$mm" -v b="$want" 'BEGIN { d = a - b; if (d < 0) d = -d; exit !(b > 0 && d <= b / 100) }' || fail A DNS_UNIT_CHANGED "MemoryMax is $mm, not about 75 % of the memory";; esac
    case " $envl " in *" GOTRACEBACK=none "*) ;; *) fail A DNS_UNIT_CHANGED 'Environment has no GOTRACEBACK=none';; esac
    case " $envl " in *" GOMEMLIMIT=$(( ${kb:-0} * 60 / 100 / 1024 ))MiB "*) ;; *) fail A DNS_UNIT_CHANGED 'Environment has no GOMEMLIMIT of 60 % of the memory';; esac
    [ "$oom" = "$oom0" ] || fail A DNS_UNIT_CHANGED "OOMScoreAdjust changed from $oom0 to $oom"
    # the one new sysctl of this release; apply.sh loads it with `sysctl -p`
    [ "$(cat "$R/proc/sys/net/core/netdev_max_backlog" 2> /dev/null)" = 16384 ] || fail A SYSCTL_NOT_APPLIED 'net.core.netdev_max_backlog is not the 16384 of 60-ctrlz.conf'
    [ "$(stat -c '%a %U:%G' "$R/var/lib/ctrlz-upgrade" 2> /dev/null)" = '710 root:ctrlz' ] || fail E UPGRADE_KEEP_DIFF '/var/lib/ctrlz-upgrade is not root:ctrlz 0710'
    [ "$(ls "$KEEP" 2> /dev/null | tr '\n' ' ')" = '5 7 ' ] && [ "$(stat -c '%a %U:%G' "$KEEP" 2> /dev/null)" = '700 root:root' ] || fail E UPGRADE_KEEP_DIFF 'the kept copies are not "5 7" root 0700'
    # both copies must pass before the timer is disarmed: without them there is no way back once the node is accepted
    for v in 5 7; do kept_ok "$R/usr/local/sbin/ctrlz-verify" "$KEEP/$v" "$v" || fail P KEPT_BAD "ctrlz-verify kept refuses the kept copy of bundle $v"; done
    [ "$(systemctl is-active ctrlz-upgrade.path 2> /dev/null)" = active ] && [ "$(systemctl is-enabled ctrlz-upgrade.path 2> /dev/null)" = enabled ] || fail E UPGRADE_UNITS_BAD 'ctrlz-upgrade.path is not active and enabled'
    st=$(systemctl is-active ctrlz-upgrade.service 2> /dev/null); [ "$st" = inactive ] || fail E UPGRADE_UNITS_BAD "ctrlz-upgrade.service is $st"
    [ ! -e "$R/var/lib/ctrlz/upgrade/request" ] && [ ! -e "$R/var/lib/ctrlz-upgrade/inflight" ] || fail E UPGRADE_UNITS_BAD 'an upgrade request or an upgrade in flight exists'
    [ -d "$R/var/lib/ctrlz/bundles/node/5" ] || fail E STORE_NODE5_MISSING 'the kept bundle 5 is gone from the store'
    aa=$(aa-status 2> /dev/null | awk '/profiles are in enforce mode/{f=1; next} /^[0-9]+ profiles/{f=0} f') || true
    printf '%s\n' "$aa" | grep -q -E '^ +unbound$' || fail A APPARMOR_NOT_ENFORCED 'AppArmor does not enforce unbound'
    printf '%s\n' "$aa" | grep -q -E '^ +/usr/sbin/chronyd$' || fail A APPARMOR_NOT_ENFORCED 'AppArmor does not enforce chronyd'
    xstate | diff "$S/xray-state-pre-b7.txt" - > /dev/null || fail E XRAY_STATE_FILE_BAD 'the Xray state files differ from the baseline (mode, owner)'
    # 8 MiB is what the agent itself reads of this file at most (internal/xray maxStateFile). Not a lost read: its own word
    if agent_copy "$R/var/lib/ctrlz/xray/state.json" 8388608; then
      [ "$(grep -c '"restore' "$S/agent-file.read" || true)" = 0 ] || fail E XRAY_RESTORE_DEBT_AFTER 'state.json has a key that begins with restore'
    else
      fail E XRAY_STATE_NOT_READABLE 'state.json is not a plain file of at most 8 MiB that can be read'
    fi
    rm -f "$S/agent-file.read"
  else
    unbound_conf no || true
    # in the rollback read this is a note: it opens no door to the outside, but it is a root unit that nothing of bundle 5 stands behind
    if [ "$(systemctl is-active ctrlz-upgrade.path 2> /dev/null)" = active ] || [ "$(systemctl is-enabled ctrlz-upgrade.path 2> /dev/null)" = enabled ] || [ "$(systemctl is-enabled ctrlz-upgrade.service 2> /dev/null)" = enabled ]; then
      fail A UPGRADE_UNITS_LEFT "bundle 7's ctrlz-upgrade units are still enabled or active"
    fi
    # The way back keeps the GOMEMLIMIT drop-in that apply.sh writes in every mode: node1 gets it then, node2 has had it since bundle 6's way back. That one value,
    # of exactly 60 % of the memory, is not a difference on either node; anything else of the unit is.
    kb=$(sed -n 's/^MemTotal:[[:space:]]*\([0-9][0-9]*\) kB$/\1/p' "$R/proc/meminfo" 2> /dev/null)
    nolimit() { sed -e "s/ \{0,1\}GOMEMLIMIT=$(( ${kb:-0} * 60 / 100 / 1024 ))MiB//" -e 's/^Environment= /Environment=/' -e '/^Environment=$/d'; }
    diff <(nolimit < "$S/dnsunit-pre-b7.txt") <(dnsunit | nolimit) > /dev/null || fail A DNS_UNIT_CHANGED 'ctrlz-dns MemoryMax, Environment or OOMScoreAdjust differ'
  fi
  extra | diff "$S/extra-pre-b7.txt" - > "$S/extra.diff" || fail E EXTRA_DIFF "slots, packages, users or xray.allow changed: $(grep '^[<>]' "$S/extra.diff" | tr '\n' ';')"
  nft_post
  [ "$(find "$R/var/lib/ctrlz" -name 'state.bin.corrupt*' 2> /dev/null | wc -l)" = 0 ] || fail E STATE_CORRUPT 'a state.bin.corrupt exists'
  [ "$(find "$R/var/lib/ctrlz/spool/bad" -type f 2> /dev/null | wc -l)" = 0 ] || fail E SPOOL_BAD 'a spool/bad file exists'
  off=$(chronyc tracking 2> /dev/null | awk '/System time/{print $4}'); echo "clock offset ${off:-?} s"
  awk -v x="${off:-99}" 'BEGIN{exit !(x+0<1)}' || fail E CLOCK_OFFSET "the clock offset is ${off:-unread} s"
  closing
  ;;
*) echo 'usage: b7-nodechk.sh pre|kept5|post|pair|units|guard|nts|pids|spool'; exit 2;;
esac
