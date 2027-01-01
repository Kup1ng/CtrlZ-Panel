#!/usr/bin/env bash
# What the scenarios `nodesfirst` and `firstcat` do to the two nodes of `adopt` as the owner's live ones had it done to
# them: the node bundle of the run put into the agent's store and installed by the running build, Xray installed with no
# config, a reboot, and the small helpers these need. Sourced by a step file after adoptnodes.sh and adoptlib.sh, whose
# adopt_ask and adopt_fact they call; the directory of a case is adopt/CASE under the log directory.
# shellcheck disable=SC2034

# The units the night's kit calls a healthy node (B6_HEALTH_UNITS of the bundle 6 kit).
NF_UNITS="ctrlz-agent ctrlz-dns ctrlz-proxy ctrlz-block ctrlz-xrayctl ctrlz-unbound ctrlz-unbound-free chrony"
# The lab's Xray exit, on the client machine, as `secrecy` places it.
NF_EXIT=11.77.0.41
NF_EXIT_PORT=1080
nf_seq() {
  local n
  n=$(state_get nf_seq)
  n=$((${n:-0} + 1))
  state_set nf_seq "$n"
  printf '%s' "$n"
}
nf_client_time() { vm client date +%s; }
nf_row() { # FILE FIELDS...: one tab-separated row of the case
  local f=$1
  shift
  { printf '%s' "$1"; shift; printf '\t%s' "$@"; printf '\n'; } >>"$OUT/adopt/$ADOPT_CASE/$f"
}
# nf_prefixed FILE FIELDS...: the rows of standard input, each behind the fields.
nf_prefixed() {
  local f=$1
  shift
  awk -v p="$(printf '%s\t' "$@")" 'NF { sub(/\r$/, ""); print p $0 }' >>"$OUT/adopt/$ADOPT_CASE/$f"
}
# nf_case CASE: the directory and the facts of a case, with no prober.
nf_case() {
  ADOPT_CASE=$1
  mkdir -p "$OUT/adopt/$ADOPT_CASE"
  : >"$OUT/adopt/$ADOPT_CASE/facts.txt"
}
# nf_customer METHOD PATH [JSON]: the customer's own call, in the session from before.
nf_customer() {
  local API_HOST=$PANEL_HOST API_JAR=$WORK/before.jar
  api_ok "$@"
}
# nf_exit_state: what a run that never saw the exit at work needs: what the old panel shows of each node's config, the
# nodes' Xray units, what ctrlz-xrayctl said of the configs it was given and the connections the exit counted, by port.
nf_exit_state() {
  local r API_HOST='' API_JAR='' # the admin's session, not the customer's
  admin_relogin || true
  for r in $SC_NODES; do
    log "the Xray configs of $r as the panel shows them:"
    api GET "/nodes/$(state_get "node_id_$r")/xray-configs" | jq -r '.items[]? |
      "\(.tag) enabled=\(.enabled) priority=\(.priority) state=\(.state.state) healthy=\(.state.healthy) error=\(.state.error // "-")"' >&2 || true
    log "the Xray units of $r, and what ctrlz-xrayctl said:"
    fault_xray_units "$r"
    vm "$r" 'sudo -n journalctl -u ctrlz-xrayctl -n 15 --no-pager -o cat | cut -c1-200' | out_redact >&2 || true
  done
  log "the connections the exit counted, by port, and its own messages:"
  vm client "sort $RD/exit.count | uniq -c; tail -n 20 $RD/exit.log" >&2 || true
}
# step_nf_xray: Xray installed on both nodes with no config for it, which is what the live nodes are (D141, D209). A node with
# a release installed keeps one slot running with an empty set, so every change below, the first ones too, meets that slot.
step_nf_xray() {
  local f v r
  nf_case xray
  # The old panel holds no Xray bundle: the lab's, signed under its root, is taken as the node bundle of `adopt` is.
  f=$(ls "$REL"/bundles/xray-[0-9]*.ctrlz | sort -V | tail -n 1)
  admin_relogin
  ag panel inbox open
  v=$(import_file "$f" xray)
  ag panel inbox close
  adopt_fact xray_import "$(cut -f2 <<<"$v")"
  [[ $(cut -f2 <<<"$v") =~ ^(staged|active)$ ]] || { log "the old panel did not take the xray bundle: $v"; return 1; }
  fault_xray node1 node2
  # Bundle 5's ctrlz-xrayctl sees the list of allowed Xray builds as it was when the unit started, and this fetch wrote it
  # later: it would refuse every config as "release is not allowed" (Plan.md D197). The unit was restarted by hand on
  # both live nodes. The new build sees the list change and needs none.
  for r in $SC_NODES; do
    vm "$r" 'sudo -n systemctl restart ctrlz-xrayctl' || { log "ctrlz-xrayctl of $r did not restart"; return 1; }
  done
}
# The node bundles of the lab's releases. Each number of the node bundle is the same binaries, built for the lab's own
# upgrade steps.
# nf_packed_bundle PACK: the node bundle a panel pack of the lab's release carries, unpacked.
nf_packed_bundle() {
  local p d=$WORK/nf-bundles
  mkdir -p "$d"
  p=$(tar -tf "$REL/$1" | grep -E '(^|/)node-[0-9]+\.ctrlz$') || { log "$1 holds no node bundle"; return 1; }
  [ "$(wc -l <<<"$p")" = 1 ] || { log "$1 holds more than one node bundle"; return 1; }
  [ -f "$d/$p" ] || tar -C "$d" -xf "$REL/$1" "$p"
  printf '%s' "$d/$p"
}
nf_first_bundle() { nf_packed_bundle panel.ctrlz; }
# The one the lab's second release carries for the upgrade step of the other scenarios, two numbers above the first.
nf_third_bundle() { nf_packed_bundle panel-next.ctrlz; }
nf_second_bundle() {
  local f
  f=$(ls "$REL"/bundles/node-[0-9]*.ctrlz | sort -V | tail -n 1) && [ -n "$f" ] || { log "the release holds no second node bundle"; return 1; }
  printf '%s' "$f"
}
nf_version_of() { sed -n 's/.*node-\([0-9][0-9]*\)\.ctrlz$/\1/p' <<<"$1"; }
# nf_ship ROLE VERSION FILE: the signed bundle put into the agent's store, with the owner and the modes the night's ship
# gives it. Prints the SHA-256 of its ctrlz-node and of its ctrlz-verify.
nf_ship() {
  vm "$1" "mkdir -p $RD"
  vm_put "$1" "$3" "$RD/node.ctrlz"
  vms "$1" "$RD/node.ctrlz" "$2" <<'SH'
set -e
# The ssh user's home, where this starts, is closed to the agent's user: GNU find fails when it cannot return there.
cd /
st=/var/lib/ctrlz-stage
rm -rf "$st"
install -d -m 0755 "$st"
install -m 0644 "$1" "$st/bundle.tar"
rm -f "$1"
runuser -u ctrlz-agent -g ctrlz -- sh -ec '
  umask 077
  mkdir -p "$(dirname "$1")"
  mkdir "$1"
  tar -C "$1" -xf "$2" --no-same-owner --no-same-permissions
  find "$1" -type d -exec chmod 0700 {} +
  find "$1" -type f -exec chmod 0644 {} +
  chmod 0755 "$1/bin/ctrlz-node" "$1/bin/ctrlz-verify" "$1/packaging/install/apply.sh" "$1/packaging/install/node.sh"
' sh "/var/lib/ctrlz/bundles/node/$2" "$st/bundle.tar"
rm -rf "$st"
printf '%s %s\n' "$(sha256sum "/var/lib/ctrlz/bundles/node/$2/bin/ctrlz-node" | cut -c1-64)" \
  "$(sha256sum "/var/lib/ctrlz/bundles/node/$2/bin/ctrlz-verify" | cut -c1-64)"
SH
}
# nf_put ROLE VERSION FILE: nf_ship, with what it printed as the facts of the case.
nf_put() {
  local line sha verify
  line=$(nf_ship "$1" "$2" "$3")
  read -r sha verify <<<"$line"
  adopt_fact bundle_sha "$sha"
  adopt_fact bundle_verify "$verify"
}
# nf_run_upgrade ROLE VERSION: `ctrlz-node upgrade` of the running build in its own bounded unit, as the night runs it. Prints
# the unit's exit status.
nf_run_upgrade() {
  local rc=0
  vms "$1" "$2" <<'SH' 2>&1 | out_redact >"$OUT/adopt/$ADOPT_CASE/upgrade.out" || rc=$?
r=0
systemd-run --unit="ctrlz-upgrade-$1" --wait --collect --property=Type=oneshot --property=TimeoutStartSec=600 \
  --property=TimeoutStopSec=180 /usr/local/bin/ctrlz-node upgrade "$1" || r=$?
journalctl -u "ctrlz-upgrade-$1" --no-pager -o cat | tail -n 25 | cut -c1-200
exit "$r"
SH
  printf '%s' "$rc"
}
# nf_serving ROLE SECONDS: the node answers the customer's block again.
nf_serving() {
  local end got
  end=$(($(now) + $2))
  while :; do
    got=$(adopt_ask "$1" "srv$(nf_seq)-$1.blk.$FAULT_SUFFIX")
    [ "$got" != $'NOERROR\t0.0.0.0' ] || return 0
    if [ "$(now)" -ge "$end" ]; then
      log "$1 did not answer by the customer's rule again in $2 s; it last answered: ${got//$'\t'/ }, and its units are:"
      vm "$1" "for u in $NF_UNITS; do echo \"\$u \$(systemctl is-active \$u)\"; done" >&2 || true
      return 1
    fi
    sleep 2
  done
}
# nf_running ROLE: the release the node runs, as nf_state reads it.
nf_running() {
  vms "$1" <<'SH'
r=$(sed -n 1p /etc/ctrlz/versions/node.running 2>/dev/null)
[ -n "$r" ] || r=$(sed -n 1p /etc/ctrlz/versions/node)
printf '%s' "$r"
SH
}
nf_boot_id() { vm "$1" cat /proc/sys/kernel/random/boot_id 2>/dev/null; }
nf_reboot() { # ROLE
  local was got end
  end=$(($(now) + 600))
  was=$(nf_boot_id "$1") || was=
  [ -n "$was" ] || { log "no boot id of $1 was read before the reboot"; return 1; }
  vm "$1" 'sudo -n systemctl reboot' >/dev/null 2>&1 || true
  until got=$(nf_boot_id "$1") && [ -n "$got" ] && [ "$got" != "$was" ]; do
    [ "$(now)" -lt "$end" ] || { log "$1 did not come back from the reboot"; return 1; }
    sleep 5
  done
}
# nf_bundle_dir ROLE: the directory of the agent's node bundles as a live node has it from a bundle it once fetched, as
# that fetch leaves it: 0700 with no set-group-ID bit (bundledl). Left to nf_ship it would be 2700 under its setgid parent,
# and every directory below it with it.
nf_bundle_dir() {
  vms "$1" <<'SH'
# The ssh user's home, where this starts, is closed to the agent's user.
cd /
runuser -u ctrlz-agent -g ctrlz -- sh -ec 'd=/var/lib/ctrlz/bundles/node; mkdir -p "$d"; chmod 0700 "$d"; chmod g-s "$d"'
SH
}
