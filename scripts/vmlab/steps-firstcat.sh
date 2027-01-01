#!/usr/bin/env bash
# The scenario `firstcat` (p6-ops 11.6.1; docs/runbooks/first-catalogue.md, NR11): the first catalogue night, rehearsed. It
# starts from what `adopt` leaves and in the order of D210: the old panel with its two nodes on node bundle 5 (adoptlib.sh and
# adoptnodes.sh), Xray with no config, node2 and then node1 on the node bundle of this run (nodeslib.sh), the hold of D109 on
# the old panel, then `adopt`; after it the base of real size by the night's own words (scripts/night/firstcat.sh), its ways
# back, and every bad bundle. firstcatlib.sh holds what the steps use. This file and its libraries write down and judge
# nothing; the judge is internal/vmlab/firstcat_judge_test.go.
#
# Each case's evidence is under adopt/CASE, which a new run clears (infra.sh): facts.txt, where `start_*` is the state the case
# began in (fc_begin proves it is the one the case needs) and `end_*` the one it left, and the words' output as NAME.txt.
# One series of a client that asks both nodes every second on each protocol runs from the end of `profile` to `numbers`, in
# adopt/run/dns.tsv.
# shellcheck disable=SC2034

SC_NODES="node1 node2"
SC_FREE=0
# The panel of `adopt`, whose conversion this repeats: 6 GiB and 50 GB.
MEM[panel]=6144
DISK[panel]=50G

. "$(dirname "${BASH_SOURCE[0]}")/faultlib.sh"
. "$(dirname "${BASH_SOURCE[0]}")/adoptnodes.sh"
. "$(dirname "${BASH_SOURCE[0]}")/adoptlib.sh"
. "$(dirname "${BASH_SOURCE[0]}")/nodeslib.sh"
. "$(dirname "${BASH_SOURCE[0]}")/firstcatlib.sh"

# ---- the start, as the owner's servers will stand --------------------------------------------------------------------------
# node2 and then node1 to the node bundle of this run, as `nodesfirst` rehearses it.
step_fc_node_release() {
  local f v r line rc
  fc_case node-release
  f=$(nf_first_bundle)
  v=$(nf_version_of "$f")
  adopt_fact version "$v"
  for r in node2 node1; do
    adopt_fact "${r}_was" "$(nf_running "$r")"
    fc_need "${r}_was" "$(state_get adopt_node_version)"
    nf_bundle_dir "$r"
    line=$(nf_ship "$r" "$v" "$f")
    adopt_fact "${r}_bundle" "$line"
    rc=$(nf_run_upgrade "$r" "$v")
    cp "$OUT/adopt/node-release/upgrade.out" "$OUT/adopt/node-release/upgrade-$r.out"
    adopt_fact "${r}_upgrade_exit" "$rc"
    nf_serving "$r" 300
    fault_heartbeat "$r"
    adopt_fact "${r}_runs" "$(nf_running "$r")"
    fc_need "${r}_runs" "$v"
  done
}

# fc_claim_blocks: both nodes answer the panel's claimed address by the customer's rules, the one for the lab's zone and the one
# for the name the night's probe asks.
fc_claim_blocks() {
  local n got
  for n in "claim$(nf_seq).blk.$FAULT_SUFFIX" example.org; do
    got=$(fc_panel "dig +time=2 +tries=1 +short $n A @\$D1; dig +time=2 +tries=1 +short $n A @\$D2") || true
    # The last wrong answer, for a run that never got the right one.
    [ "$got" = $'0.0.0.0\n0.0.0.0' ] || { printf '%s\n%s\n' "$n" "$got" >"$OUT/adopt/profile/claim-last.txt"; return 1; }
  done
}
# fc_claim ENDPOINT: the panel's address joins the customer's Endpoint as the owner's does (Q2 of night-runs.md): the claim
# link's own call, made on the panel server. An authorized address is not enough, for Plain DNS goes by claims alone (D82).
# The link is a secret and goes on standard input.
fc_claim() {
  local link code
  link=$(nf_customer POST "/endpoints/$1/claim-link:rotate" '{}' | jq -r '.url // empty')
  link=${link##*/}
  [ -n "$link" ] || { log "the Endpoint got no claim link"; return 1; }
  secret_add "$link"
  code=$(printf '{"link":"%s","confirm":true}' "$link" |
    vm panel "curl -4 -sk --max-time 20 --interface $FC_CLAIM --resolve $CLAIM_HOST:443:${IP4[panel]} -H 'Content-Type: application/json' --data-binary @- -o /dev/null -w '%{http_code}' https://$CLAIM_HOST/api/v1/public/claim-link") || code=000
  [[ $code =~ ^2 ]] || { log "the claim from the panel was answered $code"; return 1; }
}
# The customer of `adopt` saves what the night's four proofs ask about, on the old panel, where none of it acts yet: the probe
# service on Block, the filter Government and a Default Rule that redirects; and the runbook's custom rule that blocks the name
# the night's probe asks every second, which acts at once. Then the panel's claimed address, and the
# client's series, which runs from here to `numbers`.
step_fc_profile() {
  local p slug id
  fc_case profile
  admin_relogin
  adopt_session_before
  p=$(state_get fault_profile_1)
  slug=$(cat "$REL/firstcat/probe-service")
  adopt_fact service "$slug"
  nf_customer PUT "/profiles/$p/services/$slug" '{"enabled":true,"action":"block"}' >/dev/null
  nf_customer PUT "/profiles/$p/filters/government" '{"enabled":true}' >/dev/null
  nf_customer POST "/profiles/$p/rules" '{"patterns":["example.org"],"action":"block"}' >/dev/null
  nf_customer PATCH "/profiles/$p/options" \
    "$(jq -cn --arg a "$FC_REDIRECT" '{default_rule:{action:"redirect",target:{kind:"ip",ipv4:$a}}}')" >/dev/null
  id=$(nf_customer GET /endpoints | jq -r '.items[0].id // empty')
  [ -n "$id" ] || { log "the customer has no Endpoint"; return 1; }
  fc_routes
  fc_claim "$id" || return 1
  vm panel 'command -v dig >/dev/null' || { log "the panel machine has no dig, which the night's words ask with"; return 1; }
  fc_put_words panel
  adopt_policy >"$OUT/adopt/profile/policy.tsv"
  fc_poll 120 fc_claim_blocks || { log "the nodes do not answer the panel's claimed address by the customer's rules"; return 1; }
  adopt_fact claim holds
  fc_dns_plan
  adopt_dns_wait 600 fc_dns_right || { log "the nodes never answered every question of the plan right"; return 1; }
  adopt_dns_start run
}

# The hold of D109, whole, on the old panel.
step_fc_hold() {
  trap 'fc_on_failure fc_series_save' EXIT
  fc_case hold
  ag panel hold-state | sed 's/^/start_/' >>"$OUT/adopt/hold/facts.txt"
  # A hold that takes nothing away would rehearse nothing.
  fc_need start_hold_rights 9
  ag panel hold
  ag panel hold-state | sed 's/^/end_/' >>"$OUT/adopt/hold/facts.txt"
  fc_need end_hold_rights 0
  fc_need end_hold_classes 6
  fc_need end_hold_classes_on 0
  fc_need end_hold_inbox "root:65532 750"
}

# fc_put_bundles: the six files of the lab's release on the panel, where the night and the bad bundles take them from.
fc_put_bundles() {
  local f
  vm panel "mkdir -p $RD/firstcat"
  for f in held first second buildfail wrong-key expired; do
    vm_put panel "$REL/firstcat/$f.ctrlz" "$(fc_file "$f")"
    adopt_fact "sha_$f" "$(fc_sha "$f")"
  done
  # The key id of the offline catalogue key, from its public half: what `bundle verify` must name for the night's file.
  adopt_fact catalog_keyid "$(cat "$REL/firstcat/catalog-keyid")"
  # The converted panel must still hold that id in its list of offline signers (section 2 step 7): without it `bundle verify`
  # passes and the worker refuses the file.
  adopt_fact catalog_key_listed "$(vm panel 'cat /etc/ctrlz/trust/catalog-keys.json' | jq -r --arg k "$(cat "$REL/firstcat/catalog-keyid")" '[.offline[] | select(. == $k)] | length')"
}
# The conversion. The hold shows as drift, which `adopt prepare` must refuse until the operator accepts it by its hash.
step_fc_convert() {
  local d hash
  trap 'fc_on_failure fc_series_save' EXIT
  fc_case convert
  d=$OUT/adopt/convert
  step_release
  ag panel wait-nodes "${IP4[node1]}" "${IP4[node2]}" || log "the two nodes are not both there before prepare"
  adopt_tool drift prepare "$RD/panel.ctrlz"
  fc_need drift_exit 9
  grep -q drift_unaccepted "$d/drift.out" || { log "adopt prepare did not refuse the hold as drift"; return 1; }
  # The operator reads the list before he hands the hash back: a right that the hold did not take is not accepted unread.
  [ "$(fc_listed_drift "$d/drift.out")" = "$(fc_hold_drift)" ] || { log "the drift is not the nine rights of the hold and nothing else"; return 1; }
  hash=$(sed -n 's/^drift sha256: \([0-9a-f]\{64\}\)\r*$/\1/p' "$d/drift.out" | tail -n 1)
  [ -n "$hash" ] || { log "adopt prepare printed no drift hash"; return 1; }
  adopt_fact drift_sha256 "$hash"
  adopt_tool prepare prepare "$RD/panel.ctrlz" --accept-drift "$hash"
  fc_need prepare_exit 0
  adopt_tool start start "$RD/panel.ctrlz"
  adopt_wait
  fc_need status_exit 0
  adopt_secrets /srv/ctrlz/secrets
  adopt_settle
  adopt_peers
  admin_relogin
  fc_state end
  fc_need end_hold_rights 0
  fc_need end_hold_classes_on 0
  fc_need end_hold_inbox "root:65532 750"
  fc_put_bundles
  fc_need catalog_key_listed 1
}

# Backups on the converted panel, which the night takes one of first.
step_fc_backup() {
  fc_case backup
  upgrade_backup
  fc_word backup "typed_run night_backup"
  fc_need backup_exit 0
}

# ---- what the day before reads ---------------------------------------------------------------------------------------------
fc_reading() { adopt_fact "stop_$1" "$(fc_panel reading_stop)"; } # LABEL
# Section 5: the reading "stop" with an exit config on no node, on one and on both, and with a Redirect to a location saved and
# no config, with what a client gets of that name. All of it is taken back, so that the night begins as it must.
step_fc_day_reading() {
  local loc
  trap 'fc_exit_stop || true' EXIT
  fc_begin day-reading - before
  adopt_fact rows "$(fc_panel reading_rows)"
  fc_word day reading_day
  fc_reading none
  fc_exit_start
  fc_config_add node1
  fc_reading one
  fc_config_add node2
  fc_reading both
  adopt_session_before
  loc=$(fc_location)
  fc_rule_save "$loc"
  fc_reading saved_configured
  fc_config_drop
  fc_reading saved
  sleep 30
  fc_see day
  fc_rule_drop
  fc_exit_stop
  fc_reading back
  fc_state end
}

# ---- every bad bundle --------------------------------------------------------------------------------------------------------
# A file that the host tool never took stays in a closed inbox, and the worker reads it: what that costs, and that the night's
# import refuses such an inbox.
step_fc_held_inbox() {
  local d since f
  # The hub writes a node's row at most every 30 s: without this wait the applied_seq of the state this case begins with would
  # lag the rule that day-reading has just taken back, and the judge would read the lag as a change to the nodes.
  sleep 40
  fc_begin held-inbox - before
  d=$OUT/adopt/held-inbox
  trap 'fc_unplant || true' EXIT
  since=$(fc_panel_time)
  # The wrongly signed one first: an expired file that is read on every pass would open `update_failed` after three.
  fc_plant wrong-key
  sleep 1
  fc_plant expired
  sleep 120
  for f in wrong-key expired; do
    fc_refusals "$since" "$f" >"$d/refusals-$f.log"
    adopt_fact "refusals_$f" "$(grep -c . "$d/refusals-$f.log" || true)"
  done
  adopt_fact update_failed "$(fc_alerts_of update_failed)"
  # A name that tries to hide the word beside it, put there by the lab: the two words of the inbox must show it harmless.
  fc_plant_name
  fc_word inbox inbox_list
  # Section 4, "A file already in the inbox": none of the three is a copy of a release's file, and the check says so.
  fc_word inbox-files inbox_files
  # Section 4, step 5a: what is found in a closed inbox is moved out by the night's own word, which must take every name, the
  # hidden one too. The copies are the lab's own, so they go at once.
  fc_word inbox-aside inbox_aside
  # Root's own directory: `vm` is the login user, who cannot look into it.
  adopt_fact inbox_moved "$(fc_panel 'ls -Ab /root/firstcat-inbox | wc -l')"
  fc_panel 'rm -r /root/firstcat-inbox'
  fc_word import-closed "typed_run night_import $(fc_file first)"
  fc_state end
}
fc_unplant() {
  vms panel "$(fc_sha wrong-key)" "$(fc_sha expired)" <<'SH'
rm -f "/srv/ctrlz/inbox/$1.ctrlz" "/srv/ctrlz/inbox/$2.ctrlz" "/srv/ctrlz/inbox/$(printf '.planted\033[8m')"
SH
}

# Refused by the host tool, then put into the open inbox by root, so that the worker's own refusal is seen too.
step_fc_refused() {
  local d since f
  trap 'fc_panel inbox_close || true' EXIT
  fc_begin refused - before
  d=$OUT/adopt/refused
  for f in wrong-key expired; do
    fc_word "verify-$f" "night_verify $(fc_file "$f")"
    fc_word "import-$f" "typed_run night_import $(fc_file "$f")"
  done
  since=$(fc_panel_time)
  fc_panel inbox_open
  for f in wrong-key expired; do fc_plant "$f"; done
  fc_poll 120 fc_inbox_empty || log "the worker left a refused file in the open inbox"
  adopt_fact inbox_after "$(fc_inbox_count)"
  fc_panel inbox_close
  for f in wrong-key expired; do fc_refusals "$since" "$f" >"$d/refusals-$f.log"; done
  # No row is the answer wanted and an empty file is no evidence to require, so the rows are counted into a fact.
  fc_word bundles bundles
  adopt_fact bundle_rows "$(grep -c '|' "$d/bundles.txt" || true)"
  fc_state end
}

# A base the panel holds for a person: the nodes get nothing, and the night's own base goes in after it by itself.
step_fc_held_base() {
  local id
  trap 'fc_panel inbox_close || true' EXIT
  fc_begin held-base - before
  id=$(fc_import_held held)
  adopt_fact held_revision "$id"
  sleep 180
  fc_word after "bundles; base; versions; alerts"
  fc_state end
}

# ---- the night ---------------------------------------------------------------------------------------------------------------
fc_build_s() { # VERSION: seconds from the version's staged row to its last change, which is read while it is current
  fc_panel "db \"select round(extract(epoch from updated_at - created_at)) from ctrlz.catalog_versions where version = $1\""
}
fc_dns_memory() { vm "$1" 'systemctl show -p MemoryCurrent --value ctrlz-dns'; } # ROLE
# The most the worker's container has held since it started, in bytes.
fc_worker_peak() {
  vms panel <<'SH'
c=$(docker ps -q --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=worker | head -n 1)
p=$(docker inspect --format '{{.State.Pid}}' "$c")
cat "/sys/fs/cgroup$(sed -n 's/^0:://p' "/proc/$p/cgroup")/memory.peak"
SH
}
# fc_gap VERSION: seconds from the fallback's first row that names it to the primary's, by the panel's clock.
fc_gap() {
  awk -F'|' -v v="$1" '$3 == v && !($2 in t) { t[$2] = $1 } END { if (t["node1"] != "" && t["node2"] != "") print t["node1"] - t["node2"]; else print "-" }' \
    "$OUT/adopt/$ADOPT_CASE/rollout.tsv"
}
fc_night_failed() {
  fc_panel probe_stop || true
  fc_panel inbox_close || true
  fc_series_save
}
# Section 2 step 7 and section 4, steps 0 to 10, word for word; the watch of step 8 is 10 minutes here and 30 at night.
step_fc_night() {
  local d v file current r i
  trap 'fc_on_failure fc_night_failed' EXIT
  fc_begin night - before
  d=$OUT/adopt/night
  # The version is the file's own word; the file then goes where the night keeps it, under the night's name.
  v=$(fc_panel "night_verify $(fc_file first)" | awk '$1 == "version:" { print $2 }')
  [ -n "$v" ] || { log "bundle verify names no version"; return 1; }
  file=/root/firstcat-night/services-$v.ctrlz
  vms panel "$(fc_file first)" "$file" <<'SH'
install -d -m 0700 /root/firstcat-night
install -m 0600 "$1" "$2"
SH
  fc_word verify "sha256sum $file && night_verify $file"
  fc_need verify_exit 0
  fc_word backup "typed_run night_backup"
  fc_need backup_exit 0
  fc_panel probe_start
  fc_word before "nodes; alerts; compiler_reasons; versions; bundles"
  fc_reading before
  fc_need stop_before "0|1|0"
  adopt_fact disk_free "$(vm panel "df -B1 --output=avail /srv/ctrlz /var/lib/docker | tail -n +2 | tr '\n' ' '")"
  adopt_fact memory_free "$(vm panel "awk '/MemAvailable/ { print \$2 * 1024 }' /proc/meminfo")"
  for r in $SC_NODES; do
    adopt_fact "${r}_disk_free" "$(vm "$r" "df -B1 --output=avail /var/lib | tail -n 1 | tr -d ' '")"
    adopt_fact "${r}_dns_memory_before" "$(fc_dns_memory "$r")"
  done
  fc_word names-before names
  fc_word bundles-before bundles_all
  fc_word inbox-list inbox_list
  adopt_fact inbox_before_open "$(fc_inbox_count)"
  fc_need inbox_before_open 0
  fc_panel inbox_open
  fc_word doctor-open night_doctor
  adopt_fact import_at "$(fc_panel_time)"
  fc_word import "typed_run night_import $file"
  fc_need import_exit 0
  current=$(fc_wait_new - 600) || { fc_worker_said "$(sed -n 's/^import_at=//p' "$d/facts.txt" | tail -n 1)"; return 1; }
  adopt_fact current "$current"
  adopt_fact current_at "$(fc_panel_time)"
  fc_poll 600 fc_inbox_empty || { log "the worker left the night's file in the inbox"; return 1; }
  fc_panel inbox_close
  # Once more, closed: a file that landed between the last look and the close would stay and be read on every pass, and a bundle of
  # another kind that came in while the inbox was open would be in the second listing, if its import had ended.
  adopt_fact inbox_after_close "$(fc_inbox_count)"
  fc_word bundles-after bundles_all
  fc_poll 420 fc_nodes_name "$current" node1 node2 || { log "not both nodes name version $current 7 minutes on"; return 1; }
  adopt_fact nodes_at "$(fc_panel_time)"
  adopt_fact node_gap_s "$(fc_gap "$current")"
  adopt_fact build_s "$(fc_build_s "$current")"
  adopt_fact worker_memory_peak "$(fc_worker_peak)"
  # The same reading as disk_free, so that the runbook's limit on the disk the night takes can be held.
  adopt_fact disk_free_after "$(vm panel "df -B1 --output=avail /srv/ctrlz /var/lib/docker | tail -n +2 | tr '\n' ' '")"
  fc_word after-import "bundles; base; versions"
  fc_word health health
  for r in $SC_NODES; do fc_wait_answers "$r" after 60; done
  for r in $SC_NODES; do adopt_fact "${r}_dns_memory_after" "$(fc_dns_memory "$r")"; done
  fc_word names-after names
  for i in 1 2; do
    sleep 300
    fc_word "watch-$i" "nodes; alerts; versions; names"
    fc_nodes_name "$current" node1 node2 || log "a node no longer names version $current"
  done
  fc_word probe probe_read
  fc_panel probe_stop
  vms panel <<'SH' >"$d/probe-series.txt"
for n in 1 2; do sed "s/^/node$n /" "/root/firstcat-night/probe/node$n"; done
SH
  fc_word doctor night_doctor
  # Step 9: an import writes its row only when it ends, so one that had begun before the close is seen here, not above.
  fc_word bundles-end bundles_all
  fc_panel night_remove
  fc_state end
  adopt_fact second_rows "$(fc_second_rows)"
  state_set fc_current "$current"
}

# ---- after the night ---------------------------------------------------------------------------------------------------------
# A Redirect to a location that no node has a config for, with the catalogue on the nodes.
step_fc_location() {
  local loc
  trap 'fc_exit_stop || true' EXIT
  fc_begin location "$(state_get fc_current)" after
  adopt_session_before
  fc_exit_start
  fc_config_add node1
  fc_config_add node2
  loc=$(fc_location)
  fc_rule_save "$loc"
  fc_config_drop
  sleep 30
  fc_reading saved
  fc_see without
  fc_rule_drop
  fc_exit_stop
  sleep 10
  fc_see off
  fc_state end
}

# The nodes' own disk brings the catalogue back with the panel away: its stack stopped and Docker with it.
step_fc_restart_dns() {
  local r
  # Only for a step that fails: a second start after a step that passed would restart the stack behind the state it has written.
  trap 'fc_on_failure fc_docker start || true' EXIT
  fc_begin restart-dns "$(state_get fc_current)" after
  for r in $SC_NODES; do fc_put_words "$r"; done
  fc_panel_away
  for r in node2 node1; do
    adopt_fact "${r}_restart_at" "$(nf_client_time)"
    fc_node "$r" dns_restart
    fc_wait_answers "$r" after 60
    adopt_fact "${r}_back_at" "$(nf_client_time)"
  done
  fc_word names names
  fc_panel_back
  fc_state end
}
step_fc_restart_node() {
  trap 'fc_on_failure fc_docker start || true' EXIT
  fc_begin restart-node "$(state_get fc_current)" after
  fc_panel_away
  adopt_fact node2_restart_at "$(nf_client_time)"
  nf_reboot node2
  fc_wait_answers node2 after 300
  adopt_fact node2_back_at "$(nf_client_time)"
  fc_word names names
  fc_panel_back
  fc_state end
}

# Section 6: the catalogue set aside on node2, which then answers as before; the panel's later changes still act, and a restart
# of the agent brings the catalogue back. The panel sees it: the node names no catalogue from the restart of ctrlz-dns on.
step_fc_aside() {
  local v i n back heard
  v=$(state_get fc_current)
  trap 'fc_on_failure fc_node node2 aside_end || true' EXIT
  fc_begin aside "$v" after
  fc_put_words node2
  # The rows before anything is done, both advertised: whether the aside withdraws a node can only be seen from there.
  fc_nodes_name "$v" node1 node2 || { log "not both nodes name version $v before the catalogue is set aside"; return 1; }
  if grep -q '|t$' "$OUT/adopt/aside/rollout.tsv"; then log "a node is withdrawn before the catalogue is set aside"; return 1; fi
  adopt_fact aside_at "$(nf_client_time)"
  fc_node node2 aside >"$OUT/adopt/aside/aside.txt" 2>&1
  fc_wait_answers node2 before 30
  adopt_fact aside_back_at "$(nf_client_time)"
  fc_word names-aside names
  # How soon the panel shows it: a Heartbeat and a write of the node's row. The rows of the wait are the judge's evidence.
  fc_poll 90 fc_nodes_name - node2 || { log "the panel still names a catalogue for node2 90 s after it was set aside"; return 1; }
  for i in 1 2 3; do
    sleep 300
    adopt_fact "sample_${i}_answers" "$(fc_answers node2)"
    fc_nodes_name - node2 || log "node2 names a catalogue while its own is aside"
    # The panel's alert for a node off the released version waits 30 minutes, so none may be open within this case.
    n=$(fc_alerts_of catalog_node_lag)
    [ "$n" = 0 ] || adopt_fact node_lag_alert "${n:-unread}"
  done
  adopt_session_before
  adopt_policy >"$OUT/adopt/aside/policy.tsv"
  adopt_fact after_rule_answers "$(fc_answers node2)"
  adopt_fact end_at "$(nf_client_time)"
  fc_node node2 aside_end
  fc_wait_answers node2 after 300
  heard=$(fc_panel_time)
  back=$(nf_client_time)
  adopt_fact back_at "$back"
  fc_word names-back names
  fc_node node2 aside_drop
  fc_wait_named "$v" "$back" "$heard"
  fc_state end
}

# fc_damage ROLE: the first byte of every stored table of the node is turned over. Prints how many files were changed. It is the
# first byte of the table's magic on purpose: ctrlz-dns checks no hash when it opens a table, so a byte changed further in
# could be taken and answered from, while a wrong magic it refuses.
fc_damage() {
  vms "$1" <<'SH'
n=0
for f in /var/lib/ctrlz/catalog/*; do
  case $f in *.ref | *.part) continue ;; esac
  [ -f "$f" ] && [ -s "$f" ] || continue
  b=$(od -An -tu1 -N 1 "$f" | tr -d ' ')
  printf '%b' "\\0$(printf '%o' $((b ^ 255)))" | dd of="$f" bs=1 count=1 conv=notrunc status=none
  n=$((n + 1))
done
echo "$n"
[ "$n" -gt 0 ]
SH
}
# The same way out when the stored tables are damaged.
step_fc_aside_damaged() {
  local n back heard
  trap 'fc_on_failure fc_node node2 aside_end || true' EXIT
  fc_begin aside-damaged "$(state_get fc_current)" after
  fc_put_words node2
  n=$(fc_damage node2)
  adopt_fact damaged_files "$n"
  adopt_fact damaged_at "$(nf_client_time)"
  fc_node node2 dns_restart
  nf_serving node2 120
  adopt_fact damaged_answers "$(fc_answers node2)"
  fc_node node2 node_log >"$OUT/adopt/aside-damaged/node-log.txt" 2>&1 || true
  fc_node node2 aside >"$OUT/adopt/aside-damaged/aside.txt" 2>&1
  fc_wait_answers node2 before 60
  adopt_fact aside_answers "$(fc_answers node2)"
  fc_node node2 aside_end
  fc_wait_answers node2 after 300
  heard=$(fc_panel_time)
  back=$(nf_client_time)
  adopt_fact back_at "$back"
  fc_node node2 aside_drop
  fc_wait_named "$(state_get fc_current)" "$back" "$heard"
  fc_state end
}

fc_second_heal() {
  fault_heal node1 || true
  fc_panel inbox_close || true
}
# A later base while node1 is cut from the panel: held, accepted by an admin, taken by node2; node1 goes on with the first and
# takes the second when the cut ends.
step_fc_second_base() {
  local v id new
  v=$(state_get fc_current)
  trap 'fc_second_heal' EXIT
  fc_begin second-base "$v" after
  fault_drop node1 "output ip daddr ${IP4[panel]}" "input ip saddr ${IP4[panel]}"
  adopt_fact cut_at "$(nf_client_time)"
  id=$(fc_import_held second)
  adopt_fact held_revision "$id"
  adopt_fact cut_dropped "$(fault_dropped node1)"
  fc_request "/catalog/revisions/$id:accept" '{}'
  new=$(fc_wait_new "$v" 600)
  adopt_fact new_version "$new"
  fc_poll 420 fc_nodes_name "$new" node2 || { log "node2 does not name version $new"; return 1; }
  sleep 60
  adopt_fact node1_cut_answers "$(fc_answers node1)"
  adopt_fact node1_cut_tables "$(fc_tables node1)"
  fc_word names names
  adopt_fact healed_at "$(nf_client_time)"
  fault_heal node1
  fc_poll 420 fc_nodes_name "$new" node1 || { log "node1 does not name version $new after the cut"; return 1; }
  adopt_fact node1_caught_up_at "$(nf_client_time)"
  fc_state end
  adopt_fact second_rows "$(fc_second_rows)"
  state_set fc_current "$new"
}

# The first base comes back on both nodes.
step_fc_restore() {
  local v new
  v=$(state_get fc_current)
  fc_begin restore "$v" after
  fc_restore_base
  new=$(fc_wait_new "$v" 600)
  adopt_fact new_version "$new"
  fc_poll 420 fc_nodes_name "$new" node1 node2 || { log "not both nodes name version $new"; return 1; }
  fc_word names names
  fc_state end
  adopt_fact second_rows "$(fc_second_rows)"
  state_set fc_current "$new"
}

# Section 6, C1: a name is put on the never-proxied list and a version is built, and the name is no longer redirected.
step_fc_add_name() {
  local v new r code out id
  v=$(state_get fc_current)
  fc_begin add-name "$v" after
  admin_relogin
  api_ok POST /catalog/lists/no-redirect \
    "$(jq -cn --arg p "red.$FAULT_SUFFIX" '{add:[{pattern:$p,note:"vmlab firstcat add-name"}]}')" >/dev/null
  # "Build now". The add has asked for a build itself, so this one may find a request running, which is as good.
  admin_relogin
  out=$(api POST /catalog/versions:rebuild '{}')
  code=$(cat "$WORK/api.code")
  adopt_fact rebuild_code "$code"
  [[ $code = 202 || $code = 409 ]] || { log "the rebuild was answered $code"; return 1; }
  id=$(jq -r '.request_id // empty' <<<"$out" 2>/dev/null) || id=
  adopt_fact rebuild_request "${id:-none}"
  new=$(fc_wait_new "$v" 600)
  adopt_fact new_version "$new"
  fc_poll 420 fc_nodes_name "$new" node1 node2 || { log "not both nodes name version $new"; return 1; }
  for r in $SC_NODES; do fc_wait_answers "$r" added 120; done
  fc_word names names
  fc_state end
  state_set fc_current "$new"
}

# A base that is accepted and fails its build: a version `failed`, an alert, the nodes untouched; the restore ends it.
step_fc_build_fails() {
  local v id failed new
  v=$(state_get fc_current)
  trap 'fc_panel inbox_close || true' EXIT
  fc_begin build-fails "$v" added
  id=$(fc_import_held buildfail)
  adopt_fact held_revision "$id"
  failed=$(fc_failed)
  adopt_fact failed_before "$failed"
  fc_request "/catalog/revisions/$id:accept" '{}' failed
  fc_poll 600 fc_failed_above "$failed" || { log "no build failed"; return 1; }
  adopt_fact failed_after "$(fc_failed)"
  sleep 60
  adopt_fact build_failed_alerts "$(fc_alerts_of catalog_build_failed)"
  fc_word alerts alerts
  fc_state refused
  fc_restore_base
  new=$(fc_wait_new "$v" 600)
  adopt_fact new_version "$new"
  fc_poll 420 fc_nodes_name "$new" node1 node2 || { log "not both nodes name version $new"; return 1; }
  fc_poll 300 fc_alert_gone catalog_build_failed || log "the alert of the failed build is still open"
  adopt_fact build_failed_alerts_after "$(fc_alerts_of catalog_build_failed)"
  fc_state end
  state_set fc_current "$new"
}

# The numbers that take the place of the expected ones of section 5 of the runbook, and the run's logs.
step_fc_numbers() {
  local d v r
  fc_case numbers
  d=$OUT/adopt/numbers
  v=$(state_get fc_current)
  adopt_fact current "$v"
  adopt_fact build_s "$(fc_build_s "$v")"
  for r in build_s node_gap_s worker_memory_peak node1_dns_memory_before node2_dns_memory_before node1_dns_memory_after node2_dns_memory_after; do
    adopt_fact "night_$r" "$(sed -n "s/^$r=//p" "$OUT/adopt/night/facts.txt" | tail -n 1)"
  done
  adopt_fact worker_memory_peak "$(fc_worker_peak)"
  # What is open at the end of the run, which the judge holds to the alerts that the run's own acts explain.
  fc_word alerts "alerts; compiler_reasons"
  for r in $SC_NODES; do
    adopt_fact "${r}_dns_memory" "$(fc_dns_memory "$r")"
    adopt_fact "${r}_catalog_bytes" "$(vm "$r" 'sudo du -sb /var/lib/ctrlz/catalog | cut -f1')"
  done
  adopt_fact panel_ctrlz_bytes "$(vm panel 'sudo du -sb /srv/ctrlz | cut -f1')"
  adopt_fact panel_free_bytes "$(vm panel "df -B1 --output=avail /srv/ctrlz | tail -n 1 | tr -d ' '")"
  vms panel <<'SH' 2>&1 | out_redact >"$d/worker.log" || true
c=$(docker ps -q --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=worker | head -n 1)
docker logs "$c"
SH
  for r in $SC_NODES; do
    vm "$r" 'sudo journalctl -u ctrlz-dns -u ctrlz-agent --no-pager -o short-iso-precise' 2>&1 | out_redact >"$d/journal-$r.txt" || true
  done
  fc_series_save
}

scenario_firstcat() {
  run_step boot crit step_boot
  run_step canary-start soft step_canary_start
  run_step install-panel crit step_old_panel
  run_step install-nodes crit step_old_nodes
  run_step xray soft step_nf_xray
  run_step node-release crit step_fc_node_release
  run_step profile crit step_fc_profile
  run_step hold crit step_fc_hold
  run_step convert crit step_fc_convert
  run_step backup soft step_fc_backup
  run_step day-reading soft step_fc_day_reading
  run_step held-inbox soft step_fc_held_inbox
  run_step refused soft step_fc_refused
  run_step held-base soft step_fc_held_base
  run_step night crit step_fc_night
  run_step location soft step_fc_location
  run_step restart-dns soft step_fc_restart_dns
  run_step restart-node soft step_fc_restart_node
  run_step aside soft step_fc_aside
  run_step aside-damaged soft step_fc_aside_damaged
  run_step second-base soft step_fc_second_base
  run_step restore soft step_fc_restore
  run_step add-name soft step_fc_add_name
  run_step build-fails soft step_fc_build_fails
  run_step numbers soft step_fc_numbers
  run_step canary-end soft step_canary_end
}
