#!/usr/bin/env bash
# What the steps of the scenario `firstcat` use: the words of the night typed on the panel and on a node, the state a case
# begins and ends in, the waits for a catalogue to be built and to reach the nodes, and the requests of the admin. Sourced by
# steps-firstcat.sh after faultlib.sh, adoptnodes.sh, adoptlib.sh and nodeslib.sh. It writes down and judges nothing; a wait
# that ends in nothing fails its step, because what follows would not begin in the state it needs.
# shellcheck disable=SC2034

# The names the night's `names` asks in the lab: a name of each kind of answer, under the zone of the lab's authority. The
# blocked one stands below `blk`: the customer's rule is `*.blk.SUFFIX`, and a wildcard does not match its own apex, which the
# Default Rule would then redirect once the catalogue is there.
FC_NAMES="x.blk.$FAULT_SUFFIX ok.$FAULT_SUFFIX svc.$FAULT_SUFFIX gov.$FAULT_SUFFIX red.$FAULT_SUFFIX"
# The panel's own address for the night's words: the test Endpoint is given it, `dig` asks the nodes from it and the nodes
# route it back to the panel, as they reach the owner's server from its public one.
FC_CLAIM=11.77.0.50
# Where the Default Rule of the test profile redirects. A documentation address: nothing connects to it.
FC_REDIRECT=192.0.2.10

# fc_panel LINE: LINE typed on the panel as root with the words of the night in the shell, as the night types them.
fc_panel() {
  { declare -f typed_run; cat <<'SH'
D1=$2 D2=$3 NAMES=$4
. "$1/firstcat.sh"
eval "$5" </dev/null
SH
  } | vms panel "$RD" "${DNS_IP[node1]}" "${DNS_IP[node2]}" "$FC_NAMES" "$1"
}
# fc_node ROLE LINE: the same on a node, for the words of the way back.
fc_node() {
  vms "$1" "$RD" "$2" <<'SH'
. "$1/firstcat.sh"
eval "$2" </dev/null
SH
}
fc_put_words() { # ROLE
  vm "$1" "mkdir -p $RD"
  vm_put "$1" "$HERE/../night/firstcat.sh" "$RD/firstcat.sh"
}
# The nine column rights the hold of D109 takes from the admin role, as `adopt prepare` lists the lacking ones: sorted, and
# the columns are those of migration 0117, which cmd_hold of adopt-guest.sh revokes.
fc_hold_drift() {
  printf 'ctrlz_admin | TABLE ctrlz.bundle_requests | %s | INSERT\n' action class created_by kind version
  printf 'ctrlz_admin | TABLE ctrlz.bundle_uploads | %s | INSERT\n' admin_id sha256 size_bytes
  printf 'ctrlz_admin | TABLE ctrlz.update_status | enabled | UPDATE\n'
}
# fc_listed_drift FILE: the rights the report of `adopt prepare` in FILE lists as lacking, one a line.
fc_listed_drift() {
  sed -n '/^rights a clean database gives and the live one lacks/,/^drift sha256: /{s/\r*$//;s/^  //p;}' "$1"
}

# fc_word NAME LINE: LINE on the panel; what it says goes to NAME.txt of the case and its exit status to the fact NAME_exit.
fc_word() {
  local rc=0
  fc_panel "$2" >"$OUT/adopt/$ADOPT_CASE/$1.txt" 2>&1 || rc=$?
  adopt_fact "$1_exit" "$rc"
}

# fc_poll SECONDS COMMAND...: COMMAND every 2 s until it succeeds; fails when the time is out.
fc_poll() {
  local end=$(($(now) + $1))
  shift
  until "$@"; do
    [ "$(now)" -lt "$end" ] || return 1
    sleep 2
  done
}

# ---- what a node answers ---------------------------------------------------------------------------------------------------
# fc_answers ROLE: the five questions of the test Endpoint to the node, as kind:address (the status when it is not NOERROR).
# Every name is asked once, so that no cached answer is read.
fc_answers() {
  local k got out=''
  for k in blk ok svc gov red; do
    got=$(adopt_ask "$1" "st$(nf_seq)-$1.$k.$FAULT_SUFFIX")
    case $got in
      $'NOERROR\t'*) got=${got#*$'\t'} ;;
      *) got=${got%%$'\t'*} ;;
    esac
    out+="${out:+,}$k:$got"
  done
  printf '%s' "$out"
}
# fc_want before|after|added: what a node answers with no catalogue, with the catalogue, and with the catalogue after red has
# been put on the never-proxied list.
fc_want() {
  local svc gov red site=$FAULT_ANSWER zero=0.0.0.0
  case $1 in
    before) svc=$site gov=$site red=$site ;;
    after) svc=$zero gov=$zero red=$FC_REDIRECT ;;
    added) svc=$zero gov=$zero red=$site ;;
    *) return 2 ;;
  esac
  printf 'blk:%s,ok:%s,svc:%s,gov:%s,red:%s' "$zero" "$site" "$svc" "$gov" "$red"
}
fc_answers_are() { [ "$(fc_answers "$1")" = "$(fc_want "$2")" ]; } # ROLE before|after|added
fc_wait_answers() { # ROLE before|after|added SECONDS
  fc_poll "$3" fc_answers_are "$1" "$2" || { log "$1 does not answer as '$2' after $3 s: $(fc_answers "$1")"; return 1; }
}
# fc_tables ROLE: one hash over the names and the bytes of the catalogue's files on the node, `none` with no directory.
fc_tables() {
  vms "$1" <<'SH'
cd /var/lib/ctrlz/catalog 2>/dev/null || { echo none; exit 0; }
find . -maxdepth 1 -type f ! -name '*.part' -print0 | sort -z | xargs -0 -r sha256sum | sha256sum | cut -c1-64
SH
}

# ---- what the panel holds --------------------------------------------------------------------------------------------------
# What a case writes of the panel: the catalogue's state, the files in the inbox, every service that is not healthy, and the
# worker's restarts and start, which only a case that stops Docker may change.
FC_PANEL_STATE=$(cat <<'CMD'
db "select 'current=' || coalesce((select version::text from ctrlz.catalog_versions where state = 'current'), '-')
  union all select 'failed=' || count(*) from ctrlz.catalog_versions where state = 'failed'
  union all select 'held=' || count(*) from ctrlz.catalog_revisions where state = 'held'"
if in_inbox=$(ls -A /srv/ctrlz/inbox); then echo "inbox_files=$(printf '%s' "$in_inbox" | grep -c .)"; else echo inbox_files=unread; fi
for s in admin api caddy clickhouse hub postgres valkey-admin valkey-api web-admin web-panel worker; do
  c=$(docker ps -q --filter label=com.docker.compose.project=ctrlz --filter "label=com.docker.compose.service=$s" | head -n 1)
  st=$(docker inspect --format '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}healthy{{end}}' "${c:-none}" 2>/dev/null) || st=missing
  [ "$st" = "running healthy" ] || echo "unhealthy=$s $st"
  [ "$s" != worker ] || echo "worker=$(docker inspect --format '{{.RestartCount}} {{.State.StartedAt}}' "${c:-none}" 2>/dev/null)"
done
CMD
)
# fc_node_rows: one row a node, `now|node|version|heartbeat|applied_seq|withdrawn` with the panel's clock in seconds; `-` for a
# node that names no catalogue.
fc_node_rows() {
  fc_panel "db \"select extract(epoch from now())::bigint,
    case n.id::text when '$(state_get node_id_node1)' then 'node1' when '$(state_get node_id_node2)' then 'node2' else 'other' end,
    coalesce(nullif(n.version_info->>'catalog_version', '0'), '-'), extract(epoch from n.last_heartbeat_at)::bigint,
    n.applied_seq, n.dns_withdrawn from ctrlz.nodes n where n.status = 'active' order by 2\""
}
# fc_nodes_name VERSION ROLE...: true when each ROLE names VERSION; the rows read go to rollout.tsv of the case either way, so
# that the judge sees which node named it first.
fc_nodes_name() {
  local r rows v=$1
  shift
  rows=$(fc_node_rows) || return 1
  printf '%s\n' "$rows" >>"$OUT/adopt/$ADOPT_CASE/rollout.tsv"
  for r in "$@"; do grep -qF "|$r|$v|" <<<"$rows" || return 1; done
}
# fc_wait_named VERSION SINCE HEARD: the panel names VERSION for node2 again before a state is read, and the seconds since SINCE
# (the client's clock) go to the facts. A node answers by its catalogue before its next Heartbeat says so, and the hub writes the
# row at most every 30 s. So a row counts only with a Heartbeat after HEARD, the panel's clock when the node first answered
# right: an older row can still name what the node said before it lost the catalogue. How long is too long is the judge's to
# say, so the bound here is wider than the judge's.
fc_wait_named() {
  fc_poll 120 fc_heard_naming "$1" "$3" || { log "the panel does not name version $1 for node2 after 120 s"; return 1; }
  adopt_fact panel_named_s "$(($(nf_client_time) - $2))"
}
fc_heard_naming() { # VERSION HEARD
  fc_nodes_name "$1" node2 || return 1
  awk -F'|' -v v="$1" -v heard="$2" '$2 == "node2" { fresh = ($3 == v && $4 > heard) } END { exit !fresh }' \
    "$OUT/adopt/$ADOPT_CASE/rollout.tsv"
}
# fc_second_rows: how many never-proxied rows of the made second base the panel holds. It is what tells the two bases apart:
# they differ in no name that the client asks.
fc_second_rows() { fc_panel "db \"select count(*) from ctrlz.catalog_no_redirect_domain where pattern like 'nx%.example.org'\""; }
# fc_settled: the current version once the worker has nothing left to do, - before that: no request of the admin queued or
# running and no version staged. A version read while another build is under way could be gone from the nodes before the wait
# for it began.
fc_settled() {
  fc_panel "db \"select case when exists (select 1 from ctrlz.catalog_requests where state in ('queued', 'running'))
    or exists (select 1 from ctrlz.catalog_versions where state = 'staged') then '-'
    else coalesce((select version::text from ctrlz.catalog_versions where state = 'current'), '-') end\""
}
fc_failed() { fc_panel "db \"select count(*) from ctrlz.catalog_versions where state = 'failed'\""; }
fc_failed_above() { local n; n=$(fc_failed) && [ -n "$n" ] && [ "$n" -gt "$1" ]; } # COUNT
fc_alerts_of() { # KIND: how many open alerts of it there are
  fc_panel "db \"select count(*) from ctrlz.alerts where resolved_at is null and kind = '$1'\""
}
fc_alert_gone() { [ "$(fc_alerts_of "$1")" = 0 ]; }
fc_is_new() { # OLD: true when there is a settled current version that is not OLD, which is kept in the state fc_seen
  local v
  v=$(fc_settled) && [ -n "$v" ] && [ "$v" != - ] && [ "$v" != "$1" ] && state_set fc_seen "$v"
}
# fc_wait_new OLD SECONDS: prints the version that is current once it is another than OLD.
fc_wait_new() {
  fc_poll "$2" fc_is_new "$1" || { log "no version but '$1' became current in $2 s"; return 1; }
  state_get fc_seen
}
# fc_inbox_count: how many names the inbox holds, or `unread` when it could not be listed. A session that broke prints
# nothing, which is what an empty inbox prints, so the exit status of the listing is kept.
fc_inbox_count() {
  local out
  out=$(fc_panel inbox_empty) || { echo unread; return 0; }
  printf '%s' "$out" | wc -w | tr -d ' '
}
fc_inbox_empty() { [ "$(fc_inbox_count)" = 0 ]; }

# ---- a case ----------------------------------------------------------------------------------------------------------------
# fc_on_failure COMMAND...: for an EXIT trap: COMMAND, when the step ends red. The trap's status is still in $? here.
fc_on_failure() {
  local rc=$?
  [ "$rc" = 0 ] || "$@"
}
# fc_case CASE: the directory and the facts of a case, with its start time on the client's clock, which the series is read by.
fc_case() {
  nf_case "$1"
  adopt_fact from "$(nf_client_time)"
}
# fc_state WHEN: facts WHEN_*: the panel's state, the hold as it stands, what each node names, holds on disk and answers.
fc_state() {
  local r w=$1 f=$OUT/adopt/$ADOPT_CASE/facts.txt
  fc_panel "$FC_PANEL_STATE" | sed "s/^/${w}_/" >>"$f"
  ag panel hold-state | sed "s/^/${w}_/" >>"$f"
  fc_node_rows | awk -F'|' -v w="$w" 'NF >= 6 { print w "_" $2 "_version=" $3; print w "_" $2 "_applied=" $5; print w "_" $2 "_withdrawn=" $6 }' >>"$f"
  for r in $SC_NODES; do
    adopt_fact "${w}_${r}_tables" "$(fc_tables "$r")"
    adopt_fact "${w}_${r}_answers" "$(fc_answers "$r")"
  done
}
# fc_need NAME WANT: the fact NAME of the case, as it was written last, is WANT.
fc_need() {
  local got
  got=$(sed -n "s/^$1=//p" "$OUT/adopt/$ADOPT_CASE/facts.txt" | tail -n 1)
  [ "$got" = "$2" ] || { log "the case does not begin as it must: $1 is '$got', not '$2'"; return 1; }
}
# fc_begin CASE VERSION before|after|added: the case, its state before anything is done, and the proof that it is the state the
# case needs: VERSION current and named by both nodes (`-` for no catalogue), the answers of it, and the hold in place with
# nothing in the inbox.
fc_begin() {
  local r
  fc_case "$1"
  fc_state start
  fc_need start_current "$2"
  fc_need start_inbox_files 0
  fc_need start_hold_inbox "root:65532 750"
  fc_need start_hold_rights 0
  fc_need start_hold_classes_on 0
  for r in $SC_NODES; do
    fc_need "start_${r}_version" "$2"
    fc_need "start_${r}_answers" "$(fc_want "$3")"
  done
}

# ---- files into the inbox --------------------------------------------------------------------------------------------------
fc_file() { printf '%s/firstcat/%s.ctrlz' "$RD" "$1"; } # NAME: a bundle of the lab's release on the panel
fc_sha() { sha256sum "$REL/firstcat/$1.ctrlz" | cut -c1-64; } # NAME
# fc_plant NAME: the file put into the inbox by root under the name `bundle import` would give it, for what the worker itself
# makes of a file that the host tool refuses.
fc_plant() {
  vms panel "$(fc_file "$1")" <<'SH'
install -m 0644 -o root -g root "$1" "/srv/ctrlz/inbox/$(sha256sum "$1" | cut -c1-64).ctrlz"
SH
}
# fc_plant_name: an empty file whose name ends in the escape for concealed text and begins with a dot, which a plain glob
# skips. It is no bundle's name, so the worker does not read it.
fc_plant_name() {
  vms panel <<'SH'
: >"/srv/ctrlz/inbox/$(printf '.planted\033[8m')"
SH
}
# fc_refusals SINCE NAME: the worker's lines that refuse the file NAME since SINCE (the panel's clock in seconds). It fails
# when the log could not be read: for the file that must never be read, no line is the passing answer.
fc_refusals() {
  vms panel "$1" "$(fc_sha "$2")" <<'SH' | out_redact
w=$(docker ps -q --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=worker | head -n 1)
lines=$(docker logs --since "$1" "$w" 2>&1) || exit 1
printf '%s\n' "$lines" | grep -F 'bundle refused' | grep -F "$2" || true
SH
}
fc_panel_time() { vm panel date +%s; }
# fc_worker_said SINCE: every line of the worker since SINCE that says what became of a bundle, into worker.log of the case.
# A file it refuses leaves no row, so without these lines a run that waits in vain for a base cannot say why.
fc_worker_said() {
  vms panel "$1" <<'SH' | out_redact >"$OUT/adopt/$ADOPT_CASE/worker.log"
w=$(docker ps -q --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=worker | head -n 1)
lines=$(docker logs --since "$1" "$w" 2>&1) || { echo "the worker's log could not be read"; exit 0; }
printf '%s\n' "$lines" | grep -E 'bundle refused|import failed|inbox file|"level":"(WARN|ERROR)"' | tail -n 200 || true
SH
  sed 's/^/  worker: /' "$OUT/adopt/$ADOPT_CASE/worker.log" | tail -n 5 >&2
}
# fc_import_held NAME: the inbox is opened, NAME is imported, the base waits as a held revision that was not there before, and
# once the worker has taken the file the inbox is closed again. Prints the id of the held revision.
fc_held_id() { api GET /catalog/sources/base/revisions | jq -r '[.items[]? | select(.state == "held")][0].id // empty'; }
fc_new_held() { # OLD
  local id
  id=$(fc_held_id) && [ -n "$id" ] && [ "$id" != "$1" ] && state_set fc_held "$id"
}
fc_import_held() {
  local was since
  was=$(fc_held_id)
  since=$(fc_panel_time)
  fc_panel inbox_open
  fc_word "import-$1" "typed_run night_import $(fc_file "$1")"
  fc_poll 300 fc_new_held "$was" || { log "the base of $1 is not held after 300 s"; fc_worker_said "$since"; return 1; }
  fc_poll 120 fc_inbox_empty || { log "the worker left $1 in the inbox"; return 1; }
  fc_panel inbox_close
  state_get fc_held
}

# ---- the admin's requests ----------------------------------------------------------------------------------------------------
# fc_request PATH JSON [done|failed]: a request of the worker that the admin makes (202), followed to its end. Fails unless it
# ends as wanted, done when nothing is said: the accept of a base whose build fails ends failed.
fc_request() {
  local id end row='' state=''
  admin_relogin
  id=$(api_ok POST "$1" "$2" | jq -r '.request_id // empty')
  [ -n "$id" ] || { log "$1 gave no request"; return 1; }
  end=$(($(now) + 600))
  while :; do
    row=$(api GET "/catalog/requests/$id" | jq -r '"\(.state // "") \(.error // "-")"')
    state=${row%% *}
    case $state in done | failed) break ;; esac
    [ "$(now)" -lt "$end" ] || break
    sleep 3
  done
  adopt_fact request_state "${state:-unread}"
  adopt_fact request_error "${row#* }"
  [ "$state" = "${3:-done}" ] || { log "the request $1 ended as '${state:-unread}' (${row#* })"; return 1; }
}
# fc_restore_base: the newest previous base comes back in the place of the accepted one, by the admin's restore.
fc_restore_base() {
  local replaces
  admin_relogin
  replaces=$(api GET /catalog/status | jq -r '[.restore_sources[]? | select(.source == "base")][0].replaces // empty')
  [ -n "$replaces" ] || { log "the panel offers no base to go back to"; return 1; }
  fc_request /catalog/versions:restore "$(jq -cn --arg r "$replaces" '{source:"base",replaces:$r}')"
}

# ---- the panel out of reach ------------------------------------------------------------------------------------------------
# fc_docker stop|start: the panel's stack away and back. `systemctl stop docker` alone is not away: the conversion writes
# `live-restore` into Docker's configuration, which the daemon reads at its next start, and from then on a stopped daemon
# leaves every container running. ctrlz-panel.service, whose stop stops the stack, is enabled by the conversion and not
# started, so a stop of it would run nothing, and the script it runs at its stop is run here instead. `stop` prints how many
# containers of the project still run, asked before the daemon goes, after which nothing can ask. `start` brings the stack
# back as a boot does; with `restart`, because after an earlier one the unit is active and `start` would do nothing.
fc_docker() {
  vms panel "$1" <<'SH'
set -e
if [ "$1" = stop ]; then
  sh /opt/ctrlz/current/scripts/host-compose.sh stop >&2
  left=$(docker ps -q --filter label=com.docker.compose.project=ctrlz)
  printf '%s' "$left" | grep -c . || true
  systemctl stop docker.socket docker.service
else
  systemctl start docker.socket docker.service
  systemctl restart ctrlz-panel.service
fi
SH
}
# fc_panel_away: the panel off, and the proof of it before a case goes on: the hub's port answered a node, then no container of
# the project runs and the port answers no longer. A node restarted while the hub still runs shows nothing about a node that
# comes up with the panel gone.
fc_panel_away() {
  local left
  adopt_fact away_hub_before "$(hub_port node1)"
  left=$(fc_docker stop)
  adopt_fact away_running "${left:-unread}"
  adopt_fact away_hub "$(hub_port node1)"
  adopt_fact away_at "$(nf_client_time)"
  fc_need away_hub_before open
  fc_need away_running 0
  fc_need away_hub closed
}
# fc_panel_back: Docker started, the panel healthy and both nodes heard again.
fc_panel_back() {
  local r
  fc_docker start
  adopt_settle
  admin_relogin
  for r in $SC_NODES; do fault_heartbeat "$r"; done
}

# ---- the exit, the location and the redirect to it -------------------------------------------------------------------------
fc_exit_start() {
  vms client "$NF_EXIT" <<'SH'
ip addr replace "$1/32" dev eth0
SH
  vm client "pkill -f '[f]aulttool exit' || true"
  vm client "cd $RD; setsid nohup ./faulttool exit --listen $NF_EXIT:$NF_EXIT_PORT >exit.count 2>exit.log </dev/null &"
  sleep 2
  vm client "pgrep -f '[f]aulttool exit' >/dev/null" || { log "the lab's exit server did not start"; return 1; }
}
fc_exit_stop() { vm client "pkill -f '[f]aulttool exit' || true"; }
# fc_config_add ROLE: an Xray config of the node whose exit is the lab's SOCKS server.
fc_config_add() {
  local frag
  frag=$(jq -cn --arg a "$NF_EXIT" --argjson p "$NF_EXIT_PORT" '{outbounds:[{protocol:"socks",settings:{servers:[{address:$a,port:$p}]}}]}')
  admin_relogin
  api_ok POST "/nodes/$(state_get "node_id_$1")/xray-configs" \
    "$(jq -cn --arg f "$frag" '{configs:[{location:{country_code:"NL"},tag:"vmlab-exit",enabled:true,priority:1,fragment:$f}]}')" >/dev/null
}
# fc_config_drop: no node keeps an Xray config.
fc_config_drop() {
  local r id
  admin_relogin
  for r in $SC_NODES; do
    for id in $(api GET "/nodes/$(state_get "node_id_$r")/xray-configs" | jq -r '.items[]?.id'); do
      admin_fresh
      api_ok DELETE "/xray-configs/$id" >/dev/null
    done
  done
}
# fc_location: the id of the location of the lab's exit, once a node has probed it.
fc_location() {
  local loc end p
  p=$(state_get fault_profile_1)
  end=$(($(now) + 600))
  until loc=$(nf_customer GET "/profiles/$p/locations" | jq -r '[.locations[]? | select(.country == "NL")][0].id // empty') && [ -n "$loc" ]; do
    [ "$(now)" -lt "$end" ] || { log "the location of the lab's exit never appeared"; nf_exit_state; return 1; }
    sleep 10
  done
  printf '%s' "$loc"
}
# fc_rule_save LOCATION: the customer's Redirect of every name under loc.SUFFIX to the location. Its id goes to the state.
fc_rule_save() {
  local p id
  p=$(state_get fault_profile_1)
  id=$(nf_customer POST "/profiles/$p/rules" "$(jq -cn --arg n "*.loc.$FAULT_SUFFIX" --arg l "$1" \
    '{patterns:[$n],action:"redirect",target:{kind:"location",location_id:$l}}')" | jq -r '.rules[0].id // empty')
  [ -n "$id" ] || { log "the rule of the redirect was not saved"; return 1; }
  state_set fc_rule "$id"
}
fc_rule_drop() { nf_customer DELETE "/profiles/$(state_get fault_profile_1)/rules/$(state_get fc_rule)" >/dev/null; }
# fc_see LABEL: what a client of each node gets of a redirected name, on the proxy's ports 443 and 80. see.tsv rows LABEL NODE
# and those of `faulttool through`. The answer's own addresses are written and not connected to.
fc_see() {
  local r name
  for r in $SC_NODES; do
    name=see$(nf_seq)-$r.loc.$FAULT_SUFFIX
    jq -cn --arg s "${DNS_IP[$r]}" --arg from "$ADOPT_SOURCE" --arg n "$name" --arg p "${PROXY_IP[$r]}" \
      '{proto:"tcp",server:$s,source:$from,name:$n,connect:[$p],tls:true,http:true}' |
      vm client "$RD/faulttool through" | nf_prefixed see.tsv "$1" "$r" || log "the redirected name of $r could not be tried"
  done
}

# ---- the client's series ---------------------------------------------------------------------------------------------------
# fc_dns_plan: the plan of `adopt` with the three further kinds of the scenario.
fc_dns_plan() {
  printf '%s\n' "$(state_get fault_host_1)" "$(state_get fault_path_1)" |
    jq -cnR --rawfile ca "$WORK/zone-ca.pem" --arg s "$FAULT_SUFFIX" --arg from "$ADOPT_SOURCE" --arg a "${DNS_IP[node1]}" \
      --arg b "${DNS_IP[node2]}" \
      '{ca:$ca,sni:input,path:input,suffix:$s,source:$from,extra:["svc","gov","red"],nodes:[{name:"node1",addr:$a},{name:"node2",addr:$b}]}' |
    vm client "umask 077; cat >$RD/dns.json"
}
# fc_dns_right: standard input is one round of the client with no catalogue; true when all thirty streams answer as they must.
fc_dns_right() {
  awk -F'\t' -v site="$FAULT_ANSWER" '$6 == "NOERROR" && $7 == ($4 == "blk" ? "0.0.0.0" : site) { n++ } END { exit !(NR == 30 && n == 30) }'
}
# fc_series_save: the whole run's series, once, into adopt/run. A step that ends the run calls it from its EXIT trap, or a red
# run would keep nothing of what the clients saw.
fc_series_save() {
  mkdir -p "$OUT/adopt/run"
  adopt_dns_stop "$OUT/adopt/run/dns.tsv" || log "the series of the client could not be read"
}

# fc_routes: the panel's claimed address on its interface as the source to both nodes, and a route back to it on each node
# that a reboot keeps.
fc_routes() {
  local r
  vms panel "$FC_CLAIM" "${DNS_IP[node1]}" "${DNS_IP[node2]}" <<'SH'
set -e
for n in "$2" "$3"; do
  dev=$(ip -o route get "$n" | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1) }')
  ip addr replace "$1/32" dev "$dev"
  ip route replace "$n/32" dev "$dev" src "$1"
done
SH
  for r in $SC_NODES; do
    vms "$r" "$FC_CLAIM" "${IP4[panel]}" <<'SH'
set -e
net=$(ls /run/systemd/network/*netplan*.network | head -n 1)
d=/etc/systemd/network/$(basename "$net").d
mkdir -p "$d"
printf '[Route]\nDestination=%s/32\nGateway=%s\n' "$1" "$2" >"$d/vmlab-firstcat.conf"
chmod 644 "$d/vmlab-firstcat.conf"
networkctl reload
ip route replace "$1/32" via "$2"
SH
  done
}
