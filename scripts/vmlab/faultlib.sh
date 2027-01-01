#!/usr/bin/env bash
# What the fault scenarios of the lab share (p6-ops 11.6.1): the lab's own DNS authority, one customer with two claimed
# Endpoints, and the panel's power. Sourced by the step files that need it, after steps.sh.
# shellcheck disable=SC2034

# The lab's own names. The authority on the client answers every name under the suffix with one address of a public-class
# range, so that no rebind rule touches it. Each Endpoint blocks one label of its own, unique so that the file of its profile
# can be found on the node by it.
FAULT_SUFFIX=vmlab-faults.com
FAULT_ANSWER=11.78.0.1
FAULT_PHONE=09120000074
FAULT_CONFIG=/var/lib/ctrlz/config

fault_label() { case $1 in 1) echo blk-e1-q7x ;; 2) echo blk-e2-m3k ;; esac; }
fault_name() { echo "$(fault_label "$1").$FAULT_SUFFIX"; }

# ---- the authority ------------------------------------------------------------------------------------------------------
# The nodes resolve recursively and the lab has no internet, so the client machine holds the addresses of the root servers of
# the node's own hints and answers as the root. The nodes reach them by routes that survive a reboot, and take a trust anchor
# for one lab name only: the lab's root is not signed, and the node's own anchor would refuse every answer of it.
# authority_start: the lab's authority on the client, a process of its own. step_fault_authority puts the program, the root hints
# and the addresses it binds there, and they stay, so an authority that was stopped is started again with this alone.
authority_start() {
  vms client "$RD" "$FAULT_SUFFIX" "$FAULT_ANSWER" <<'EOF'
set -e
cd "$1"
setsid nohup ./faulttool authority --suffix "$2" --answer "$3" <root.hints >>authority.log 2>&1 &
sleep 2
pgrep -f '[f]aulttool authority' >/dev/null
EOF
}

step_fault_authority() {
  local r addrs first got i
  put_client_tools
  # The client stamps every row of a series, and the judge holds its clock to the host's (evidence_test.go, maxClockOffset).
  clock_sync client
  vm_put client "$REL/faulttool" "$RD/faulttool"
  vm client "chmod +x $RD/faulttool"
  vm node1 'cat /usr/share/dns/root.hints' >"$WORK/root.hints"
  vm client "cat >$RD/root.hints" <"$WORK/root.hints"
  addrs=$(vm client "$RD/faulttool addrs <$RD/root.hints" | tr '\n' ' ')
  [ "$(wc -w <<<"$addrs")" -ge 13 ] || { log "the root hints of node1 name fewer than 13 addresses"; return 1; }
  # The client holds these addresses to answer on them and never to send from them: the authority binds each one, so a deprecated
  # address still answers. Without preferred_lft 0 a global IPv6 one would be the client's source for any global destination
  # (RFC 6724), and its canary would leave from an address the judge does not know as a machine of the lab.
  vms client "$addrs" <<'EOF'
set -e
for a in $1; do
  case $a in *:*) ip addr replace "$a/128" dev eth0 nodad preferred_lft 0 ;; *) ip addr replace "$a/32" dev eth0 ;; esac
done
# The sources of the claims of the two Endpoints, and one that no Endpoint claims, for the free path.
for a in 31 32 40; do ip addr replace "11.77.0.$a/32" dev eth0; done
EOF
  authority_start
  for first in $addrs; do [[ $first == *:* ]] || break; done
  got=$(vm client "python3 $RD/client-tools.py query plain $first www.$FAULT_SUFFIX" | cut -f2) || got=
  [ "$got" = "$FAULT_ANSWER" ] || { log "the lab's authority does not answer"; return 1; }

  for r in $SC_NODES; do
    vms "$r" "$addrs" "${IP4[client]}" "${IP6[client]}" "$L13_NET" <<'EOF'
set -e
net=$(ls /run/systemd/network/*netplan*.network | head -n1)
d=/etc/systemd/network/$(basename "$net").d
mkdir -p "$d"
for a in $1 $4; do
  case $a in *:*) gw=$3 ;; *) gw=$2 ;; esac
  printf '[Route]\nDestination=%s\nGateway=%s\n' "$a" "$gw"
done >"$d/vmlab-authority.conf"
chmod 644 "$d/vmlab-authority.conf"
printf 'lab-bogus.com. IN DS 12345 13 2 %064d\n' 0 >/usr/share/dns/root.key
EOF
  done
  # The new routes and the anchor are read by a fresh boot, which is also the state every later reboot case returns to.
  admin_relogin
  for r in $SC_NODES; do
    vm "$r" 'sudo systemctl reboot' || true
    sleep 20
    wait_ssh "$r" 600
    for ((i = 0; i < 30; i++)); do
      got=$(vm "$r" "ip route get $first" 2>/dev/null) || got=
      [[ $got == *"via ${IP4[client]}"* ]] && break
      sleep 2
    done
    [[ $got == *"via ${IP4[client]}"* ]] || { log "$r does not route the root addresses to the lab's authority"; return 1; }
    [ "$(wait_published "$r" 600)" = ok ] || { log "$r did not take its config again after the reboot"; return 1; }
  done
}

# ---- the customer ----------------------------------------------------------------------------------------------------------

fault_phone() { echo "0$((10#$FAULT_PHONE + $1 - 1))"; } # I: the phone number of customer I

# fault_login I PASSWORD: customer I signs in, into an empty jar of its own.
fault_login() {
  local API_HOST=$PANEL_HOST API_JAR="$WORK/tjar$1"
  rm -f "$API_JAR"
  api_ok POST /auth/login/password "$(jq_secret '{phone: input, password: input}' "$(fault_phone "$1")" "$2")" >/dev/null
}

# fault_customer I: customer I, with its own login, one profile and one Endpoint claimed from its own source, so that Plain
# DNS is identified without a zone. Every password, link and name that identifies is recorded as a secret.
fault_customer() { # I
  local otp pw phone profile resp id link code url view host end i=$1
  phone=$(fault_phone "$1")
  otp=$(api_ok POST /users "$(jq -cn --arg p "$phone" '{phone:$p}')" | jq -r .one_time_password)
  secret_add "$otp"
  pw=$(head -c 24 /dev/urandom | base64 -w0 | tr -d '/+=')A9z
  secret_add "$pw"
  fault_login "$i" "$otp"
  local API_HOST=$PANEL_HOST API_JAR="$WORK/tjar$i"
  api_ok POST /account/password "$(jq_secret '{new_password: input}' "$pw")" >/dev/null
  state_set "fault_pw_$i" "$pw" # the work directory only; fault_change signs in again with it
  profile=$(api_ok POST /profiles "$(jq -cn --arg n "faults-e$i" '{name:$n,kind:"custom"}')" | jq -r .profile.id)
  state_set "fault_profile_$i" "$profile"
  api_ok PATCH "/profiles/$profile/options" '{"block_response":{"mode":"zero"}}' >/dev/null
  api_ok POST "/profiles/$profile/rules" "$(jq -cn --arg n "$(fault_name "$i")" '{patterns:[$n],action:"block"}')" >/dev/null
  API_EXTRA=(-H "Idempotency-Key: vmlab-fault-e$i")
  resp=$(api_ok POST /endpoints "$(jq -cn --arg p "$profile" --arg n "e$i" '{type:"linux",names:[$n],profile_id:$p,legacy_dns:true}')")
  API_EXTRA=()
  id=$(jq -r '.endpoints[0].id' <<<"$resp")
  link=$(api_ok POST "/endpoints/$id/claim-link:rotate" '{}' | jq -r .url)
  link=${link##*/}
  secret_add "$link"
  code=$(printf '{"link":"%s","confirm":true}' "$link" |
    vm client "curl -4 -sk --max-time 20 --interface 11.77.0.3$i --resolve $CLAIM_HOST:443:${IP4[panel]} -H 'Content-Type: application/json' --data-binary @- -o /dev/null -w '%{http_code}' https://$CLAIM_HOST/api/v1/public/claim-link") || code=000
  [[ $code =~ ^2 ]] || { log "the claim of Endpoint $i was answered $code"; return 1; }
  end=$(( $(now) + 300 ))
  while :; do
    view=$(api_ok GET "/endpoints/$id/resolvers")
    [ "$(jq -r .ready <<<"$view")" = true ] && break
    [ "$(now)" -lt "$end" ] || { log "Endpoint $i never became ready"; return 1; }
    sleep 5
  done
  host=$(jq -r '.host // empty' <<<"$view")
  url=$(jq -r '.doh_url // empty' <<<"$view")
  [ -n "$host" ] && [[ $url == https://*/?* ]] || { log "Endpoint $i has no server name or DoH address"; return 1; }
  secret_add "$host"
  secret_add "${host%%.*}"
  secret_add "${url##*/}"
  state_set "fault_host_$i" "$host"
  state_set "fault_path_$i" "/${url#https://*/}"
}

# fault_tenant: two customers, each with one Endpoint of its own profile: an answer of one under the other's policy shows.
fault_tenant() {
  local got end i
  admin_relogin
  api_ok PUT /settings/free-dns '{"enabled":true,"qps":2000}' >/dev/null
  vms panel "$L13_NET" "${IP4[client]}" <<'EOF'
ip route replace "$1" via "$2"
EOF
  for i in 1 2; do
    fault_customer "$i"
  done

  # The claim and the block rule are on the node when each source gets its own block answer. TCP also proves the address.
  put_client_tools
  end=$(( $(now) + 600 ))
  for i in 1 2; do
    while :; do
      got=$(vm client "python3 $RD/client-tools.py query plain-tcp ${DNS_IP[node1]} $(fault_name "$i") --source 11.77.0.3$i") || got=
      [ "$got" = $'NOERROR\t0.0.0.0' ] && break
      [ "$(now)" -lt "$end" ] || { log "node1 never answered Endpoint $i with its block answer"; return 1; }
      sleep 5
    done
  done
  fetch_zone_ca
}

# ---- what every case uses -----------------------------------------------------------------------------------------------
# fault_panel off|on [CASE]: with a case, panel-back is marked the moment the panel answers, before the admin's login, so that the
# bound of the node's recovery counts from there.
fault_panel() {
  local end
  if [ "$1" = off ]; then
    vm_kill panel
    [ "$(panel_healthy)" = 0 ] || { log "the panel still answers after its power was cut"; return 1; }
    return 0
  fi
  if [ "$(panel_healthy)" != 1 ]; then
    vm_kill panel
    vm_start panel
    wait_ssh panel 600
    end=$(( $(now) + 900 ))
    until [ "$(panel_healthy)" = 1 ]; do
      [ "$(now)" -lt "$end" ] || { log "the panel did not come back"; return 1; }
      sleep 5
    done
  fi
  [ -z "${2-}" ] || ev_mark "$2" 1 panel-back
  admin_relogin
}

fault_watch() { # CASE ROUNDS PAUSE READER...: READER CASE once a round
  local i c=$1 n=$2 pause=$3
  shift 3
  for ((i = 0; i < n; i++)); do
    "$@" "$c"
    sleep "$pause"
  done
}

# ---- the hostname clients of SC 8a.10 ------------------------------------------------------------------------------------
# A test resolver asks the zone's name servers (the DNS_IP of every node) and every client that is given a hostname asks
# it: new ones open a connection for each question, held ones keep one. `zone` streams ask one named node each, so that
# the table each node applied is seen by itself.

fault_stream_host() { # CLIENT QUESTION PROTO NAME SNI PATH HELD
  printf '{"client":"%s","question":"%s","proto":"%s","server":"","name":"%s","type":"A","sni":"%s","path":"%s","source":"","resolve":true,"held":%s}' "$@"
}
# A held stream whose question goes in two parts, so that one is open on its connection for most of each second (faulttool).
# DoH and DoQ only.
fault_stream_slow() { # PROTO NAME SNI PATH
  printf '{"client":"slow","question":"allowed","proto":"%s","server":"","name":"%s","type":"A","sni":"%s","path":"%s","source":"","resolve":true,"held":true,"slow":true}' "$@"
}
fault_stream_zone() { # QUESTION SERVER NAME
  printf '{"client":"zone","question":"%s","proto":"udp","server":"%s","name":"%s","type":"A","sni":"","path":"","source":""}' "$@"
}

# fault_hostplan CA_PEM: the plan of the hostname clients, on stdout. It holds what identifies the Endpoints, so it is piped
# to the client machine and never written to the log directory. Endpoint 1 asks its own blocked name and the other's over new
# and over held connections, and its allowed name over slow held DoH and DoQ as well; Endpoint 2 the same two names over new
# DoH, so that another customer's policy would show.
fault_hostplan() {
  local i r p q name host path sep="" ns=""
  printf '{"ca":"'
  awk '{ printf "%s\\n", $0 }' <<<"$1"
  for r in $SC_NODES; do ns="$ns${ns:+,}\"${DNS_IP[$r]}\""; done
  printf '","ns":[%s],"streams":[' "$ns"
  host=$(state_get fault_host_1)
  path=$(state_get fault_path_1)
  for q in blocked allowed; do
    if [ "$q" = blocked ]; then name=$(fault_name 1); else name=$(fault_name 2); fi
    for p in doh dot doq; do
      printf '%s' "$sep"
      sep=,
      if [ "$p" = doh ]; then
        fault_stream_host new "$q" "$p" "$name" "$host" "$path" false
        printf ,
        fault_stream_host held "$q" "$p" "$name" "$host" "$path" true
      else
        fault_stream_host new "$q" "$p" "$name" "$host" "" false
        printf ,
        fault_stream_host held "$q" "$p" "$name" "$host" "" true
      fi
    done
  done
  printf ,
  fault_stream_slow doh "$(fault_name 2)" "$host" "$path"
  printf ,
  fault_stream_slow doq "$(fault_name 2)" "$host" ""
  for q in blocked allowed; do
    if [ "$q" = blocked ]; then name=$(fault_name 2); else name=$(fault_name 1); fi
    printf ,
    fault_stream_host other "$q" doh "$name" "$(state_get fault_host_2)" "$(state_get fault_path_2)" false
  done
  i=1
  for r in $SC_NODES; do
    printf ,
    fault_stream_zone "n$i" "${DNS_IP[$r]}" "$host"
    i=$((i + 1))
  done
  printf ']}\n'
}

# step_fault_hosts: the two customers and the plan of the hostname clients.
step_fault_hosts() {
  local ca
  fault_tenant
  ca=$(vm client "cat $RD/zone-ca.pem")
  [ -n "$ca" ] || { log "no zone CA was fetched"; return 1; }
  fault_hostplan "$ca" | vm client "umask 077; cat >$RD/hosts.json"
}

# fault_clients CASE: the hostname clients start asking, one question a second on every stream. Their rows are added to those
# of the case so far: a case of several runs starts them again for each, so that every held connection starts on the primary.
fault_clients() {
  fault_clients_stop
  vm client "cd $RD; setsid nohup ./faulttool clients --interval 1s --for 5h <hosts.json >>series-$1.tsv 2>clients.log &"
  sleep 5
  vm client "pgrep -f '[f]aulttool clients' >/dev/null" || { log "the clients did not start"; return 1; }
}
fault_clients_stop() { vm client "pkill -f '[f]aulttool clients' || true"; }
# fault_clients_clear CASE: rows of an earlier attempt of the step are no evidence of this one.
fault_clients_clear() { vm client "rm -f $RD/series-$1.tsv"; }

# fault_collect CASE: the clients stop and their rows are fetched.
fault_collect() {
  fault_clients_stop
  mkdir -p "$OUT/fault/series"
  vm client "cat $RD/series-$1.tsv" >"$OUT/fault/series/$1.tsv"
}

# ---- the cluster ---------------------------------------------------------------------------------------------------------

# fault_field ROLE JQ: a value of the node's view in the admin API, or nothing when the panel did not answer. The status is
# looked at before the body: a filter with a default, such as `.x // "-"`, gives the default over the body of a refusal too.
fault_field() {
  local v=
  api GET "/nodes/$(state_get "node_id_$1")" >"$WORK/node.json"
  if [[ $(cat "$WORK/api.code") =~ ^2 ]]; then
    v=$(jq -r "$2" <"$WORK/node.json") || v=
  fi
  printf '%s' "$v"
}
# fault_wait_field ROLE JQ WANT SECONDS: fails when the field never reads WANT in time.
fault_wait_field() {
  local end
  end=$(( $(now) + $4 ))
  until [ "$(fault_field "$1" "$2")" = "$3" ]; do
    [ "$(now)" -lt "$end" ] || { log "$2 of $1 did not become $3 in $4 s"; return 1; }
    sleep 2
  done
}
# fault_heartbeat ROLE: waits until the hub has a Heartbeat of the node from the last 10 s.
fault_heartbeat() {
  local end ts
  end=$(( $(now) + 600 ))
  while :; do
    ts=$(fault_field "$1" '.last_heartbeat_at // empty')
    [ -z "$ts" ] || [ $(( $(now) - $(date -d "$ts" +%s) )) -gt 10 ] || return 0
    [ "$(now)" -lt "$end" ] || { log "$1 sends no Heartbeat"; return 1; }
    sleep 5
  done
}
# fault_zone ROLE: the address the node ROLE gives for the first Endpoint's hostname, or nothing. The hostname identifies
# the Endpoint, so the question goes to the tool as a plan on standard input, never on a command line.
fault_zone() {
  local got
  got=$({
    printf '{"streams":['
    fault_stream_zone zone "${DNS_IP[$1]}" "$(state_get fault_host_1)"
    printf ']}\n'
  } | vm client "$RD/faulttool clients --once --timeout 3s") || got=
  awk -F'\t' '$1 !~ /^#/ && $6 == "NOERROR" { print $7; exit }' <<<"$got"
}
# fault_wait_zone ASKED ADVERTISED SECONDS: the node ASKED answers the hostname with the DNS_IP of ADVERTISED.
fault_wait_zone() {
  local end
  end=$(( $(now) + $3 ))
  until [ "$(fault_zone "$1")" = "${DNS_IP[$2]}" ]; do
    [ "$(now)" -lt "$end" ] || { log "$1 did not answer the hostname with the address of $2 in $3 s"; return 1; }
    sleep 3
  done
}
# fault_request KIND ROLE: hold, release or force_failback (SC 8a.4, Requests).
fault_request() {
  admin_fresh
  api_ok POST "/nodes/$(state_get "node_id_$2")/dns-requests" "$(jq -cn --arg k "$1" '{kind:$k}')" >/dev/null
}
# fault_force_back ROLE: F6 until the node is advertised again. The hub refuses it while the node is not fit yet, so it is
# asked again; a node that is not withdrawn needs none, and neither does a node in no pair, which F6 refuses and whose flag
# decides no answer.
fault_force_back() {
  local end
  end=$(( $(now) + 600 ))
  admin_relogin
  [ "$(fault_field "$1" '.pair_peer_id // "none"')" != none ] || return 0
  until [ "$(fault_field "$1" '.dns_withdrawn')" = false ]; do
    [ "$(now)" -lt "$end" ] || { log "$1 was never advertised again"; return 1; }
    [ "$(fault_field "$1" '.dns_hold')" != true ] || fault_request release "$1"
    fault_request force_failback "$1"
    sleep 20
  done
}
fault_node_off() { vm_kill "$1"; } # ROLE: its power is cut
fault_node_on() { # ROLE
  vm_start "$1"
  wait_ssh "$1" 600
}
# fault_alerts KIND ROLE [DETAIL]: how many alerts of KIND name the node, with DETAIL if given; nothing when not read.
fault_alerts() {
  api GET "/alerts?limit=100" >"$WORK/alerts.json"
  [ "$(cat "$WORK/api.code")" = 200 ] || return 0
  jq --arg k "$1" --arg n "$(state_get "node_id_$2")" --arg d "${3-}" \
    '[.items[]? | select(.kind==$k and ((.params.key // .params.node // "")==$n) and ($d=="" or (.params.detail // "")==$d))] | length' \
    "$WORK/alerts.json" || true
}
# fault_alert_new CASE RUN FACT BEFORE KIND ROLE [DETAIL]: `yes` once there are more such alerts than BEFORE.
fault_alert_new() {
  local n v=
  n=$(fault_alerts "$5" "$6" "${7-}")
  if [[ $n =~ ^[0-9]+$ && $4 =~ ^[0-9]+$ ]]; then
    v=no
    [ "$n" -le "$4" ] || v=yes
  fi
  ev_fact "$1" "$2" "$3" "$v"
}
FAULT_FLAP_WINDOW=3600 # SC 8a.4, the flap rule (shared/zone FlapWindow)
# fault_flap_wait ROLE: returns once the node's last failback is older than the flap rule's window, so that its next
# withdrawal is judged as a first one. A pair's new primary is failed back once (F0, then F3 or F6), so without this wait a
# case that kills it within an hour makes it flap, with S of 1800 s for a day.
fault_flap_wait() {
  local withdrawn flap last left
  admin_relogin
  # One request for all three, so that a panel that did not answer is never read as "never failed back".
  read -r withdrawn flap last <<<"$(fault_field "$1" '"\(.dns_withdrawn) \(.dns_flap_until // "-") \(.dns_last_failback_at // "-")"')"
  [ "$withdrawn" = false ] && [ -n "$flap" ] && [ -n "$last" ] || { log "$1 is not advertised, or the panel did not say"; return 1; }
  if [ "$flap" != - ] && [ "$(date -d "$flap" +%s)" -gt "$(now)" ]; then
    log "$1 is flapping already, so its S is 1800 s for a day"
    return 1
  fi
  [ "$last" != - ] || return 0
  left=$(( $(date -d "$last" +%s) + FAULT_FLAP_WINDOW + 60 - $(now) ))
  [ "$left" -gt 0 ] || return 0
  log "waiting $left s until the flap window of $1 has closed"
  sleep "$left"
  admin_relogin
}
# fault_flapped ROLE: `yes` while the node's flap window is open, `no` when it is closed or was never open, and nothing when
# the panel did not say: a judge that wants `no` must not take a failed reading for it.
fault_flapped() {
  local until t
  until=$(fault_field "$1" '.dns_flap_until // "-"')
  case $until in
    "") ;;
    -) echo no ;;
    *)
      t=$(date -d "$until" +%s) || return 0
      if [ "$t" -gt "$(now)" ]; then echo yes; else echo no; fi
      ;;
  esac
}
# fault_drop ROLE RULE...: an nft table of the lab's own on a machine, each rule with a counter; fault_heal removes it.
fault_drop() {
  local r=$1
  shift
  { printf 'table inet vmlab_fault\ndelete table inet vmlab_fault\ntable inet vmlab_fault {\n'
    local rule i=0
    for rule in "$@"; do
      printf '  chain c%s { type filter hook %s priority -310; %s counter drop; }\n' "$i" "${rule%% *}" "${rule#* }"
      i=$((i + 1))
    done
    printf '}\n'
  } | vm "$r" 'sudo nft -f -'
}
fault_heal() { vm "$1" 'sudo nft delete table inet vmlab_fault 2>/dev/null || true'; }
# fault_dropped ROLE: `yes` when a rule of the lab's table has counted a packet: the cut really cut something.
fault_dropped() {
  local n v=
  n=$(vm "$1" "sudo nft list table inet vmlab_fault | grep -c -E 'counter packets [1-9]' || true") || n=
  if [[ $n =~ ^[0-9]+$ ]]; then
    v=no
    [ "$n" -eq 0 ] || v=yes
  fi
  printf '%s' "$v"
}

# ---- Xray on the nodes ----------------------------------------------------------------------------------------------------
# A fresh node has no Xray (p4b-proxy 7.7). The release holds an `xray` bundle, the node fetches it when an admin asks and
# root on the node installs it, so a step that needs Xray does both first. Once a release is allowed a slot runs even with no
# config (Node internal/xray ensureActive), so no step has to add one before.
FAULT_XRAY_STATE=/var/lib/ctrlz/xray/state.json
FAULT_XRAY_FETCH_SECONDS=900
FAULT_XRAY_START_SECONDS=180

# fault_xray_slot ROLE: "UNIT PID" of the node's active slot while it runs, or nothing. The manager's state names the slot: after
# a switch the one that drains is active too, and killing that one would prove nothing.
fault_xray_slot() {
  vms "$1" "$FAULT_XRAY_STATE" <<'EOF' || true
s=$(grep -o '"slot":"[ab]"' "$1" 2>/dev/null | head -n1 | cut -d'"' -f4)
[ -n "$s" ] || exit 0
u=ctrlz-xray@$s.service
systemctl is-active -q "$u" || exit 0
p=$(systemctl show -p MainPID --value "$u")
[ "$p" = 0 ] || echo "$u $p"
EOF
}

fault_xray_units() { # ROLE: the Xray units of the node, for the log of a failed step
  vm "$1" "systemctl list-units 'ctrlz-xray*' --all --plain --no-legend" >&2 || true
}

# fault_xray ROLE...: each node fetches the release's xray bundle and installs it, and its slot is up and stays up: the agent
# may still move to the other slot after the upgrade, so one reading of an active unit is not enough.
fault_xray() {
  local r v st code tag got top row end prev cur same
  admin_relogin
  top=$(bundle_top xray)
  read -r v st code <<<"$top" # no field is empty: bundle_top gives 0, none and - for what it lacks
  [[ ${v:-0} =~ ^[1-9][0-9]*$ && ${st:-} =~ ^(staged|active)$ ]] ||
    { log "the panel holds no xray bundle to ask for: version ${v:-0}, state ${st:-none}, code ${code:--}"; return 1; }
  for r in "$@"; do
    admin_fresh
    api_ok POST "/nodes/$(state_get "node_id_$r")/bundles:fetch" "$(jq -cn --argjson v "$v" '{kind:"xray",version:$v}')" >/dev/null ||
      { log "the panel did not ask $r for the xray bundle $v"; return 1; }
    end=$(( $(now) + FAULT_XRAY_FETCH_SECONDS ))
    while :; do
      row=$(api GET "/nodes/$(state_get "node_id_$r")/bundles" |
        jq -r '[.items[]? | select(.kind=="xray")][0] | "\(.fetch_state // "-")\t\(.fetched // 0)\t\(.fetch_code // "-")\t\(.tag // "-")"') || row=
      read -r st got code tag <<<"$row"
      [ "${st:-}" != failed ] || { log "$r could not fetch the xray bundle $v: ${code:--}"; return 1; }
      [ "${st:-}" != ready ] || [ "${got:-}" != "$v" ] || break
      [ "$(now)" -lt "$end" ] ||
        { log "$r did not fetch the xray bundle $v in $FAULT_XRAY_FETCH_SECONDS s: state ${st:-unread}, code ${code:--}"; return 1; }
      sleep 10
    done
    [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { log "the panel names no release tag for the xray bundle $v"; return 1; }
    vms "$r" "$tag" >"$WORK/xray.out" 2>&1 <<'EOF' || { tail -n 20 "$WORK/xray.out" >&2; log "upgrade xray $tag failed on $r"; return 1; }
/usr/local/bin/ctrlz-node upgrade xray "$1"
EOF
    end=$(( $(now) + FAULT_XRAY_START_SECONDS ))
    prev='' same=0
    while [ "$same" -lt 2 ]; do
      [ "$(now)" -lt "$end" ] ||
        { log "no Xray slot of $r stayed up in $FAULT_XRAY_START_SECONDS s after upgrade xray $tag"; fault_xray_units "$r"; return 1; }
      sleep 10
      cur=$(fault_xray_slot "$r")
      if [ -n "$cur" ] && [ "$cur" = "$prev" ]; then same=$((same + 1)); else same=0; fi
      prev=$cur
    done
    log "$r runs Xray $tag in ${prev%% *}"
  done
}

# fault_change I NAME: a rule added to customer I's profile: an entry in the log that every node has to fetch and apply. It
# signs in first: a session without Remember me ends after 2 idle hours, and the scenarios change a profile later than that.
fault_change() {
  local API_HOST=$PANEL_HOST API_JAR="$WORK/tjar$1"
  fault_login "$1" "$(state_get "fault_pw_$1")"
  api_ok POST "/profiles/$(state_get "fault_profile_$1")/rules" "$(jq -cn --arg n "$2.$FAULT_SUFFIX" '{patterns:[$n],action:"block"}')" >/dev/null
}

# fault_units ROLE: what a case may have stopped runs again. The drop-in that holds Unbound down lives under /run.
fault_units() {
  vm "$1" 'sudo rm -rf /run/systemd/system/ctrlz-unbound.service.d && sudo systemctl daemon-reload && sudo systemctl start ctrlz-unbound.service ctrlz-dns.service'
}

# fault_machines: every machine up with its units running, no cut left behind and no client asking, whatever an earlier case
# left.
fault_machines() {
  local r
  for r in $SC_NODES; do
    vm "$r" true 2>/dev/null || fault_node_on "$r"
    fault_heal "$r"
    fault_units "$r"
  done
  fault_clients_stop
  fault_panel on
  fault_heal panel
}
# fault_home: every case starts with every machine up, no cut left behind, and node1 advertised by every node, whatever an
# earlier case left.
fault_home() {
  local r
  fault_machines
  for r in $SC_NODES; do fault_heartbeat "$r"; done
  for r in $SC_NODES; do fault_force_back "$r"; done
  for r in $SC_NODES; do fault_wait_zone "$r" node1 300; done
}
# fault_start CASE: a case starts from home, with fresh clients whose held connections are on node1.
fault_start() {
  fault_home
  # The resolver of a client process keeps an answer for the TTL of 30 s, and the nodes' tables were just changed.
  sleep 35
  fault_clients "$1"
  sleep 10
}

# ---- a node held back on the old entry of the log ---------------------------------------------------------------------
# The hub writes a node's row at most once in 30 s, on a pass every 5 s (hubtel BeatEvery), so the Heartbeat and the applied
# entry the panel shows of a node that sends one every 5 s are up to about 40 s old. A reading of the row is not one of the node.
FAULT_BEAT_AGE=45  # a last Heartbeat older than this: the node's Control stream is not running
FAULT_HELD_SPAN=20 # two writes of the row this far apart: the later one is a Heartbeat sent well after the change
# The hub closes a connection that has carried no stream for 60 s (internal/hub/hubnet NewServer, IdleTimeout; a test holds
# the two numbers together).
FAULT_QUIET_SECONDS=70  # the transfers' connection is closed once it has been unused this long
FAULT_CLOSE_SECONDS=300 # how long it may stay in use before a try goes on and says so
FAULT_HOLD_TRIES=3
# fault_ports ROLE: the local ports of the agent's connections to the panel's hub.
fault_ports() {
  vm "$1" "sudo ss -Htn state established '( dport = :9443 )'" | awk '{ n = split($(NF - 1), a, ":"); print a[n] }'
}
# fault_conns ROLE: what ss knows of those connections, into the step's log: the process, the bytes each way and how long
# since the last of them.
fault_conns() {
  log "the connections of $1 to the hub:"
  vm "$1" "sudo ss -Htnpoi state established '( dport = :9443 )'" >&2 || log "they could not be read"
}
fault_lag() { # ROLE: how many entries of the log the node is behind, or nothing
  fault_field "$1" '.applied_seq_lag // empty'
}
# fault_behind ROLE: `yes` when the node is behind the log while its Heartbeat still comes: held back on the old entry.
fault_behind() {
  local lag ts v=
  lag=$(fault_lag "$1")
  ts=$(fault_field "$1" '.last_heartbeat_at // empty')
  if [[ $lag =~ ^[0-9]+$ ]] && [ -n "$ts" ]; then
    v=no
    [ "$lag" -eq 0 ] || [ $(( $(now) - $(date -d "$ts" +%s) )) -gt "$FAULT_BEAT_AGE" ] || v=yes
  fi
  printf '%s' "$v"
}
# fault_held ROLE: after a change in the log, the node's Heartbeat still comes and it has not taken the change. The row is read
# until it has been written twice after the change, the second write FAULT_HELD_SPAN or more after the first: what it says then
# was sent by the node long after a node that is not held had applied the entry. A first reading proves nothing, because the row
# still holds the Heartbeat from before the change. So the row as it stands is read first, and read again until the
# panel answers: with that reading lost, the old row would count as the first write after the change.
# Every row it reads goes into the step's log, so that a hold that failed says what it saw.
fault_held() {
  local end seen ts lag first=""
  end=$(( $(now) + 120 ))
  until seen=$(fault_field "$1" '.last_heartbeat_at // empty') && [ -n "$seen" ]; do
    [ "$(now)" -lt "$end" ] || { log "$1: its row was never read"; return 1; }
    sleep 2
  done
  log "$1: the row as it stood: Heartbeat $seen"
  while [ "$(now)" -lt "$end" ]; do
    sleep 5
    ts=$(fault_field "$1" '.last_heartbeat_at // empty')
    [ -n "$ts" ] && [ "$ts" != "$seen" ] || continue
    seen=$ts
    lag=$(fault_lag "$1")
    log "$1: the row was written: Heartbeat $ts, lag ${lag:-unread}"
    if [ -z "$first" ]; then
      first=$ts
      continue
    fi
    [ $(( $(date -d "$ts" +%s) - $(date -d "$first" +%s) )) -ge "$FAULT_HELD_SPAN" ] || continue
    [[ $lag =~ ^[1-9][0-9]*$ ]]
    return
  done
  log "$1: its row was not written twice, $FAULT_HELD_SPAN s apart, in 120 s: no Heartbeat came"
  return 1
}
# fault_hold ROLE: the node stops taking entries of the log while its Control stream runs. The agent has a connection for
# Control, one for transfers and one for uploads (Node internal/agent/hubconn), and the log comes over the transfers' alone.
# Control and the uploads always carry a stream. The transfers' carries one only while something is fetched, so the hub closes
# it once it has been quiet, and the node dials it again for the next entry. So only new connections are dropped: no SYN
# leaves for the hub, the transfers' connection is waited out, and the two others stay as they are.
# Which port is which is never guessed. The lab once dropped one port's packets at a time, in the order ss listed them: with
# Control listed first it stopped the Heartbeat, the node caught up over a new transfers' connection once let go, and the next
# port, the uploads', was then held beside it (run 52858312551).
# The node has to be caught up first: a node that is behind already is not held on the old entry by anything done here.
fault_hold() {
  local try end quiet ports r=$1
  for ((try = 1; try <= FAULT_HOLD_TRIES; try++)); do
    fault_wait_field "$r" '.applied_seq_lag' 0 300
    fault_drop "$r" 'output tcp dport 9443 tcp flags & (syn | ack) == syn'
    quiet=$(( $(now) + FAULT_QUIET_SECONDS ))
    end=$(( $(now) + FAULT_CLOSE_SECONDS ))
    ports=
    # Both: two connections alone would pass a node whose uploads' connection is down and whose transfers' is open.
    until [ "$(now)" -ge "$quiet" ] && ports=$(fault_ports "$r") && [ "$(wc -w <<<"$ports")" -le 2 ]; do
      [ "$(now)" -lt "$end" ] ||
        { log "$r still has more than two connections to the hub after $FAULT_CLOSE_SECONDS s"; break; }
      sleep 5
    done
    log "hold of $r, try $try: new connections are dropped, and it is connected from ports ${ports//$'\n'/ }"
    fault_conns "$r"
    fault_change 1 "hold-$(head -c 4 /dev/urandom | xxd -p)"
    ! fault_held "$r" || { log "$r is held on the old entry"; return 0; }
    fault_conns "$r"
    fault_caught_up "$r"
  done
  log "$r could not be held so that it fell behind while it sent Heartbeats"
  return 1
}
# fault_caught_up ROLE: the node is let go and takes every entry.
fault_caught_up() {
  fault_heal "$1"
  fault_wait_field "$1" '.applied_seq_lag' 0 300
}
fault_behind_watch() { # CASE ROLE ROUNDS
  local i
  for ((i = 0; i < $3; i++)); do
    ev_fact "$1" 1 "behind_$2" "$(fault_behind "$2")"
    sleep 15
  done
}
