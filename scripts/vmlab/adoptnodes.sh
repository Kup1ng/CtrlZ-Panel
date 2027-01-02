#!/usr/bin/env bash
# What the scenario `adopt` adds to see the conversion as the owner's users and nodes see it (p7-panel-convert 11, V): the two
# nodes of the live panel's build enrolled on the old panel, one customer with an Endpoint, a client that asks both nodes every
# second while a case runs, and what the customer, the analytics and the nodes' time show afterwards. It writes down and judges
# nothing (internal/vmlab/adopt_nodes_judge_test.go does). Sourced by steps-adopt.sh after faultlib.sh.
# shellcheck disable=SC2034

# The node the live ones run: node bundle 5 (Plan.md D134) is Node main a7a5d8d, whose public snapshot this is. The lab builds
# it from source with the lab tag and signs it under its own root; the host layer of the two is made by its own install script.
ADOPT_NODE_REF=${VMLAB_ADOPT_NODE_REF:-8d47eccf932b3f333fa8c13d88e682fdfd2ee1e3}
ADOPT_NODE_REPO=${VMLAB_ADOPT_NODE_REPO:-https://github.com/Kup1ng/CtrlZ-Node.git}
# The source address the customer's Endpoint is claimed from: plain DNS identifies it by that (fault_customer 1).
ADOPT_SOURCE=11.77.0.31

# ---- the old panel's nodes ---------------------------------------------------------------------------------------------------
# adopt_node_bundle: the live nodes' build as a prebuilt bundle of the lab's inputs, numbered below every bundle of this tree
# (which lab-inputs.sh numbers by the clock), so that it is what the old panel holds and the release is an upgrade of it. The
# runner has the internet and the Go image of the old panel's Dockerfile; the panel and the nodes have neither.
adopt_node_bundle() {
  local img n t src=$WORK/old-node nb=$WORK/old-node-bin in=${VMLAB_INPUTS:-$REL/inputs} df=$WORK/old-node.Dockerfile
  rm -rf "$src" "$nb" "$in/prebuilt/node-old" "$in/prebuilt/node-old.version" "$in/prebuilt/node-old.manifest.unsigned.json"
  mkdir -p "$src" "$nb" "$in/prebuilt"
  git -C "$src" init -q
  git -C "$src" fetch -q --depth 1 "$ADOPT_NODE_REPO" "$ADOPT_NODE_REF"
  git -C "$src" checkout -q FETCH_HEAD
  [ "$(git -C "$src" rev-parse HEAD)" = "$ADOPT_NODE_REF" ] || { log "the Node checkout is not at $ADOPT_NODE_REF"; return 1; }
  img=$(git -C "$REPO" show "$ADOPT_OLD_REF:deploy/docker/Dockerfile" | awk '$1 == "FROM" && $2 ~ /^golang:.*@sha256:/ { print $2; exit }')
  [ -n "$img" ] || { log "the old Dockerfile names no pinned Go image"; return 1; }
  # A build and not a `docker run`: it takes the base image by its digest wherever the store does not hold it, and the binaries
  # come out owned by whoever runs the lab. The context is the checkout; the Dockerfile is the lab's own, outside it.
  printf '%s\n' "FROM $img AS build" "ENV CGO_ENABLED=0 GOFLAGS=-buildvcs=false" "WORKDIR /src" "COPY . ." \
    "RUN go build -trimpath -tags ctrlz_lab -o /out/ctrlz-node ./cmd/ctrlz-node" \
    "RUN go build -trimpath -o /out/ ./cmd/ctrlz-verify ./cmd/ctrlz-bundle" "FROM scratch" "COPY --from=build /out/ /" >"$df"
  docker build -q --network host -f "$df" -o "$nb" "$src" >/dev/null
  # A scenario that must speak of the live numbers names one: the night's kit asks for its bundles by number (kitback).
  n=${ADOPT_NODE_VERSION:-$(date -u -d '1 day ago' +%Y%m%d%H%M)}
  t=$(now)
  "$nb/ctrlz-bundle" build --out "$in/prebuilt/node-old" --version "$n" --min-version "$n" --created "$((t - 86400))" \
    --expires "$((t + 31536000))" --packaging "$src/packaging" --node-bin "$nb/ctrlz-node" --verify-bin "$nb/ctrlz-verify" \
    --debs "$in/gather/node-debs"
  printf '%s\n' "$n" >"$in/prebuilt/node-old.version"
  state_set adopt_node_version "$n"
  # A scenario's own bundle must be in the inputs by now: adopt_release_build signs the inputs next, and the keys go with it.
  [ -z "${ADOPT_MORE_BUNDLES:-}" ] || "$ADOPT_MORE_BUNDLES"
}

# adopt_admin: the first admin of the old panel, made as the live panel's was, and logged in with a password and TOTP secret of
# the lab. The one-time password is read once and removed.
adopt_admin() {
  ag panel admin-bootstrap "$ADMIN_USER"
  admin_session
  vm panel "sudo -n rm -f /etc/ctrlz/bootstrap-password"
}
adopt_domain() {
  local tok
  tok=$(admin_stepup PUT /settings/domain)
  api_stepup "$tok"
  # The zone alone: the pages stay under the names the old layout serves them by, so nothing of them is applied again.
  api_ok PUT /settings/domain "$(jq -cn --arg z "$ZONE" '{dns_zone:$z}')" >/dev/null
  API_EXTRA=()
}
adopt_import_node() {
  local f v
  f=$(ls "$REL"/old-node/node-*.ctrlz)
  # The hand-made layout leaves the inbox closed to the admin, which writes an upload there; it is opened for this one import.
  ag panel inbox open
  v=$(import_file "$f" node)
  ag panel inbox close
  log "the node bundle of the live build: $v"
  [[ $(cut -f2 <<<"$v") =~ ^(staged|active)$ ]] || { log "the old panel did not take the node bundle"; return 1; }
}
# adopt_enrol: the two nodes, by the command the old panel prints. Neither is moved to another address first: the old panel has
# no route for that.
adopt_enrol() {
  local r a b
  local ENROL_PROVE=
  for r in $SC_NODES; do
    admin_fresh
    enrol_node "$r" >/dev/null
  done
  for r in $SC_NODES; do wait_heartbeat "$r" 600; done
  a=$(state_get node_id_node1)
  b=$(state_get node_id_node2)
  admin_fresh
  api_ok POST /pairs "$(jq -cn --arg a "$a" --arg b "$b" '{primary_node_id:$a,fallback_node_id:$b,make_global:true}')" >/dev/null
  for r in $SC_NODES; do [ "$(wait_published "$r" 600)" = ok ] || { log "$r took no config"; return 1; }; done
}

# The owner's servers have nodes the hub has freed and free DNS on, so a run with free addresses starts there too. A new
# node with a free address refuses its plain DNS until the hub's role check has had the right answer from both of its
# addresses (SC 5.2b); a customer made before that would be asking a held node.
adopt_free_live() {
  [ "$SC_FREE" = 1 ] || return 0
  local r dir="$OUT/adopt/${ADOPT_CASE:-install-nodes}"
  admin_fresh
  for r in $SC_NODES; do
    fault_wait_field "$r" .role_held false 180 && continue
    log "the old hub never freed $r: its role check did not get an answer from both addresses of the node"
    # The rules of the hub's container with their counters: a counted drop says the probe never left the panel.
    mkdir -p "$dir"
    vm panel "sudo -n nft list chain inet ctrlz forward" </dev/null >"$dir/panel-forward.txt" 2>&1 || true
    return 1
  done
  api_ok PUT /settings/free-dns '{"enabled":true,"qps":2000}' >/dev/null
  for r in $SC_NODES; do [ "$(wait_published "$r" 600)" = ok ] || { log "$r did not apply free DNS"; return 1; }; done
}

# ---- the customer --------------------------------------------------------------------------------------------------------------
# adopt_customer: one customer of the old panel with one Endpoint that logs every query, a rule that blocks every name under
# blk.SUFFIX, and TOTP turned on, so that the logins after a conversion prove that password and secret still open.
adopt_customer() {
  local id secret out code
  # The panel answers the claim from 11.77.0.x, which is behind the client.
  vms panel "$L13_NET" "${IP4[client]}" <<'EOF'
ip route replace "$1" via "$2"
EOF
  admin_relogin
  fault_customer 1
  fault_login 1 "$(state_get fault_pw_1)"
  local API_HOST=$PANEL_HOST API_JAR="$WORK/tjar1"
  api_ok POST "/profiles/$(state_get fault_profile_1)/rules" "$(jq -cn --arg p "*.blk.$FAULT_SUFFIX" '{patterns:[$p],action:"block"}')" >/dev/null
  id=$(api_ok GET /endpoints | jq -r '.items[0].id // empty')
  [ -n "$id" ] || { log "the customer has no Endpoint"; return 1; }
  api_ok PATCH "/endpoints/$id" '{"analytics_level":"full"}' >/dev/null
  out=$(api_ok POST /account/totp/setup '{}')
  secret=$(jq -r '.secret // empty' <<<"$out")
  [ -n "$secret" ] || { log "no TOTP secret was given"; return 1; }
  secret_add "$secret"
  state_set adopt_totp "$secret"
  code=$(totp_code "$secret")
  out=$(api_ok POST /account/totp/confirm "$(jq_secret '{code: input, saved: true}' "$code")")
  while IFS= read -r code; do
    [ -z "$code" ] || secret_add "$code"
  done < <(jq -r '.recovery_codes[]?' <<<"$out")
}

# ---- DNS every second ------------------------------------------------------------------------------------------------------------
# adopt_dns_config: the client's plan of questions, which holds the Endpoint's server name and DoH path and so goes on standard
# input, and the proof that both nodes answer every stream right before any conversion.
adopt_dns_config() {
  fetch_zone_ca
  vm client "cat $RD/zone-ca.pem" >"$WORK/zone-ca.pem"
  # One line each: jq reads them in the order it names them, the server name first.
  printf '%s\n' "$(state_get fault_host_1)" "$(state_get fault_path_1)" |
    jq -cnR --rawfile ca "$WORK/zone-ca.pem" --arg s "$FAULT_SUFFIX" --arg from "$ADOPT_SOURCE" --arg a "${DNS_IP[node1]}" \
      --arg b "${DNS_IP[node2]}" '{ca:$ca,sni:input,path:input,suffix:$s,source:$from,nodes:[{name:"node1",addr:$a},{name:"node2",addr:$b}]}' |
    vm client "umask 077; cat >$RD/dns.json"
  vm_put client "$REL/adoptdns" "$RD/adoptdns"
  vm client "chmod +x $RD/adoptdns"
  adopt_dns_wait 600 adopt_dns_right || { log "the nodes never answered every question right"; return 1; }
}
# adopt_dns_wait SECONDS COMMAND...: one round of the client every 10 s until COMMAND, reading it, accepts it. A wait that ends
# in nothing must say what was wrong: after a minute it names the streams that are not right yet, so that a slow node is told
# from a broken one, and when the time is out it keeps the last round and what the nodes say of themselves.
adopt_dns_wait() {
  local start said d seconds=$1
  shift
  said=""
  d=$OUT/adopt/${ADOPT_CASE:-install-nodes}
  start=$(now)
  while :; do
    if vm client "$RD/adoptdns --case warm --once <$RD/dns.json" >"$WORK/dns-round.tsv" 2>"$WORK/dns-round.err" &&
      "$@" <"$WORK/dns-round.tsv"; then
      return 0
    fi
    if [ -z "$said" ] && [ $(($(now) - start)) -ge 60 ]; then
      said=yes
      log "after a minute not every question is answered right:"
      adopt_dns_wrong <"$WORK/dns-round.tsv" >&2
      out_redact <"$WORK/dns-round.err" >&2
    fi
    [ $(($(now) - start)) -lt "$seconds" ] || break
    sleep 10
  done
  adopt_dns_evidence "$d"
  return 1
}
# adopt_dns_wrong: of one round, the streams that are not answered as the policy says, by node, protocol and kind.
adopt_dns_wrong() {
  awk -F'\t' -v allowed="$FAULT_ANSWER" '$6 != "NOERROR" || $7 != ($4 == "ok" ? allowed : "0.0.0.0") {
      printf "wrong: %s %s %s answered %s %s\n", $2, $3, $4, $6, $7; n++ }
    END { printf "%d rows, %d wrong\n", NR, n }'
}
# adopt_dns_evidence DIR: the last round and its standard error (which holds classes only, never an error's text); whether the
# lab's authority still answers; and of each node the units, the addresses, the route to that authority, the sockets, the
# firewall, what the identified Unbound knows of the authorities and the journals. The round, the units and the authority go
# into the step's log too. Everything passes out_redact.
adopt_dns_evidence() {
  local r root d=$1
  mkdir -p "$d"
  out_redact <"$WORK/dns-round.tsv" >"$d/dns-wait.tsv"
  out_redact <"$WORK/dns-round.err" >"$d/dns-wait-lost.txt"
  adopt_dns_wrong <"$d/dns-wait.tsv" >&2
  cat "$d/dns-wait.tsv" "$d/dns-wait-lost.txt" >&2
  # The first IPv4 address of the nodes' root hints, which the lab's authority holds.
  root=$(vm client "$RD/faulttool addrs <$RD/root.hints" | awk '!/:/ { print; exit }') || root=""
  {
    echo "--the lab's authority: processes, one question from the client, its log"
    vm client "pgrep -fc '[f]aulttool authority'; python3 $RD/client-tools.py query plain $root www.$FAULT_SUFFIX; tail -n 20 $RD/authority.log"
  } 2>&1 | out_redact | tee "$d/authority.txt" >&2
  for r in $SC_NODES; do
    vms "$r" <<'SH' 2>&1 | out_redact | tee "$d/units-$r.txt" >&2
for u in ctrlz-agent ctrlz-dns ctrlz-proxy ctrlz-block ctrlz-xrayctl ctrlz-unbound ctrlz-unbound-free chrony; do
  echo "$u $(systemctl is-active "$u") restarts=$(systemctl show -p NRestarts --value "$u")"
done
SH
    vms "$r" "$root" <<'SH' 2>&1 | out_redact >"$d/node-$r.txt"
echo "--addresses"; ip -o addr show dev eth0
echo "--route to the lab's authority"; ip route get "$1"
echo "--sockets"; ss -lntu
echo "--firewall"; nft list ruleset
echo "--what the identified Unbound knows of the servers it asked"; unbound-control -c /etc/ctrlz/unbound/identified.conf dump_infra | head -n 60
for u in ctrlz-agent ctrlz-dns ctrlz-unbound ctrlz-unbound-free; do
  echo "--journal of $u"
  journalctl -u "$u" --no-pager -o short-iso | tail -n 150
done
SH
  done
}
# adopt_dns_right: standard input is one round of adoptdns; true when all twelve streams answered as the policy says.
adopt_dns_right() {
  awk -F'\t' -v allowed="$FAULT_ANSWER" '$6 == "NOERROR" && $7 == ($4 == "blk" ? "0.0.0.0" : allowed) { n++ } END { exit !(NR == 12 && n == 12) }'
}
adopt_dns_start() { # CASE
  vm client "pkill -TERM -f '[a]doptdns --case' || true"
  # The plan is its standard input: a second redirection of it, as the probe has, would take its place.
  vm client "cd $RD; : >dns.tsv; setsid nohup ./adoptdns --case $1 <dns.json >dns.tsv 2>dns.err &"
  sleep 3
}
adopt_dns_stop() { # FILE: the rows of the case, once the client has ended, and beside them why a question got no answer
  vm client "pkill -TERM -f '[a]doptdns --case'; for i in \$(seq 30); do pgrep -f '[a]doptdns --case' >/dev/null || break; sleep 1; done" || true
  vm client "cat $RD/dns.tsv" >"$1"
  vm client "cat $RD/dns.err" >"${1%.tsv}-lost.txt" || true
}

# ---- the customer after a case ------------------------------------------------------------------------------------------------
# adopt_login JAR: the customer signs in with the password, then with a code of the TOTP secret made before any conversion. One
# row a step: its name, the HTTP status and what the panel said the sign-in is now.
adopt_login() {
  local resp ticket API_HOST=$PANEL_HOST API_JAR=$1
  rm -f "$API_JAR"
  resp=$(api POST /auth/login/password "$(jq_secret '{phone: input, password: input}' "$(fault_phone 1)" "$(state_get fault_pw_1)")")
  printf 'password\t%s\t%s\n' "$(cat "$WORK/api.code")" "$(jq -r '.status // "-"' <<<"$resp" 2>/dev/null || echo -)"
  ticket=$(jq -r '.ticket // empty' <<<"$resp" 2>/dev/null) || ticket=
  [ -z "$ticket" ] || secret_add "$ticket"
  resp=$(api POST /auth/login/totp "$(jq_secret '{ticket: input, totp_code: input}' "$ticket" "$(totp_code "$(state_get adopt_totp)")")")
  printf 'totp\t%s\t%s\n' "$(cat "$WORK/api.code")" "$(jq -r '.status // "-"' <<<"$resp" 2>/dev/null || echo -)"
}
# adopt_session_before: a session of the customer from before a conversion, kept in a jar of its own.
adopt_session_before() {
  adopt_login "$WORK/before.jar" >/dev/null
  state_set adopt_before_at "$(now)"
}

# adopt_ask ROLE NAME: one question of the customer to a node, as "RCODE<TAB>ADDRESS".
adopt_ask() { vm client "python3 $RD/client-tools.py query plain-tcp ${DNS_IP[$1]} $2 --source $ADOPT_SOURCE" || printf 'FAIL\t-\n'; }

# adopt_policy: a rule the customer adds now, in the session from before, and the seconds until each node answers by it. Rows:
# node, before|after, rcode, address, seconds. Every name is asked once, so that no cached answer is read.
adopt_policy() {
  local n got start i label=a-$ADOPT_CASE API_HOST=$PANEL_HOST API_JAR=$WORK/before.jar
  for n in $SC_NODES; do
    got=$(adopt_ask "$n" "before-$n.$label.$FAULT_SUFFIX")
    printf '%s\tbefore\t%s\t0\n' "$n" "$got"
  done
  api POST "/profiles/$(state_get fault_profile_1)/rules" "$(jq -cn --arg p "*.$label.$FAULT_SUFFIX" '{patterns:[$p],action:"block"}')" >/dev/null
  start=$(now)
  for n in $SC_NODES; do
    i=0
    while :; do
      i=$((i + 1))
      got=$(adopt_ask "$n" "after$i-$n.$label.$FAULT_SUFFIX")
      [ "$got" != $'NOERROR\t0.0.0.0' ] && [ "$(now)" -lt $((start + 150)) ] || break
      sleep 3
    done
    printf '%s\tafter\t%s\t%s\n' "$n" "$got" "$(($(now) - start))"
  done
}

# adopt_analytics: ch.tsv, the rows ClickHouse holds for the names this case asked. The nodes send what they spooled once the panel
# is back: it is read until every answered name is there, and once more a minute later, so that a row counted twice is seen.
adopt_analytics() {
  local asked end got d=$OUT/adopt/$ADOPT_CASE
  # The free address's questions are of no customer and are stored for none (the scenario nodesfirst asks them).
  asked=$(awk -F'\t' '$6 != "FAIL" && $3 != "free"' "$d/dns.tsv" | wc -l)
  end=$(($(now) + 600))
  while :; do
    got=$(ag panel dns-rows "$ADOPT_CASE" "$FAULT_SUFFIX" | wc -l) || got=0
    [ "$got" -lt "$asked" ] && [ "$(now)" -lt "$end" ] || break
    sleep 10
  done
  sleep 60
  ag panel dns-rows "$ADOPT_CASE" "$FAULT_SUFFIX" >"$d/ch.tsv"
}

# adopt_after: after a case that ran adopt_session_before: the old session, a new sign-in, the admin's, the analytics of the
# window, a policy change that both nodes take and the time both nodes take from the panel.
adopt_after() {
  local n d=$OUT/adopt/$ADOPT_CASE
  {
    (
      API_HOST=$PANEL_HOST API_JAR=$WORK/before.jar
      api GET /me >/dev/null
      printf 'session_before\t%s\t%s\n' "$(cat "$WORK/api.code")" "$(($(now) - $(state_get adopt_before_at)))"
    )
    adopt_login "$WORK/after.jar"
    if admin_relogin >/dev/null; then printf 'admin\t200\tok\n'; else printf 'admin\t%s\tfail\n' "$(cat "$WORK/api.code")"; fi
  } >"$d/login.tsv"
  adopt_analytics
  adopt_policy >"$d/policy.tsv"
  # Last: chrony of each node is started anew for it, after every question of the case.
  for n in $SC_NODES; do
    ag "$n" node-time | sed "s/^/$n\t/"
  done >"$d/time.tsv"
}
