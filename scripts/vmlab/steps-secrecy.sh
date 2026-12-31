#!/usr/bin/env bash
# The scenario `secrecy` (p6-ops 11.6.1): rows T-392, T-357 and T-358 on real machines. Canary names, client addresses and
# a DNS cookie go over every listener of running services, the limits of Unbound and a DNSSEC failure are reached with them,
# every node process ends with SIGSEGV, and then the journal and every log of every machine of the product is searched. All
# the while the outside link is cut, and a table of the bridge sees every packet between the machines. The script acts and
# writes down what it did and what it read; internal/vmlab/secrecy_judge_test.go judges. Sourced by vmlab.sh after steps.sh.
# shellcheck disable=SC2034

SC_NODES="node1 node2"
SC_FREE=1

# shellcheck source=faultlib.sh
. "$(dirname "${BASH_SOURCE[0]}")/faultlib.sh"

SEC_EXIT=11.77.0.41         # the lab's exit server: a public-class address of the client machine
SEC_EXIT_PORT=1080
SEC_DEAD_ZONE="dead.$FAULT_SUFFIX" # a zone whose every name server refuses, for max-sent-count
SEC_DEAD_BASE=11.78.1.1
SEC_DEAD_COUNT=40           # more than Unbound's max-sent-count of 32
SEC_NET2=11.76.0             # a second public-class /24 of the client machine, for the burst
# The sources of the burst besides the second canary source: free queries, so no log may hold them (D55).
SEC_BURST1=11.77.0.40
SEC_BURST2=$SEC_NET2.42
SEC_BURST3=$SEC_NET2.43
SEC_BOGUS_ZONE=lab-bogus.com # the lab's trust anchor is for this name and no key answers it
SEC_OTHER=vmlab-other.com   # a name the authority does not have, the control of the DNSSEC failure
SEC_SMS_PHONE=09120000079
SEC_MIRROR=https://mirror.vmlab-nowhere.invalid

sec_fact() { ev_fact "$1" 1 "$2" "${3-}"; } # CASE FACT VALUE

# sec_label K: a new canary label. It is unique and random, so a search for the label finds every form a name takes: a DNS
# wire name carries each label as it is, only with its length in front.
sec_label() { printf 'vc%s%s' "$1" "$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"; }
sec_hex() { od -An -v -tx1 | tr -d ' \n'; } # -v: od otherwise writes `*` for a repeated line

sec_stream() { # CLIENT QUESTION PROTO SERVER NAME TYPE SNI PATH SOURCE
  printf '{"client":"%s","question":"%s","proto":"%s","server":"%s","name":"%s","type":"%s","sni":"%s","path":"%s","source":"%s"}' "$@"
}

# sec_ask COOKIE STREAM...: every stream asked once, rows on stdout. The plan holds the canaries and what identifies the
# Endpoint, so it goes over standard input and is never a file of the log directory.
sec_ask() {
  local ca s cookie=$1 sep=""
  shift
  ca=$(vm client "cat $RD/zone-ca.pem")
  { printf '{"cookie":"%s","ca":"' "$cookie"
    awk '{ printf "%s\\n", $0 }' <<<"$ca"
    printf '","streams":['
    for s in "$@"; do printf '%s%s' "$sep" "$s"; sep=,; done
    printf ']}\n'
  } | vm client "$RD/faulttool clients --once --timeout 5s"
}

# sec_reach ADDRESS SOURCE SNI: one TLS connection to a node, and what answered it, as one word.
sec_reach() {
  printf '{"address":"%s","source":"%s","sni":"%s"}' "$1" "$2" "$3" | vm client "$RD/faulttool reach" || true
}

# ---- the tenant, the canaries and the exit ---------------------------------------------------------------------------------
# sec_early: a word of its own in the journal, the files of /var/log and the kernel's log of each machine of the product,
# before anything of the run could be a canary. The search looks for it: without it a log that was rotated since would read
# as clean. No file of the lab's own holds it, because nothing rotates one: the files count is over the copies rsyslog makes,
# `u` of a `user` line in syslog and `a` of an `auth` line in auth.log. The kernel's line has a suffix of its own, because
# rsyslog copies it into syslog too and it would stand in for the `user` line after that one was lost.
# The word goes over standard input, or the line sudo writes about the command would hold it by itself.
sec_early() {
  local r w
  for r in panel $SC_NODES; do
    w="vmlabearly$(head -c 8 /dev/urandom | sec_hex)"
    state_set "sec_early_$r" "$w"
    vm "$r" 'sudo -n bash -s' <<EOF
logger -p user.info -t vmlab-control '${w}u'
logger -p auth.info -t vmlab-control '${w}a'
echo '${w}k' >>"\${VMLAB_KMSG:-/dev/kmsg}"
EOF
  done
}

step_sec_tenant() {
  local k ep o
  sec_early
  fault_tenant
  for k in a b f r s u d; do
    local l; l=$(sec_label "$k")
    secret_add "$l"
    state_set "sec_$k" "$l"
  done
  o=$(shuf -i 100-199 -n 3 | tr '\n' ' ')
  local s1 s2 s3
  read -r s1 s2 s3 <<<"$o"
  state_set sec_src1 "11.77.0.$s1"
  state_set sec_src2 "11.77.0.$s2"
  state_set sec_src3 "11.77.0.$s3"
  vms client "11.77.0.$s1" "11.77.0.$s2" "11.77.0.$s3" "$SEC_EXIT" "$SEC_BURST2" "$SEC_BURST3" <<'EOF'
set -e
for a in "$@"; do ip addr replace "$a/32" dev eth0; done
EOF

  local API_HOST=$PANEL_HOST API_JAR="$WORK/tjar1"
  api_ok POST "/profiles/$(state_get fault_profile_1)/rules" "$(jq -cn --arg n "$(state_get sec_b).$FAULT_SUFFIX" '{patterns:[$n],action:"block"}')" >/dev/null
  # Logging off, so that no row of the Endpoint's queries is a place where a canary is meant to be.
  ep=$(api_ok GET /endpoints | jq -r '.items[0].id')
  api_ok PATCH "/endpoints/$ep" '{"analytics_level":"none"}' >/dev/null
  sec_fact canary logging "$(api_ok GET "/endpoints/$ep" | jq -r '.analytics_level // "inherit"')"
}

# sec_exit_state: what a run that never saw the exit at work needs: what the panel shows of each node's config, the node's
# Xray units and the connections the exit counted, by port. The lab's fragment holds an address and no credential.
sec_exit_state() {
  local r API_HOST='' API_JAR='' # the admin's session, not the customer's of the step that failed
  for r in node1 node2; do
    log "the Xray configs of $r as the panel shows them:"
    api GET "/nodes/$(state_get "node_id_$r")/xray-configs" | jq -r '.items[]? |
      "\(.tag) enabled=\(.enabled) priority=\(.priority) state=\(.state.state) healthy=\(.state.healthy) error=\(.state.error // "-")"' >&2 || true
    log "the Xray units of $r:"
    fault_xray_units "$r"
  done
  log "the connections the exit counted, by port, and its own messages:"
  vm client "sort $RD/exit.count | uniq -c; tail -n 20 $RD/exit.log" >&2 || true
}

# step_sec_exit: a location whose exit is the lab's SOCKS server, on both nodes of the pair, and two names of the Endpoint
# redirected to it. The pair's Grant, and so the PeerNode link, only exists for a redirected name.
step_sec_exit() {
  local r frag end k p loc=""
  vm client "cd $RD; setsid nohup ./faulttool exit --listen $SEC_EXIT:$SEC_EXIT_PORT >exit.count 2>exit.log &"
  sleep 2
  vm client "pgrep -f '[f]aulttool exit' >/dev/null" || { log "the lab's exit server did not start"; return 1; }
  frag=$(jq -cn --arg a "$SEC_EXIT" --argjson p "$SEC_EXIT_PORT" '{outbounds:[{protocol:"socks",settings:{servers:[{address:$a,port:$p}]}}]}')
  # The exit is probed through Xray, which a fresh node does not have.
  fault_xray node1 node2
  admin_relogin
  for r in node1 node2; do
    api_ok POST "/nodes/$(state_get "node_id_$r")/xray-configs" \
      "$(jq -cn --arg f "$frag" '{configs:[{location:{country_code:"NL"},tag:"vmlab-exit",enabled:true,priority:1,fragment:$f}]}')" >/dev/null
  done
  local API_HOST=$PANEL_HOST API_JAR="$WORK/tjar1"
  p=$(state_get fault_profile_1)
  end=$(( $(now) + 600 ))
  until loc=$(api_ok GET "/profiles/$p/locations" | jq -r '[.locations[] | select(.country=="NL")][0].id // empty') && [ -n "$loc" ]; do
    [ "$(now)" -lt "$end" ] || { log "the location of the lab's exit never appeared"; sec_exit_state; return 1; }
    sleep 10
  done
  for k in r s; do
    api_ok POST "/profiles/$p/rules" "$(jq -cn --arg n "$(state_get "sec_$k").$FAULT_SUFFIX" --arg l "$loc" \
      '{patterns:[$n],action:"redirect",target:{kind:"location",location_id:$l}}')" >/dev/null
  done
  # The nodes probe the exit through their Xray before the location counts as up.
  end=$(( $(now) + 600 ))
  until [ "$(vm client "grep -c '^80$' $RD/exit.count 2>/dev/null || true")" -ge 2 ]; do
    [ "$(now)" -lt "$end" ] || { log "the nodes never probed the lab's exit"; sec_exit_state; return 1; }
    sleep 10
  done
  sleep 60 # the rules are published and the location's state is read
}

# ---- the table of the bridge -------------------------------------------------------------------------------------------------
sec_set() { # ROLE...: their IPv4 addresses, for a set of nft
  local r out=""
  for r in "$@"; do out="$out,$(role_addrs4 "$r")"; done
  printf '{ %s }' "${out#,}"
}

sec_forbidden() { # packets 11.5 does not allow: node to node, panel to node, and each node to the host's resolver
  local r
  vm node1 "echo x >/dev/udp/${IP4[node2]}/9"
  vm panel "echo x >/dev/udp/${IP4[node1]}/9"
  for r in $SC_NODES; do vm "$r" "echo x >/dev/udp/$GW4/9"; done
}

# step_sec_lan_up: the table of 11.5 between the machines. A packet on the list is accepted and said nothing about; every
# other one is logged and still delivered, so a wrong list cannot change what the product does. The lab's host switches the
# machines at layer 2, so only a table of the bridge family sees their packets. A packet for the host itself (the gateway,
# which every machine has as its resolver) is not forwarded, and the table of the outside link takes it for the lab's own:
# the chain tohost judges it, or a node that leaks a customer's name to its host's resolver would pass. The client plays
# the customer and the attacker, so what it sends is not judged. Every periodic flow of the product is on the list, and
# internal/vmlab TestSecrecyBridgeRulesPassTheProductsFlows runs this table against them.
step_sec_lan_up() {
  local r panel nodes dns front proxy nodes6="" macs=""
  panel=$(sec_set panel)
  nodes=$(sec_set $SC_NODES)
  # A node's Unbound asks the authority over both families (do-ip6, and the authority gives AAAA glue), and over IPv6 it
  # asks from the node's one address of the lab's network.
  for r in $SC_NODES; do nodes6="$nodes6,${IP6[$r]}"; done
  nodes6="{ ${nodes6#,} }"
  dns="{ ${DNS_IP[node1]}, ${DNS_IP[node2]} }"
  front="{ ${DNS_IP[node1]}, ${DNS_IP[node2]}, ${FREE_IP[node1]}, ${FREE_IP[node2]} }"
  proxy="{ ${PROXY_IP[node1]}, ${PROXY_IP[node2]} }"
  for r in $SC_NODES; do macs="$macs,${MAC[$r]}"; done
  macs="{ ${macs#,} }"
  $SUDO nft -f - <<EOF
table bridge vmlab_lan {
  chain forward {
    type filter hook forward priority 0; policy accept;
    ether type arp accept
    ether saddr ${MAC[client]} accept
    ether type ip ip daddr { 224.0.0.0/4, 255.255.255.255 } accept
    ether type ip6 ip6 daddr ff00::/8 accept
    icmp type != echo-request accept
    icmpv6 type != echo-request accept
    tcp flags & (syn | ack) != syn accept
    ip saddr $panel ip daddr $dns tcp dport { 853, 443 } accept
    ip saddr $panel ip daddr $front tcp dport 53 accept
    ip saddr $panel ip daddr $proxy tcp dport 443 accept
    ip saddr $nodes ip daddr $panel tcp dport { 9443, 4460 } accept
    ip saddr $nodes ip daddr $panel udp dport 123 accept
    ip saddr $nodes ip daddr $dns tcp dport { 853, 443, 9444 } accept
    ip saddr $nodes ip daddr $proxy tcp dport 443 accept
    ether daddr ${MAC[client]} ip saddr $nodes udp dport 53 accept
    ether daddr ${MAC[client]} ip saddr $nodes tcp dport 53 accept
    ether daddr ${MAC[client]} ip6 saddr $nodes6 udp dport 53 accept
    ether daddr ${MAC[client]} ip6 saddr $nodes6 tcp dport 53 accept
    ether daddr ${MAC[client]} ip saddr $nodes ip daddr $SEC_EXIT tcp dport $SEC_EXIT_PORT accept
    ip saddr $nodes udp sport { 53, 443, 853 } accept
    ip saddr $panel udp sport 123 accept
    ether type { ip, ip6 } log prefix "VMLAB-LAN " counter
  }
  chain tohost {
    type filter hook input priority 0; policy accept;
    ether saddr != $macs accept
    ether type arp accept
    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept
    tcp sport 22 tcp flags & (syn | ack) != syn accept
    ether type ip ip daddr $GW4 log prefix "VMLAB-LAN " counter
    ether type ip6 ip6 daddr { $GW6, fe80::/10 } log prefix "VMLAB-LAN " counter
  }
}
EOF
  mkdir -p "$OUT/outside"
  : >"$OUT/outside/lan.log"
  ( $SUDO journalctl -k -f -o short-unix --no-pager --since now 2>/dev/null | grep --line-buffered VMLAB-LAN >>"$OUT/outside/lan.log" ) </dev/null >/dev/null 2>&1 &
  sleep 3
  sec_forbidden
  sleep 3
}

step_sec_lan_down() {
  sec_forbidden
  sleep 5
  # The counters of the log rules: with packets counted and no line in lan.log, the reader is at fault and not the table.
  $SUDO nft list table bridge vmlab_lan >&2 || true
  $SUDO nft delete table bridge vmlab_lan
}

# ---- canary traffic (T-392) --------------------------------------------------------------------------------------------------
# sec_rows CASE: rows of the clients on stdin become facts CLIENT-QUESTION-PROTO = OUTCOME/ANSWER.
sec_rows() {
  local _t client proto _s question outcome answer _f c=$1
  while IFS=$'\t' read -r _t client proto _s question outcome answer _f; do
    [ -n "$client" ] && [[ $_t != \#* ]] || continue
    sec_fact "$c" "$client-$question-$proto" "$outcome/$answer"
  done
}

# sec_canaries CASE NODE COOKIE STATE: the canary streams to every listener of NODE. What it answered and which addresses
# answered are the facts of CASE, and the server halves of the cookie NODE made are kept in STATE for the search.
sec_canaries() {
  local host path at free s1 s2 a b f o p sni pa src out server c=$1 node=$2 cookie=$3 keep=$4
  local -a st=()
  local n=0
  host=$(state_get fault_host_1); path=$(state_get fault_path_1)
  at=${DNS_IP[$node]}; free=${FREE_IP[$node]}
  s1=$(state_get sec_src1); s2=$(state_get sec_src2)
  a="$(state_get sec_a).$FAULT_SUFFIX"
  b="$(state_get sec_b).$FAULT_SUFFIX"
  f="$(state_get sec_f).$SEC_BOGUS_ZONE"
  o="$(state_get sec_a).$SEC_OTHER"
  for p in udp tcp dot doh doq doh3; do
    sni="" pa="" src=$s1
    case $p in
      udp | tcp) src=11.77.0.31 ;; # Plain DNS is identified by the claim, so it comes from the claimed address
      dot | doq) sni=$host ;;
      doh | doh3) sni=$host pa=$path ;;
    esac
    st+=("$(sec_stream e1 answered "$p" "$at" "$a" A "$sni" "$pa" "$src")")
    st+=("$(sec_stream e1 blocked "$p" "$at" "$b" A "$sni" "$pa" "$src")")
    st+=("$(sec_stream e1 bogus "$p" "$at" "$f" A "$sni" "$pa" "$src")")
  done
  st+=("$(sec_stream e1 other udp "$at" "$o" A "" "" 11.77.0.31)")
  # Queries that identify no one: their name and source are what D55 says no log may hold.
  st+=("$(sec_stream unid answered udp "$at" "$a" A "" "" "$s2")")
  st+=("$(sec_stream unid answered tcp "$at" "$a" A "" "" "$s2")")
  for p in free-udp free-tcp; do
    st+=("$(sec_stream free answered "$p" "$free" "$a" A "" "" "$s2")")
    st+=("$(sec_stream free bogus "$p" "$free" "$f" A "" "" "$s2")")
  done

  out=$(sec_ask "$cookie" "${st[@]}")
  sec_rows "$c" <<<"$out"
  sec_fact "$c" servers "$(awk -F'\t' '$1 !~ /^#/ { print $4 }' <<<"$out" | sort -u | paste -sd, -)"
  # A node makes a server half for each source that asked (RFC 9018: a hash over the client's address), and the tool gives
  # them in no order: every one is searched for, and none is written here. The count shows a lost one.
  server=$(awk -F'\t' '$1 == "#cookie" { print $2 }' <<<"$out")
  for o in $server; do
    secret_add "$o"
    n=$((n + 1))
  done
  state_set "$keep" "$server"
  sec_fact "$c" server-cookies "$n"
}

# sec_v6_page: one request for the panel's page from an IPv6 address of the client that nothing else uses, so that an IPv6
# source is among the patterns. The nodes of the lab's IPv4 pair listen on no IPv6 address, so the panel is what it can reach.
sec_v6_page() {
  local a code
  a="${IP6[client]%::*}::c$(printf '%03x' $((RANDOM % 4096)))"
  state_set sec_src6 "$a"
  vms client "$a" <<'EOF'
ip -6 addr replace "$1/64" dev eth0 nodad preferred_lft 0
EOF
  code=$(vm client "curl -sk --max-time 20 -o /dev/null -w '%{http_code}' --interface '$a' --resolve '$PANEL_HOST:443:[${IP6[panel]}]' https://$PANEL_HOST/") || code=000
  sec_fact canary v6-page "$code"
}

step_sec_canary() {
  local cookie
  sec_v6_page
  cookie=$(head -c 8 /dev/urandom | sec_hex)
  secret_add "$cookie"
  state_set sec_cookie "$cookie"
  sec_canaries canary node1 "$cookie" sec_server
}

# ---- the limits of Unbound (T-392) -------------------------------------------------------------------------------------------
# step_sec_limits: the free Unbound's ratelimit, and max-sent-count. wait-limit is not reached: Unbound exempts loopback,
# and the node's one client of Unbound is its own dns on loopback.
step_sec_limits() {
  local n i out k v s2 name got zones=0
  s2=$(state_get sec_src2)

  # A burst of new names through the free path, past the per-zone rate of the free Unbound (200 a second, Node
  # internal/agent/unbound RateLimitFree). The node lets each source and each /24 have at most a tenth of its free_qps of
  # 2000, so one /24 admits no more than Unbound accepts: two sources in each of two /24, 90 a second each, is 360.
  # The nodes need a route back to the second network, as they have one for the first.
  for n in $SC_NODES; do
    vm "$n" "sudo ip route replace $SEC_NET2.0/24 via ${IP4[client]}"
  done
  printf '{"server":"%s","sources":["%s","%s","%s","%s"],"prefix":"%s","suffix":"%s","rate":90,"seconds":20}' \
    "${FREE_IP[node1]}" "$s2" "$SEC_BURST1" "$SEC_BURST2" "$SEC_BURST3" "$(state_get sec_u)" "$FAULT_SUFFIX" |
    vm client "cat >$RD/burst.json; cd $RD; setsid nohup ./faulttool burst <burst.json >burst.out 2>burst.log &"
  for ((i = 0; i < 8; i++)); do
    sleep 2
    n=$(vm node1 'sudo unbound-control -c /etc/ctrlz/unbound/free.conf ratelimit_list | grep -c . || true') || n=0
    if [[ $n =~ ^[0-9]+$ ]] && [ "$n" -gt "$zones" ]; then zones=$n; fi
  done
  sleep 15
  sec_fact limits ratelimit-zones "$zones"
  out=$(vm client "cat $RD/burst.out; rm -f $RD/burst.json")
  while read -r k v; do
    case $k in sent | SERVFAIL | NOERROR) sec_fact limits "burst-${k,,}" "$v" ;; esac
  done <<<"$out"

  # max-sent-count: a zone with more name servers than Unbound will ask, each of which refuses. The authority of the lab is
  # restarted to delegate it; it counts what reaches those servers.
  vms client "$SEC_DEAD_BASE" "$SEC_DEAD_COUNT" <<'EOF'
set -e
base=${1%.*} first=${1##*.}
for ((i = 0; i < $2; i++)); do ip addr replace "$base.$((first + i))/32" dev eth0; done
EOF
  # The authority runs as root, for port 53, and its count file is root's: it is stopped, started and read as root. A
  # pkill of the login user gets EPERM, the old one keeps its sockets, and the new one cannot bind.
  vms client "$RD" "$FAULT_SUFFIX" "$FAULT_ANSWER" "$SEC_DEAD_ZONE" "$SEC_DEAD_BASE" "$SEC_DEAD_COUNT" <<'EOF'
set -e
cd "$1"
pkill -f '[f]aulttool authority' || true
for ((i = 0; i < 20; i++)); do pgrep -f '[f]aulttool authority' >/dev/null || break; sleep 1; done
if pgrep -f '[f]aulttool authority' >/dev/null; then echo 'the old authority did not stop' >&2; exit 1; fi
# The authority writes one line for each question the dead zone's servers get.
setsid nohup ./faulttool authority --suffix "$2" --answer "$3" --dead-zone "$4" --dead-base "$5" --dead-count "$6" \
  <root.hints >dead.count 2>authority.log &
sleep 2
pgrep -f '[f]aulttool authority' >/dev/null
EOF
  # A server of the dead zone refuses every name, and only the new authority listens on these addresses.
  got=$(vm client "python3 $RD/client-tools.py query plain $SEC_DEAD_BASE $SEC_DEAD_ZONE" | cut -f1) || got=
  [ "$got" = REFUSED ] || { log "the authority with the dead zone does not answer"; return 1; }
  for n in $SC_NODES; do
    vm "$n" "sudo ip route replace ${SEC_DEAD_BASE%.*}.0/24 via ${IP4[client]}"
  done
  name="$(state_get sec_d).$SEC_DEAD_ZONE"
  got=$(sec_ask "" "$(sec_stream e1 maxsent udp "${DNS_IP[node1]}" "$name" A "" "" 11.77.0.31)")
  sec_rows limits <<<"$got"
  sleep 5
  n=$(vms client "$RD" <<<'grep -c . "$1/dead.count" 2>/dev/null || true') || n=
  sec_fact limits maxsent-queries "$n"
}

# ---- the PeerNode session and the probes (T-357, T-358) ----------------------------------------------------------------------
# sec_doh NAME SOURCE: node1 is asked for a redirected name over DoH, which makes it send the Grant to its pair peer.
sec_doh() {
  sec_ask "" "$(sec_stream e1 redirected doh "${DNS_IP[node1]}" "$1" A "$(state_get fault_host_1)" "$(state_get fault_path_1)" "$2")" |
    awk -F'\t' '$5 == "redirected" { print $6 "/" $7 }'
}

# sec_wait_redirect NAME SOURCE SECONDS: the panel took the rules a while ago, but nothing here says that node1 has applied
# them, and an answer read before that looks like a wrong decision. It waits until node1 gives a PROXY_IP and says how long
# that took. It passes and fails nothing: the facts after it are read and judged as they are.
sec_wait_redirect() {
  local start end got=""
  start=$(now)
  end=$(( start + $3 ))
  until got=$(sec_doh "$1" "$2"); [[ $got == "NOERROR/${PROXY_IP[node1]}" || $got == "NOERROR/${PROXY_IP[node2]}" ]]; do
    [ "$(now)" -lt "$end" ] || { log "node1 still answers the redirected name with ${got:-nothing} after $3 s"; return 0; }
    sleep 5
  done
  log "node1 answers the redirected name with a PROXY_IP after $(( $(now) - start )) s"
}

# sec_peer_state: what tells the causes of a wrong `peer` reading apart: what the dns of each node forwarded and refused, what
# the panel knows of the node, of its configs, of the customer's profile and of its alerts, and the node's own words. Its
# caller puts all of it through out_redact, so no line that holds a secret or a canary of the run is written.
sec_peer_state() {
  local r p API_HOST='' API_JAR=''
  for r in $SC_NODES; do
    log "the grant counters of $r:"
    vm "$r" 'sudo -n /usr/local/bin/ctrlz-node grants-stats' || true
    log "the last lines of ctrlz-dns, ctrlz-agent and ctrlz-proxy on $r:"
    vm "$r" 'sudo -n journalctl -u ctrlz-dns -u ctrlz-agent -u ctrlz-proxy -n 80 --no-pager -o short-unix' || true
  done
  admin_relogin
  for r in $SC_NODES; do
    log "the panel's view of $r and of its Xray configs:"
    api_ok GET "/nodes/$(state_get "node_id_$r")" | jq -r '"applied_seq=\(.applied_seq) lag=\(.applied_seq_lag) " +
      "catalog=\(.catalog_version // "-") listening=\(.proxy_listening) unreachable=\(.proxy_unreachable) xray=\(.xray_version // "-")"' || true
    api_ok GET "/nodes/$(state_get "node_id_$r")/xray-configs" | jq -r '.items[]? |
      "\(.tag) enabled=\(.enabled) state=\(.state.state) healthy=\(.state.healthy) error=\(.state.error // "-")"' || true
  done
  log "the open alerts:"
  api_ok GET "/alerts?limit=100" | jq -r '.items[]? | select(.resolved_at == null) | "\(.kind) \(.params.detail // "-")"' || true
  API_HOST=$PANEL_HOST API_JAR="$WORK/tjar1"
  p=$(state_get fault_profile_1)
  log "the customer's profile, whether it is applied, and its locations:"
  api_ok GET "/profiles/$p" | jq -c '(.profile // .).not_applied // "applied"' || true
  api_ok GET "/profiles/$p/locations" | jq -c '[.locations[]? | .country]' || true
}

step_sec_peernode() {
  local r s s1 s2 s3 p2 d2
  r="$(state_get sec_r).$FAULT_SUFFIX"; s="$(state_get sec_s).$FAULT_SUFFIX"
  s1=$(state_get sec_src1); s2=$(state_get sec_src2); s3=$(state_get sec_src3)
  p2=${PROXY_IP[node2]}:443; d2=${DNS_IP[node2]}

  # The wait asks from the third source, with which no judged fact asks this name: `asked` stays the first query of its name
  # and source. Asked from the first, a Grant that node1 lost would be offered again before `served` looks.
  sec_wait_redirect "$r" "$s3" 180
  # node2 never saw this query: it serves the connection only if node1's Grant reached it over the link.
  sec_fact peer asked "$(sec_doh "$r" "$s1")"
  sec_fact peer served "$(sec_reach "$p2" "$s1" "$r")"
  # The same with the link's packets dropped, for a name and a source node2 never had a Grant for.
  fault_drop node2 "input tcp dport 9444"
  sec_fact peer asked-cut "$(sec_doh "$s" "$s2")"
  sec_fact peer served-cut "$(sec_reach "$p2" "$s2" "$s")"
  sec_fact peer cut-dropped "$(fault_dropped node2)"
  fault_heal node2
  sleep 30 # the link is dialled again
  sec_fact peer asked-healed "$(sec_doh "$s" "$s3")"
  sec_fact peer served-healed "$(sec_reach "$p2" "$s3" "$s")"
  # A stranger, not the pair peer, gets no TLS session on 9444. This shows the address gate alone: the node closes an
  # address that is not its pair peer before TLS, so the client certificate check is left to the tests of the Node.
  sec_fact peer stranger "$(sec_reach "$d2:9444" "$s1" "$r")"
  # Recorded on success too: a run that is red elsewhere is compared with it. The pipeline runs it in a subshell, so that
  # nothing of it ends the step.
  { sec_peer_state 2>&1 || true; } | out_redact >&2
}

# sec_still NODE SECONDS: `false` when every reading of the node's withdrawal was false, `true` when one was true.
sec_still() {
  local end v seen=false
  end=$(( $(now) + $2 ))
  while [ "$(now)" -lt "$end" ]; do
    v=$(fault_field "$1" .dns_withdrawn)
    case $v in false) ;; true) seen=true ;; *) seen=unread; break ;; esac
    sleep 3
  done
  echo "$seen"
}

# sec_count_start NODE PEER / sec_count_read NODE: completed TCP handshakes on each probe path, counted where they arrive.
# The last packet of a handshake is the first with ACK alone, and only a caller that got the SYN-ACK sends it; a set of
# source and source port counts each connection once. No connection tracking: the node may not track its DNS ports.
sec_count_start() {
  vms "$1" "$(sec_set panel)" "$(sec_set "$2")" "${DNS_IP[$1]}" <<'EOF'
set -e
nft delete table inet vmlab_probe 2>/dev/null || true
ack='tcp flags & (fin | syn | rst | ack) == ack'
nft -f - <<NFT
table inet vmlab_probe {
  set hub853 { type ipv4_addr . inet_service; flags dynamic; }
  set hub443 { type ipv4_addr . inet_service; flags dynamic; }
  set peer853 { type ipv4_addr . inet_service; flags dynamic; }
  set peer443 { type ipv4_addr . inet_service; flags dynamic; }
  chain in {
    type filter hook input priority -10; policy accept;
    ip daddr $3 ip saddr $1 tcp dport 853 $ack add @hub853 { ip saddr . tcp sport }
    ip daddr $3 ip saddr $1 tcp dport 443 $ack add @hub443 { ip saddr . tcp sport }
    ip daddr $3 ip saddr $2 tcp dport 853 $ack add @peer853 { ip saddr . tcp sport }
    ip daddr $3 ip saddr $2 tcp dport 443 $ack add @peer443 { ip saddr . tcp sport }
  }
}
NFT
EOF
}

sec_count_read() { # NODE: one line "SET COUNT" for each path and port
  vms "$1" <<'EOF'
set -eo pipefail
for s in hub853 hub443 peer853 peer443; do
  listed=$(nft list set inet vmlab_probe "$s")
  printf '%s %s\n' "$s" "$(grep -oE '([0-9]+\.){3}[0-9]+ \. [0-9]+' <<<"$listed" | wc -l)"
done
nft delete table inet vmlab_probe
EOF
}

# step_sec_probes: every probe of a node decides a failover, so each of the four paths (the hub's to each node, each node's
# to the other) is shown by what happens without it. With one path cut nothing moves, so the other works; with both cut the
# node is withdrawn, so the first worked too.
step_sec_probes() {
  local x y hub peer start v s n out
  # First all four paths at once, nothing cut, for 5 minutes: 60 rounds of each prober.
  sec_count_start node1 node2
  sec_count_start node2 node1
  sleep 300
  for x in node1 node2; do
    out=$(sec_count_read "$x")
    while read -r s n; do
      [ -z "$s" ] || sec_fact probes "$x-$s" "$n"
    done <<<"$out"
  done
  admin_relogin
  for x in node1 node2; do
    y=node2; [ "$x" = node1 ] || y=node1
    # Each node's cuts begin with both advertised: the cuts before it ended in a withdrawal, which row F3 ends only 300 s after the
    # node is fit again, and a reading of an earlier withdrawal would be taken for one of this cut.
    for n in node1 node2; do fault_force_back "$n"; done
    for n in node1 node2; do fault_wait_zone "$n" node1 300; done # both nodes give the primary again
    hub="input ip saddr $(sec_set panel) tcp dport { 853, 443 }"
    peer="input ip saddr $(sec_set "$y") tcp dport { 853, 443 }"
    fault_drop "$x" "$hub"
    sec_fact probes "$x-hub-cut" "$(sec_still "$x" 60)"
    sec_fact probes "$x-hub-dropped" "$(fault_dropped "$x")"
    fault_drop "$x" "$peer"
    sec_fact probes "$x-peer-cut" "$(sec_still "$x" 60)"
    sec_fact probes "$x-peer-dropped" "$(fault_dropped "$x")"
    fault_drop "$x" "$hub" "$peer"
    start=$(now) # an act is timed from when it has taken effect
    v=none
    while [ "$(now)" -lt $(( start + 90 )) ]; do
      if [ "$(fault_field "$x" .dns_withdrawn)" = true ]; then v=$(( $(now) - start )); break; fi
      sleep 1
    done
    sec_fact probes "$x-both-cut" "$v"
    fault_heal "$x"
    sleep 60
  done
}

# ---- SMS, ACME and the updates (T-358) ---------------------------------------------------------------------------------------
sec_psql() { # SQL: on the panel's database, as the superuser over its local socket
  vms panel "$1" <<'EOF'
set -e
c=$(docker ps -q --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=postgres)
docker exec -u postgres "$c" psql -h /var/run/postgresql -d ctrlz -XAt -v ON_ERROR_STOP=1 -c "$1"
EOF
}

sec_open_alerts() { # the kinds of the open alerts, one a line, sorted
  api_ok GET "/alerts?limit=100" | jq -r '[.items[]? | select(.resolved_at == null) | .kind] | sort | .[]'
}

sec_update_row() { # CLASS JQ
  api_ok GET /updates | jq -r --arg c "$1" ".items[] | select(.class == \$c) | $2"
}

# sec_sms: a change that has a security notice, on an install with no SMS gateway (D167 item 16): the notice is in the panel,
# nothing is queued and nothing alerts.
sec_sms() {
  local otp pw1 pw2 tok before after
  otp=$(api_ok POST /users "$(jq -cn --arg p "$SEC_SMS_PHONE" '{phone:$p}')" | jq -r .one_time_password)
  secret_add "$otp"
  pw1=$(head -c 24 /dev/urandom | base64 -w0 | tr -d '/+=')A9z
  pw2=$(head -c 24 /dev/urandom | base64 -w0 | tr -d '/+=')B8y
  secret_add "$pw1"
  secret_add "$pw2"
  local API_HOST=$PANEL_HOST API_JAR="$WORK/tjar-sms"
  rm -f "$API_JAR"
  api_ok POST /auth/login/password "$(jq_secret '{phone: input, password: input}' "$SEC_SMS_PHONE" "$otp")" >/dev/null
  api_ok POST /account/password "$(jq_secret '{new_password: input}' "$pw1")" >/dev/null
  before=$(sec_psql 'SELECT count(*) FROM ctrlz.sms_outbox')
  tok=$(api_ok POST /auth/reauth "$(jq_secret '{password: input, for: {method: "POST", path: "/account/password"}}' "$pw1")" | jq -r .token)
  secret_add "$tok"
  api_stepup "$tok"
  api_ok POST /account/password "$(jq_secret '{new_password: input}' "$pw2")" >/dev/null
  API_EXTRA=()
  sec_fact alerts sms-available "$(api_ok GET /auth/config | jq -r .sms_available)"
  # An unread security notice, and password_changed is one, is in security_items and left out of items.
  sec_fact alerts sms-notice "$(api_ok GET /notifications | jq -r '[(.security_items[], .items[]) | select(.kind == "password_changed")] | length')"
  after=$(sec_psql 'SELECT count(*) FROM ctrlz.sms_outbox')
  if [[ $before =~ ^[0-9]+$ && $after =~ ^[0-9]+$ ]]; then sec_fact alerts sms-queued $(( after - before )); else sec_fact alerts sms-queued unread; fi
}

# sec_mirror: the worker's release mirror is set to a name that leads nowhere, so the `unbound` class can fetch and fail.
sec_mirror() {
  vms panel "$SEC_MIRROR" <<'EOF'
set -e
svc() { docker ps -q --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=worker; }
c=$(svc)
label() { docker inspect -f "{{index .Config.Labels \"$1\"}}" "$c"; }
files=$(label com.docker.compose.project.config_files)
envs=$(label com.docker.compose.project.environment_file)
cd "$(label com.docker.compose.project.working_dir)"
# The old container goes with its log, and the search for canaries comes later: the log is kept where the search reads.
docker logs "$c" >"${VMLAB_VARLOG:-/var/log}/vmlab-worker-before.log" 2>&1
IFS=, read -ra list <<<"$files"
for f in "${list[@]}"; do sed -i "s|^\( *CTRLZ_RELEASE_MIRROR:\).*|\1 $1|" "$f"; done
COMPOSE_FILE=${files//,/:} COMPOSE_ENV_FILES=$envs docker compose -p ctrlz up -d --no-deps worker >&2
docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$(svc)" | grep -c "^CTRLZ_RELEASE_MIRROR=$1$"
EOF
}

# sec_kinds: the kinds on standard input, one a line and sorted, as KIND=COUNT by commas.
sec_kinds() { grep . | uniq -c | awk '{ printf "%s%s=%s", s, $2, $1; s = "," }' || true; }

step_sec_alerts() {
  local before after new cls i end n start took
  admin_relogin
  before=$(sec_open_alerts)
  # What the cut and the steps before have raised is judged too: the facts below see only what opens from here on.
  n=$(sec_kinds <<<"$before")
  sec_fact alerts before-alerts "${n:-none}"
  sec_sms

  # The update sources. Three fetches that fail in a row raise update_failed (p6-ops 6.6).
  sec_fact alerts mirror-set "$(sec_mirror || echo 0)"
  sleep 30
  admin_relogin
  for cls in dnsroot unbound; do
    for i in 1 2 3; do
      api_ok POST "/updates/$cls:fetch" >/dev/null
      end=$(( $(now) + 300 ))
      until n=$(sec_update_row "$cls" .failures) && [[ $n =~ ^[0-9]+$ ]] && [ "$n" -ge "$i" ]; do
        [ "$(now)" -lt "$end" ] || break
        sleep 5
      done
    done
    sec_fact alerts "$cls-failures" "$(sec_update_row "$cls" .failures)"
    sec_fact alerts "$cls-error" "$(sec_update_row "$cls" '.last_error // "none"')"
  done

  # ACME. With the switch on, the CA cannot be reached. cert_renew_failed needs an order that has failed for 24 hours, and
  # an order needs an account, which needs the CA once: so one failed order 25 hours old is written into the lab's database.
  api_ok PUT /settings/acme '{"enabled":true,"ca":"letsencrypt","auto_panel":false,"auto_admin":false}' >/dev/null
  end=$(( $(now) + 300 ))
  until [ "$(sec_update_row certificate '.last_error // "none"')" = acme_unreachable ]; do
    [ "$(now)" -lt "$end" ] || break
    sleep 10
  done
  sec_fact alerts cert-state "$(sec_update_row certificate .state)"
  sec_fact alerts cert-error "$(sec_update_row certificate '.last_error // "none"')"
  sec_psql "INSERT INTO ctrlz.acme_orders (ca, kind, purpose, names, state, error_code, created_at, finished_at) VALUES ('letsencrypt', 'panel', 'issue', ARRAY['$PANEL_HOST','$CLAIM_HOST'], 'failed', 'acme_unreachable', now() - interval '25 hours', now() - interval '25 hours')"
  start=$(now)
  took=none
  end=$(( start + 240 ))
  until sec_open_alerts | grep -qx cert_renew_failed && took=$(( $(now) - start )); do
    [ "$(now)" -lt "$end" ] || break
    sleep 10
  done
  sec_fact alerts cert-alert-seconds "$took"

  after=$(sec_open_alerts)
  new=$(comm -13 <(printf '%s\n' "$before") <(printf '%s\n' "$after") | grep . || true)
  # No new source alert is a result and not a failed step: it is the failure of the product this step is there to report.
  n=$({ grep -E '^(update_|cert_|acme_|sms_|caa_)' <<<"$new" || true; } | sec_kinds)
  sec_fact alerts new-source-alerts "${n:-none}"
  n=$(grep . <<<"$new" | grep -vE '^(update_|cert_|acme_|sms_|caa_)' | sort -u | tr '\n' ',' || true)
  sec_fact alerts new-other-alerts "${n:-none}"
}

# ---- SIGSEGV and core files (T-392) ------------------------------------------------------------------------------------------
# sec_segv_script runs on a node as root. Each long-lived process gets SIGSEGV; its unit must come back with a new process.
# Then no core file may be anywhere. A planted file named as a core shows that the search can see one.
sec_segv_script() {
  cat <<'EOF'
set -u
# The variables of these paths are set only by the script's own tests.
marker=${VMLAB_RUN:-/run}/vmlab-segv.marker
: >"$marker"
sleep 1
# The slot the manager runs: after a switch of slots the draining one is active too, and it does not come back.
xray() {
  local s
  s=$(grep -o '"slot":"[ab]"' "${VMLAB_XRAY_STATE:-/var/lib/ctrlz/xray/state.json}" 2>/dev/null | head -n1 | cut -d'"' -f4)
  [ -n "$s" ] && systemctl is-active --quiet "ctrlz-xray@$s.service" && echo "ctrlz-xray@$s.service"
}
for name in agent dns proxy block xrayctl xray unbound unbound-free; do
  case $name in xray) u=$(xray) ;; *) u=ctrlz-$name ;; esac
  u=${u%.service}
  pid=0
  [ -z "$u" ] || pid=$(systemctl show -p MainPID --value "$u")
  if [ "${pid:-0}" -le 1 ]; then printf '%s\tnone\tnone\tnone\n' "$name"; continue; fi
  limit=$(systemctl show -p LimitCORE --value "$u")
  since=$(date '+%Y-%m-%d %H:%M:%S')
  kill -SEGV "$pid"
  back=none
  for ((i = 1; i <= 90; i++)); do
    sleep 1
    case $name in xray) now_u=$(xray); now_u=${now_u%.service} ;; *) now_u=$u ;; esac
    [ -n "$now_u" ] || continue
    new=$(systemctl show -p MainPID --value "$now_u")
    if [ "${new:-0}" -gt 1 ] && [ "$new" != "$pid" ] && systemctl is-active --quiet "$now_u"; then back=$i; break; fi
  done
  how=$(journalctl -u "$u" --since "$since" -o cat | sed -n 's/.*Main process exited, code=\([a-z]*\), status=\([0-9]*\).*/\1\/\2/p' | head -n1)
  printf '%s\t%s\t%s\t%s\n' "$name" "${how:-none}" "$back" "${limit:-none}"
done
sleep 5
plant=${VMLAB_PLANT:-/var/tmp}/core.999999
: >"$plant"
# The root filesystem and the three that are held in memory.
# shellcheck disable=SC2086
found=$(find ${VMLAB_ROOTS:-/ /run /tmp /dev/shm} -xdev \( -name core -o -name 'core.[0-9]*' \) -type f -newer "$marker" 2>/dev/null | sort -u)
rm -f "$plant"
printf 'cores-control\t%s\n' "$(grep -cx "$plant" <<<"$found")"
printf 'cores\t%s\n' "$(grep -vx "$plant" <<<"$found" | grep -c .)"
printf 'coredump-files\t%s\n' "$(find ${VMLAB_DUMPDIRS:-/var/lib/systemd/coredump /var/crash} -type f -newer "$marker" 2>/dev/null | grep -c .)"
journalctl --sync
printf 'journal-cores\t%s\n' "$(journalctl -o export --no-pager | grep -a -c -E '^COREDUMP(_FILENAME)?=')"
EOF
}

step_sec_segv() {
  local out name how back limit
  # The processes that are crashed must be the ones that held canaries, or a crash that writes a query into the journal
  # is not seen: node2 is asked the same streams a moment before.
  sec_canaries segv node2 "$(state_get sec_cookie)" sec_server2
  out=$(sec_segv_script | vm node2 'sudo -n bash -s')
  while IFS=$'\t' read -r name how back limit; do
    case $name in
      agent | dns | proxy | block | xrayctl | xray | unbound | unbound-free)
        sec_fact segv "$name-exit" "$how"
        sec_fact segv "$name-back" "$back"
        sec_fact segv "$name-limit" "$limit"
        ;;
      cores-control | cores | coredump-files | journal-cores) sec_fact segv "$name" "$how" ;;
    esac
  done <<<"$out"
}

# ---- the search (T-392) ------------------------------------------------------------------------------------------------------
# sec_unb64hex WORD: the hex of the bytes a word of base64 stands for, in either alphabet, with or without padding. Nothing
# for a word that is none, or that stands for fewer than 16 bytes: a shorter run of hex is in a dump by chance. Most secrets
# of the product are random bytes written so, and one kept decoded in a bytea column shows as this and as nothing else.
sec_unb64hex() {
  local h v=${1%%=*}
  { [[ $v =~ ^[A-Za-z0-9+/_-]{22,}$ ]] && (( ${#v} % 4 != 1 )); } || return 0
  v=$(tr '_-' '/+' <<<"$v")
  while (( ${#v} % 4 )); do v+='='; done
  h=$(printf '%s' "$v" | base64 -d 2>/dev/null | sec_hex) || return 0
  [ -z "$h" ] || echo "$h" # an empty line is a pattern that every line matches
}

# sec_search_script CONTROL NAMES ADDRS COOKIES SECRETS KEYDIRS VALUEDIRS ROLE RESTNAMES RESTSECRETS EARLY HELD PACKED runs on a
# machine as root, read from standard input: a pattern on a command line would be written by sudo into the very journal that
# is searched. KEYDIRS and VALUEDIRS (directories or files) hold the machine's own secrets. ROLE says what the machine keeps
# at rest: `node` its /var/lib/ctrlz but for the keys (source `state`), `panel` its databases (`postgres`, `clickhouse`,
# `valkey`). Those hold configured names and what identifies an Endpoint by design, so they are searched for RESTNAMES and
# RESTSECRETS in place of NAMES and SECRETS; HELD is a word Postgres holds by design. EARLY was logged before the first canary.
# PACKED are the ADDRS as the hex of their bytes, looked for in what Postgres dumps of its bytea values.
# It prints counts, never a line or a value: one row for each source (lines, names, addrs, cookie, secrets, control and early,
# which is `-` where EARLY was never written), `unread` in every column when the source could not be read whole; one "keydir DIR N" row for each of KEYDIRS, the files of it that gave a
# pattern; on the panel one "service NAME LINES" row for each Compose container,
# LINES `unread` when docker logs failed; "filesfailed N", the files of /var/log that could not be read; and "secretfiles N",
# the secret files that gave a pattern.
sec_search_script() {
  declare -f sec_hex sec_unb64hex
  cat <<EOF
set -u
control='$1'
names='$2'
addrs='$3'
cookies='$4'
keydirs='$6'
valuedirs='$7'
role='$8'
restnames='$9'
early='${11}'
held='${12}'
packed='${13}'
EOF
  # One a line in a quoted here-document, so no character of a password is read by the shell.
  printf "secret_lines() { cat <<'VMLAB_SECRETS'\n%s\nVMLAB_SECRETS\n}\n" "$5"
  printf "rest_secret_lines() { cat <<'VMLAB_SECRETS'\n%s\nVMLAB_SECRETS\n}\n" "${10}"
  cat <<'EOF'
# The variables of these paths are set only by the script's own tests.
varlog=${VMLAB_VARLOG:-/var/log}
fsroot=${VMLAB_FSROOT-}
# The patterns stay in memory. The copies of the logs go to the disk: /run is a tenth of the memory, and a journal written
# out in full can fill it, which would cut a copy short.
d=$(mktemp -d "${VMLAB_RUN:-/run}/vmlab-search.XXXXXX") || exit 1
c=$(mktemp -d "${VMLAB_TMP:-/var/tmp}/vmlab-search.XXXXXX") || exit 1
trap 'rm -rf "$d" "$c"; rm -f "$fsroot/var/lib/ctrlz/vmlab-control"' EXIT
tr ' ' '\n' <<<"$names" | grep . >"$d/names"
tr ' ' '\n' <<<"$addrs" | grep . >"$d/addrs"
tr ' ' '\n' <<<"$packed" | grep . >"$d/packed"
tr ' ' '\n' <<<"$cookies" | grep . >"$d/cookies"
secret_lines | grep . >"$d/secrets"
tr ' ' '\n' <<<"$restnames" | grep . >"$d/restnames"
rest_secret_lines | grep . >"$d/restsecrets"
# An empty pattern file finds nothing, and nothing found reads as secrecy.
for f in names addrs packed cookies secrets restnames restsecrets; do [ -s "$d/$f" ] || { echo "no pattern of the kind $f" >&2; exit 1; }; done

# The stack's own secrets are files of this machine, and no log may hold one. Of a PEM file the body of a private key is
# taken, so a certificate or a public key gives nothing. In a directory of values, a text file gives each word of 32
# characters or more (every secret the product makes is that long; the shorter words are the headers of the key files,
# which a log may well hold), and a raw key its bytes as hex and base64. A public half (`*_pub`, `pub_*`) is no secret.
key_patterns() { awk '/^-----BEGIN .*PRIVATE KEY-----/ { k = 1; next } /^-----END / { k = 0 } k && length($0) >= 16' "$1"; }
# A private key as a bytea would keep it unsealed: its DER, and the 32 bytes that are the key itself, which are the scalar
# of a P-256 key (after its version 1) and the seed or scalar at the end of an Ed25519 or X25519 one.
der_patterns() {
  local body der
  while read -r body; do
    der=$(sec_unb64hex "$body")
    [ -n "$der" ] || continue
    echo "$der"
    if [[ $der =~ 0201010420([0-9a-f]{64}) ]]; then echo "${BASH_REMATCH[1]}"; fi
    if [[ $der =~ 06032b65(6e|70)04220420([0-9a-f]{64}) ]]; then echo "${BASH_REMATCH[2]}"; fi
  done < <(awk '/^-----BEGIN .*PRIVATE KEY-----/ { k = 1; b = ""; next } /^-----END / { if (k) print b; k = 0 } k { sub(/\r$/, ""); b = b $0 }' "$1")
}
value_patterns() {
  if grep -q -e '-----BEGIN' "$1"; then
    key_patterns "$1"
  elif [ "$(LC_ALL=C tr -d '[:print:][:space:]' <"$1" | wc -c)" -eq 0 ]; then
    tr -s ' \t\r' '\n' <"$1" | awk 'length($0) >= 32'
  else
    od -An -v -tx1 "$1" | tr -d ' \n'
    echo
    base64 -w0 "$1"
    echo
    base64 -w0 "$1" | tr '+/' '-_' | tr -d '='
    echo
  fi
}
secretfiles=0
add_patterns() { # KIND FILE
  local got line
  got=$("${1}_patterns" "$2")
  [ -n "$got" ] || return 0
  printf '%s\n' "$got" | tee -a "$d/secrets" >>"$d/restsecrets"
  # And as a bytea column would show them: the text, and the bytes it stands for.
  while read -r line; do printf '%s' "$line" | sec_hex; echo; sec_unb64hex "$line"; done <<<"$got" >>"$d/restsecrets"
  der_patterns "$2" >>"$d/restsecrets"
  secretfiles=$((secretfiles + 1))
}
# One row for each directory: the count of all files says nothing about which directory was empty, moved or gone.
for dir in $keydirs; do
  before=$secretfiles
  while IFS= read -r -d '' f; do add_patterns key "$f"; done < <(find "$fsroot$dir" -type f -print0)
  printf 'keydir\t%s\t%s\n' "$dir" "$((secretfiles - before))"
done
for dir in $valuedirs; do
  [ -e "$fsroot$dir" ] || continue # the backup's key is there only after `backup init`
  while IFS= read -r -d '' f; do
    case ${f##*/} in *_pub | pub_*) continue ;; esac
    add_patterns value "$f"
  done < <(find "$fsroot$dir" -type f -print0)
done

logger -t vmlab-control "$control"
echo "$control" >>"$varlog/vmlab-control.log"
echo "$control" >>"${VMLAB_KMSG:-/dev/kmsg}"
if [ "$role" = node ]; then echo "$control" >"$fsroot/var/lib/ctrlz/vmlab-control"; fi
sleep 2
journalctl --sync
# A copy that was cut short holds less than the log, and the count over it would read as clean: each copy is checked.
bad=""
journalctl -o export --no-pager >"$c/journal" || bad="$bad journal"
filesfailed=0
find "$varlog" -type f ! -path "$varlog/journal/*" -print0 >"$c/list" || bad="$bad files"
while IFS= read -r -d '' f; do
  case $f in
    *.gz) zcat "$f" ;;
    *.xz) xzcat "$f" ;;
    *.zst) zstdcat "$f" ;;
    *) cat "$f" ;;
  esac || filesfailed=$((filesfailed + 1))
  echo || filesfailed=$((filesfailed + 1))
done <"$c/list" >"$c/files" || bad="$bad files"
dmesg >"$c/kernel" || bad="$bad kernel"
sources="journal files kernel"
if command -v docker >/dev/null; then
  : >"$c/containers"
  while read -r id svc; do
    n=unread
    if docker logs "$id" >"$c/one" 2>&1 && cat "$c/one" >>"$c/containers"; then
      n=$(wc -l <"$c/one")
    else
      bad="$bad containers"
    fi
    [ -z "$svc" ] || printf 'service\t%s\t%s\n' "$svc" "$n"
  done < <(docker ps -a --format '{{.ID}} {{.Label "com.docker.compose.service"}}')
  sources="$sources containers"
fi
# cat_tree OUT DIR...: every file of the directories into OUT; fails when a directory or a file could not be read. The trees
# are those of running services, which upload and delete spool files and replace others through temporary names, so a file
# that is gone by the time it is read is no failure.
cat_tree() {
  local out=$1
  local f rc=0
  shift
  find "$@" -ignore_readdir_race -type f ! -path '*/var/lib/ctrlz/keys/*' -print0 >"$c/tree" || rc=1
  while IFS= read -r -d '' f; do
    { cat "$f" && echo; } || [ ! -e "$f" ] || rc=1
  done <"$c/tree" >"$out"
  return $rc
}
if [ "$role" = node ]; then
  cat_tree "$c/state" "$fsroot/var/lib/ctrlz" || bad="$bad state"
  sources="$sources state"
else
  service() { docker ps -q --filter label=com.docker.compose.project=ctrlz --filter "label=com.docker.compose.service=$1"; }
  pg=$(service postgres)
  { [ -n "$pg" ] && docker exec -u postgres "$pg" pg_dumpall -h /var/run/postgresql >"$c/postgres"; } || bad="$bad postgres"
  # Every table of the product's two databases, by the script the host tool's restore uses, which takes the password from
  # its file into a file of the container's memory. A line names each table, so an empty one still shows that it was asked.
  # A reader that no row policy names reads no row of ctrlz and gets no error, so each of its tables is also asked for the
  # word `vmlabrow` once for a row it holds: the control of this source, which the lines above cannot give.
  ch=$(service clickhouse)
  ch_sql() { docker exec -i "$ch" sh /ctrlz-clickhouse/client.sh migrator; }
  clickhouse_dump() {
    local tables t
    [ -n "$ch" ] || return 1
    tables=$(ch_sql <<<"SELECT concat(database, '.', name) FROM system.tables WHERE database IN ('ctrlz', 'ctrlz_meta') AND engine NOT LIKE '%View%' ORDER BY 1 FORMAT TSVRaw") || return 1
    [ -n "$tables" ] || return 1
    for t in $tables; do
      echo "== $t"
      ch_sql <<<"SELECT * FROM $t FORMAT TSVRaw" || return 1
      case $t in ctrlz.*) ch_sql <<<"SELECT 'vmlabrow' FROM $t LIMIT 1 FORMAT TSVRaw" || return 1 ;; esac
    done
  }
  clickhouse_dump >"$c/clickhouse" || bad="$bad clickhouse"
  # Valkey's append-only files, as they lie in its two volumes.
  volumes=$fsroot/var/lib/docker/volumes
  cat_tree "$c/valkey" "$volumes/ctrlz_valkey_api_data/_data" "$volumes/ctrlz_valkey_admin_data/_data" || bad="$bad valkey"
  sources="$sources postgres clickhouse valkey"
fi
printf 'filesfailed\t%s\n' "$filesfailed"
printf 'secretfiles\t%s\n' "$secretfiles"
for s in $sources; do
  case "$bad " in *" $s "*)
    printf '%s\tunread\tunread\tunread\tunread\tunread\tunread\tunread\n' "$s"
    continue
    ;;
  esac
  names_of=names secrets_of=secrets word=$control first=-
  case $s in
    journal) first=$(grep -a -c -F "${early}u" "$c/$s") ;;
    kernel) first=$(grep -a -c -F "${early}k" "$c/$s") ;;
    files) # The lesser of the two: syslog and auth.log are rotated apart, and each may take canaries with it.
      first=$(grep -a -c -F "${early}u" "$c/$s")
      auth=$(grep -a -c -F "${early}a" "$c/$s")
      (( auth >= first )) || first=$auth ;;
    state) names_of=restnames secrets_of=restsecrets ;;
    postgres) names_of=restnames secrets_of=restsecrets word=$held ;;
    clickhouse) names_of=restnames secrets_of=restsecrets word=vmlabrow ;;
    valkey) names_of=restnames secrets_of=restsecrets word='ctrlz:rl:' ;;
  esac
  hits=$(grep -a -c -w -F -f "$d/addrs" "$c/$s")
  # An address kept as its bytes (in a protobuf payload) is in the dump as hex of a bytea, not as its text. Only those runs
  # are searched: the same digits in a UUID say nothing.
  [ "$s" != postgres ] || hits=$((hits + $(grep -a -o -E '\\x[0-9a-f]+' "$c/$s" | grep -c -F -f "$d/packed")))
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$s" "$(wc -l <"$c/$s")" \
    "$(grep -a -c -i -F -f "$d/$names_of" "$c/$s")" \
    "$hits" \
    "$(grep -a -c -i -F -f "$d/cookies" "$c/$s")" \
    "$(grep -a -c -i -F -f "$d/$secrets_of" "$c/$s")" \
    "$(grep -a -c -F "$word" "$c/$s")" \
    "$first"
done
EOF
}

# sec_names [K...]: the canary labels K, all of them without one, as text and as the hex of its bytes. The wire form of a name
# holds the text.
sec_names() {
  local k l out=""
  [ $# -gt 0 ] || set -- a b f r s u d
  for k in "$@"; do
    l=$(state_get "sec_$k")
    [ -n "$l" ] || { log "the canary $k was not made"; return 1; }
    out="$out $l $(printf '%s' "$l" | sec_hex)"
  done
  echo "$out"
}

# A failure inside $( ) does not end the step by itself, so every part is checked: a pattern that is missing finds
# nothing, and nothing found reads as secrecy.
sec_cookies() { # every half as hex and as base64 of its bytes: the client's one, and each the two nodes made
  local k v h b out=""
  for k in cookie server server2; do
    v=$(state_get "sec_$k")
    [ -n "$v" ] || { log "a half of the cookie canary is missing"; return 1; }
    for h in $v; do
      [[ $h =~ ^([0-9a-f]{2}){8,}$ ]] || { log "a half of the cookie canary is no hex"; return 1; }
      b=$(printf '%b' "$(sed 's/../\\x&/g' <<<"$h")" | base64 -w0) || return 1
      [ -n "$b" ] || return 1
      out="$out $h $b"
    done
  done
  echo "$out"
}

# sec_secrets: every value the lab recorded as a secret, one a line: the Endpoints' server names, resolver IDs, DoH path
# and claim tokens, the passwords and one-time passwords, the step-up token, the admin's password and TOTP seed, the
# enrolment tokens. The canary labels and cookie halves have their own kinds. The lab itself writes none of them to a log of
# a searched machine: they travel over standard input or stay in files the search does not read. The values of the Endpoints
# and of the admin must be on the list, or the search would look for nothing of theirs and read as clean.
sec_secrets() {
  local v all h1 h2 p1 p2
  all=$(grep -vxF -f <(
    for v in a b f r s u d cookie server server2; do state_get "sec_$v"; echo; done | grep .
  ) "$WORK/secrets.list" | sort -u) || { log "the list of secrets is empty"; return 1; }
  h1=$(state_get fault_host_1) h2=$(state_get fault_host_2) p1=$(state_get fault_path_1) p2=$(state_get fault_path_2)
  for v in "${h1%%.*}" "${h2%%.*}" "${p1##*/}" "${p2##*/}" "$(state_get admin_password)" "$(state_get totp_secret)"; do
    # The value goes to grep as a pattern file, never as an argument.
    { [ -n "$v" ] && grep -qxF -f <(printf '%s\n' "$v") <<<"$all"; } || { log "a secret of the lab is not on its list"; return 1; }
  done
  printf '%s\n' "$all"
}

# sec_rest_secrets: the secrets but for the Endpoints' server names and their first labels, which the panel's database and
# the node's state hold to know an Endpoint by. Every other one is kept sealed or hashed, or not at all.
sec_rest_secrets() {
  local i h out v seed raw
  out=$(sec_secrets) || return 1
  for i in 1 2; do
    h=$(state_get "fault_host_$i")
    [ -n "$h" ] || { log "an Endpoint's server name is missing"; return 1; }
    out=$(grep -vxF -f <(printf '%s\n%s\n' "$h" "${h%%.*}") <<<"$out") || { log "nothing is left of the secrets"; return 1; }
  done
  printf '%s\n' "$out"
  # pg_dumpall prints a bytea as \x and the hex of its bytes, and what the panel seals is kept in bytea columns: a value
  # written there unsealed shows only so. A token or a password may also be kept as the bytes its base64 stands for, and the
  # admin's TOTP seed as the bytes its base32 stands for.
  while read -r v; do printf '%s' "$v" | sec_hex; echo; sec_unb64hex "$v"; done <<<"$out"
  seed=$(state_get totp_secret | tr -d ' =' | tr 'a-z' 'A-Z')
  while (( ${#seed} % 8 )); do seed+='='; done
  raw=$(printf '%s' "$seed" | base32 -d | sec_hex) && [ -n "$raw" ] || { log "the TOTP seed of the admin is no base32"; return 1; }
  printf '%s\n' "$raw"
}

# sec_packed ADDRESS: the hex of the address's bytes, 4 of them or 16, as a bytea shows an address that is kept packed.
sec_packed() {
  local g i a=$1
  local tail=""
  local -a hi lo
  if [[ $a != *:* ]]; then
    read -r -a hi <<<"${a//./ }"
    printf '%02x%02x%02x%02x\n' "${hi[@]}"
    return
  fi
  # The one "::" of an IPv6 address stands for the groups of zero that are missing of the eight.
  [[ $a != *::* ]] || tail=${a#*::}
  g=${a%%::*}
  read -r -a hi <<<"${g//:/ }"
  read -r -a lo <<<"${tail//:/ }"
  for g in "${hi[@]}"; do printf '%04x' "0x$g"; done
  for ((i = ${#hi[@]} + ${#lo[@]}; i < 8; i++)); do printf '0000'; done
  for g in "${lo[@]}"; do printf '%04x' "0x$g"; done
  echo
}

step_sec_search() {
  local r names addrs cookies secrets control out source lines n a c s k e keys values role rnames rsecrets early held packed
  names=$(sec_names)
  # b, r and s are names of rules; a, f, u and d were only ever queried.
  rnames=$(sec_names a f u d)
  secrets=$(sec_secrets)
  rsecrets=$(sec_rest_secrets)
  addrs="$(state_get sec_src1) $(state_get sec_src2) $(state_get sec_src3) $(state_get sec_src6) $SEC_BURST1 $SEC_BURST2 $SEC_BURST3"
  [ "$(wc -w <<<"$addrs")" -eq 7 ] || { log "a source canary is missing"; return 1; }
  packed=$(for r in $addrs; do sec_packed "$r"; done)
  [ "$(wc -w <<<"$packed")" -eq 7 ] || { log "a source canary has no packed form"; return 1; }
  cookies=$(sec_cookies)
  for r in panel node1 node2; do
    control="vmlabctl$(head -c 8 /dev/urandom | sec_hex)"
    # The machine's own secret files (p6-ops 3.3; p4-nodes 7.2).
    if [ "$r" = panel ]; then
      # Besides the secrets directory: the NTS key the hub writes for chrony, and the TLS keys and the private CA of Caddy.
      keys="/etc/ctrlz/backup /etc/ctrlz/trust /etc/chrony/ctrlz-nts /var/lib/docker/volumes/ctrlz_caddy_data/_data"
      values="/srv/ctrlz/secrets /etc/ctrlz/backup/sign.key"
      role=panel held=$(state_get sec_b)
    else
      keys=/var/lib/ctrlz/keys values=""
      role=node held=""
    fi
    early=$(state_get "sec_early_$r")
    [ -n "$early" ] || { log "the early word of $r was never logged"; return 1; }
    out=$(sec_search_script "$control" "$names" "$addrs" "$cookies" "$secrets" "$keys" "$values" \
      "$role" "$rnames" "$rsecrets" "$early" "$held" "${packed//$'\n'/ }" | vm "$r" 'sudo -n bash -s')
    while IFS=$'\t' read -r source lines n a c s k e; do
      case $source in
        "") continue ;;
        service) sec_fact search "$r-service-$lines" "$n"; continue ;;
        filesfailed) sec_fact search "$r-files-failed" "$lines"; continue ;;
        secretfiles) sec_fact search "$r-secret-files" "$lines"; continue ;;
        keydir) # LINES is the directory here; these two must hold a key on a panel that runs
          case $lines in
            */ctrlz-nts) sec_fact search "$r-nts-keys" "$n" ;;
            */ctrlz_caddy_data/_data) sec_fact search "$r-caddy-keys" "$n" ;;
          esac
          continue ;;
      esac
      sec_fact search "$r-$source-lines" "$lines"
      sec_fact search "$r-$source-names" "$n"
      sec_fact search "$r-$source-addrs" "$a"
      sec_fact search "$r-$source-cookie" "$c"
      sec_fact search "$r-$source-secrets" "$s"
      sec_fact search "$r-$source-control" "$k"
      if [ "$e" != - ]; then sec_fact search "$r-$source-early" "$e"; fi
    done <<<"$out"
  done
}

scenario_secrecy() {
  run_step boot crit step_boot
  run_step canary-start soft step_canary_start
  run_step install-panel crit step_install_panel
  run_step install-nodes crit step_install_nodes
  run_step authority crit step_fault_authority
  run_step tenant crit step_sec_tenant
  run_step exit crit step_sec_exit
  run_step lan-up soft step_sec_lan_up
  run_step canary-traffic soft step_sec_canary
  run_step unbound-limits soft step_sec_limits
  run_step peernode soft step_sec_peernode
  run_step alerts soft step_sec_alerts
  run_step probes soft step_sec_probes
  run_step segv soft step_sec_segv
  # The backup's keys exist only after `backup init`, and a backup is a place where the data of the run goes: both before the
  # search.
  run_step backup soft upgrade_backup
  run_step search soft step_sec_search
  run_step lan-down soft step_sec_lan_down
  run_step canary-end soft step_canary_end
}
