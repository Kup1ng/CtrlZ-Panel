#!/usr/bin/env bash
# The scenario `blockpage` (p6-ops 11.6.1; rows T-404 and T-206 to T-209, the stack-mode case of p4b-proxy 15.9). The block
# page of a real node, under the root and the intermediate the panel made and a leaf the node signed itself, is opened from
# the lab's host with curl and with Chrome, over HTTP and over HTTPS, with the root installed as the certificate guide says
# and without it. The script acts and writes down what it read; internal/vmlab/blockpage_judge_test.go judges. Sourced by
# vmlab.sh after steps.sh.
# shellcheck disable=SC2034

SC_NODES="node1 node2"
SC_FREE=0

# shellcheck source=faultlib.sh
. "$(dirname "${BASH_SOURCE[0]}")/faultlib.sh"

BP_DIR=$WORK/bp          # pages, roots and browser logs: a page holds its form's token, so none goes to the log directory
BP_EXIT=11.77.0.41       # the lab's exit server: a public-class address of the client machine
BP_EXIT_PORT=1080
BP_DRIVER_PORT=9515      # chromedriver on the lab's host, for the one click of the run
BP_SHOP=shop.lab.test    # no name of ours, but under the parent that the intermediate excludes
BP_TLS_PORT=443          # a self test gives bp_cert a port of its own
BP_ROOT_FORMAT=pem       # which download of the root is installed and hashed: it must be the text form, for certutil
# For MaxProxyTTL (3600 s) after ctrlz-dns starts, a node shows our default page in place of every customer's own, with no
# form: a device may still hold the answer of another customer, whose Grant the restart removed (p4b-proxy 4.1). The
# customers' pages can only be read after that hour; the rest is over it for the unit starting a little after systemd says.
BP_SETTLE=3690
BP_FLAGS=(--headless --disable-gpu --no-first-run --no-default-browser-check --disable-background-networking
  --disable-component-update --disable-sync --disable-default-apps --disable-extensions --password-store=basic)
# Chrome may try https first and warn before it opens plain HTTP. The judged visits ask what the page is, and one visit more,
# which is not judged, shows what Chrome does as it comes.
BP_NO_UPGRADE=--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable

bp_fact() { ev_fact "$1" 1 "$2" "${3-}"; } # CASE FACT VALUE
# What each customer owns: a domain no other name of the run is under (p4b-proxy 5.7 keeps a page from a domain that also
# redirects), and texts that html/template writes into a page as they are.
bp_domain() { echo "vmlab-page$1.com"; }
bp_title() { case $1 in 1) echo "vmlab title of customer one k4q" ;; 2) echo "vmlab title of customer two w8n" ;; esac; }
bp_message() { case $1 in 1) echo "vmlab message of customer one t2f" ;; 2) echo "vmlab message of customer two r6d" ;; esac; }
bp_words() { case $1 in 1) echo "vmlab please unblock one h5c" ;; 2) echo "vmlab please unblock two j9m" ;; esac; }
bp_new() { printf 'bp%s%s' "$1" "$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"; } # KIND: a label nobody has asked

# bp_need: what this host must have, asked before an hour of installing and not in the step that first wants it. The runner's
# image has all of it, and nothing is installed here: a browser fetched in the middle of a run would not be the one a release
# was judged with.
bp_need() {
  local chrome driver missing=""
  chrome=$(command -v google-chrome || command -v google-chrome-stable || true)
  driver=$(command -v chromedriver || true)
  [ -n "$driver" ] || [ ! -x /usr/local/share/chromedriver-linux64/chromedriver ] || driver=/usr/local/share/chromedriver-linux64/chromedriver
  [ -n "$chrome" ] || missing="$missing google-chrome"
  [ -n "$driver" ] || missing="$missing chromedriver"
  command -v certutil >/dev/null || missing="$missing certutil"
  command -v python3 >/dev/null || missing="$missing python3"
  command -v ss >/dev/null || missing="$missing ss"
  # Chrome runs as the user who called sudo, never as root and never without its sandbox.
  { [ -n "${SUDO_USER-}" ] && [ "${SUDO_USER-}" != root ]; } || missing="$missing a-SUDO_USER-that-is-not-root"
  [ -z "$missing" ] || { log "the scenario blockpage needs, and this host lacks:$missing"; return 1; }
  state_set bp_chrome "$chrome"
  state_set bp_driver "$driver"
}

# ---- the question ----------------------------------------------------------------------------------------------------------
# bp_ask I NAME [NODE]: NAME asked of a node over DoT as customer I's Endpoint, from this host, which makes this host the
# client the node grants the page to (p4b-proxy 4.2). Prints "RCODE ANSWERS FIRST_A", or FAIL. The server name identifies the
# Endpoint, so it goes in on standard input and never on a command line.
bp_ask() {
  local node=${3-node1}
  printf '%s\n' "$(state_get "fault_host_$1")" | python3 -c '
import importlib.util, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("client_tools", sys.argv[1])
tools = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tools)
try:
    rcode, count, first = tools.ask("dot", sys.argv[2], sys.argv[3], sni=sys.stdin.readline().strip(), ca=sys.argv[4])
    print(rcode, count, first)
except Exception:
    print("FAIL")
' "$HERE/client-tools.py" "${DNS_IP[$node]}" "$2" "$BP_DIR/zone-ca.pem"
}

# bp_wait I NAME ANSWER SECONDS [NODE]: asks until the answer matches ANSWER, a pattern, and prints what it was answered
# last, so a change that never came is a fact the judge reads.
bp_wait() {
  local end got
  end=$(( $(now) + $4 ))
  while :; do
    got=$(bp_ask "$1" "$2" "${5-node1}")
    # shellcheck disable=SC2053
    { [[ $got != $3 ]] && [ "$(now)" -lt "$end" ]; } || break
    sleep 5
  done
  echo "$got"
}

# ---- curl ----------------------------------------------------------------------------------------------------------------
# bp_curl SCHEME NAME ADDRESS [ARGS]: one request from this host to ADDRESS for NAME. The answer goes to $BP_DIR/page.body,
# its headers to page.head and curl's own words to page.err; prints "EXIT STATUS".
bp_curl() {
  local code scheme=$1 name=$2 addr=$3 rc=0
  shift 3
  rm -f "$BP_DIR/page.head"
  : >"$BP_DIR/page.body"
  : >"$BP_DIR/page.err"
  code=$(curl -sS --noproxy '*' --max-time 20 --resolve "$name:80:$addr" --resolve "$name:443:$addr" "$@" \
    -D "$BP_DIR/page.head" -o "$BP_DIR/page.body" -w '%{http_code}' "$scheme://$name/" 2>"$BP_DIR/page.err") || rc=$?
  echo "$rc ${code:-000}"
}

# bp_serves I NAME NODE: waits until the node serves the name over TLS at all. The first HTTPS visit of an account may close,
# because the node asks the hub for the intermediate then (p4b-proxy 10.3, at most once a minute). -k judges nothing: every
# judged request after it verifies. Prints the seconds it took, or 999.
bp_serves() {
  local start end got
  start=$(now)
  end=$(( start + 180 ))
  while :; do
    bp_ask "$1" "$2" "$3" >/dev/null
    got=$(bp_curl https "$2" "${PROXY_IP[$3]}" -k)
    case $got in "0 403" | "0 503") echo $(( $(now) - start )); return 0 ;; esac
    [ "$(now)" -lt "$end" ] || { echo 999; return 0; }
    sleep 5
  done
}

# ---- what a page says ----------------------------------------------------------------------------------------------------
# A page that was not read is `unread`, never `no`: otherwise a dead visit would show that another customer's text is not there.
bp_has() { # FILE TEXT
  [ -s "$1" ] || { echo unread; return 0; }
  if grep -qF -- "$2" "$1"; then echo yes; else echo no; fi
}
# For a refusal, where an empty answer is what is expected; the refusal's own reason is the proof that the visit happened.
bp_absent() { if grep -qF -- "$2" "$1" 2>/dev/null; then echo yes; else echo no; fi; } # FILE TEXT: is it there

bp_lang() { grep -o '<html lang="[a-z]*"' "$1" 2>/dev/null | head -n1 | cut -d'"' -f2 || true; } # FILE

bp_texts() { # FILE I...: whether any title or message of these customers is on the page
  local i f=$1 got=no
  shift
  [ -s "$f" ] || { echo unread; return 0; }
  for i in "$@"; do
    [ "$(bp_has "$f" "$(bp_title "$i")")$(bp_has "$f" "$(bp_message "$i")")" = nono ] || got=yes
  done
  echo "$got"
}

bp_reading() { # CASE PREFIX FILE I NAME: the blocked name, this customer's texts and none of the other's
  bp_fact "$1" "$2-name" "$(bp_has "$3" "<code>$5</code>")"
  bp_fact "$1" "$2-title" "$(bp_has "$3" "<h1>$(bp_title "$4")</h1>")"
  bp_fact "$1" "$2-message" "$(bp_has "$3" "<p>$(bp_message "$4")</p>")"
  bp_fact "$1" "$2-other" "$(bp_texts "$3" $(( 3 - $4 )))"
}

# bp_talk NAME ADDRESS [RUN...]: what one TLS handshake with ADDRESS for NAME shows, from this host or, with `vm client`,
# from the client machine. 124 is a connection that neither answered nor was closed.
bp_talk() {
  local name=$1 addr=$2
  shift 2
  "$@" timeout 20 openssl s_client -connect "$addr:$BP_TLS_PORT" -servername "$name" -showcerts </dev/null 2>/dev/null
}
# bp_chain NAME ADDRESS: the certificates the node sent, as it sent them. s_client prints the chain and then the leaf again
# under "Server certificate", so only what stands between the two headings is kept (as fetch_zone_ca does).
bp_chain() {
  bp_talk "$1" "$2" |
    awk '/^Certificate chain/{c=1} /^Server certificate/{c=0} c && /BEGIN CERT/{p=1} p{print} /END CERT/{p=0}' || true
}
# bp_cert NAME ADDRESS [RUN...]: whether any certificate is given for NAME there. `no` needs a connection that was made
# (s_client says CONNECTED) and then ended: a dead node or a closed port is `unread`.
bp_cert() {
  local out rc=0
  out=$(bp_talk "$@") || rc=$?
  if grep -q 'BEGIN CERT' <<<"$out"; then
    echo yes
  elif [ "$rc" != 124 ] && grep -q '^CONNECTED(' <<<"$out"; then
    echo no
  else
    echo unread
  fi
}
bp_reach() { # ADDRESS SNI: one TLS connection to a node from this host, and what answered it, as one word
  printf '{"address":"%s:443","source":"","sni":"%s"}' "$1" "$2" | "$REL/faulttool" reach || true
}

# ---- the browser ---------------------------------------------------------------------------------------------------------
# bp_as HOME CMD...: CMD as the user who called sudo, with HOME as its home and working directory. Chrome's own store of
# certificates is the NSS database under it.
bp_as() {
  local home=$1
  shift
  timeout -k 5 60 sudo -u "$SUDO_USER" bash -c 'HOME=$1; shift; cd "$HOME"; exec "$@"' bp_as "$home" "$@"
}

# bp_home WHICH: a home of the browser (none, one, two), outside the work directory, which only root reads.
bp_home() {
  local d
  d=$(mktemp -d "${TMPDIR:-/tmp}/vmlab-bp-$1.XXXXXX")
  chown "$SUDO_USER" "$d"
  state_set "bp_home_$1" "$d"
}

bp_profile() { # HOME: a new profile for one visit, so nothing is remembered from the visit before
  local d
  d=$(mktemp -d "$1/profile.XXXXXX")
  chown "$SUDO_USER" "$d"
  echo "$d"
}

# The one name goes where the node answered it and every other name nowhere, so a wrong answer cannot be hidden by the test
# and nothing Chrome asks for by itself leaves the host.
bp_rules() { echo "MAP $1 $2, MAP * ~NOTFOUND, EXCLUDE $2"; } # NAME ADDRESS

# bp_chrome WHICH SCHEME NAME ADDRESS [FLAG...]: one visit with a new profile. The document goes to $BP_DIR/page.dom and
# Chrome's own log to page.log; prints the certificate error Chrome logged (-200 to -299), or "none".
bp_chrome() {
  local home profile err scheme=$2 name=$3 addr=$4
  home=$(state_get "bp_home_$1")
  shift 4
  profile=$(bp_profile "$home")
  : >"$BP_DIR/page.dom"
  : >"$BP_DIR/page.log"
  bp_as "$home" "$(state_get bp_chrome)" "${BP_FLAGS[@]}" --user-data-dir="$profile" \
    --host-resolver-rules="$(bp_rules "$name" "$addr")" --enable-logging=stderr "$@" --dump-dom "$scheme://$name/" \
    >"$BP_DIR/page.dom" 2>"$BP_DIR/page.log" </dev/null || true
  pkill -f -- "$profile" || true
  rm -rf "$profile"
  err=$(grep -o 'net_error -2[0-9][0-9]' "$BP_DIR/page.log" | head -n1 | cut -d' ' -f2 || true)
  echo "${err:-none}"
}

# bp_wd METHOD PATH [JSON]: one WebDriver call to chromedriver.
bp_wd() {
  local url="http://127.0.0.1:$BP_DRIVER_PORT$2"
  if [ -n "${3-}" ]; then
    printf '%s' "$3" | curl -sS --noproxy '*' --max-time 60 -X "$1" -H 'Content-Type: application/json' --data-binary @- "$url"
  else
    curl -sS --noproxy '*' --max-time 60 -X "$1" "$url"
  fi
}
bp_element() { # SESSION SELECTOR
  bp_wd POST "/session/$1/element" "$(jq -cn --arg s "$2" '{using:"css selector",value:$s}')" |
    jq -r '.value["element-6066-11e4-a52e-4f735466cecf"] // empty'
}

# chromedriver takes a session from whoever reaches its port, and a session names the program it starts, as SUDO_USER, who
# may use sudo; this host may have other users (O18). So nothing may hold the port before it starts, and while it runs only
# root, which is all that talks to it here, can connect to it.
bp_driver_guard() {
  local held
  held=$(ss -Hltn "sport = :$BP_DRIVER_PORT") || return 1
  [ -z "$held" ] || { log "something already listens on port $BP_DRIVER_PORT"; return 1; }
  $SUDO nft -f - <<EOF
table inet vmlab_bp {
  chain out {
    type filter hook output priority 0; policy accept;
    oifname "lo" tcp dport $BP_DRIVER_PORT meta skuid != 0 drop
  }
}
EOF
}
bp_driver_unguard() { $SUDO nft delete table inet vmlab_bp 2>/dev/null || true; }

# bp_submit WHICH NAME ADDRESS WORDS: the page of NAME opened over HTTPS and its form sent by a real click, so the page's own
# headers and the node's check of the origin have to fit each other. The document after the click goes to $BP_DIR/page.dom.
bp_submit() {
  local home profile driver field button i session="" other=open
  home=$(state_get "bp_home_$1")
  profile=$(bp_profile "$home")
  : >"$BP_DIR/page.dom"
  bp_driver_guard
  sudo -u "$SUDO_USER" bash -c 'HOME=$1; cd "$HOME"; exec "$2" --port="$3"' bp_driver "$home" "$(state_get bp_driver)" "$BP_DRIVER_PORT" \
    >"$BP_DIR/driver.log" 2>&1 </dev/null &
  driver=$!
  for ((i = 0; i < 30; i++)); do
    [ "$(bp_wd GET /status 2>/dev/null | jq -r '.value.ready // false')" != true ] || break
    sleep 1
  done
  # The guard is shown to hold while the driver is up: the user it runs as cannot connect to it either.
  bp_as "$home" curl -s --noproxy '*' --max-time 3 -o /dev/null "http://127.0.0.1:$BP_DRIVER_PORT/status" || other=shut
  state_set bp_driver_other "$other"
  session=$(bp_wd POST /session "$(printf '%s\n' "${BP_FLAGS[@]}" "--user-data-dir=$profile" "--host-resolver-rules=$(bp_rules "$2" "$3")" |
    jq -cRn --arg bin "$(state_get bp_chrome)" '{capabilities:{alwaysMatch:{browserName:"chrome","goog:chromeOptions":{binary:$bin,args:[inputs]}}}}')" |
    jq -r '.value.sessionId // empty') || session=""
  if [ -n "$session" ]; then
    bp_wd POST "/session/$session/url" "$(jq -cn --arg u "https://$2/" '{url:$u}')" >/dev/null || true
    field=$(bp_element "$session" '#m') || field=""
    button=$(bp_element "$session" 'button[type=submit]') || button=""
    if [ -n "$field" ] && [ -n "$button" ]; then
      bp_wd POST "/session/$session/element/$field/value" "$(jq -cn --arg t "$4" '{text:$t}')" >/dev/null || true
      bp_wd POST "/session/$session/element/$button/click" '{}' >/dev/null || true
      sleep 3
    else
      log "the page of the visit has no form"
    fi
    bp_wd GET "/session/$session/source" | jq -r '.value // empty' >"$BP_DIR/page.dom" || true
    bp_wd DELETE "/session/$session" >/dev/null || true
  else
    log "chromedriver opened no session"
  fi
  # The driver runs under sudo: it is ended by its own command line, and then sudo has nothing left to wait for.
  pkill -f -- "--port=$BP_DRIVER_PORT" || true
  wait "$driver" 2>/dev/null || true
  bp_driver_unguard
  pkill -f -- "$profile" || true
  rm -rf "$profile"
}

# bp_guide_db SCREEN, bp_guide_line SCREEN: the guide's own certutil words for Linux, read from the screen that shows them, so
# the root is installed as a user is told to and not by a copy of the line. tools/ostrust reads the same screen, and refuses to
# run outside a runner's environment, which sudo drops.
bp_guide_db() { sed -n "s/^const NSS_DB = '\([^']*\)';.*/\1/p" "$1"; }
bp_guide_line() {
  local db line
  db=$(bp_guide_db "$1")
  line=$(sed -n 's/.*"sudo dnf install nss-tools", `\([^`]*\)`\].*/\1/p' "$1")
  line=${line//'${NSS_DB}'/"$db"}
  if [ -z "$db" ] || [[ $line != *certutil* ]] || [[ $line != *' -t C,, '* ]] || [[ $line != *ctrlz-block-root.pem* ]] ||
    [[ $line == *'${NSS_DB}'* ]]; then
    log "the certificate guide's Linux line was not found on the screen"
    return 1
  fi
  printf '%s\n' "$line"
}

# ---- the customers -------------------------------------------------------------------------------------------------------
bp_customer() { fault_login "$1" "$(state_get "fault_pw_$1")"; } # I: a new session, as a customer's may have idled out
bp_api() { # I METHOD PATH [JSON]
  local API_HOST=$PANEL_HOST API_JAR="$WORK/tjar$1"
  shift
  api "$@"
}
bp_ok() { # I METHOD PATH [JSON]
  local API_HOST=$PANEL_HOST API_JAR="$WORK/tjar$1"
  shift
  api_ok "$@"
}
bp_inbox() { # I: "REQUESTS NEW" of the customer's unblock requests
  bp_api "$1" GET /unblock-requests | jq -r '"\(.items | length) \(.new_count)"' 2>/dev/null || true
}
bp_inbox_wait() { # I WANT SECONDS
  local end got
  end=$(( $(now) + $3 ))
  while :; do
    got=$(bp_inbox "$1")
    { [ "$got" != "$2" ] && [ "$(now)" -lt "$end" ]; } || break
    sleep 5
  done
  echo "$got"
}

# ---- the steps -----------------------------------------------------------------------------------------------------------
# Each customer blocks its own domain first, and is read to get the plain answer and no certificate: the page is not there by
# itself. Then it writes its texts and chooses the page, and the panel's own chain has to appear.
step_bp_pages() {
  local i p n body fp end sha
  mkdir -p "$BP_DIR"
  vm client "cat $RD/zone-ca.pem" >"$BP_DIR/zone-ca.pem"
  [ -s "$BP_DIR/zone-ca.pem" ]
  bp_home none
  bp_home one
  bp_home two
  for i in 1 2; do
    bp_customer "$i"
    p=$(state_get "fault_profile_$i")
    bp_ok "$i" POST "/profiles/$p/rules" "$(jq -cn --arg n "*.$(bp_domain "$i")" '{patterns:[$n],action:"block"}')" >/dev/null
    n="$(bp_new b).$(bp_domain "$i")"
    bp_fact pages "before-answer-$i" "$(bp_wait "$i" "$n" "NOERROR 1 0.0.0.0" 600)"
    body=$(bp_api "$i" GET /block-page/certificate)
    bp_fact pages "before-cert-$i" "$(cat "$WORK/api.code") $(jq -r '.code // "-"' <<<"$body")"
    bp_ok "$i" PUT "/profiles/$p/block-page" \
      "$(jq -cn --arg t "$(bp_title "$i")" --arg m "$(bp_message "$i")" '{title:$t,message:$m,unblock_mode:"default"}')" >/dev/null
    bp_ok "$i" PATCH "/profiles/$p/options" '{"block_response":{"mode":"branded"}}' >/dev/null
    end=$(( $(now) + 120 ))
    while :; do
      body=$(bp_api "$i" GET /block-page/certificate)
      { [ "$(cat "$WORK/api.code")" != 200 ] && [ "$(now)" -lt "$end" ]; } || break
      sleep 5
    done
    bp_fact pages "cert-$i" "$(cat "$WORK/api.code")"
    [ "$(cat "$WORK/api.code")" = 200 ] || { log "customer $i never had a certificate"; return 1; }
    fp=$(jq -r .fingerprint <<<"$body")
    bp_fact pages "fingerprint-$i" "$fp"
    state_set "bp_fp_$i" "$fp"
    # The root as the user takes it: the PEM download of the panel's certificate section.
    bp_api "$i" GET "/block-page/certificate/$BP_ROOT_FORMAT" >"$BP_DIR/root$i.pem"
    [ "$(cat "$WORK/api.code")" = 200 ]
    sha=$(openssl x509 -in "$BP_DIR/root$i.pem" -outform der | sha256sum | cut -d' ' -f1)
    bp_fact pages "pem-$i" "$([ "$sha" = "$fp" ] && echo same || echo other)"
    out_put "fault/root-$i.pem" <"$BP_DIR/root$i.pem"
    n="$(bp_new a).$(bp_domain "$i")"
    bp_fact pages "after-answer-$i" "$(bp_wait "$i" "$n" "NOERROR 1 ${PROXY_IP[node1]}" 300)"
  done
  bp_fact pages roots "$([ "$(state_get bp_fp_1)" != "$(state_get bp_fp_2)" ] && echo two || echo one)"
}

# A page's answer lists the asked node's address alone (p4b-proxy 5.7 rule 4); a Redirect through a location may list both
# nodes' addresses, in either order.
bp_redirected() { echo "NOERROR [12] ${PROXY_IP[node1]%?}[12]"; }

bp_exit_start() {
  vm client "cd $RD; setsid nohup ./faulttool exit --listen $BP_EXIT:$BP_EXIT_PORT >exit.count 2>exit.log &"
  sleep 2
  vm client "pgrep -f '[f]aulttool exit' >/dev/null" || { log "the lab's exit server did not start"; return 1; }
}
bp_exit_stop() {
  vm client "pkill -f '[f]aulttool exit'"
  sleep 2
  vm client "! pgrep -f '[f]aulttool exit' >/dev/null"
}

# A location whose exit is the lab's SOCKS server, on both nodes of the pair, with one name of customer 1 redirected to it and
# one bypassed. It comes after `pages`, because a Redirect through a location makes the account's root by itself and `pages`
# has to see that there was none.
step_bp_exit() {
  local r frag end p loc=""
  state_set bp_redirect "$(bp_new r).$FAULT_SUFFIX"
  state_set bp_bypass "$(bp_new y).$FAULT_SUFFIX"
  vms client "$BP_EXIT" <<'EOF'
ip addr replace "$1/32" dev eth0
EOF
  bp_exit_start
  frag=$(jq -cn --arg a "$BP_EXIT" --argjson p "$BP_EXIT_PORT" '{outbounds:[{protocol:"socks",settings:{servers:[{address:$a,port:$p}]}}]}')
  fault_xray node1 node2
  admin_relogin
  for r in node1 node2; do
    api_ok POST "/nodes/$(state_get "node_id_$r")/xray-configs" \
      "$(jq -cn --arg f "$frag" '{configs:[{location:{country_code:"NL"},tag:"vmlab-exit",enabled:true,priority:1,fragment:$f}]}')" >/dev/null
  done
  bp_customer 1
  p=$(state_get fault_profile_1)
  end=$(( $(now) + 600 ))
  until loc=$(bp_ok 1 GET "/profiles/$p/locations" | jq -r '[.locations[] | select(.country=="NL")][0].id // empty') && [ -n "$loc" ]; do
    [ "$(now)" -lt "$end" ] || { log "the location of the lab's exit never appeared"; fault_xray_units node1; return 1; }
    sleep 10
  done
  bp_ok 1 POST "/profiles/$p/rules" "$(jq -cn --arg n "$(state_get bp_redirect)" --arg l "$loc" \
    '{patterns:[$n],action:"redirect",target:{kind:"location",location_id:$l}}')" >/dev/null
  bp_ok 1 POST "/profiles/$p/rules" "$(jq -cn --arg n "$(state_get bp_bypass)" '{patterns:[$n],action:"bypass"}')" >/dev/null
  # The nodes probe the exit through their Xray before the location counts as up.
  end=$(( $(now) + 600 ))
  until [ "$(vm client "grep -c '^80$' $RD/exit.count 2>/dev/null || true")" -ge 2 ]; do
    [ "$(now)" -lt "$end" ] || { log "the nodes never probed the lab's exit"; fault_xray_units node1; return 1; }
    sleep 10
  done
  sleep 60 # the rules are published and the location's state is read
}

bp_dns_up() { # ROLE: seconds since ctrlz-dns of the node was started
  vm "$1" 'systemctl is-active --quiet ctrlz-dns.service || exit 1
a=$(systemctl show -p ActiveEnterTimestampMonotonic --value ctrlz-dns.service)
read -r up _ </proc/uptime
echo $(( ${up%.*} - a / 1000000 ))'
}

# Everything that reads a customer's own page comes after this step (BP_SETTLE). It is after `exit`, so what may have
# restarted ctrlz-dns is done and the hour has been running meanwhile.
step_bp_settled() {
  local r up
  for r in $SC_NODES; do
    while :; do
      up=$(bp_dns_up "$r")
      [[ $up =~ ^[0-9]+$ ]] || { log "no start of ctrlz-dns was read on $r"; return 1; }
      [ "$up" -lt "$BP_SETTLE" ] || break
      sleep $(( BP_SETTLE - up < 300 ? BP_SETTLE - up : 300 ))
    done
    bp_fact settled "$r" "$up"
  done
}

# bp_stranger_curl NAME ADDRESS: one HTTP request from the client machine, whose body goes to $BP_DIR/page.body; prints
# "EXIT STATUS" as bp_curl does.
bp_stranger_curl() {
  vm client "cd $RD && rm -f bp-stranger.body && c=\$(curl -sS --noproxy '*' --max-time 20 --resolve $1:80:$2 -o bp-stranger.body -w '%{http_code}' http://$1/ 2>/dev/null); echo \"\$? \${c:-000}\""
  vm client "cat $RD/bp-stranger.body 2>/dev/null || true" >"$BP_DIR/page.body"
}

# A page is for the source that asked the DNS question (p4b-proxy 4.2), not for whoever knows the name: the client machine,
# which never asked it, gets no page and no certificate while this host, which did, is served before and after.
bp_stranger() {
  local n addr=${PROXY_IP[node1]}
  n="$(bp_new g).$(bp_domain 1)"
  bp_wait 1 "$n" "NOERROR 1 $addr" 120 >/dev/null
  bp_serves 1 "$n" node1 >/dev/null
  bp_ask 1 "$n" >/dev/null
  bp_fact stranger before "$(bp_curl https "$n" "$addr" --cacert "$BP_DIR/root1.pem")"
  bp_fact stranger before-title "$(bp_has "$BP_DIR/page.body" "<h1>$(bp_title 1)</h1>")"
  bp_fact stranger http "$(bp_stranger_curl "$n" "$addr")"
  bp_fact stranger http-name "$(bp_absent "$BP_DIR/page.body" "<code>$n</code>")"
  bp_fact stranger http-title "$(bp_absent "$BP_DIR/page.body" "$(bp_title 1)")"
  bp_fact stranger tls "$(bp_cert "$n" "$addr" vm client)"
  bp_ask 1 "$n" >/dev/null
  bp_fact stranger after "$(bp_curl https "$n" "$addr" --cacert "$BP_DIR/root1.pem")"
}

step_bp_http() {
  local i n err addr=${PROXY_IP[node1]}
  for i in 1 2; do
    n="$(bp_new h).$(bp_domain "$i")"
    bp_fact http "answer-$i" "$(bp_wait "$i" "$n" "NOERROR 1 $addr" 120)"
    bp_fact http "curl-$i" "$(bp_curl http "$n" "$addr")"
    bp_reading http "curl-$i" "$BP_DIR/page.body" "$i" "$n"
    bp_ask "$i" "$n" >/dev/null
    bp_fact http "chrome-net-$i" "$(bp_chrome none http "$n" "$addr" "$BP_NO_UPGRADE")"
    bp_reading http "chrome-$i" "$BP_DIR/page.dom" "$i" "$n"
  done
  n="$(bp_new h).$(bp_domain 1)"
  bp_wait 1 "$n" "NOERROR 1 $addr" 120 >/dev/null
  bp_curl http "$n" "$addr" -H 'Accept-Language: fa' >/dev/null
  bp_fact http lang-fa "$(bp_lang "$BP_DIR/page.body")"
  bp_curl http "$n" "$addr" -H 'Accept-Language: en' >/dev/null
  bp_fact http lang-en "$(bp_lang "$BP_DIR/page.body")"
  bp_ask 1 "$n" >/dev/null
  err=$(bp_chrome none http "$n" "$addr")
  if [ "$(bp_has "$BP_DIR/page.dom" "<code>$n</code>")" = yes ]; then
    bp_fact http as-it-comes page
  elif [ "$err" != none ] || [ "$(bp_has "$BP_DIR/page.dom" interstitial)" = yes ]; then
    bp_fact http as-it-comes warning
  else
    bp_fact http as-it-comes other
  fi
  bp_stranger
}

# A browser and curl with no root of ours: both refuse, and for that reason alone. The node is first shown to serve the name,
# so the refusal is about trust and not about a certificate that was not there yet.
step_bp_no_root() {
  local n addr=${PROXY_IP[node1]}
  n="$(bp_new o).$(bp_domain 1)"
  bp_fact no-root answer "$(bp_wait 1 "$n" "NOERROR 1 $addr" 120)"
  bp_fact no-root wait "$(bp_serves 1 "$n" node1)"
  bp_ask 1 "$n" >/dev/null
  bp_fact no-root curl "$(bp_curl https "$n" "$addr")"
  bp_fact no-root curl-page "$(bp_absent "$BP_DIR/page.body" "<code>$n</code>")"
  bp_ask 1 "$n" >/dev/null
  bp_fact no-root chrome "$(bp_chrome none https "$n" "$addr")"
  bp_fact no-root chrome-page "$(bp_absent "$BP_DIR/page.dom" "<code>$n</code>")"
}

step_bp_https() {
  local i which home n cmd r addr=${PROXY_IP[node1]}
  cmd=$(bp_guide_line "$REPO/packages/ui/src/docs/CertGuideScreen.tsx")
  for i in 1 2; do
    which=one
    [ "$i" = 1 ] || which=two
    home=$(state_get "bp_home_$which")
    n="$(bp_new s).$(bp_domain "$i")"
    bp_wait "$i" "$n" "NOERROR 1 $addr" 120 >/dev/null
    bp_fact https "wait-$i" "$(bp_serves "$i" "$n" node1)"
    # Before the guide's line: this home refuses the name too. It is also the guide's "open the browser once", which makes the
    # store the line writes to.
    bp_ask "$i" "$n" >/dev/null
    bp_fact https "before-$i" "$(bp_chrome "$which" https "$n" "$addr")"
    cp "$BP_DIR/root$i.pem" "$home/ctrlz-block-root.pem"
    chown "$SUDO_USER" "$home/ctrlz-block-root.pem"
    bp_as "$home" bash -c "$cmd" || log "the guide's line ended $? in home $which"
    bp_fact https "installed-$i" "$(bp_as "$home" bash -c "$(bp_guide_db "$REPO/packages/ui/src/docs/CertGuideScreen.tsx") -L -n ctrlz-block >/dev/null" &&
      echo yes || echo no)"
    bp_ask "$i" "$n" >/dev/null
    bp_fact https "chrome-net-$i" "$(bp_chrome "$which" https "$n" "$addr")"
    bp_reading https "chrome-$i" "$BP_DIR/page.dom" "$i" "$n"
    bp_ask "$i" "$n" >/dev/null
    bp_fact https "curl-$i" "$(bp_curl https "$n" "$addr" --cacert "$BP_DIR/root$i.pem")"
    bp_reading https "curl-$i" "$BP_DIR/page.body" "$i" "$n"
  done

  # node2 signs too: customer 1's name asked of it opens with the same root.
  n="$(bp_new s).$(bp_domain 1)"
  bp_fact https node2-answer "$(bp_wait 1 "$n" "NOERROR 1 ${PROXY_IP[node2]}" 120 node2)"
  bp_fact https wait-node2 "$(bp_serves 1 "$n" node2)"
  bp_ask 1 "$n" node2 >/dev/null
  bp_fact https node2-curl "$(bp_curl https "$n" "${PROXY_IP[node2]}" --cacert "$BP_DIR/root1.pem")"
  bp_reading https node2-curl "$BP_DIR/page.body" 1 "$n"
  bp_ask 1 "$n" node2 >/dev/null
  bp_fact https node2-chrome-net "$(bp_chrome one https "$n" "${PROXY_IP[node2]}")"
  bp_reading https node2-chrome "$BP_DIR/page.dom" 1 "$n"

  # The chains as each node sent them, for the judge to read the certificates themselves.
  for r in node1 node2; do
    n="$(bp_new c).$(bp_domain 1)"
    bp_wait 1 "$n" "NOERROR 1 ${PROXY_IP[$r]}" 120 "$r" >/dev/null
    bp_serves 1 "$n" "$r" >/dev/null
    bp_ask 1 "$n" "$r" >/dev/null
    bp_chain "$n" "${PROXY_IP[$r]}" | out_put "fault/chain-$r.pem"
    bp_fact https "name-$r" "$n"
  done

  # A root is worth nothing outside its account: each customer's name with the other's root, beside an opening with its own.
  for i in 1 2; do
    which=one
    [ "$i" = 1 ] || which=two
    r=$(( 3 - i )) # the other customer, whose name is asked
    n="$(bp_new x).$(bp_domain "$r")"
    bp_wait "$r" "$n" "NOERROR 1 $addr" 120 >/dev/null
    bp_serves "$r" "$n" node1 >/dev/null
    bp_ask "$r" "$n" >/dev/null
    bp_fact https "cross-curl-$i" "$(bp_curl https "$n" "$addr" --cacert "$BP_DIR/root$i.pem")"
    bp_ask "$r" "$n" >/dev/null
    bp_fact https "cross-beside-$i" "$(bp_curl https "$n" "$addr" --cacert "$BP_DIR/root$r.pem")"
    bp_ask "$r" "$n" >/dev/null
    bp_fact https "cross-chrome-$i" "$(bp_chrome "$which" https "$n" "$addr")"
    bp_fact https "cross-chrome-page-$i" "$(bp_absent "$BP_DIR/page.dom" "<code>$n</code>")"
  done
}

step_bp_not_the_page() {
  local n red byp addr=${PROXY_IP[node1]}
  red=$(state_get bp_redirect)
  byp=$(state_get bp_bypass)
  n="$(bp_new p).$(bp_domain 1)"
  bp_wait 1 "$n" "NOERROR 1 $addr" 120 >/dev/null
  bp_fact not-the-page page-beside "$(bp_curl http "$n" "$addr")"
  # This visit is inside the hour of the default page (BP_SETTLE), the one run that sits there: the page has none of either
  # customer's texts and no form. The age is read after the visit, so a run too slow to be inside the hour is red by name.
  bp_fact not-the-page page-beside-texts "$(bp_texts "$BP_DIR/page.body" 1 2)"
  bp_fact not-the-page page-beside-form "$(bp_has "$BP_DIR/page.body" /.ctrlz/unblock)"
  bp_fact not-the-page page-beside-up "$(bp_dns_up node1)"
  bp_fact not-the-page redirect-answer "$(bp_wait 1 "$red" "$(bp_redirected)" 120)"
  bp_fact not-the-page redirect-tls "$(bp_reach "$addr" "$red")"
  bp_ask 1 "$red" >/dev/null
  bp_fact not-the-page redirect-http "$(bp_curl http "$red" "$addr")"
  bp_fact not-the-page bypass-answer "$(bp_wait 1 "$byp" "NOERROR 1 $FAULT_ANSWER" 120)"
  bp_fact not-the-page bypass-cert "$(bp_cert "$byp" "$addr")"
  bp_fact not-the-page bypass-http "$(bp_curl http "$byp" "$addr")"
  bp_fact not-the-page bypass-page "$(bp_absent "$BP_DIR/page.body" "<code>$byp</code>")"
}

# The root's constraints. A block of a name under the excluded parent gets a leaf the node signed, which every client refuses
# with the root installed. The panel's, the admin's, the claim link's and the zone's names are blocked too, and the node gives
# no page and no certificate for them: they are ours, and a profile's rule does not reach them.
step_bp_own_names() {
  local n p k h addr=${PROXY_IP[node1]}
  bp_customer 1
  p=$(state_get fault_profile_1)
  bp_ok 1 POST "/profiles/$p/rules" "$(jq -cn --arg s "$BP_SHOP" --arg pa "$PANEL_HOST" --arg a "$ADMIN_HOST" --arg c "$CLAIM_HOST" --arg z "$ZONE" \
    '{patterns:[$s,$pa,$a,$c,$z],action:"block"}')" >/dev/null
  n="$(bp_new q).$(bp_domain 1)"
  bp_wait 1 "$n" "NOERROR 1 $addr" 120 >/dev/null
  bp_serves 1 "$n" node1 >/dev/null
  bp_ask 1 "$n" >/dev/null
  bp_fact own-names before-beside "$(bp_curl https "$n" "$addr" --cacert "$BP_DIR/root1.pem")"
  bp_fact own-names shop-answer "$(bp_wait 1 "$BP_SHOP" "NOERROR 1 $addr" 300)"
  bp_fact own-names shop-wait "$(bp_serves 1 "$BP_SHOP" node1)"
  bp_ask 1 "$BP_SHOP" >/dev/null
  bp_fact own-names shop-curl "$(bp_curl https "$BP_SHOP" "$addr" --cacert "$BP_DIR/root1.pem")"
  bp_fact own-names shop-curl-reason "$(grep -o 'excluded subtree violation' "$BP_DIR/page.err" | head -n1 || true)"
  bp_ask 1 "$BP_SHOP" >/dev/null
  bp_fact own-names shop-chrome "$(bp_chrome one https "$BP_SHOP" "$addr")"
  bp_fact own-names shop-chrome-page "$(bp_absent "$BP_DIR/page.dom" "<code>$BP_SHOP</code>")"
  bp_ask 1 "$BP_SHOP" >/dev/null
  bp_chain "$BP_SHOP" "$addr" | out_put fault/chain-shop.pem
  # The one rule list holds them all, so the shop's answer shows these rules are on the node.
  for k in panel admin claim zone; do
    case $k in panel) h=$PANEL_HOST ;; admin) h=$ADMIN_HOST ;; claim) h=$CLAIM_HOST ;; zone) h=$ZONE ;; esac
    bp_fact own-names "$k-answer" "$(bp_ask 1 "$h")"
    bp_fact own-names "$k-cert" "$(bp_cert "$h" "$addr")"
  done
  bp_ask 1 "$n" >/dev/null
  bp_fact own-names after-beside "$(bp_curl https "$n" "$addr" --cacert "$BP_DIR/root1.pem")"
}

bp_received() { # FILE: whether the page says the request was taken
  [ -s "$1" ] || { echo unread; return 0; }
  if grep -qF -- 'Your request was received.' "$1"; then echo received; else echo other; fi
}

# A request from each customer's own page arrives in that customer's inbox and nowhere else. Customer 2's page is used too, so
# that its empty inbox is shown to be able to receive.
step_bp_unblock() {
  local i which n list addr=${PROXY_IP[node1]}
  for i in 1 2; do
    bp_customer "$i"
    bp_fact unblock "before-$i" "$(bp_inbox "$i")"
  done
  for i in 1 2; do
    which=one
    [ "$i" = 1 ] || which=two
    n="$(bp_new u).$(bp_domain "$i")"
    bp_wait "$i" "$n" "NOERROR 1 $addr" 120 >/dev/null
    bp_serves "$i" "$n" node1 >/dev/null
    bp_ask "$i" "$n" >/dev/null
    bp_submit "$which" "$n" "$addr" "$(bp_words "$i")"
    bp_fact unblock "driver-other-$i" "$(state_get bp_driver_other)"
    bp_fact unblock "page-$i" "$(bp_received "$BP_DIR/page.dom")"
    bp_fact unblock "inbox-$i" "$(bp_inbox_wait "$i" "1 1" 120)"
    list=$(bp_api "$i" GET /unblock-requests)
    bp_fact unblock "inbox-name-$i" "$(jq -r --arg n "$n" 'if (.items[0].qname // "" | rtrimstr(".")) == $n then "yes" else "no" end' <<<"$list")"
    bp_fact unblock "inbox-message-$i" "$(jq -r --arg m "$(bp_words "$i")" 'if .items[0].message == $m then "yes" else "no" end' <<<"$list")"
    bp_fact unblock "other-after-$i" "$(bp_inbox $(( 3 - i )))"
  done
}

# The location's exit is stopped: the redirected name gets the temporary page, which is ours alone and no block (D167 item 1),
# over HTTP and HTTPS. Then the exit comes back and so does the name.
step_bp_location_down() {
  local red got start end addr=${PROXY_IP[node1]}
  red=$(state_get bp_redirect)
  bp_wait 1 "$red" "$(bp_redirected)" 120 >/dev/null
  bp_fact location-down before "$(bp_reach "$addr" "$red")"
  bp_exit_stop
  start=$(now)
  end=$(( start + 300 ))
  while :; do
    bp_ask 1 "$red" >/dev/null
    got=$(bp_curl http "$red" "$addr" -H 'Accept-Language: en')
    { [ "$got" != "0 503" ] && [ "$(now)" -lt "$end" ]; } || break
    sleep 10
  done
  bp_fact location-down seconds-down $(( $(now) - start ))
  bp_fact location-down http "$got"
  bp_fact location-down retry-after "$(grep -i '^retry-after:' "$BP_DIR/page.head" 2>/dev/null | head -n1 | cut -d' ' -f2 | tr -d '\r' || true)"
  bp_fact location-down http-title "$(bp_has "$BP_DIR/page.body" '<h1>This site is temporarily unavailable</h1>')"
  bp_fact location-down http-form "$(bp_has "$BP_DIR/page.body" /.ctrlz/unblock)"
  bp_fact location-down http-texts "$(bp_texts "$BP_DIR/page.body" 1 2)"
  bp_curl http "$red" "$addr" >/dev/null
  bp_fact location-down lang-default "$(bp_lang "$BP_DIR/page.body")"
  bp_serves 1 "$red" node1 >/dev/null
  bp_ask 1 "$red" >/dev/null
  bp_fact location-down https-curl "$(bp_curl https "$red" "$addr" --cacert "$BP_DIR/root1.pem")"
  bp_ask 1 "$red" >/dev/null
  bp_fact location-down chrome-net "$(bp_chrome one https "$red" "$addr")"
  bp_fact location-down chrome-title "$(bp_has "$BP_DIR/page.dom" '<h1>This site is temporarily unavailable</h1>')"
  bp_fact location-down chrome-form "$(bp_has "$BP_DIR/page.dom" /.ctrlz/unblock)"
  bp_fact location-down chrome-texts "$(bp_texts "$BP_DIR/page.dom" 1 2)"

  bp_exit_start
  start=$(now)
  end=$(( start + 300 ))
  while :; do
    bp_ask 1 "$red" >/dev/null
    got=$(bp_reach "$addr" "$red")
    { [ "$got" != served ] && [ "$(now)" -lt "$end" ]; } || break
    sleep 10
  done
  bp_fact location-down seconds-back $(( $(now) - start ))
  bp_fact location-down back "$got"
}

# Customer 1 switches the page off: the plain blocked answer comes back and our address gives no page for its names. Customer
# 2's page still opens, so it is not the page as such that broke.
step_bp_page_off() {
  local i n m p o addr=${PROXY_IP[node1]}
  n="$(bp_new f).$(bp_domain 1)"
  bp_wait 1 "$n" "NOERROR 1 $addr" 120 >/dev/null
  bp_fact page-off before "$(bp_curl http "$n" "$addr")"
  bp_customer 1
  p=$(state_get fault_profile_1)
  bp_ok 1 PATCH "/profiles/$p/options" '{"block_response":{"mode":"zero"}}' >/dev/null
  # The change is waited for with a name of its own: an answer from before it arrived gives that name's page to this host for
  # hours, and a policy edit ends no such Grant (p4b-proxy 4.6). The judged name is asked for the first time after it.
  bp_wait 1 "$(bp_new w).$(bp_domain 1)" "NOERROR 1 0.0.0.0" 300 >/dev/null
  m="$(bp_new z).$(bp_domain 1)"
  bp_fact page-off answer "$(bp_ask 1 "$m")"
  bp_fact page-off curl "$(bp_curl http "$m" "$addr")"
  bp_fact page-off curl-page "$(bp_absent "$BP_DIR/page.body" "<code>$m</code>")"
  bp_fact page-off cert "$(bp_cert "$m" "$addr")"
  o="$(bp_new f).$(bp_domain 2)"
  bp_wait 2 "$o" "NOERROR 1 $addr" 120 >/dev/null
  bp_fact page-off other "$(bp_curl http "$o" "$addr")"
  bp_fact page-off other-title "$(bp_has "$BP_DIR/page.body" "<h1>$(bp_title 2)</h1>")"
  # Customer 1's switch leaves customer 2's HTTPS side as it was.
  bp_serves 2 "$o" node1 >/dev/null
  bp_ask 2 "$o" >/dev/null
  bp_fact page-off other-tls "$(bp_curl https "$o" "$addr" --cacert "$BP_DIR/root2.pem")"
  # Both inboxes once more, minutes after the sends: a copy that was delivered late to the other customer is here by now.
  for i in 1 2; do
    bp_customer "$i"
    bp_fact page-off "final-$i" "$(bp_inbox "$i")"
  done
}

# The browser's homes hold the two roots and nothing secret; they are removed all the same.
bp_clean() {
  local w d
  pkill -f -- "--port=$BP_DRIVER_PORT" || true
  bp_driver_unguard
  for w in none one two; do
    d=$(state_get "bp_home_$w")
    [ -z "$d" ] || rm -rf "$d"
  done
}

scenario_blockpage() {
  # The machines are up by now (lab_main starts them), so a host that lacks a tool stops here, before the install.
  bp_need || return 1
  run_step boot crit step_boot
  run_step canary-start soft step_canary_start
  run_step install-panel crit step_install_panel
  run_step install-nodes crit step_install_nodes
  run_step authority crit step_fault_authority
  run_step tenant crit fault_tenant
  run_step pages crit step_bp_pages
  run_step exit crit step_bp_exit
  # no-root and not-the-page read no customer's text, so they fill part of the hour that `settled` waits for.
  run_step no-root crit step_bp_no_root
  run_step not-the-page crit step_bp_not_the_page
  run_step settled crit step_bp_settled
  run_step http crit step_bp_http
  run_step https crit step_bp_https
  run_step own-names crit step_bp_own_names
  run_step unblock crit step_bp_unblock
  run_step location-down crit step_bp_location_down
  run_step page-off crit step_bp_page_off
  run_step canary-end soft step_canary_end
  bp_clean
}
