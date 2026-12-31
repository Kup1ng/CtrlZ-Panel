#!/usr/bin/env bash
# The scenario `nodesfirst` (p6-ops 11.6.1): the night before the owner's live nodes get the new release, rehearsed. The panel
# stays at the owner's commit; the two nodes go from the live build (node bundle 5) to the Node commit of this run (NODE_REF),
# node2 first and then node1, never both, each by its own apply.sh as the night's kit does it, with node2 taken back once by
# the same bundle's rollback. The old panel, the old nodes, their customer and the DNS prober are those of `adopt`
# (adoptlib.sh and adoptnodes.sh). internal/vmlab/nodesfirst_judge_test.go judges; this file only writes down. Each case's
# evidence is under adopt/CASE, which a new run clears (infra.sh). Sourced by vmlab.sh after steps.sh.
# shellcheck disable=SC2034

SC_NODES="node1 node2"
# The live nodes serve free DNS on an address of its own, and the night must not break it.
SC_FREE=1
# The machines of `adopt`: the same panel and the same two nodes.
MEM[panel]=6144
DISK[panel]=50G

. "$(dirname "${BASH_SOURCE[0]}")/faultlib.sh"
. "$(dirname "${BASH_SOURCE[0]}")/adoptnodes.sh"
. "$(dirname "${BASH_SOURCE[0]}")/adoptlib.sh"

# The units the night's kit calls a healthy node (B6_HEALTH_UNITS of the bundle 6 kit).
NF_UNITS="ctrlz-agent ctrlz-dns ctrlz-proxy ctrlz-block ctrlz-xrayctl ctrlz-unbound ctrlz-unbound-free chrony"
# The units the kit's way back starts again (B6_RESTART_UNITS).
NF_RESTART="ctrlz-agent ctrlz-dns ctrlz-proxy ctrlz-block ctrlz-xrayctl chrony"
# The units whose memory and OOM kills are written down around a change.
NF_MEM_UNITS="ctrlz-dns ctrlz-unbound ctrlz-unbound-free"
# The Xray slots: the kit holds a node to the same two states after a change as before it.
NF_SLOTS="ctrlz-xray@a ctrlz-xray@b"
# The lab's Xray exit, on the client machine, as `secrecy` places it.
NF_EXIT=11.77.0.41
NF_EXIT_PORT=1080
# The sources of the DoH questions a node learns an address from: a new one for each question, or nothing would be new.
NF_LEARN_NET=11.77.0
# How long after an answer the block page may take to show at the proxy it names, in ms. The grant goes with the answer:
# seconds here are a fault.
NF_PAGE_LIMIT_MS=5000
# How long nf_view waits for the old panel's row of a node to catch up with its log. The hub writes the row at most every 30 s,
# looks every 5 s, and the node reports every 5 s.
NF_LAG_LIMIT=60
# The block page: an Endpoint of a second profile, asked from an address of its own.
NF_BLOCK_SOURCE=11.77.0.32
NF_BLOCK_TITLE=vmlab-blockpage
# The made-up names of the lab's catalogue. The old panel imports no filter, service or GeoIP bundle (it has no importer for
# them), and its lab command for a catalogue of made-up names reads at most 16 MiB: this is what fits, about 14.4 MiB.
NF_CATALOG_DOMAINS=800000
# The journal patterns of the kit's b6-verify.sh: trust and serving, and the hub's data.
NF_JOURNAL_P='did not validate|NodeConfig (below|with other)|could not be stored|push_refused|cert_bundle_refused|chain_mismatch|state_damaged|dns_restart_failed|quarantine|nft_failed|endpoint_cut|cert_bundle_unreadable|unbound_refused|state_disk_short|run_short|spool_overrun'
NF_JOURNAL_A='image_publish_failed|spool_bad_file|spool_off|catalog_refused|catalog_dns_refused|cert_bundle_unstored|spool_stuck|host_filter_unread'

# ---- small recorders --------------------------------------------------------------------------------------------------------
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
# nf_begin CASE: the case with the client asking both nodes every second, as `adopt` asks them.
nf_begin() {
  nf_case "$1"
  adopt_dns_start "$ADOPT_CASE"
  adopt_fact from "$(nf_client_time)"
}
nf_end() {
  adopt_fact to "$(nf_client_time)"
  adopt_dns_stop "$OUT/adopt/$ADOPT_CASE/dns.tsv"
  nf_gaps "$OUT/adopt/$ADOPT_CASE/dns.tsv"
}
# nf_hold SECONDS: the case goes on until it is that old, so that a mixed pair is seen for a few minutes and not for a moment.
nf_hold() {
  local from
  from=$(sed -n 's/^from=//p' "$OUT/adopt/$ADOPT_CASE/facts.txt")
  while [ $(($(nf_client_time) - from)) -lt "$1" ]; do sleep 10; done
}
# nf_gaps FILE: the longest time between two right answers of each stream, for whoever reads the step's log. The judge
# measures it again.
nf_gaps() {
  awk -F'\t' -v ok="$FAULT_ANSWER" '$6 == "NOERROR" && $7 == ($4 == "ok" ? ok : "0.0.0.0") {
      k = $2 " " $3 " " $4; if (k in last && $1 - last[k] > max[k]) max[k] = $1 - last[k]; last[k] = $1 }
    END { for (k in last) printf "gap %s %.1f s\n", k, max[k] }' "$1" | sort >&2
}

# ---- the prober's plan ------------------------------------------------------------------------------------------------------
# nf_dns_plan CATALOG: the client's plan of `adopt` again, with the free address of each node, and with the catalogue's kind
# when CATALOG is true. Then one round in which every stream answers right: 7 streams a node, 10 with the catalogue.
nf_dns_plan() {
  local want=14
  [ "$1" != true ] || want=20
  printf '%s\n' "$(state_get fault_host_1)" "$(state_get fault_path_1)" |
    jq -cnR --rawfile ca "$WORK/zone-ca.pem" --arg s "$FAULT_SUFFIX" --arg from "$ADOPT_SOURCE" --arg a "${DNS_IP[node1]}" \
      --arg b "${DNS_IP[node2]}" --arg fa "${FREE_IP[node1]}" --arg fb "${FREE_IP[node2]}" --argjson cat "$1" \
      '{ca:$ca,sni:input,path:input,suffix:$s,source:$from,catalog:$cat,nodes:[{name:"node1",addr:$a,free:$fa},{name:"node2",addr:$b,free:$fb}]}' |
    vm client "umask 077; cat >$RD/dns.json"
  adopt_dns_wait 300 nf_dns_right "$want" || { log "the nodes never answered every question of the plan right"; return 1; }
}
# nf_dns_right N: standard input is one round of adoptdns; true when all N streams answered as the policy says.
nf_dns_right() {
  awk -F'\t' -v allowed="$FAULT_ANSWER" -v want="$1" '$6 == "NOERROR" && $7 == ($4 == "ok" ? allowed : "0.0.0.0") { n++ } END { exit !(NR == want && n == want) }'
}

# ---- what a node and the panel show ----------------------------------------------------------------------------------------
# nf_state ROLE WHEN: the version that runs, the floor, the two binaries, what the node's binary says it is (which it also
# tells the panel), the units that are not active or did not end well, the restarts, and what node.running itself says (`-`
# when there is none: after an upgrade the kit wants the number there, not the floor standing in for it), as facts ROLE_WHEN_*.
nf_state() {
  local line floor running sha down restarts verify says named
  line=$(vms "$1" "$NF_UNITS" <<'SH'
d=
n=0
for u in $1; do
  [ "$(systemctl is-active "$u")" = active ] || d="$d$u,"
  [ "$(systemctl show -p Result --value "$u")" = success ] || d="$d$u:result,"
  n=$((n + $(systemctl show -p NRestarts --value "$u")))
done
# The old build writes no node.running: without one the node runs its floor (b6_running of the kit).
running=$(sed -n 1p /etc/ctrlz/versions/node.running 2>/dev/null)
named=${running:--}
[ -n "$running" ] || running=$(sed -n 1p /etc/ctrlz/versions/node)
says=$(/usr/local/bin/ctrlz-node version 2>/dev/null | head -n 1 | tr -d '[:space:]')
printf '%s %s %s %s %s %s %s %s\n' "$(sed -n 1p /etc/ctrlz/versions/node)" "$running" \
  "$(sha256sum /usr/local/bin/ctrlz-node | cut -c1-64)" "${d:-none}" "$n" \
  "$(sha256sum /usr/local/sbin/ctrlz-verify | cut -c1-64)" "${says:--}" "$named"
SH
)
  read -r floor running sha down restarts verify says named <<<"$line"
  adopt_fact "$1_$2_floor" "$floor"
  adopt_fact "$1_$2_running" "$running"
  adopt_fact "$1_$2_sha" "$sha"
  adopt_fact "$1_$2_down" "$down"
  adopt_fact "$1_$2_restarts" "$restarts"
  adopt_fact "$1_$2_verify" "$verify"
  adopt_fact "$1_$2_says" "$says"
  adopt_fact "$1_$2_named" "$named"
}
# nf_view ROLE: what the old panel holds of the node: the age of its last Heartbeat, how far behind the log it is, and what it
# reports of itself. The row holds what the node had applied when the hub last wrote it, so a rule added just before reads as one
# entry behind for up to that long: the view is taken once the row has caught up, or as it is after NF_LAG_LIMIT seconds.
nf_view() {
  local line hb lag version xray quarantined isolated end age=missing
  end=$(($(now) + NF_LAG_LIMIT))
  while :; do
    line=$(fault_field "$1" '[.last_heartbeat_at // "-", .applied_seq_lag // "-", .node_version // "-", .xray_version // "-",
      .quarantined // 0, .isolated // false] | map(tostring) | join(" ")')
    read -r hb lag version xray quarantined isolated <<<"$line"
    [ "$lag" != 0 ] && [ "$(now)" -lt "$end" ] || break
    sleep 5
  done
  [ -z "$hb" ] || [ "$hb" = - ] || age=$(($(now) - $(date -d "$hb" +%s)))
  adopt_fact "$1_hb_age" "$age"
  adopt_fact "$1_lag" "$lag"
  adopt_fact "$1_version" "$version"
  adopt_fact "$1_xray" "$xray"
  adopt_fact "$1_quarantined" "$quarantined"
  adopt_fact "$1_isolated" "$isolated"
}
nf_views() { nf_view node1; nf_view node2; adopt_fact peers "$(ag panel wait-peers "${IP4[node1]}" "${IP4[node2]}")"; }

# nf_env ROLE WHEN [SINCE]: env.tsv rows ROLE WHEN KIND VALUE, what the night's kit compares around a change: whether the
# node's table stands still, both Unbound configurations, the limits of every unit, the Xray slots, the upgrade units, the
# listening sockets, the nft ruleset and the directories as the kit reads them, the selected time source, the memory of the
# DNS units, what else the kit's `post` reads (the upgrade's directory and kept copies, the Xray files, the packages, the node
# users, the environment of ctrlz-dns) and, with SINCE (the node's clock at the change), the journal's hits of the kit's patterns.
nf_env() {
  vms "$1" "${3:--}" "$NF_JOURNAL_P" "$NF_JOURNAL_A" "$NF_MEM_UNITS" "$NF_UNITS $NF_SLOTS" "$NF_SLOTS" <<'SH' | out_redact | nf_prefixed env.tsv "$1" "$2" || log "the state of $1 could not be read"
set -u
since=$1
tab=$(printf '\t')
# The kit waits for the node to settle before it compares (b6-nodechk.sh): the agent's table is there and its handles stand
# still, for at most 90 s.
table=missing
end=$((SECONDS + 90))
while :; do
  if nft list table inet ctrlz_agent >/dev/null 2>&1; then
    h=$(nft -a list table inet ctrlz_agent | grep -o 'handle [0-9]*')
    sleep 5
    [ "$h" != "$(nft -a list table inet ctrlz_agent | grep -o 'handle [0-9]*')" ] || { table=steady; break; }
    table=moving
  else
    sleep 5
  fi
  [ "$SECONDS" -lt "$end" ] || break
done
printf 'table\t%s\n' "$table"
for c in identified free; do
  x=$(sed -n -E 's/^[[:space:]]*extended-statistics:[[:space:]]+(yes|no)[[:space:]]*$/\1/p' "/etc/ctrlz/unbound/$c.conf" 2>/dev/null | head -n 1)
  printf 'unbound\t%s %s\n' "$c" "${x:--}"
done
for u in $5; do
  printf 'unit\t%s %s %s\n' "$u" "$(systemctl show -p MemoryMax --value "$u" 2>/dev/null)" "$(systemctl show -p OOMScoreAdjust --value "$u" 2>/dev/null)"
done
for u in $6; do printf 'slot\t%s %s\n' "$u" "$(systemctl is-active "$u" 2>/dev/null)"; done
for u in ctrlz-upgrade.path ctrlz-upgrade.service; do
  e=$(systemctl is-enabled "$u" 2>/dev/null | head -n 1)
  a=$(systemctl is-active "$u" 2>/dev/null | head -n 1)
  printf 'upgrade\t%s %s %s\n' "$u" "${e:--}" "${a:--}"
done
# Protocol, address with port, and process. A UDP socket above 9999 is a query going out, and so is one that does not last
# two seconds.
socks() {
  ss -H -lntup | awk '{ n = "-"; if (match($0, /users:\(\("[^"]*"/)) n = substr($0, RSTART + 9, RLENGTH - 10)
    p = $5; sub(/.*:/, "", p); if ($1 == "udp" && p + 0 > 9999) next; print $1 " " $5 " " n }' | sort -u
}
a=$(socks)
sleep 2
socks | grep -Fxf <(printf '%s\n' "$a") | sed "s/^/listen$tab/"
nft list tables | awk '{ print $2, $3 }' | while read -r f n; do
  nft -s list table "$f" "$n" | sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/g' | sed "s/^/nft$tab$f $n: /"
done
find /var/lib/ctrlz -maxdepth 3 -type d -printf '%p %u:%g %m\n' | sort | sed "s/^/dir$tab/"
end=$((SECONDS + 150))
while :; do
  src=$(chronyc -c -n sources 2>/dev/null | awk -F, '$1 == "^" && $2 == "*" { print $3 }')
  [ -z "$src" ] || break
  [ "$SECONDS" -lt "$end" ] || break
  sleep 3
done
mode=$(chronyc -c -n authdata 2>/dev/null | awk -F, -v s="$src" '$1 == s { print $2 }')
printf 'chrony\t%s %s\n' "${src:-none}" "${mode:--}"
for u in $4; do
  g=/sys/fs/cgroup/system.slice/$u.service
  printf 'mem\t%s %s %s %s\n' "$u" "$(cat "$g/memory.peak" 2>/dev/null || echo -)" "$(cat "$g/memory.max" 2>/dev/null || echo -)" \
    "$(awk '$1 == "oom_kill" { print $2 }' "$g/memory.events" 2>/dev/null || echo -)"
done
# The rest of what b6-nodechk.sh holds a node to. The judge says which of it counts after an upgrade and which after both.
own() { stat -c '%a %U:%G' "$1" 2>/dev/null || echo -; }
k=/var/lib/ctrlz-upgrade
printf 'upgradedir\t%s\n' "$(own "$k")"
printf 'keepdir\t%s\n' "$(own "$k/node")"
for v in $(ls "$k/node" 2>/dev/null); do
  r=ok
  /usr/local/sbin/ctrlz-verify kept --dir "$k/node/$v" --version "$v" >/dev/null 2>&1 || r=refused
  printf 'kept\t%s %s\n' "$v" "$r"
done
a=no
b=no
[ ! -e /var/lib/ctrlz/upgrade/request ] || a=yes
[ ! -e "$k/inflight" ] || b=yes
printf 'pending\t%s %s\n' "$a" "$b"
for f in state.json wanted.json; do printf 'xfile\t%s %s\n' "$f" "$(own "/var/lib/ctrlz/xray/$f")"; done
x=$(grep -c '"restore' /var/lib/ctrlz/xray/state.json 2>/dev/null)
printf 'restore\t%s\n' "${x:--}"
x=$(sha256sum /etc/ctrlz/versions/xray.allow 2>/dev/null | cut -c1-64)
printf 'xallow\t%s\n' "${x:--}"
for u in unbound chrony nftables polkitd; do printf 'pkg\t%s %s\n' "$u" "$(dpkg-query -W -f='${Version}' "$u" 2>/dev/null)"; done
for u in ctrlz-agent ctrlz-dns ctrlz-proxy ctrlz-unbound ctrlz-unbound-free ctrlz-block ctrlz-xray; do
  printf 'user\t%s\n' "$(id "$u" 2>/dev/null || echo "$u missing")"
done
printf 'corrupt\t%s\n' "$(find /var/lib/ctrlz -name 'state.bin.corrupt*' 2>/dev/null | wc -l)"
printf 'spoolbad\t%s\n' "$(find /var/lib/ctrlz/spool/bad -type f 2>/dev/null | wc -l)"
printf 'memkb\t%s\n' "$(sed -n 's/^MemTotal:[[:space:]]*\([0-9][0-9]*\) kB$/\1/p' /proc/meminfo)"
printf 'dnsenv\t%s\n' "$(systemctl show ctrlz-dns -p Environment --value 2>/dev/null)"
[ "$since" != - ] || exit 0
if j=$(journalctl -u ctrlz-agent -u ctrlz-dns -u ctrlz-proxy -u ctrlz-block -u ctrlz-xrayctl --since "@$since" --no-pager -o short-iso); then
  # A raised alert is `alert code=X`. `alert_clear code=X` is written on every success of a step, whether or not anything was
  # raised, and is no hit (the kit's b6-verify.sh leaves it out too).
  j=$(grep -v ' alert_clear ' <<<"$j" || true)
  printf 'journal\t%s %s %s\n' "$(grep -c -E "$2" <<<"$j")" "$(grep -c -E "$3" <<<"$j")" "$(grep -c -E 'spool_bad|spool_full' <<<"$j")"
  grep -E "$2|$3|spool_bad|spool_full" <<<"$j" | head -n 10 | cut -c1-300 | sed "s/^/jline$tab/"
else
  printf 'journal\tunread\n'
fi
exit 0
SH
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
# nf_free ROLE: the free path of the node's own free address, asked until it answers or 60 s have passed.
nf_free() {
  local got end
  end=$(($(now) + 60))
  while :; do
    got=$(vm client "python3 $RD/client-tools.py query plain ${FREE_IP[$1]} free$(nf_seq).$FAULT_SUFFIX") || got=$'FAIL\t-'
    [ "$got" != "NOERROR"$'\t'"$FAULT_ANSWER" ] && [ "$(now)" -lt "$end" ] || break
    sleep 5
  done
  nf_row free.tsv "$1" "${got%%$'\t'*}" "${got##*$'\t'}"
}
# nf_policy: a rule the customer adds now reaches both nodes (adopt_policy asks and times it).
nf_policy() { adopt_policy >"$OUT/adopt/$ADOPT_CASE/policy.tsv"; }

# ---- the questions the prober does not ask --------------------------------------------------------------------------------
# nf_ask_names WHEN: asks.tsv rows WHEN NODE QUESTION OUTCOME ANSWER, once each of both nodes: DoQ and DoH3 as the Endpoint,
# and DoH and DoT by the node's own names as an old client may ask: a name of the zone that is no Endpoint's (own) and the
# machine's name, outside the zones (node), whose certificate holds neither. The DoH of both carries the Endpoint in its path.
nf_ask_names() {
  local host path rid
  host=$(state_get fault_host_1)
  path=$(state_get fault_path_1)
  rid=${host%%.*}
  rid=${rid:0:26}
  printf '%s\n' "$host" "$path" "/$rid$path" |
    jq -cnR --rawfile ca "$WORK/zone-ca.pem" --arg s "$FAULT_SUFFIX" --arg own "ns1.$ZONE" --arg seq "$(nf_seq)" \
      --arg a "${DNS_IP[node1]}" --arg b "${DNS_IP[node2]}" '
      input as $host | input as $path | input as $form
      | def q($n; $id; $proto; $sni; $p; $kind; $any):
          {client:$n.name, question:$id, proto:$proto, server:$n.addr, name:("{n}-nf" + $seq + "." + $kind + "." + $s), type:"A",
           sni:$sni, path:$p, any_name:$any};
        {ca:$ca, streams:[({name:"node1",addr:$a}, {name:"node2",addr:$b}) as $n
          | q($n; "doq-blk"; "doq"; $host; ""; "blk"; false), q($n; "doq-ok"; "doq"; $host; ""; "ok"; false),
            q($n; "doh3-blk"; "doh3"; $host; $path; "blk"; false), q($n; "doh3-ok"; "doh3"; $host; $path; "ok"; false),
            q($n; "doh-own"; "doh"; $own; $form; "blk"; false), q($n; "doh-node"; "doh"; ("lab-" + $n.name + ".lab.test"); $form; "blk"; true),
            q($n; "dot-own"; "dot"; $own; ""; "blk"; false), q($n; "dot-node"; "dot"; ("lab-" + $n.name + ".lab.test"); ""; "blk"; true)]}' |
    vm client "$RD/faulttool clients --once" |
    awk -F'\t' -v w="$1" '$1 !~ /^#/ && NF >= 7 { print w "\t" $2 "\t" $5 "\t" $6 "\t" $7 }' >>"$OUT/adopt/$ADOPT_CASE/asks.tsv" ||
    log "DoQ, DoH3 and the node's own names could not be asked"
}
# nf_ask_proxy WHEN: cold.tsv rows WHEN NODE and those of `faulttool through`: TLS on 443 and plain HTTP on 80 of each
# node's proxy, for a name nothing asked, so that no grant exists.
nf_ask_proxy() {
  local r
  for r in $SC_NODES; do
    jq -cn --arg from "$ADOPT_SOURCE" --arg n "cold$(nf_seq)-$r.ok.$FAULT_SUFFIX" --arg p "${PROXY_IP[$r]}" \
      '{source:$from,name:$n,connect:[$p],tls:true,http:true}' |
      vm client "$RD/faulttool through" | nf_prefixed cold.tsv "$1" "$r" || log "the proxy of $r could not be tried"
  done
}
# nf_block_rows ROLE: a blocked name of the block page's Endpoint asked over DoT, and port 80 of every address of the answer.
# The server name identifies the Endpoint, so it goes on standard input.
nf_block_rows() {
  printf '%s\n' "$(state_get nf_bp_host)" |
    jq -cnR --rawfile ca "$WORK/zone-ca.pem" --arg s "${DNS_IP[$1]}" --arg from "$NF_BLOCK_SOURCE" \
      --arg n "bp$(nf_seq)-$1.brand.$FAULT_SUFFIX" --arg t "$NF_BLOCK_TITLE" --argjson limit "$NF_PAGE_LIMIT_MS" \
      '{ca:$ca,proto:"dot",server:$s,sni:input,source:$from,name:$n,listed:true,http:true,title:$t,limit_ms:$limit}' |
    vm client "$RD/faulttool through"
}
# nf_block WHEN: bp.tsv rows WHEN NODE and those of `faulttool through`.
nf_block() {
  local r
  [ -n "$(state_get nf_bp_host)" ] || { log "there is no block page to ask"; return 0; }
  for r in $SC_NODES; do nf_block_rows "$r" | nf_prefixed bp.tsv "$1" "$r" || log "the block page of $r could not be asked"; done
}
# nf_asks WHEN: all of the three.
nf_asks() {
  nf_ask_names "$1"
  nf_ask_proxy "$1"
  nf_block "$1"
}

# ---- the free path's counters ---------------------------------------------------------------------------------------------
# nf_counter ROLE FROM: "CODE COUNT", the status of the read and the free questions of the node the panel has counted since
# FROM, - when the answer is not the list.
nf_counter() {
  local out n
  out=$(api GET "/free-dns/counters?node_id=$(state_get "node_id_$1")&limit=500&from=$2")
  n=$(jq -r '[.items[]?.count] | add // 0' <<<"$out" 2>/dev/null) || n=
  printf '%s %s\n' "$(cat "$WORK/api.code")" "${n:--}"
}
# nf_settle FROM WANT1 WANT2: the counter of both nodes, read until it has stayed the same for 90 s and holds at least WANT of
# the node, or 600 s have passed. Prints the last read, a line "CODE COUNT" a node, node1 first.
nf_settle() {
  local end since got r last from=$1
  last=""
  shift
  end=$(($(now) + 600))
  since=$(now)
  while :; do
    got=$(for r in $SC_NODES; do nf_counter "$r" "$from"; done)
    [ "$got" = "$last" ] || { last=$got; since=$(now); }
    if [ $(($(now) - since)) -ge 90 ] &&
      awk -v w="$*" 'BEGIN { split(w, want, " ") } $2 !~ /^[0-9]+$/ || $2 + 0 < want[NR] + 0 { bad = 1 } END { exit bad || NR != 2 }' <<<"$got"; then
      break
    fi
    [ "$(now)" -lt "$end" ] || break
    sleep 15
  done
  printf '%s\n' "$got"
}
# The counters are what a node uploads about free users. They are read, once they stand still, before the case's prober starts.
nf_counters_start() {
  local from
  from=$(date -u -d '1 hour ago' +%Y-%m-%dT%H:%M:%SZ)
  state_set nf_from "$from"
  admin_relogin
  nf_settle "$from" 0 0 >"$WORK/nf-counters.before"
}
# nf_count_queries: ten free questions of each node, beside the prober's own (the judge holds the same number).
nf_count_queries() {
  local r i
  for r in $SC_NODES; do
    for i in 1 2 3 4 5 6 7 8 9 10; do
      vm client "python3 $RD/client-tools.py query plain ${FREE_IP[$r]} count$(nf_seq).$FAULT_SUFFIX" >/dev/null || true
    done
  done
}
# nf_counters: after the case, counters.tsv rows NODE CODE BEFORE CODE AFTER. It waits for the ten questions and the prober's.
nf_counters() {
  local r before i want=()
  i=0
  for r in $SC_NODES; do
    i=$((i + 1))
    before=$(sed -n "${i}p" "$WORK/nf-counters.before")
    before=${before#* }
    [[ $before =~ ^[0-9]+$ ]] || before=0
    want+=($((before + 10 + $(awk -F'\t' -v n="$r" '$2 == n && $3 == "free" && $6 != "FAIL"' "$OUT/adopt/$ADOPT_CASE/dns.tsv" | wc -l))))
  done
  admin_relogin
  nf_settle "$(state_get nf_from)" "${want[@]}" >"$WORK/nf-counters.after"
  i=0
  for r in $SC_NODES; do
    i=$((i + 1))
    printf '%s %s %s\n' "$r" "$(sed -n "${i}p" "$WORK/nf-counters.before")" "$(sed -n "${i}p" "$WORK/nf-counters.after")" |
      tr ' ' '\t' >>"$OUT/adopt/$ADOPT_CASE/counters.tsv"
  done
}

# nf_customer METHOD PATH [JSON]: the customer's own call, in the session from before.
nf_customer() {
  local API_HOST=$PANEL_HOST API_JAR=$WORK/before.jar
  api_ok "$@"
}
# nf_learn ROLE LAST: a DoH question of the Endpoint from a new address, and whether the panel then lists that address among
# the Endpoint's authorized ones, which is what the node's LearnedIP does.
nf_learn() {
  local got end listed=missing
  local src=$NF_LEARN_NET.$2
  got=$(printf '%s\n' "$(state_get fault_host_1)" "$(state_get fault_path_1)" |
    jq -cnR --rawfile ca "$WORK/zone-ca.pem" --arg s "${DNS_IP[$1]}" --arg from "$src" --arg n "learn$(nf_seq).$FAULT_SUFFIX" \
      '{ca:$ca,streams:[{client:"learn",question:"learn",proto:"doh",server:$s,source:$from,name:$n,type:"A",sni:input,path:input}]}' |
    vm client "$RD/faulttool clients --once" | awk -F'\t' '$1 !~ /^#/ && NF >= 7 { print $6 "\t" $7; exit }') || got=
  [ -n "$got" ] || got=$'FAIL\t-'
  end=$(($(now) + 120))
  while :; do
    if nf_customer GET "/endpoints/$(state_get nf_endpoint)/authorized-ips" |
      jq --exit-status --arg c "$src/32" '[.items[]?.cidr] | index($c) != null' >/dev/null; then
      listed=listed
      break
    fi
    [ "$(now)" -lt "$end" ] || break
    sleep 5
  done
  nf_row learn.tsv "$1" "$src" "${got%%$'\t'*}" "${got##*$'\t'}" "$listed"
}

# nf_loc ASK: a redirected name asked from node ASK, and every address of the answer. The client connects to none of them: with
# no list of the names that may never be proxied the answer is the site's own address, and a connection to it would leave the
# lab's routes. loc.tsv rows ASK and those of `faulttool through`.
nf_loc() {
  local name
  name=p$(nf_seq)-$1.loc.$FAULT_SUFFIX
  jq -cn --arg s "${DNS_IP[$1]}" --arg from "$ADOPT_SOURCE" --arg n "$name" '{proto:"tcp",server:$s,source:$from,name:$n}' |
    vm client "$RD/faulttool through" | nf_prefixed loc.tsv "$1" || log "the redirected name of $1 could not be tried"
}
# nf_peer ROLE OTHER: the connections of the pair's link (port 9444) the node holds with the other one, `out` when it dialled.
# And whether it reaches the other's listener at all.
nf_peer() {
  local line
  while read -r line; do
    [ -z "$line" ] || nf_row peer.tsv "$1" "$line" "${IP4[$2]}"
  done < <(vms "$1" "${IP4[$2]}" <<'SH'
ss -Htn state established '( sport = :9444 or dport = :9444 )' |
  awk -v p="$1" '$4 == p ":9444" { print "out" } index($4, p ":") == 1 && $3 ~ /:9444$/ { print "in" }' | sort -u
if timeout 5 bash -c "exec 3<>/dev/tcp/$1/9444" 2>/dev/null; then echo reach; else echo unreachable; fi
SH
)
}

# ---- setup ------------------------------------------------------------------------------------------------------------------
# step_nf_features: what the live panel has on and the lab's setup of `adopt` leaves off: free DNS, and learning the addresses
# of encrypted DNS. The prober then asks the free address too. And the directory of the agent's node bundles, which a live node
# has from a bundle it once fetched, as that fetch leaves it: 0700 with no set-group-ID bit (bundledl). Left to the ship it
# would be 2700 under its setgid parent, and every directory below it with it.
step_nf_features() {
  local r a id
  nf_case features
  vms client "$NF_EXIT" "$NF_LEARN_NET.45" "$NF_LEARN_NET.46" "$NF_LEARN_NET.47" "$NF_LEARN_NET.48" "$NF_LEARN_NET.49" "$NF_LEARN_NET.50" "$NF_LEARN_NET.51" "$NF_LEARN_NET.52" "$NF_LEARN_NET.53" <<'SH'
set -e
for a in "$@"; do ip addr replace "$a/32" dev eth0; done
SH
  for r in $SC_NODES; do
    vms "$r" <<'SH'
# The ssh user's home, where this starts, is closed to the agent's user.
cd /
runuser -u ctrlz-agent -g ctrlz -- sh -ec 'd=/var/lib/ctrlz/bundles/node; mkdir -p "$d"; chmod 0700 "$d"; chmod g-s "$d"'
SH
  done
  admin_relogin
  # Free DNS is on since install-nodes (adopt_free_live); the plan below asks both free addresses.
  adopt_fact free on
  adopt_session_before
  id=$(nf_customer GET /endpoints | jq -r '.items[0].id // empty')
  [ -n "$id" ] || { log "the customer has no Endpoint"; return 1; }
  state_set nf_endpoint "$id"
  nf_customer PATCH "/endpoints/$id" '{"authorize_secure_dns":true}' >/dev/null
  adopt_fact learning on
  nf_dns_plan false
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

# step_nf_location: one location whose exit is the lab's SOCKS server, on both nodes, and a redirect to it, stored in the old
# panel after node2 has been upgraded and taken back without one.
step_nf_location() {
  local r frag p loc end
  nf_case location
  vm client "cd $RD; setsid nohup ./faulttool exit --listen $NF_EXIT:$NF_EXIT_PORT >exit.count 2>exit.log </dev/null &"
  sleep 2
  vm client "pgrep -f '[f]aulttool exit' >/dev/null" || { log "the lab's exit server did not start"; return 1; }
  frag=$(jq -cn --arg a "$NF_EXIT" --argjson p "$NF_EXIT_PORT" '{outbounds:[{protocol:"socks",settings:{servers:[{address:$a,port:$p}]}}]}')
  admin_relogin
  for r in $SC_NODES; do
    api_ok POST "/nodes/$(state_get "node_id_$r")/xray-configs" \
      "$(jq -cn --arg f "$frag" '{configs:[{location:{country_code:"NL"},tag:"vmlab-exit",enabled:true,priority:1,fragment:$f}]}')" >/dev/null
  done
  adopt_fact config_stored yes
  adopt_session_before
  p=$(state_get fault_profile_1)
  end=$(($(now) + 600))
  until loc=$(nf_customer GET "/profiles/$p/locations" | jq -r '[.locations[]? | select(.country=="NL")][0].id // empty') && [ -n "$loc" ]; do
    [ "$(now)" -lt "$end" ] || { log "the location of the lab's exit never appeared"; nf_exit_state; return 1; }
    sleep 10
  done
  nf_customer POST "/profiles/$p/rules" "$(jq -cn --arg n "*.loc.$FAULT_SUFFIX" --arg l "$loc" \
    '{patterns:[$n],action:"redirect",target:{kind:"location",location_id:$l}}')" >/dev/null
  end=$(($(now) + 600))
  until [ "$(nf_exit_count)" -ge 2 ]; do
    [ "$(now)" -lt "$end" ] || { log "the nodes never probed the lab's exit"; nf_exit_state; return 1; }
    sleep 10
  done
  adopt_fact exit_probed yes
  sleep 60 # the rule is published and the location's state is read
  # The nodes hold no catalogue yet, as the live ones. A node with no list of the names that may never be proxied treats every
  # name as one (D42), so the redirect must answer the site. The block rule nf_policy adds follows the redirect in the panel's
  # log: a node that answers by it holds the redirect too.
  nf_policy
  for r in $SC_NODES; do nf_loc "$r"; done
}

# step_nf_catalogue: the nodes get a loaded catalogue, so that the new build's limits are met with one. A catalogue of made-up
# names goes into the old panel by its lab command, the customer turns on one filter and one service rule, and the prober asks
# a name the filter blocks from then on.
step_nf_catalogue() {
  local key p end r t f=$WORK/nf-catalogue.json
  nf_case catalogue
  key=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  awk -v n="$NF_CATALOG_DOMAINS" -v k="$key" -v s="$FAULT_SUFFIX" 'BEGIN {
    printf "{\"catalog\":{\"key_hex\":\"%s\",\"filters\":[{\"id\":1,\"mode\":2,\"domains\":[\"suffix:cat.%s\"", k, s
    for (i = 0; i < n; i++) printf ",\"f%06d.invalid\"", i
    print "]}]}}" }' >"$f"
  adopt_fact domains "$NF_CATALOG_DOMAINS"
  adopt_fact bytes "$(stat -c %s "$f")"
  t=$(now)
  ag panel load-catalogue vmlab-fixture.json <"$f"
  rm -f "$f"
  adopt_fact load_s "$(($(now) - t))"
  adopt_session_before
  p=$(state_get fault_profile_1)
  nf_customer PUT "/profiles/$p/filters/ads-trackers" '{"enabled":true,"mode":"balanced"}' >/dev/null
  # The old panel knows no domains of a service, so this rule changes no answer: it is only part of what the nodes then hold.
  nf_customer PUT "/profiles/$p/services/youtube" '{"enabled":true,"action":"block"}' >/dev/null
  end=$(($(now) + 900))
  for r in $SC_NODES; do
    until [ "$(adopt_ask "$r" "w$(nf_seq)-$r.cat.$FAULT_SUFFIX")" = $'NOERROR\t0.0.0.0' ]; do
      [ "$(now)" -lt "$end" ] || { log "$r never blocked a name of the catalogue"; return 1; }
      sleep 10
    done
  done
  adopt_fact blocked_s "$(($(now) - t))"
  nf_dns_plan true
  adopt_fact loaded yes
}

# step_nf_blockpage: a second profile of the customer that answers a blocked name with the block page, and an Endpoint of it.
# A node whose ctrlz-dns started within the hour shows our default page instead of the profile's own, which counts too
# (judgeNFBlock).
step_nf_blockpage() {
  local p resp id view host url end r
  nf_case blockpage
  adopt_session_before
  p=$(nf_customer POST /profiles '{"name":"nf-blockpage","kind":"custom"}' | jq -r .profile.id)
  nf_customer PATCH "/profiles/$p/options" '{"block_response":{"mode":"branded"}}' >/dev/null
  nf_customer POST "/profiles/$p/rules" "$(jq -cn --arg n "*.brand.$FAULT_SUFFIX" '{patterns:[$n],action:"block"}')" >/dev/null
  nf_customer PUT "/profiles/$p/block-page" "$(jq -cn --arg t "$NF_BLOCK_TITLE" '{unblock_mode:"none",title:$t,message:"vmlab"}')" >/dev/null
  API_EXTRA=(-H "Idempotency-Key: vmlab-nf-blockpage")
  resp=$(nf_customer POST /endpoints "$(jq -cn --arg p "$p" '{type:"linux",names:["nfbp"],profile_id:$p}')") || { API_EXTRA=(); return 1; }
  API_EXTRA=()
  id=$(jq -r '.endpoints[0].id' <<<"$resp")
  end=$(($(now) + 300))
  while :; do
    view=$(nf_customer GET "/endpoints/$id/resolvers")
    [ "$(jq -r .ready <<<"$view")" = true ] && break
    [ "$(now)" -lt "$end" ] || { log "the Endpoint of the block page never became ready"; return 1; }
    sleep 5
  done
  host=$(jq -r '.host // empty' <<<"$view")
  url=$(jq -r '.doh_url // empty' <<<"$view")
  [ -n "$host" ] || { log "the Endpoint of the block page has no server name"; return 1; }
  secret_add "$host"
  secret_add "${host%%.*}"
  [ -z "$url" ] || secret_add "${url##*/}"
  state_set nf_bp_host "$host"
  end=$(($(now) + 600))
  for r in $SC_NODES; do
    until nf_block_rows "$r" | awk -F'\t' '$4 == 1 && $5 == "80" && ($6 == "page" || $6 == "default") { ok = 1 } END { exit !ok }'; do
      if [ "$(now)" -ge "$end" ]; then
        log "$r never showed the block page; its answer and port 80 (round, rcode, address, place, port, result, ms):"
        nf_block_rows "$r" >&2 || true
        return 1
      fi
      sleep 10
    done
  done
  adopt_fact page on
}

# ---- the upgrade, as the night does it -------------------------------------------------------------------------------------
# Three numbers of the new build, the same binaries in each. After a way back the floor refuses the number that was left (the
# kit: a retry needs the next one), so node2, which goes there and back twice and up once more, needs all three.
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
# nf_run_cut ROLE VERSION: `ctrlz-node upgrade` killed in the middle, as a power cut or the kernel's OOM killer would end it: no
# trap runs. The place is held by a stand-in, a drop-in that makes the start of ctrlz-block wait: the new apply.sh starts the
# units after it has put every file and before it writes the versions. Then the drop-in and what it held go. Prints the unit's
# exit status; the case's upgrade.out says `reached=yes` when the kill found the upgrade at that place.
nf_run_cut() {
  local rc=0
  vms "$1" "$2" <<'SH' 2>&1 | out_redact >"$OUT/adopt/$ADOPT_CASE/upgrade.out" || rc=$?
d=/etc/systemd/system/ctrlz-block.service.d
mkdir -p "$d"
printf '[Service]\nExecStartPre=+/bin/sleep 600\n' >"$d/99-lab-cut.conf"
# This script is bash's standard input: the unit must not read it.
systemd-run --unit="ctrlz-upgrade-$1" --wait --collect --property=Type=oneshot --property=TimeoutStartSec=600 \
  --property=TimeoutStopSec=180 /usr/local/bin/ctrlz-node upgrade "$1" </dev/null &
job=$!
reached=no
end=$((SECONDS + 400))
while [ "$SECONDS" -lt "$end" ] && kill -0 "$job" 2>/dev/null; do
  [ "$(systemctl show -p SubState --value ctrlz-block.service)" != start-pre ] || { reached=yes; break; }
  sleep 1
done
sleep 5 # the other units of the same start are up by now
systemctl kill --signal=SIGKILL "ctrlz-upgrade-$1.service"
r=0
wait "$job" || r=$?
rm -f "$d/99-lab-cut.conf"
rmdir "$d" 2>/dev/null
systemctl daemon-reload
# The held start is ended and what systemd counted of it forgotten: both are the stand-in's and not the node's.
systemctl stop ctrlz-block.service
systemctl reset-failed ctrlz-block.service 2>/dev/null
journalctl -u "ctrlz-upgrade-$1" --no-pager -o cat | tail -n 25 | cut -c1-200
echo "reached=$reached"
exit "$r"
SH
  printf '%s' "$rc"
}
# nf_run_rollback ROLE OLD NEW: the way back of the kit: the new bundle's own apply.sh rollback from the root-owned copies,
# once its ctrlz-verify has checked both; then the store drops the new bundle and every unit is started. Prints the status.
nf_run_rollback() {
  local rc=0
  vms "$1" "$2" "$3" "$NF_RESTART" <<'SH' 2>&1 | out_redact >"$OUT/adopt/$ADOPT_CASE/rollback.out" || rc=$?
cat >/run/nf-rollback.sh <<'IN'
set -eu
K=/var/lib/ctrlz-upgrade/node
o=$1
n=$2
rm -f "$K/$o/chrony.conf.prev" "$K/$n/chrony.conf.prev"
# The kept files are 0600 (`ctrlz-node upgrade` stages them so, and the copy keeps the modes), so the verifier cannot be run
# where it lies, not even by root. As the kit does: a copy in a fresh root-only directory gets the bit and checks both.
t=$(mktemp -d /root/nf-kept.XXXXXX)
trap 'rm -rf "$t"' EXIT
cp "$K/$n/bin/ctrlz-verify" "$t/verify"
chmod 0700 "$t/verify"
"$t/verify" kept --dir "$K/$o" --version "$o"
"$t/verify" kept --dir "$K/$n" --version "$n"
sh "$K/$n/packaging/install/apply.sh" rollback --stage "$K/$o" --version "$o" --leaving "$n"
# As the kit does (old_release_units): the old build has no role for the new one's upgrade units. As there, the status is not
# what is held to: the case writes down what the units are afterwards and the judge reads that.
systemctl disable --now ctrlz-upgrade.path >/dev/null 2>&1 || echo 'ctrlz-upgrade.path could not be disabled'
systemctl disable ctrlz-upgrade.service >/dev/null 2>&1 || echo 'ctrlz-upgrade.service could not be disabled'
runuser -u ctrlz-agent -g ctrlz -- rm -rf "/var/lib/ctrlz/bundles/node/$n"
systemctl daemon-reload
for u in $3; do systemctl is-active -q "$u" || systemctl start "$u"; done
IN
r=0
systemd-run --unit=ctrlz-lab-rollback --wait --collect --property=Type=oneshot --property=TimeoutStartSec=40min \
  --property=TimeoutStopSec=120 /bin/sh /run/nf-rollback.sh "$1" "$2" "$3" || r=$?
journalctl -u ctrlz-lab-rollback --no-pager -o cat | tail -n 25 | cut -c1-200
rm -f /run/nf-rollback.sh
exit "$r"
SH
  printf '%s' "$rc"
}

# nf_upgrade CASE ROLE VERSION FILE: one node upgraded while the client asks both every second.
nf_upgrade() {
  local r since
  nf_begin "$1"
  adopt_fact version "$3"
  adopt_fact old_version "$(state_get adopt_node_version)"
  for r in $SC_NODES; do nf_state "$r" before; done
  nf_env "$2" before
  nf_asks before
  nf_put "$2" "$3" "$4"
  sleep 10
  since=$(vm "$2" date +%s)
  adopt_fact upgrade_at "$(nf_client_time)"
  adopt_fact upgrade_exit "$(nf_run_upgrade "$2" "$3")"
  adopt_fact upgrade_done "$(nf_client_time)"
  nf_serving "$2" 300 || log "$2 is not serving after its upgrade"
  admin_relogin
  fault_heartbeat "$2" || log "$2 sends no Heartbeat after its upgrade"
  sleep 60
  for r in $SC_NODES; do nf_state "$r" after; done
  nf_views
  for r in $SC_NODES; do nf_free "$r"; done
  nf_asks after
  nf_env "$2" after "$since"
  nf_end
  adopt_analytics
}

# ---- the cases --------------------------------------------------------------------------------------------------------------
# The live nodes as they are: Xray installed, with no catalogue, Xray config or location. node2 is upgraded and taken back once
# like that, before the lab gives the nodes any of the three.
step_nf_bare_upgrade() {
  local f
  f=$(nf_first_bundle)
  state_set nf_bare "$(nf_version_of "$f")"
  nf_upgrade bare-upgrade node2 "$(state_get nf_bare)" "$f"
}
step_nf_before() { # both nodes old: they answer right, and the redirect to the location answers the site (D42)
  local r
  admin_relogin
  adopt_session_before
  nf_begin before
  for r in $SC_NODES; do nf_state "$r" before; done
  nf_views
  for r in $SC_NODES; do nf_free "$r"; done
  nf_learn node1 45
  nf_learn node2 46
  nf_loc node1
  nf_loc node2
  nf_hold 60
  nf_end
}
# nf_running ROLE: the release the node runs, as nf_state reads it.
nf_running() {
  vms "$1" <<'SH'
r=$(sed -n 1p /etc/ctrlz/versions/node.running 2>/dev/null)
[ -n "$r" ] || r=$(sed -n 1p /etc/ctrlz/versions/node)
printf '%s' "$r"
SH
}
# nf_gate ROLE KEY: the run goes on when ROLE runs the release under the state KEY, whatever else the step before saw fail,
# and ends when it does not. A later change that fails ends nothing: the cases after it are judged as they come, and the run
# that costs an hour to get this far shows the rest.
nf_gate() {
  local want got
  [ "$ABORT" = 0 ] || return 0
  want=$(state_get "$2") || want=
  got=$(nf_running "$1") || got=
  [ -n "$want" ] && [ "$got" = "$want" ] && return 0
  log "$1 runs ${got:-nothing that could be read} and not ${want:-the release of the upgrade}: the later cases would say nothing"
  ABORT=1
}
step_nf_upgrade_node2() {
  local f
  f=$(nf_second_bundle)
  state_set nf_v1 "$(nf_version_of "$f")"
  nf_upgrade upgrade-2 node2 "$(state_get nf_v1)" "$f"
}
step_nf_mixed() { # node2 new, node1 old, the panel old
  local r
  nf_counters_start
  adopt_session_before
  nf_begin mixed
  for r in $SC_NODES; do nf_state "$r" now; done
  nf_views
  nf_policy
  for r in $SC_NODES; do nf_free "$r"; done
  nf_count_queries
  nf_learn node1 47
  nf_learn node2 48
  nf_loc node1
  nf_loc node2
  nf_peer node1 node2
  nf_peer node2 node1
  nf_hold 240
  nf_end
  adopt_analytics
  nf_counters
}
# nf_rollback CASE VERSION LAST ASKED: node2 taken back from VERSION to the old build, with what the case asks and records.
# LAST is the source of the address the node learns afterwards. ASKED is `both` for a node that is whole before the way back,
# `after` for one that is not. What the node was before the upgrade is held in the upgrade's own case.
nf_rollback() {
  local r old since
  old=$(state_get adopt_node_version)
  admin_relogin
  adopt_session_before
  nf_begin "$1"
  adopt_fact version "$2"
  adopt_fact old_version "$old"
  for r in $SC_NODES; do nf_state "$r" before; done
  [ "$4" != both ] || nf_asks before
  sleep 10
  since=$(vm node2 date +%s)
  adopt_fact upgrade_at "$(nf_client_time)"
  adopt_fact rollback_exit "$(nf_run_rollback node2 "$old" "$2")"
  adopt_fact upgrade_done "$(nf_client_time)"
  nf_serving node2 300 || log "node2 is not serving after the way back"
  admin_relogin
  fault_heartbeat node2 || log "node2 sends no Heartbeat after the way back"
  nf_policy
  for r in $SC_NODES; do nf_free "$r"; done
  sleep 30
  for r in $SC_NODES; do nf_state "$r" after; done
  nf_views
  nf_learn node2 "$3"
  nf_asks after
  nf_env node2 after "$since"
  nf_end
  adopt_analytics
}
step_nf_bare_rollback() { nf_rollback bare-rollback "$(state_get nf_bare)" 52 both; }
step_nf_rollback_node2() { nf_rollback rollback-2 "$(state_get nf_v1)" 51 both; }
step_nf_cut_rollback() { nf_rollback cut-rollback "$(state_get nf_v2)" 53 after; }
# The upgrade that is cut in the middle, with the next number. The floor is written with the version, which the cut never
# reaches, so the same number goes on the node again afterwards.
step_nf_cut_upgrade() {
  local r f v since
  f=$(nf_third_bundle)
  v=$(nf_version_of "$f")
  [ "$v" -gt "$(state_get nf_v1)" ] || { log "the third node bundle, $v, is not above the second"; return 1; }
  state_set nf_v2 "$v"
  admin_relogin
  adopt_session_before
  nf_begin cut-upgrade
  adopt_fact version "$v"
  adopt_fact old_version "$(state_get adopt_node_version)"
  for r in $SC_NODES; do nf_state "$r" before; done
  nf_env node2 before
  nf_put node2 "$v" "$f"
  sleep 10
  adopt_fact upgrade_at "$(nf_client_time)"
  adopt_fact upgrade_exit "$(nf_run_cut node2 "$v")"
  adopt_fact upgrade_done "$(nf_client_time)"
  adopt_fact cut "$(sed -n 's/^reached=//p' "$OUT/adopt/$ADOPT_CASE/upgrade.out")"
  nf_serving node2 300 || log "node2 is not serving after the cut"
  sleep 60
  nf_state node1 after
  nf_state node2 cut
  for r in $SC_NODES; do nf_free "$r"; done
  nf_end
  adopt_analytics
}
step_nf_upgrade_node2_again() {
  local f
  f=$(nf_third_bundle)
  state_set nf_v2 "$(nf_version_of "$f")"
  nf_upgrade again-2 node2 "$(state_get nf_v2)" "$f"
}
step_nf_upgrade_node1() {
  local f
  f=$(nf_second_bundle)
  nf_upgrade upgrade-1 node1 "$(nf_version_of "$f")" "$f"
}
# nf_exit_count: the connections to port 80 the lab's exit has counted, which are the nodes' probes of the location.
nf_exit_count() { vm client "grep -c '^80$' $RD/exit.count 2>/dev/null || true"; }
step_nf_both_new() { # both nodes new, the panel old
  local r
  nf_counters_start
  adopt_session_before
  nf_begin both-new
  adopt_fact exit_before "$(nf_exit_count)"
  for r in $SC_NODES; do nf_state "$r" now; done
  nf_views
  nf_policy
  for r in $SC_NODES; do nf_free "$r"; done
  nf_count_queries
  nf_learn node1 49
  nf_learn node2 50
  for r in $SC_NODES; do nf_loc "$r"; done
  nf_peer node1 node2
  nf_peer node2 node1
  nf_hold 180
  adopt_fact exit_after "$(nf_exit_count)"
  nf_end
  adopt_analytics
  nf_counters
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
# node2 reboots after the way back, with the panel up: what an upgrade and its way back left behind shows after a boot too.
step_nf_reboot_rolled_back() {
  local r
  admin_relogin
  adopt_session_before
  nf_begin reboot-back
  sleep 10
  adopt_fact reboot_at "$(nf_client_time)"
  nf_reboot node2
  nf_serving node2 300 || log "node2 is not serving after its reboot on the old release"
  adopt_fact node_back "$(nf_client_time)"
  admin_relogin
  fault_heartbeat node2 || log "node2 sends no Heartbeat after its reboot"
  sleep 60
  for r in $SC_NODES; do nf_state "$r" after; done
  nf_views
  nf_policy
  for r in $SC_NODES; do nf_free "$r"; done
  nf_env node2 after
  nf_end
  adopt_analytics
}
step_nf_reboot_node() { # node2 reboots with the panel stopped: it serves from its own disk, and catches up with the panel back
  local r back
  admin_relogin
  adopt_session_before
  nf_begin reboot
  # What the units of the new release did through the last holds is in the counts the reboot is about to clear.
  nf_state node2 before
  sleep 10
  vm panel 'sudo -n systemctl stop docker.socket docker.service'
  adopt_fact hub_down "$(hub_port node1)"
  adopt_fact reboot_at "$(nf_client_time)"
  nf_reboot node2
  nf_serving node2 300 || log "node2 is not serving after its reboot with the panel stopped"
  adopt_fact node_back "$(nf_client_time)"
  sleep 60 # time to probe the exit again; meanwhile the node has not heard the hub and must refuse free questions
  nf_loc node2
  for r in $SC_NODES; do nf_free "$r"; done
  adopt_fact hub_down_after "$(hub_port node1)"
  for r in $SC_NODES; do nf_state "$r" after; done
  adopt_fact hub_up_at "$(nf_client_time)"
  vm panel 'sudo -n systemctl start docker.service'
  adopt_settle
  back=$(nf_client_time)
  adopt_fact hub_back_at "$back"
  admin_relogin
  for r in $SC_NODES; do fault_heartbeat "$r" || log "$r sends no Heartbeat once the panel is back"; done
  adopt_fact panel_back "$(nf_client_time)"
  adopt_session_before # a new session: the restart of the panel is no promise about the old one
  nf_policy
  nf_views
  sleep 30
  # node2 refused free questions until it had heard the hub: the case goes on long enough to see it answer them again.
  while [ $(($(nf_client_time) - back)) -lt 90 ]; do sleep 5; done
  nf_end
  adopt_analytics
}

scenario_nodesfirst() {
  run_step boot crit step_boot
  run_step canary-start soft step_canary_start
  run_step install-panel crit step_old_panel
  run_step install-nodes crit step_old_nodes
  run_step features crit step_nf_features
  run_step xray soft step_nf_xray
  run_step blockpage soft step_nf_blockpage
  run_step bare-upgrade-node2 soft step_nf_bare_upgrade
  run_step bare-rollback-node2 soft step_nf_bare_rollback
  nf_gate node2 adopt_node_version # every later case starts from a pair whose two nodes are old
  run_step location soft step_nf_location
  run_step catalogue soft step_nf_catalogue
  run_step before soft step_nf_before
  run_step upgrade-node2 soft step_nf_upgrade_node2
  nf_gate node2 nf_v1 # every later case is about a pair whose node2 is new
  run_step mixed soft step_nf_mixed
  run_step rollback-node2 soft step_nf_rollback_node2
  run_step reboot-rolled-back soft step_nf_reboot_rolled_back
  run_step cut-upgrade-node2 soft step_nf_cut_upgrade
  run_step cut-rollback-node2 soft step_nf_cut_rollback
  run_step upgrade-node2-again soft step_nf_upgrade_node2_again
  run_step upgrade-node1 soft step_nf_upgrade_node1
  run_step both-new soft step_nf_both_new
  run_step reboot-node soft step_nf_reboot_node
  run_step canary-end soft step_canary_end
}
