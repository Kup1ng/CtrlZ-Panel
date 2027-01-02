#!/usr/bin/env bash
# s02-static-reads.sh - step 3, READ-ONLY. Everything that can be proved by reading, before any test
# writes: T-026 part A (the two Unbound pins), T-017 F1 and G (syn cookies, no rate rule on
# DNS_IP), T-057 static half (the xray_out chain and the uid map), T-056 (nothing listens on
# UDP of PROXY_IP and no rule names it). Writes state/nft-<node>.sha and state/nstat-<node>.env,
# which T-057 C and T-017 F compare against later.
# Amendment 1 (F2, F4, F5): the IPv6 membership of the panel and the other node in xray_out is a judged check (V6_GAP_OPEN while
# state/v6-gap-known exists, a failure without it); the first nft hash reading says it was recorded instead of comparing a value with itself;
# every zero count has a positive control read in the same call, so a failed read cannot pass as zero.
# Fix round 1 (A1-R1-01, A1-R1-05): the membership parser also reads the shape the Node lane V6D built (one whole-IPv6 drop rule for uid 988,
# no ip6 set any more), judges only rules with op == that stand before the first unconditional accept, and a missing first reading is a failure
# unless the run says --first (step 4) or --rebase.
# Fix round 2 (A1-R2-01, A1-R2-02): the parser text moved to lib.sh and now ends its scan at every accept that can apply to uid 988 (a port or protocol limited accept, a
# uid set or range holding 988, != another uid), and a jump, goto or return fails the parse. After the fixed node bundle of D121 V6D the table hash changes on purpose:
# v6d-rebase.sh (plan step 15) takes the new first reading with --rebase after it proved the only change was the one V6D makes.
#   bash s02-static-reads.sh --first    step 4, the one run that may write state/nft-NODE.first.sha when it does not exist yet
#   bash s02-static-reads.sh --rebase   replaces the first reading on purpose
#   bash s02-static-reads.sh            every other run (steps 13 and 17): compares with the first reading; a missing one is STATIC_FAIL:NO_FIRST_READING
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
gate_begin STATIC 50 --ro
REBASE=0; FIRST=0
case "${1:-}" in --rebase) REBASE=1 ;; --first) FIRST=1 ;; ""|--ro) ;; *) fail_now BAD_ARGUMENT ;; esac
# bundle 7 kit: `--rebase n1|n2` replaces the first reading of that node only; the other node is still judged against its own
RNODE=''; [ "$REBASE" = 1 ] && RNODE=${2:-}
case $RNODE in ''|n1|n2) ;; *) fail_now BAD_ARGUMENT ;; esac
# A1-R1-05: the first reading is the one a later run is judged against. A run that finds it missing (a file lost between the windows) must not
# write the current table as the new "first" reading and pass: that would hide a firewall change made in the meantime. Only the run that is
# told so (--first, the plan's step 4) or --rebase writes it.
if [ "$REBASE" = 0 ] && [ "$FIRST" = 0 ]; then
  for n in n1 n2; do [ -s "$STATE/nft-$n.first.sha" ] || fail_now NO_FIRST_READING; done
fi
if [ -n "$RNODE" ]; then for n in n1 n2; do [ "$n" = "$RNODE" ] || [ -s "$STATE/nft-$n.first.sha" ] || fail_now NO_FIRST_READING; done; fi
# R2-09: state/nft-NODE.first.sha is the FIRST reading of the nft table hash. It is written once (the first run, which the plan makes before any
# test) and every later run compares with it; only --rebase replaces it. state/nft-NODE.sha is the latest reading, which s03 compares with.

# The only keys that may differ between the identified and the free Unbound (T-559 and T-026):
# who runs it, where it lives, which loopback address, and the free one's rate limits and no serve-expired.
EXPECT_KEYS="control-interface directory interface num-queries-per-thread outgoing-port-permit pidfile ratelimit ratelimit-for-domain serve-expired serve-expired-ttl unwanted-reply-threshold username"

read -r -d '' PINS <<'REMOTE'
cd /etc/ctrlz/unbound
echo "check_id=$(unbound-checkconf identified.conf 2>&1 | tail -1)"
echo "check_free=$(unbound-checkconf free.conf 2>&1 | tail -1)"
echo "diffkeys=$(diff --unchanged-line-format= --old-line-format='%L' --new-line-format='%L' identified.conf free.conf | sed -E 's/^[[:space:]]+//' | cut -d: -f1 | sort -u | tr '\n' ' ')"
echo "common_hints=$(grep -c -E '^[[:space:]]*root-hints:' identified.conf)/$(grep -c -E '^[[:space:]]*root-hints:' free.conf)"
echo "common_anchor=$(grep -c -E '^[[:space:]]*trust-anchor-file:' identified.conf)/$(grep -c -E '^[[:space:]]*trust-anchor-file:' free.conf)"
echo "anchor_same=$(diff <(grep -E 'root-hints|trust-anchor-file|private-address|do-not-query-localhost|harden-' identified.conf) <(grep -E 'root-hints|trust-anchor-file|private-address|do-not-query-localhost|harden-' free.conf) | wc -l)"
echo "se_id=$(grep -E '^[[:space:]]*serve-expired:' identified.conf | awk '{print $2}')"
echo "se_free=$(grep -E '^[[:space:]]*serve-expired:' free.conf | awk '{print $2}')"
echo "setll_free=$(grep -c -E '^[[:space:]]*serve-expired-ttl' free.conf)"
echo "rootkey_ksks=$(grep -c -E '20326|38696' /usr/share/dns/root.key)"
echo "rootdata=$(dpkg-query -W -f='${Version}' dns-root-data)"
echo "unbound_ver=$(dpkg-query -W -f='${Version}' unbound)"
echo "ctl_id=$(unbound-control -c /etc/ctrlz/unbound/identified.conf status | grep -c 'is running')"
echo "ctl_free=$(unbound-control -c /etc/ctrlz/unbound/free.conf status | grep -c 'is running')"
echo "synck=$(cat /proc/sys/net/ipv4/tcp_syncookies)"
echo "ratewords=$(nft list ruleset | grep -c -E 'limit|quota|meter|ct count')"
# control of ratewords: the same read must show a rule we know is there, or a zero above only means the read failed
echo "ratewords_ctl=$(nft list ruleset | grep -c -F 'meta skuid 988 accept')"
echo "synck_alerts=$(journalctl -u ctrlz-agent --since -12h --no-pager | grep -c syncookies_off)"
# controls of synck_alerts: the agent logs nothing in a quiet 12 h, so its own lines are read WITHOUT the window (the unit filter works), and
# the window itself is proved by any line of any unit (-q: no "-- No entries --" line that would count as one)
echo "journal_unit=$(journalctl -u ctrlz-agent --no-pager -q -n 5 | grep -c ctrlz-agent)"
echo "journal_window=$(journalctl --since -12h --no-pager -q -n 1 | grep -c .)"
echo "nft_sha=$(nft -s list table inet ctrlz_agent | sha256sum | cut -c1-64)"
echo "nstat=$(nstat -asz TcpExtSyncookiesSent TcpExtSyncookiesRecv TcpExtSyncookiesFailed TcpExtListenOverflows TcpExtListenDrops TcpExtTCPReqQFullDoCookies TcpExtTCPReqQFullDrop UdpInErrors UdpRcvbufErrors 2>/dev/null | awk '$1 !~ /^#/ {printf "%s:%s ", $1, $2}')"
echo "uid_xray=$(getent passwd ctrlz-xray | cut -d: -f3)"
echo "uid_proxy=$(getent passwd ctrlz-proxy | cut -d: -f3)"
echo "uid_block=$(getent passwd ctrlz-block | cut -d: -f3)"
echo "uid_dns=$(getent passwd ctrlz-dns | cut -d: -f3)"
echo "uid_agent=$(getent passwd ctrlz-agent | cut -d: -f3)"
echo "skuids=$(nft list table inet ctrlz_agent | grep -o 'skuid [0-9{}, ]*' | tr -dc '0-9, \n' | tr ',' ' ' | tr ' ' '\n' | grep -E '^[0-9]+$' | sort -u | tr '\n' ' ')"
echo "chains=$(nft list table inet ctrlz_agent | grep -E '^[[:space:]]+chain ' | awk '{print $2}' | sort | tr '\n' ' ')"
echo "xray_local_drop=$(nft list chain inet ctrlz_agent xray_out | grep -c 'fib daddr type { local, broadcast, anycast, multicast } drop')"
echo "xray_v4=$(nft list chain inet ctrlz_agent xray_out | grep -E 'skuid [0-9]+ ip daddr [{]' | head -1 | sed -E 's/.*\{(.*)\}.*/\1/')"
echo "xray_last=$(nft list chain inet ctrlz_agent xray_out | grep -E 'skuid' | tail -1 | sed -E 's/^[[:space:]]+//')"
echo "px_rules_any=$(nft list table inet ctrlz_agent | grep -c -E 'ip (d|s)addr PXIP')"   # control of px_udp_rules: rules that name PROXY_IP exist at all
echo "px_udp_rules=$(nft list table inet ctrlz_agent | grep -E 'ip (d|s)addr PXIP' | grep -c -w udp)"
echo "v6_global=$(ip -6 -br a | awk '$1 != "lo" {print $3}' | grep -v -E '^fe80' | grep -c .)"
echo "conntrack=$(cat /proc/sys/net/netfilter/nf_conntrack_count)/$(cat /proc/sys/net/netfilter/nf_conntrack_max)"
REMOTE

# F2 and A1-R1-01: the xray_out membership parser (V6M), the parse floor (v6_parsed) and the peer address read (v6_peers) are in lib.sh, because s02, x01 and
# v6d-rebase.sh read the chain the same way (A1-R2-02, A1-R2-03).
lineof() { printf '%s\n' "$1" | sed -n "s/^$2=//p" | head -1; }
for n in n1 n2; do
  px=$(px_ip "$n"); d=$(dns_ip "$n")
  rxo S "$n" "${PINS//PXIP/$px}"
  chk "$n pins read" eq "$RC" 0
  # --- T-026 A
  chk "$n identified.conf parses" has "$(lineof "$S" check_id)" "no errors"
  chk "$n free.conf parses" has "$(lineof "$S" check_free)" "no errors"
  keys=$(lineof "$S" diffkeys)
  extra=""; for k in $keys; do case " $EXPECT_KEYS " in *" $k "*) ;; *) extra="$extra $k" ;; esac; done
  chk "$n the two confs differ only in the allowed keys (extra:[${extra# }])" eq "$extra" ""
  chk "$n every allowed key really differs (the diff is not empty)" ge "$(printf '%s\n' $keys | grep -c .)" 8
  chk "$n one root-hints and one trust anchor in each" eq "$(lineof "$S" common_hints)/$(lineof "$S" common_anchor)" "1/1/1/1"
  chk "$n anchor, hints, private ranges and hardening are identical" eq "$(lineof "$S" anchor_same)" 0
  chk "$n identified serve-expired yes, free no" eq "$(lineof "$S" se_id)/$(lineof "$S" se_free)" "yes/no"
  chk "$n free has no serve-expired-ttl" eq "$(lineof "$S" setll_free)" 0
  chk "$n root.key holds both KSKs" ge "$(lineof "$S" rootkey_ksks)" 2
  chk "$n unbound 1.19.2 from Ubuntu" re "$(lineof "$S" unbound_ver)" '^1\.19\.2-1ubuntu3\.'
  chk "$n both control sockets answer" eq "$(lineof "$S" ctl_id)/$(lineof "$S" ctl_free)" "1/1"
  # --- T-017 F1 and G
  chk "$n syn cookies on" eq "$(lineof "$S" synck)" 1
  # F5: a zero is only a result when the same read could have seen something (a failed nft or journalctl also prints 0)
  chk "$n the ruleset read shows the known rule meta skuid 988 accept (control, 1)" eq "$(lineof "$S" ratewords_ctl)" 1
  chk "$n no rate, quota, meter or ct count word in the whole ruleset" eq "$(lineof "$S" ratewords)" 0
  chk "$n the journal read shows the agent's own lines (control, at least 1)" ge "$(lineof "$S" journal_unit)" 1
  chk "$n the journal read with the 12 h window shows lines (control, at least 1)" ge "$(lineof "$S" journal_window)" 1
  chk "$n no syncookies_off alert in 12 h" eq "$(lineof "$S" synck_alerts)" 0
  # --- T-057 static: the xray_out chain, the uid map, fail-closed shape
  chk "$n uids are 988 xray, 995 proxy, 990 block, 996 dns, 999 agent" eq "$(lineof "$S" uid_xray)/$(lineof "$S" uid_proxy)/$(lineof "$S" uid_block)/$(lineof "$S" uid_dns)/$(lineof "$S" uid_agent)" "988/995/990/996/999"
  allu=" $(lineof "$S" uid_xray) $(lineof "$S" uid_proxy) $(lineof "$S" uid_block) $(lineof "$S" uid_dns) $(lineof "$S" uid_agent) "
  stray=""; for u in $(lineof "$S" skuids); do case "$allu" in *" $u "*) ;; *) stray="$stray $u" ;; esac; done
  chk "$n every skuid in the guard table is one of the service users (stray:[${stray# }])" eq "$stray" ""
  chk "$n the guard has xray_out, proxy_out, block_out and socks_guard" re "$(lineof "$S" chains)" 'block_out.*proxy_out.*socks_guard.*xray_out'
  chk "$n xray_out drops every local address (fib daddr type local)" eq "$(lineof "$S" xray_local_drop)" 1
  v4=$(lineof "$S" xray_v4)
  for r in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 __LAB_OUR_RANGE1__ __LAB_OUR_RANGE2__ 192.168.0.0/16 224.0.0.0/3; do
    chk "$n xray_out v4 list has $r" has "$v4" "$r"
  done
  # F2: membership, not a count. The panel's and the other node's global IPv6 addresses must be refused for uid 988 by xray_out: inside its ip6
  # drop set (the shape before the Node lane V6D) or under its whole-IPv6 drop rule (the shape V6D built, A1-R1-01). Before V6D they are not
  # covered (D121), so while state/v6-gap-known exists an open address prints V6_GAP_OPEN and does not fail the step; without the file it
  # fails. A probe that did not answer is a failure in both cases. The two control addresses prove the parser can say yes and no: fe80::1 is
  # covered by both shapes; the public address is outside the old set (no) but under the whole rule, which refuses every address (yes).
  o=$(other "$n")
  PEERS=$(v6_peers "$n")
  chk "$n the panel and the other node have at least 2 global IPv6 addresses to test" ge "$(printf '%s\n' $PEERS | grep -c .)" 2
  rxo M "$n" "$(v6m_cmd "$PEERS")"
  whole=$(kv "$M" v6m_whole); ents=$(kv "$M" v6m_entries)
  chk "$n xray_out was parsed (a whole-IPv6 drop rule for uid 988 [whole=$whole], or at least 40 ip6 set entries [entries=$ents])" v6_parsed "$whole" "$ents"
  pubwant=no; [ "$whole" = 1 ] && pubwant=yes
  chk "$n control: the parser says yes for fe80::1 (link-local, covered by both shapes)" eq "$(printf '%s\n' "$M" | awk '$1=="v6m" && $2=="fe80::1" {print $3}')" yes
  chk "$n control: the parser says $pubwant for the public control address (whole rule: yes; the old set: no)" eq "$(printf '%s\n' "$M" | awk '$1=="v6m" && $2=="2001:4860:4860::8888" {print $3}')" "$pubwant"
  # B5V-07: the peer addresses are SLAAC EUI-64 ones, so each carries the MAC of a machine. They are judged but NEVER printed: a peer is named by its index in the list
  # (the panel's addresses first, then the other node's), as s03 does for the panel ("panel-v6-1"). The label and the target of a V6_GAP_OPEN line carry the index only.
  pi=0
  for a in $PEERS; do
    pi=$((pi + 1))
    case "$(printf '%s\n' "$M" | awk -v a="$a" '$1=="v6m" && $2==a {print $3}')" in yes) vv=closed ;; no) vv=open ;; *) vv=unknown ;; esac
    chk_gap "$n xray_out refuses the global IPv6 address of peer $pi for uid 988 (peers: the panel's addresses first, then the other node's; whole rule or ip6 set; none is printed)" "$vv" "peer-v6-$pi"
  done
  chk "$n xray_out ends in accept for uid 988 (the rest of the world)" eq "$(lineof "$S" xray_last)" "meta skuid 988 accept"
  # --- T-056 static: nothing for UDP on PROXY_IP
  chk "$n nft rules that name PROXY_IP exist (control, at least 1)" ge "$(lineof "$S" px_rules_any)" 1
  chk "$n no nft rule names PROXY_IP with udp" eq "$(lineof "$S" px_udp_rules)" 0
  note "$n v6_global=$(lineof "$S" v6_global) conntrack=$(lineof "$S" conntrack) nstat=$(lineof "$S" nstat)"
  NFTNOW=$(lineof "$S" nft_sha)
  printf '%s\n' "$NFTNOW" >"$STATE/nft-$n.sha"
  # F4: on the run that writes the first reading there is nothing to compare with (the old code wrote the value and then compared it with
  # itself and claimed a comparison). That run says so; every later run compares.
  if { [ "$REBASE" = 1 ] && { [ -z "$RNODE" ] || [ "$RNODE" = "$n" ]; }; } || { [ "$FIRST" = 1 ] && [ ! -s "$STATE/nft-$n.first.sha" ]; }; then
    [ ! -s "$STATE/nft-$n.first.sha" ] || cp "$STATE/nft-$n.first.sha" "$STATE/nft-$n.first.sha.before-b7-$(date -u +%Y%m%dT%H%M%S)"
    printf '%s\n' "$NFTNOW" >"$STATE/nft-$n.first.sha"; note "$n the first nft hash reading was RECORDED now (state/nft-$n.first.sha); nothing was compared on this run"
    chk "$n the first nft hash reading is recorded (64 hex; a comparison with the first reading starts with the next run)" re "$(cat "$STATE/nft-$n.first.sha")" '^[0-9a-f]{64}$'
  else
    chk "$n the nft table hash equals the FIRST reading (nothing changed the firewall since)" eq "$NFTNOW" "$(cat "$STATE/nft-$n.first.sha" 2>/dev/null)"
  fi
  printf 'nstat=%s\nconntrack=%s\nv6_global=%s\n' "$(lineof "$S" nstat)" "$(lineof "$S" conntrack)" "$(lineof "$S" v6_global)" >"$STATE/nstat-$n.env"
  chk "$n table hash recorded (64 hex)" re "$(cat "$STATE/nft-$n.sha")" '^[0-9a-f]{64}$'
  # the closed Unbound port answers with a refusal from the other node, not with silence
  o=$(other "$n"); rxo T "$o" "timeout 3 bash -c ': </dev/tcp/$d/5300' 2>&1; echo rc=\$?"
  chk "$n port 5300 of the node is closed from the other node (refused: rc is exactly 1; 124 would be a silent drop)" eq "$(kv "$T" rc)" 1
done
finish
