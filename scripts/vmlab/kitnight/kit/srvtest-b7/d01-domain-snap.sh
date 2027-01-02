#!/usr/bin/env bash
# d01-domain-snap.sh snap TAG ZONE [PINTAG] | transition TAG OLDZONE NEWZONE PINTAG | gone ZONE | watch ZONE MAXSEC
# T-345 (and T-344 B for the nodes). READ-ONLY: one TLS handshake per node and port from the panel, DNS questions,
# and everything judged on THIS machine with openssl. Nothing is written on a server.
#
#   snap        for both nodes and for DoT (853) and DoH (443) the presented chain is read (SNI ns1.ZONE) and judged:
#               the leaf names are exactly ZONE, *.ZONE and *.verify.ZONE, it has more than 7 days left, it verifies
#               for x.ZONE against the CA that came with it, that CA carries name constraints that permit ZONE, and
#               SOA and NS of the zone answer NOERROR with aa and a record over UDP, TCP and DoT.
#               With PINTAG: the CA saved earlier under that tag must have the SAME subject and the SAME public key as the
#               CA presented now (R1-07). The spec reissues the zone CA with the same key and subject and name
#               constraints equal to the live zones, so the old copy of the CA cannot judge a leaf of a NEW zone (its
#               constraints permit the old zone only, and OpenSSL enforces them): the new leaf is verified against the
#               presented CA, and the key and subject tie that CA to the installed one.
#   transition  the 24 h window after a change of zone: BOTH zones must answer. The NEW zone is judged as in snap (with
#               PINTAG naming the CA saved before the change). The OLD zone is judged as a client that still has the old CA
#               sees it: SNI ns1.OLDZONE, leaf names exactly the old zone's three, more than 7 days left, the leaf VERIFIES
#               for x.OLDZONE against the CA copy saved under PINTAG, and SOA and NS with aa over UDP, TCP and DoT.
#   gone        the zone is no longer answered with aa on either node (end of a transition window).
#   watch       polls every 5 s (at most MAXSEC) until both nodes present a leaf for ZONE on 853 and prints how long the
#               push took (PROPAGATION_S): the measure the plan has no other way to get, since a zone change cannot be
#               reverted for transition_days (R1-08). A second check follows: the nodes answer the zone that is live now (zone_detect and pair_ok, retried every 5 s for
#               up to 30 s, so a dropped question or a node's DNS a moment behind its certificate does not fail a healthy push); the floor of watch is those two checks.
# The public CA certificate is saved as state/ca-TAG-NODE.pem (a certificate, not a key). B5V-01: it is exactly one certificate block, nothing of the TLS session text
# that s_client prints after the chain (certs_only cuts the read to the BEGIN to END lines, and cert_block_ok is a check on every saved copy).
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
CMD="${1:-}"; TAG="${2:-}"; ZN="${3:-}"; PIN="${4:-}"; OLD=""; MAXSEC=""
case "$CMD" in
  gone) ZN="$TAG"; TAG=gone ;;
  transition) OLD="$ZN"; ZN="${4:-}"; PIN="${5:-}"; [ -n "$OLD" ] && [ -n "$PIN" ] || { echo "SNAP_FAIL:USAGE"; exit 2; } ;;
  watch) ZN="$TAG"; MAXSEC="${3:-600}"; TAG=watch ;;
esac
[ -n "$ZN" ] || { echo "SNAP_FAIL:USAGE"; exit 2; }
# D01W ((date)): the least number of checks an OK needs depends on the mode. snap, transition and gone make many checks and keep the floor of 6. watch makes exactly two
# (the leaf on both nodes, and that both nodes answer the zone that is live now), so the fixed 6 ended a healthy watch DOMAIN_WATCH_FAIL:TOO_FEW_CHECKS(1<6) right after its
# ok line (the same class as W1-X01-MINCHK). The floor of watch is the count it really makes, so a watch that skips its body still cannot pass by counting nothing.
case "$CMD" in watch) DMIN=2 ;; *) DMIN=6 ;; esac
gate_begin "DOMAIN_${CMD^^}" "$DMIN" --ro

# B5V-01: the s_client text holds, after the last certificate, the TLS session ("Resumption PSK", "Session-ID", the session ticket as hex). The first form of this
# awk had an empty END-CERTIFICATE rule, so the last cN.pem (the CA, later copied to state/ca-TAG-NODE.pem) took all of that tail too. Now a line is written only from a
# BEGIN line to its END line, inclusive, and nothing else is: no file d01 writes can hold anything but certificate blocks. The \r is cut so a block read through a
# console-style pipe still has the shape cert_block_ok wants.
certs_only() { # certs_only DIR: reads s_client text on stdin, writes DIR/c1.pem (leaf), DIR/c2.pem ... one certificate block each
  awk -v d="$1" '{ sub(/\r$/, "") }
    /^-----BEGIN CERTIFICATE-----$/ { n++; inb = 1 }
    inb { print > (d "/c" n ".pem") }
    /^-----END CERTIFICATE-----$/ { if (inb) close(d "/c" n ".pem"); inb = 0 }'
}
# cert_block_ok FILE: succeeds only for a file that is exactly ONE certificate block: one BEGIN line, base64 lines of at most 64 characters, one END line, and nothing
# else, and none of the words of a TLS session in it (checked on every line that is not base64, where such text would be; base64 can hold "psk" by chance).
cert_block_ok() {
  [ -s "$1" ] || return 1
  awk '{ sub(/\r$/, "") }
    /^-----BEGIN CERTIFICATE-----$/ { b++; if (b > 1 || inb || e) bad = 1; inb = 1; next }
    /^-----END CERTIFICATE-----$/ { e++; if (!inb || e > 1) bad = 1; inb = 0; next }
    { if (!inb || $0 !~ /^[A-Za-z0-9+\/=]+$/ || length($0) > 64) bad = 1 }
    END { exit (b == 1 && e == 1 && !inb && !bad) ? 0 : 1 }' "$1" || return 1
  ! grep -v -E '^[A-Za-z0-9+/=]+$' "$1" | grep -v -E '^-----(BEGIN|END) CERTIFICATE-----$' | grep -q -i -E 'session-id|psk|ticket'
}
# chain NODE PORT SNI DIR -> writes DIR/c1.pem (leaf) DIR/cN.pem (last, the CA); prints how many certificates came. -no_ticket: the client does not ask for a session
# ticket (a TLS 1.2 server then sends none; a TLS 1.3 server may still send one after the handshake, which is why certs_only keeps only certificate blocks).
# Fail closed: a file that is not exactly one certificate block makes the whole read count 0 certificates and removes what was written.
chain() {
  local ip f; ip=$(dns_ip "$1")
  rx panel "echo | timeout 8 openssl s_client -connect $ip:$2 -servername $3 -showcerts -no_ticket 2>/dev/null" | certs_only "$4"
  for f in "$4"/c[0-9]*.pem; do
    [ -e "$f" ] || continue
    cert_block_ok "$f" || { rm -f "$4"/c[0-9]*.pem; break; }
  done
  ls "$4" | grep -c '^c[0-9]*\.pem$'
}
# aa_ok NODE PROTO ZONE TYPE -> 1 only when the SAME reply is NOERROR, carries the aa flag, and holds a record of TYPE in
# its answer section; a NOERROR answer without aa (a resolver's answer) or an empty one counts 0 (R1-07).
aa_ok() {
  local ip; ip=$(dns_ip "$1"); local f=""; case "$2" in tcp) f=+tcp ;; tls) f=+tls ;; esac
  rx panel "dig +time=3 +tries=1 $f +noall +comments +answer $4 $3 @$ip" 2>/dev/null |
    awk -v t="$4" '/status: NOERROR/{s=1} /flags:.* aa[ ;]/{a=1} $4==t{r=1} END{print (s && a && r) ? 1 : 0}'
}
san_of() { openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null | tr -d ' \r' | tr ',' '\n' | sed -n 's/.*DNS://p' | sort | tr '\n' ' '; }
want_san() { printf '%s\n' "$1" "*.$1" "*.verify.$1" | sort | tr '\n' ' '; }
spki_of() { openssl x509 -in "$1" -noout -pubkey 2>/dev/null | openssl pkey -pubin -outform der 2>/dev/null | sha256sum | cut -d' ' -f1; }
subj_of() { openssl x509 -in "$1" -noout -subject 2>/dev/null | sed 's/^subject= *//'; }
verifies() { openssl verify -CAfile "$1" -verify_hostname "$3" -purpose sslserver "$2" 2>&1 | grep -q ': OK'; }

if [ "$CMD" = gone ]; then
  for n in n1 n2; do
    for p in udp tcp tls; do for t in SOA NS; do chk "$n no authoritative $t answer for $ZN over $p" eq "$(aa_ok "$n" "$p" "$ZN" "$t")" 0; done; done
  done
  zone_detect || fail_now NO_LIVE_ZONE_ANSWERS
  chk "the nodes answer the zone that is live now ($ZONE)" pair_ok
  finish
fi
if [ "$CMD" = watch ]; then
  re "$MAXSEC" '^[0-9]+$' || fail_now USAGE
  t0=$SECONDS; got=0
  while [ $((SECONDS - t0)) -le "$MAXSEC" ]; do
    TMPW=$(mktemp -d); ok=0
    for n in n1 n2; do
      mkdir -p "$TMPW/$n"; c=$(chain "$n" 853 "ns1.$ZN" "$TMPW/$n")
      [ "${c:-0}" -ge 2 ] && [ "$(san_of "$TMPW/$n/c1.pem")" = "$(want_san "$ZN")" ] && ok=$((ok + 1))
    done
    rm -rf "$TMPW"
    [ "$ok" = 2 ] && { got=1; break; }
    sleep 5
  done
  PROP=$((SECONDS - t0))
  chk "both nodes present a leaf for $ZN on 853 within $MAXSEC s (took $PROP s)" eq "$got" 1
  note "PROPAGATION_S=$PROP"
  # D01W: a second, independent reading. The leaf check above is about the push; this one says the nodes still serve the zone that is live now (a watch that ends with
  # the nodes not answering must not read as a clean propagation). It runs also when the watch timed out, so a timeout ends FAIL with the leaf check named and this one.
  # D01W-R01: it is ONE check with a bounded grace window. pair_ok asks with a 1 s single try and the first reading comes the instant the leaf shows, so one dropped UDP
  # question, or a node's DNS a moment behind its certificate, must not fail a healthy push: zone_detect and pair_ok are tried again every 5 s for up to 30 s and the
  # check fails only when they never hold together. Still one chk, so the floor of 2 is exact.
  live_ok=0; tl=$SECONDS
  while :; do
    zone_detect && pair_ok && { live_ok=1; break; }
    [ $((SECONDS - tl)) -ge 30 ] && break
    sleep 5
  done
  chk "the nodes answer the zone that is live now (${ZONE:-none}, waited up to 30 s)" eq "$live_ok" 1
  finish
fi
[ "$CMD" = snap ] || [ "$CMD" = transition ] || fail_now USAGE
TMP=$(mktemp -d); rb_add rm -rf "$TMP"

# judge_zone ZONE VERIFY_MODE: VERIFY_MODE presented = verify against the CA that came with the chain (and tie it to PIN by
# key and subject when PIN is set); pinned = verify against state/ca-PIN-NODE.pem, the copy an old client has installed.
judge_zone() {
  local zone=$1 vmode=$2 n port d cnt leaf ca vca p t
  for n in n1 n2; do
    for port in 853 443; do
      d="$TMP/$zone-$n-$port"; mkdir -p "$d"
      cnt=$(chain "$n" "$port" "ns1.$zone" "$d")
      chk "$n:$port ns1.$zone presents a chain of at least 2 certificates ($cnt)" ge "$cnt" 2
      [ "$cnt" -ge 2 ] || continue
      leaf="$d/c1.pem"; ca="$d/c$cnt.pem"
      chk "$n:$port leaf names are exactly $zone, *.$zone, *.verify.$zone" eq "$(san_of "$leaf")" "$(want_san "$zone")"
      chk "$n:$port leaf has more than 7 days left" bash -c "openssl x509 -in '$leaf' -noout -checkend 604800 >/dev/null"
      if [ "$vmode" = pinned ]; then
        vca="$STATE/ca-$PIN-$n.pem"
        chk "$n:$port the CA copy saved as $PIN holds exactly one certificate block and no Session-ID, PSK or ticket text" cert_block_ok "$vca"
        chk "$n:$port leaf verifies for x.$zone against the CA copy saved as $PIN (what an old client has installed)" verifies "$vca" "$leaf" "x.$zone"
      else
        chk "$n:$port leaf verifies for x.$zone against the presented CA" verifies "$ca" "$leaf" "x.$zone"
        chk "$n:$port the presented CA carries name constraints that permit $zone" bash -c "openssl x509 -in '$ca' -noout -ext nameConstraints 2>/dev/null | grep -q -i 'DNS:$zone'"
        if [ -n "$PIN" ] && [ -s "$STATE/ca-$PIN-$n.pem" ]; then
          # A5R1-02 (amendment 8): the pinned copy is judged as the pinned branch above judges it: exactly one certificate block and no session text, BEFORE its key and subject are compared. A copy that
          # is not (it was saved by the first form of this script, or edited since) is a BAD line, the key and subject are not read from it, and the gate cannot end OK on it.
          chk "$n:$port the CA copy saved as $PIN holds exactly one certificate block and no Session-ID, PSK or ticket text (read before it is compared)" cert_block_ok "$STATE/ca-$PIN-$n.pem"
          if cert_block_ok "$STATE/ca-$PIN-$n.pem"; then
            chk "$n:$port the presented CA has the public key of the one saved as $PIN" eq "$(spki_of "$ca")" "$(spki_of "$STATE/ca-$PIN-$n.pem")"
            chk "$n:$port the presented CA has the subject of the one saved as $PIN" eq "$(subj_of "$ca")" "$(subj_of "$STATE/ca-$PIN-$n.pem")"
          fi
        elif [ -n "$PIN" ]; then
          chk "$n:$port the CA saved as $PIN exists" test -s "$STATE/ca-$PIN-$n.pem"
        fi
      fi
      if [ "$port" = 853 ] && [ "$zone" = "$ZN" ]; then
        cp "$ca" "$STATE/ca-$TAG-$n.pem"
        # B5V-01: what was just saved is a certificate and nothing else (one block, no session text); a file that is not is removed again so it is never read later
        chk "$n the saved state/ca-$TAG-$n.pem holds exactly one certificate block and no Session-ID, PSK or ticket text" cert_block_ok "$STATE/ca-$TAG-$n.pem"
        cert_block_ok "$STATE/ca-$TAG-$n.pem" || rm -f "$STATE/ca-$TAG-$n.pem"
        printf 'serial=%s\nca_fp=%s\nnotafter=%s\n' "$(openssl x509 -in "$leaf" -noout -serial | cut -d= -f2)" "$(openssl x509 -in "$ca" -noout -fingerprint -sha256 | cut -d= -f2)" "$(openssl x509 -in "$leaf" -noout -enddate | cut -d= -f2)" >"$STATE/zone-$TAG-$n.env"
      fi
    done
    for p in udp tcp tls; do for t in SOA NS; do chk "$n answers $t of $zone NOERROR with aa and a record over $p" eq "$(aa_ok "$n" "$p" "$zone" "$t")" 1; done; done
  done
}

if [ "$CMD" = snap ]; then
  judge_zone "$ZN" presented
else
  # the transition window: the new zone as a fresh client sees it, the old zone as a client with the old CA sees it
  judge_zone "$ZN" presented
  judge_zone "$OLD" pinned
fi
ZONE="$ZN"
chk "both nodes answer ns1 of $ZN" pair_ok
# F4 (amendment 2): the fingerprint is printed WITHOUT colons. A colon-separated run of hex pairs looks like an IPv6 address to the redactor of lib.sh, which then turned
# both fingerprints of the first live run into x:x::x. Without colons it is a plain hex string of 32 digits (under the 40-character rule for long tokens), and it is the first
# half of the sha256 of the CA; the full value, with colons, stays in state/zone-TAG-NODE.env (ca_fp).
note "ca fingerprints (sha256 of the CA, colons left out, first 32 of 64 hex digits): n1=$(sed -n 's/^ca_fp=//p' "$STATE/zone-$TAG-n1.env" | tr -d ':' | cut -c1-32) n2=$(sed -n 's/^ca_fp=//p' "$STATE/zone-$TAG-n2.env" | tr -d ':' | cut -c1-32)"
finish
