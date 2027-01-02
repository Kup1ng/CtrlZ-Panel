#!/usr/bin/env bash
# s05-unbound-e2e.sh - step 6, T-026 part B. End to end through each Unbound process and through
# ctrlz-dns on the free path. Loopback queries run on the node itself (nobody else sees them); the
# free path is one query per node from the panel to FREE_IP, which answers any source. The
# identified path through ctrlz-dns needs an identity and is shown by the node's own scheduled
# health check instead: its random-name questions must raise the identified Unbound's counter at
# the 5 s cadence and the free Unbound has its own (T-559). Read-only in effect (cache fills only).
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
[ "${1:-}" = "--ro" ] && RO=1
gate_begin UNBOUNDE2E 34
IDC=/etc/ctrlz/unbound/identified.conf; FRC=/etc/ctrlz/unbound/free.conf
st() { rx "$1" "unbound-control -c $2 stats_noreset" | sed -n "s/^$3=//p" | head -1 | cut -d. -f1; }
dq() { rx "$1" "dig +time=10 +tries=2 +dnssec +noall +comments +answer -p 5300 @$2 $3 $4" 2>&1; }
status_of() { printf '%s\n' "$1" | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1; }
ad_of() { case " $(flags_of "$1") " in *" ad "*) echo ad ;; *) echo noad ;; esac; }
flags_of()  { printf '%s\n' "$1" | sed -n 's/.*flags: \([a-z ]*\);.*/\1/p' | head -1; }
for n in n1 n2; do
  rnd=$(rx "$n" "head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n'")
  for u in "identified 127.0.0.10 $IDC" "free 127.0.0.11 $FRC"; do
    set -- $u; kind=$1; ip=$2; conf=$3
    q0=$(st "$n" "$conf" total.num.queries); h0=$(st "$n" "$conf" total.num.cachehits)
    a=$(dq "$n" "$ip" example.com A);          chk "$n $kind example.com A is NOERROR with ad" eq "$(status_of "$a")/$(ad_of "$a")" "NOERROR/ad"
    a=$(dq "$n" "$ip" ietf.org SOA);           chk "$n $kind ietf.org SOA is NOERROR with ad" eq "$(status_of "$a")/$(ad_of "$a")" "NOERROR/ad"
    a=$(dq "$n" "$ip" dnssec-failed.org A);    chk "$n $kind dnssec-failed.org is SERVFAIL (bogus)" eq "$(status_of "$a")" SERVFAIL
    a=$(dq "$n" "$ip" "x$rnd.com" A);          chk "$n $kind a random .com name is NXDOMAIN" eq "$(status_of "$a")" NXDOMAIN
    a=$(dq "$n" "$ip" example.com A);          chk "$n $kind the repeat of example.com is served from the cache" ge "$(( $(st "$n" "$conf" total.num.cachehits) - ${h0:-0} ))" 1
    q1=$(st "$n" "$conf" total.num.queries)
    chk "$n $kind query counter rose by at least the 5 questions sent (+$(( ${q1:-0} - ${q0:-0} )))" ge "$(( ${q1:-0} - ${q0:-0} ))" 5
  done
  # the free path through ctrlz-dns, from the panel
  f=$(free_ip "$n"); fq0=$(st "$n" "$FRC" total.num.queries)
  a=$(rx panel "dig +time=5 +tries=1 +dnssec +noall +comments +answer @$f example.com A" 2>&1)
  chk "$n FREE_IP example.com A via ctrlz-dns is NOERROR with ad" eq "$(status_of "$a")/$(ad_of "$a")" "NOERROR/ad"
  a=$(rx panel "dig +time=5 +tries=1 +noall +comments +answer @$f x$rnd.net A" 2>&1)
  chk "$n FREE_IP a random .net name via ctrlz-dns is NXDOMAIN" eq "$(status_of "$a")" NXDOMAIN
  fq1=$(st "$n" "$FRC" total.num.queries)
  chk "$n the free Unbound's counter moved for the free-path questions (+$(( ${fq1:-0} - ${fq0:-0} )))" ge "$(( ${fq1:-0} - ${fq0:-0} ))" 1
  # the identified path by the node's own health check: random names every 5 s on each Unbound
  i0=$(st "$n" "$IDC" total.num.queries); r0=$(st "$n" "$FRC" total.num.queries); sleep 22
  i1=$(st "$n" "$IDC" total.num.queries); r1=$(st "$n" "$FRC" total.num.queries)
  # AT LEAST 3, no upper bound (R1-14): total.num.queries counts every question each Unbound gets, cache hits included, and the
  # identified one carries the owner's phone while the free one carries whoever uses FREE_IP; an upper bound failed on a healthy
  # node in use. At a 5 s cadence 22 s hold 4 or 5 checks, so 3 is a floor the checks alone must reach.
  chk "$n the identified Unbound got at least 3 questions in 22 s (health check every 5 s; got $(( ${i1:-0} - ${i0:-0} )))" ge "$(( ${i1:-0} - ${i0:-0} ))" 3
  chk "$n the free Unbound is health-checked too, at least 3 questions in the same 22 s (T-559: its own path; got $(( ${r1:-0} - ${r0:-0} )))" ge "$(( ${r1:-0} - ${r0:-0} ))" 3
done
finish
