#!/bin/bash
# b7-probe.sh soak FILE THIS_IP OTHER_IP EXPECT_LINES
# b7-probe.sh gap  FILE THIS_IP OTHER_IP EXPECT_LINES DAY0 E T9 [MTIME]   (step 18; T9 may be '-' when the panel clock could not be read; MTIME is the panel's mtime of the file)
# The driver's reader of a panel probe file (B6R4-03 for the soak, B6R5-02 for step 18). It reads the file ITSELF and never the rc of p4b-probecount.sh, which exits 1 with
# NOT_BACK whenever the last line alone lost a packet. Local, no ssh, no secret: the file holds only our own node IPs.
#
# A line is "<HH:MM:SS> <ip> <status> answers=<n> | <ip> <status> answers=<n>" (p4b.sh `probe`, UTC from the panel's date -u +%T). An IP timed out when its part reads
# "<ip> answers=" with an empty status, which is how p4b-probecount.sh counts it. Output: one `FINDING <class> <WORD> <text>` per finding (class P, A, E or N for a note),
# then one `PROBE_COUNTS ...` line, then PROBE_OK or nothing else. Exit 0 always: the driver reads the findings.
#
# The gap window W = [E - 10, T9 + 60] (UTC epoch seconds) is the time this node was restarting. With T9 unread, W ends at E + 780, the bound of the upgrade unit.
# Which DAY a line is on (B6S1-01): the file carries only HH:MM:SS. The day is taken from MTIME (the panel's own mtime of the file, read at step 18) and the first and last line:
# the last line is the one written last, so MTIME minus its time of day, rounded to a whole day, is its day; the first line is a day earlier when its time is after the last
# line's. DAY0 (read at step 8, before the probe started) is only the fallback when MTIME is unread. A DAY0 that is 0, '-' or not a number is "unread".
# What is NEVER done (B6S1-01, B6S1-03): a line is not judged against a window whose E or day is unknown or does not fit. E must lie inside the probe's own span (300 s of slack
# either way): a day that is off by one cannot, so it gives `FINDING A PROBE_INCOMPLETE` and no count, never a P from lines that were merely misplaced. A file that cannot be
# counted (B6S1-08) says so with the same finding, and PROBE_OK or SOAK_OK is only printed after a count that was numeric in every field.
set -u
export LC_ALL=C
MODE=${1:?soak or gap}; F=${2:?file}; THIS=${3:?this ip}; OTHER=${4:?other ip}; EXPECT=${5:?lines}
DAY0=0; E=0; T9=-; MT=-
if [ "$MODE" = gap ]; then DAY0=${6-0}; E=${7-0}; T9=${8:--}; MT=${9:--}; fi
case $MODE in soak|gap) ;; *) echo 'usage: b7-probe.sh soak|gap FILE THIS OTHER EXPECT [DAY0 E T9 [MTIME]]'; exit 2;; esac
[ -r "$F" ] || { echo "FINDING A PROBE_INCOMPLETE the probe file is not readable"; exit 0; }

# unjudged WHY: the file cannot be judged; say so once and stop (an A is a hold, never a rollback)
unjudged() { echo "PROBE_COUNTS mode=$MODE unjudged=1"; echo "FINDING A PROBE_INCOMPLETE $1"; exit 0; }
num() { case ${1:-} in ''|*[!0-9]*) return 1;; esac; return 0; }

WS=0; WE=0
if [ "$MODE" = gap ]; then
  num "$E" && [ "$E" -gt 0 ] || unjudged 'the upgrade epoch E was not read, so the gap window cannot be placed'
  # first and last line time of day, and how many lines are in the probe format
  read -r nv fts lts <<EOT
$(awk '/^[0-9][0-9]:[0-9][0-9]:[0-9][0-9] .* \| .*$/ { split(substr($0, 1, 8), h, ":"); s = h[1] * 3600 + h[2] * 60 + h[3]; if (n++ == 0) f = s; l = s } END { printf "%d %d %d\n", n + 0, f + 0, l + 0 }' "$F")
EOT
  num "$nv" && [ "$nv" -gt 0 ] || unjudged 'the probe file has no line in the probe format'
  if num "$MT" && [ "$MT" -gt 0 ]; then
    lday=$(( (MT - lts + 43200) / 86400 * 86400 ))
    if [ "$fts" -gt "$lts" ]; then DAY0=$(( lday - 86400 )); else DAY0=$lday; fi
  fi
  num "$DAY0" && [ "$DAY0" -gt 0 ] || unjudged 'the day of the probe is unknown (the panel clock and the file time could not be read)'
  efirst=$(( DAY0 + fts )); elast=$(( DAY0 + lts )); [ "$fts" -le "$lts" ] || elast=$(( elast + 86400 ))
  if [ "$E" -lt $(( efirst - 300 )) ] || [ "$E" -gt $(( elast + 300 )) ]; then
    unjudged "the upgrade epoch is not inside the probe's own span, so the day of the probe is off by a day or the clocks disagree"
  fi
  WS=$(( E - 10 ))
  case $T9 in ''|-|*[!0-9]*) WE=$(( E + 780 ));; *) WE=$(( T9 + 60 ));; esac
fi

# one pass: count the lines per class. An IP "timed out" when its part has an empty status.
cnt=$(awk -v this="$THIS" -v other="$OTHER" -v mode="$MODE" -v day0="$DAY0" -v ws="$WS" -v we="$WE" '
function timedout(part, ip,   n) { return part ~ ("^[ ]*" ip "[ ]+answers=[0-9]+[ ]*$") }
function okpart(part, ip) { return part ~ ("^[ ]*" ip "[ ]+[A-Za-z]+[ ]+answers=[0-9]+[ ]*$") }
# a reply that is not the refusal every node gives to a name without an identity: SERVFAIL is a reply too, and no timeout
function oddpart(part, ip) { return okpart(part, ip) && part !~ ("^[ ]*" ip "[ ]+REFUSED[ ]+answers=") }
{
  lines++
  if ($0 !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9] .* \| .*$/) { bad++; next }
  t = substr($0, 1, 8); rest = substr($0, 10)
  split(rest, p, " \\| ")
  # which part is which IP does not depend on their order
  a = p[1]; b = p[2]
  if (index(a, this) == 0 && index(b, this) != 0) { x = a; a = b; b = x }
  to_this = timedout(a, this); to_other = timedout(b, other)
  if (!to_this && !okpart(a, this)) { bad++; next }
  if (!to_other && !okpart(b, other)) { bad++; next }
  split(t, h, ":"); sec = h[1] * 3600 + h[2] * 60 + h[3]
  if (first == "") first = sec
  if (sec < first) sec += 86400
  ep = day0 + sec
  inw = (mode == "gap" && ep >= ws && ep <= we)
  if (inw) {
    if (to_this) gap_this++
    if (to_this && to_other) gap_both++
    else if (to_other && !to_this) other_only++
  } else {
    if (oddpart(a, this)) odd_this++
    if (oddpart(b, other)) odd_other++
    if (to_this && to_other) both++
    else if (to_this) this_only++
    else if (to_other) other_only++
  }
}
END { printf "%d %d %d %d %d %d %d %d %d\n", lines + 0, bad + 0, this_only + 0, other_only + 0, both + 0, gap_this + 0, gap_both + 0, odd_this + 0, odd_other + 0 }' "$F" 2> /dev/null)
read -r lines bad this_only other_only both gap_this gap_both odd_this odd_other extra <<EOT
$cnt
EOT
for v in "$lines" "$bad" "$this_only" "$other_only" "$both" "$gap_this" "$gap_both" "$odd_this" "$odd_other"; do
  num "$v" || unjudged 'the reader could not count the probe file'
done
[ -z "${extra:-}" ] || unjudged 'the reader could not count the probe file'
echo "PROBE_COUNTS mode=$MODE lines=$lines bad=$bad this_only=$this_only other_only=$other_only both=$both gap_this=$gap_this gap_both=$gap_both odd_this=$odd_this odd_other=$odd_other window=$WS..$WE"

n=0; f() { echo "FINDING $1 $2 $3"; [ "$1" = N ] || n=$((n + 1)); }   # n counts findings that are not notes
if [ "$lines" -lt "$EXPECT" ] || [ "$bad" != 0 ]; then f A PROBE_INCOMPLETE "$lines lines of $EXPECT, $bad not in the probe format"; fi
# outside the gap only: while a node restarts, what it says is not judged
if [ "$odd_this" -ge 1 ]; then f A PROBE_NOT_REFUSED_THIS "$odd_this lines where $THIS replied with another status than REFUSED"; fi
if [ "$odd_other" -ge 1 ]; then f E PROBE_NOT_REFUSED_OTHER "$odd_other lines where $OTHER replied with another status than REFUSED"; fi
if [ "$MODE" = soak ]; then
  if [ "$this_only" -ge 2 ]; then f P SOAK_TIMEOUTS_THIS "$this_only lines where only $THIS timed out"
  elif [ "$this_only" = 1 ]; then f A SOAK_ONE_TIMEOUT_THIS "one line where only $THIS timed out (a lost packet or the start of a failure; the last line included)"; fi
  if [ "$both" -ge 2 ]; then f A MEASURE_PATH_FAILED "$both lines where both IPs timed out: the panel's path, not one node"
  elif [ "$both" = 1 ]; then f N SOAK_PATH_BLIP 'one line where both IPs timed out'; fi
  if [ "$other_only" -ge 1 ]; then f E SOAK_TIMEOUTS_OTHER "$other_only lines where only $OTHER timed out"; fi
  [ "$n" = 0 ] && echo SOAK_OK
else
  # R2-03: gap_this also counts the lines both IPs lost, and a line both nodes lose belongs to the measuring path (a panel blip) and is never this node's. The P is judged on the lines of
  # the window where ONLY this IP timed out; the lines both lost stay PROBE_GAP_BLIP (one) or PROBE_OTHER_IN_GAP (two or more, an A) below.
  gap_only_this=$((gap_this - gap_both))
  if [ "$gap_only_this" -gt 6 ] || [ "$this_only" -ge 2 ]; then f P PROBE_THIS_FAILED "gap_only_this=$gap_only_this (gap_this=$gap_this gap_both=$gap_both) this_only=$this_only"
  elif [ "$this_only" = 1 ]; then f A PROBE_ONE_TIMEOUT_THIS 'one line outside the gap window where only this IP timed out (the last line included)'; fi
  if [ "$gap_both" -ge 2 ]; then f A PROBE_OTHER_IN_GAP "$gap_both lines inside this node's gap where both IPs timed out: cannot be told from the other node failing"
  elif [ "$gap_both" = 1 ]; then f N PROBE_GAP_BLIP 'one line inside the gap where both IPs timed out'; fi
  if [ "$both" -ge 2 ]; then f A MEASURE_PATH_FAILED "$both lines outside the gap where both IPs timed out"
  elif [ "$both" = 1 ]; then f N PROBE_PATH_BLIP 'one line outside the gap where both IPs timed out'; fi
  if [ "$other_only" -ge 1 ]; then f E PROBE_OTHER_FAILED "$other_only lines where only $OTHER timed out"; fi
  [ "$n" = 0 ] && echo PROBE_OK
fi
exit 0
