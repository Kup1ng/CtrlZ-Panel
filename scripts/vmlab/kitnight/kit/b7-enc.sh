# b7-enc.sh: the encrypted-transport gate of b7-node.sh (pre-check, after the upgrade and after the soak), sourced by the driver and pinned with it (SH_B7_ENC), so that the
# proofs can run it against canned d01 and ENC_HTTP answers. It needs from the driver: rec, say, rd, dsleep, bracket, d01_snap, enc_http, and N, STATE, D01STATE.
# The DoH probe uses a name INSIDE the live zone: bundle 7 answers 421 for any other SNI. The two nodes are compared with each other only while both run bundle 5 (n2pre).
# (STATE is the driver's own directory; D01STATE is where d01-domain-snap.sh writes its zone-<tag>-n<k>.env files, srvtest-b7/state, B6S1-05).
enc_value_bad() { case $1 in ''|none|000*|*' h0') return 0;; esac; return 1; }
# serial_of FILE: the leaf-serial line d01 wrote for a node (the file holds nothing else that changes between reads)
serial_of() { grep '^serial=' "$1" 2> /dev/null | head -1; }
# enc_read PHASE R: one read. ENC_UNREAD (a bracket failed, or neither node clean), ENC_UNATTR, ENC_CLEAN1/2 and ENC_MISS1/2 (the first label), ENC_DIFFER (step 3 only)
enc_read() {
  local phase=$1 r=$2 a ip k lbl v key val miss
  ENC_UNREAD=0; ENC_UNATTR=0; ENC_CLEAN1=0; ENC_CLEAN2=0; ENC_MISS1=''; ENC_MISS2=''; ENC_DIFFER=0
  bracket ctrlz-panel || ENC_UNREAD=1
  a=$(d01_snap "b7-$phase-r$r" | rd); printf '%s\n' "$a" > "$STATE/enc-$phase-r$r.d01"
  bracket ctrlz-panel || ENC_UNREAD=1
  for ip in __LAB_N1__ __LAB_N2__; do
    bracket ctrlz-panel || ENC_UNREAD=1
    enc_http "$ip" > "$STATE/enchttp-b7-$phase-r$r-$ip.txt"
    bracket ctrlz-panel || ENC_UNREAD=1
  done
  for k in 1 2; do
    ip=__LAB_NET__.1$k; [ "$k" = 2 ] && ip=__LAB_N2__
    miss=''
    lbl=$(printf '%s\n' "$a" | sed -n "s/^ *BAD  *\\(n$k[^ ]*\\).*/\\1/p" | head -1)
    [ -z "$lbl" ] || miss="d01 $lbl"
    v=$(cat "$STATE/enchttp-b7-$phase-r$r-$ip.txt" 2> /dev/null)
    for key in dot_dig doh_alpn doh_http; do
      val=$(printf '%s\n' "$v" | sed -n "s/^$key=//p" | head -1)
      if enc_value_bad "$val"; then miss="${miss:-$key=$val}"; fi
    done
    case $phase in
    n?pre) ;;
    *) if [ -s "$STATE/enchttp-b7-pre-$ip.txt" ] && ! cmp -s "$STATE/enchttp-b7-pre-$ip.txt" "$STATE/enchttp-b7-$phase-r$r-$ip.txt"; then miss="${miss:-enc_http differs from the recorded one}"; fi;;
    esac
    if [ -z "$miss" ]; then eval "ENC_CLEAN$k=1"; else eval "ENC_MISS$k=\$miss"; fi
  done
  case $phase in n2pre) cmp -s "$STATE/enchttp-b7-$phase-r$r-__LAB_N1__.txt" "$STATE/enchttp-b7-$phase-r$r-__LAB_N2__.txt" || ENC_DIFFER=1;; esac
  printf '%s\n' "$a" | grep -q -E '^ *BAD +both nodes answer ns1|_FAIL:(TOO_FEW_CHECKS|NO_VERDICT|USAGE)' && ENC_UNATTR=1
  # neither node clean: one measuring path serves both, so a read that both fail says nothing about either (B6R4-03)
  [ "$ENC_CLEAN1$ENC_CLEAN2" != 00 ] || ENC_UNREAD=1
  return 0
}
# enc_gate PHASE: up to three reads. Returns 0 on a complete read (clean for both nodes, no unattributed line, and at step 3 equal values).
# Sets ENC_NOTUNREAD, ENC_THIS_CLEAN, ENC_OTHER_CLEAN, ENC_LASTR for enc_judge.
enc_gate() {
  local phase=$1 r ct co mt mo
  ENC_NOTUNREAD=0; ENC_THIS_CLEAN=0; ENC_OTHER_CLEAN=0; ENC_LASTR=0
  for r in 1 2 3; do
    enc_read "$phase" "$r"; ENC_LASTR=$r
    if [ "$ENC_UNREAD" = 1 ]; then
      rec N ENC_READ_UNREAD "r$r"
    else
      ENC_NOTUNREAD=$((ENC_NOTUNREAD + 1))
      if [ "$N" = 1 ]; then ct=$ENC_CLEAN1; co=$ENC_CLEAN2; mt=$ENC_MISS1; mo=$ENC_MISS2; else ct=$ENC_CLEAN2; co=$ENC_CLEAN1; mt=$ENC_MISS2; mo=$ENC_MISS1; fi
      [ "$ct" = 1 ] && ENC_THIS_CLEAN=1; [ "$co" = 1 ] && ENC_OTHER_CLEAN=1
      [ "$ct" = 1 ] || rec N ENC_READ_MISS "this node r$r $mt"
      [ "$co" = 1 ] || rec N ENC_READ_MISS "other node r$r $mo"
      if [ "$ct$co" = 11 ] && [ "$ENC_UNATTR" = 0 ] && [ "$ENC_DIFFER" = 0 ]; then return 0; fi
    fi
    [ "$r" = 3 ] || dsleep 10
  done
  return 1
}
# enc_judge PHASE: the findings of steps 19 and 22 after enc_gate (3.5). A complete read is ENC_SAME_LEAF only when each node's leaf serial equals the recorded one.
enc_judge() {
  local phase=$1 k pre now
  if [ "$ENC_COMPLETE_OK" = 1 ]; then
    for k in 1 2; do
      pre=$(serial_of "$STATE/serial-b7-pre-n$k.txt"); now=$(serial_of "$D01STATE/zone-b7-$phase-r$ENC_LASTR-n$k.env")
      # a serial that is missing, before or now, means the leaf was not compared: never ENC_SAME_LEAF (B6S1-05)
      if [ -z "$pre" ] || [ -z "$now" ]; then rec A ENC_SERIAL_UNREAD "no leaf serial of node$k to compare in $phase (the record or this read holds none)"; return 1; fi
      if [ "$pre" != "$now" ]; then
        if [ "$k" = "$N" ]; then rec E ENC_LEAF_CHANGED "this node's leaf serial changed"; else rec E ENC_LEAF_CHANGED "the other node's leaf serial changed"; fi; return 1
      fi
    done
    say ENC_SAME_LEAF; return 0
  fi
  if [ "$ENC_NOTUNREAD" = 0 ]; then rec A MEASURE_PATH_FAILED 'all three ENC reads were UNREAD (a panel or node ssh loss, or neither node clean)'; return 1; fi
  if [ "$ENC_THIS_CLEAN" = 0 ]; then rec P ENCRYPTED_TRANSPORT_CHANGED "this node had no clean read in $phase"; return 1; fi
  if [ "$ENC_OTHER_CLEAN" = 0 ]; then rec E ENC_CONTROL_FAILED "only the other node missed in $phase"; return 1; fi
  rec A ENC_UNATTRIBUTED 'an unattributed line came in every read that was not UNREAD'; return 1
}
enc_phase() { # enc_phase PHASE: gate then judge, in one call
  ENC_COMPLETE_OK=0; enc_gate "$1" && ENC_COMPLETE_OK=1; enc_judge "$1"
}

