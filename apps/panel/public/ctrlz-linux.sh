#!/bin/sh
# ctrlz-linux.sh: point a Linux machine at its Ctrl Z resolver (spec p6-ops 9.9, T-367).
#
#   sudo sh ctrlz-linux.sh install [--doh] [--trust-ca] [--link-stub] [--keep] [--dry-run]
#   sudo sh ctrlz-linux.sh status
#   sudo sh ctrlz-linux.sh uninstall [--dry-run]
#
# `install` asks for the setup code on the terminal and never takes it as an argument: the code holds the DoH path
# token, and an argument is in the process list and in the shell history. The code is base64url JSON
#   {"v":1,"host":..,"primary":..,"fallback":..,"doh_path":..,"ca_pem":..,"prev_zone":..}
# (the last three are optional) and every field is checked by its characters before it reaches a file, so a code from a
# stranger can at worst be refused. The code is read from standard input; on a terminal the echo is off.
#
# DoT (the default) writes one systemd-resolved drop-in with DNSOverTLS=yes. DoH (--doh) runs the distribution's
# dnscrypt-proxy twice, under our own two units: one for the main address on 127.0.53.53 and one for the fallback on
# 127.0.53.54, and points resolved at both in that order, so resolved's own order and failover decide which node is
# asked (dnscrypt-proxy has no setting for "this server first": see render_doh_conf). Nothing here downloads anything, and no
# mode or flag gives a TLS mode that may fall back to plain text, a plain remote server or a skipped certificate check (S10).
# Where NetworkManager runs, one more drop-in stops it from giving systemd-resolved the network's own DNS servers, which
# would be asked beside ours (see competing_links). With --trust-ca the CA of a private zone is trusted by the DNS client
# alone (systemd-resolved, or our two dnscrypt-proxy) and never added to the system's certificate store (see trust_env).
# The check at the end, and `status`, refuse any link or delegate that
# still does, any global server or setting that is not the script's own (see check_global), and a resolv.conf that does not
# lead programs to the stub of systemd-resolved (see check_resolv).
#
# Everything written is recorded in /var/lib/ctrlz-linux/manifest before it is written, so `uninstall`, and a failed
# verification, remove exactly that and a killed run can still be undone. The DoH config holds the path token inside
# its stamps: it is root 0600 in /etc/ctrlz, reaches the unit as a 0400 copy in the unit's own runtime directory (the unit is not root: see render_unit), and no command here prints it.
#
# CTRLZ_LINUX_ROOT is a path prefix for every file this script touches and turns the root check off. It exists so the
# tests run the real script against a scratch tree with stand-ins for systemctl, resolvectl and openssl; on a machine
# it is never set.
set -eu
umask 077
LC_ALL=C
export LC_ALL
# The standard directories are added for a root shell that was started with a short PATH. Under CTRLZ_LINUX_ROOT the
# caller owns the PATH: a test that hides a tool from it would find the tool again here.
[ -n "${CTRLZ_LINUX_ROOT:-}" ] || PATH="$PATH:/usr/sbin:/sbin:/usr/bin:/bin"

VERSION=1
ROOT=${CTRLZ_LINUX_ROOT:-}
RESOLV="$ROOT/etc/resolv.conf"
DROPIN_DIR="$ROOT/etc/systemd/resolved.conf.d"
# resolved reads its drop-ins in the order of their file names, and a DNS= read later appends its server to the list, so the
# name sorts after the usual ones and the empty DNS= of this file clears what they set. A name that still sorts later is
# refused (later_dropin). Earlier versions wrote 90-ctrlz.conf, which the undo still knows.
DROPIN="$DROPIN_DIR/zz-ctrlz.conf"
STATE="$ROOT/var/lib/ctrlz-linux"
MANIFEST="$STATE/manifest"
INFO="$STATE/info"
CONF_DIR="$ROOT/etc/ctrlz"
DOH_CONF="$CONF_DIR/ctrlz-doh.toml"
UNIT_NAME=ctrlz-doh.service
UNIT="$ROOT/etc/systemd/system/$UNIT_NAME"
# The second node has its own client (see render_doh_conf): one dnscrypt-proxy cannot be told "this server first".
DOH_CONF2="$CONF_DIR/ctrlz-doh-fallback.toml"
UNIT_NAME2=ctrlz-doh-fallback.service
UNIT2="$ROOT/etc/systemd/system/$UNIT_NAME2"
NM_DROPIN="$ROOT/etc/NetworkManager/conf.d/zz-ctrlz.conf"
# The zone's CA and the roots the DNS client reads with it. Not in $CONF_DIR, which is root 0700: the client is not root.
CA_DIR="$ROOT/etc/ctrlz-ca"
CA_PATH="$CA_DIR/ctrlz-zone-ca.pem"
CA_BUNDLE="$CA_DIR/roots.pem"
CA_REFRESH="$CA_DIR/refresh-roots.sh"
TRUST_DROPIN="$ROOT/etc/systemd/system/systemd-resolved.service.d/zz-ctrlz.conf"
# The file a resolved built with GnuTLS reads its roots from on Debian and Ubuntu (see render_dropin_trust).
GNUTLS_ROOTS="$ROOT/etc/ssl/certs/ca-certificates.crt"
STUB_TARGET=/run/systemd/resolve/stub-resolv.conf
LOCAL_DOH=127.0.53.53
LOCAL_DOH2=127.0.53.54
MARK="# ctrlz-linux.sh"

say() { printf '%s\n' "$*"; }
warn() { printf 'ctrlz-linux: %s\n' "$*" >&2 || true; }
die() { warn "$*"; exit 1; }
usage() {
  cat >&2 <<'EOF'
usage: sudo sh ctrlz-linux.sh install [--doh] [--trust-ca] [--link-stub] [--keep] [--dry-run]
       sudo sh ctrlz-linux.sh status
       sudo sh ctrlz-linux.sh uninstall [--dry-run]
The setup code is asked for on the terminal, never taken as an argument.
EOF
  exit 2
}

# ---- cleanup -----------------------------------------------------------------------------------------------------
INSTALL_ACTIVE=0
KEEP=0
TTY_RESTORE=0
TMPD=""
CA_FPR=""
# What became of an install that was there before this run: "" none was touched, partly, gone.
EARLIER=""
# 1 once systemd-resolved has restarted with the drop-in of this run: before that the machine does not use the new install.
IN_USE=0
cleanup() {
  rc=$?
  set +e
  [ "$TTY_RESTORE" = 1 ] && stty echo 2>/dev/null
  [ -n "$TMPD" ] && rm -rf "$TMPD"
  if [ "$INSTALL_ACTIVE" = 1 ] && [ "$rc" -ne 0 ]; then
    if [ "$KEEP" = 1 ]; then
      warn "the failed install is left in place (--keep); run 'uninstall' to remove it"
    else
      INSTALL_ACTIVE=0
      warn "undoing the install"
      undo
    fi
  fi
  # "the check failed, undoing" reads as "the old state is back", and it is not: an install that was already there is gone
  # too, or partly gone, so somebody who only meant to change the code or the mode would browse unfiltered without knowing.
  if [ "$rc" -ne 0 ]; then
    case $EARLIER in
      partly)
        warn "the earlier install is only partly removed: this machine may now use the DNS of its network, not Ctrl Z"
        warn "fix what is named above, run uninstall, then run install again"
        ;;
      gone)
        # --keep leaves the new install in place, but the machine uses it only when the run got as far as the restart of
        # resolved: a unit that did not start, or a reload that failed, leaves the DNS of the network exactly as an undo does.
        { [ "$KEEP" = 1 ] && [ "$IN_USE" = 1 ]; } ||
          warn "the earlier install was removed: this machine now uses the DNS of its network, not Ctrl Z; run install again"
        ;;
    esac
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# ---- checks of the fields -----------------------------------------------------------------------------------------
# A hostname in lower-case LDH form: labels of 1 to 63, at most 253 characters, no hyphen at a label's edge.
valid_name() {
  case $1 in
    '' | *[!a-z0-9.-]* | .* | *. | *..* | -* | *- | *-.* | *.-*) return 1 ;;
  esac
  [ "${#1}" -le 253 ] || return 1
  vn_ifs=$IFS
  IFS=.
  set -f
  set -- $1
  set +f
  IFS=$vn_ifs
  for vn_l in "$@"; do
    [ "${#vn_l}" -le 63 ] || return 1
  done
}

# A zone starts with dns. and has at least three labels (P4 9.4). The public-suffix part of that rule is the panel's.
valid_zone() {
  valid_name "$1" || return 1
  case $1 in dns.*.*) return 0 ;; esac
  return 1
}

valid_ip4() {
  case $1 in '' | *[!0-9.]* | .* | *. | *..*) return 1 ;; esac
  vi_addr=$1
  vi_ifs=$IFS
  IFS=.
  set -f
  set -- $1
  set +f
  IFS=$vi_ifs
  [ "$#" -eq 4 ] || return 1
  for vi_o in "$@"; do
    case $vi_o in 0 | [1-9] | [1-9][0-9] | 1[0-9][0-9] | 2[0-4][0-9] | 25[0-5]) ;; *) return 1 ;; esac
  done
  # Not an address a resolver can have: this host, loopback, link-local, multicast and the reserved top.
  case $vi_addr in 0.* | 127.* | 169.254.* | 22[4-9].* | 2[3-5][0-9].*) return 1 ;; esac
  IPC=$vi_addr
  return 0
}

# Number of colon-separated groups of $1, each 1 to 4 hex digits ("" is 0). Prints it; fails on a bad group.
count_groups() {
  if [ -z "$1" ]; then
    printf '0'
    return 0
  fi
  case $1 in :* | *:) return 1 ;; esac
  cg_ifs=$IFS
  IFS=:
  set -f
  set -- $1
  set +f
  IFS=$cg_ifs
  for cg_g in "$@"; do
    case $cg_g in '' | ?????*) return 1 ;; esac
  done
  printf '%s' "$#"
}

valid_ip6() {
  case $1 in '' | *[!0-9a-f:]* | *:::*) return 1 ;; esac
  case $1 in *:*) ;; *) return 1 ;; esac
  case $1 in
    *::*)
      vx_right=${1#*::}
      case $vx_right in *::*) return 1 ;; esac
      vx_l=$(count_groups "${1%%::*}") || return 1
      vx_r=$(count_groups "$vx_right") || return 1
      [ $((vx_l + vx_r)) -le 7 ] || return 1
      ;;
    *)
      vx_n=$(count_groups "$1") || return 1
      [ "$vx_n" -eq 8 ] || return 1
      ;;
  esac
  canon_ip6 "$1"
}

# Sets IPC to the text of the valid IPv6 address $1 as inet_ntop (and so resolvectl) prints it: groups without leading
# zeros, the longest run of two or more zero groups (the first of equals) as "::". Verify compares against that text,
# so a hand-made 2001:0db8::1 would pass the checks and then fail the verification; and every spelling of the unspecified
# and loopback addresses is found by value, not by text. Fails for an address that is not a resolver address.
canon_ip6() {
  c6_a=$1
  case $c6_a in
    *::*)
      c6_l=${c6_a%%::*}
      c6_r=${c6_a#*::}
      ;;
    *)
      c6_l=$c6_a
      c6_r=""
      ;;
  esac
  c6_nl=$(count_groups "$c6_l")
  c6_nr=$(count_groups "$c6_r")
  c6_vals=""
  c6_ifs=$IFS
  IFS=:
  set -f
  for c6_g in $c6_l; do c6_vals="$c6_vals $((0x$c6_g))"; done
  c6_z=$((8 - c6_nl - c6_nr))
  while [ "$c6_z" -gt 0 ]; do
    c6_vals="$c6_vals 0"
    c6_z=$((c6_z - 1))
  done
  for c6_g in $c6_r; do c6_vals="$c6_vals $((0x$c6_g))"; done
  set +f
  IFS=$c6_ifs
  # shellcheck disable=SC2086
  set -- $c6_vals
  [ "$#" -eq 8 ] || return 1
  # Unspecified, loopback, link-local (fe80::/10, it needs a scope) and multicast (ff00::/8).
  c6_first=$1
  if [ $((c6_first & 65472)) -eq 65152 ] || [ $((c6_first & 65280)) -eq 65280 ]; then return 1; fi
  # An IPv4-mapped (::ffff:a.b.c.d) or IPv4-compatible (::a.b.c.d) address in hex groups is the IPv4 address it holds, so
  # the IPv4 refusals apply to it by value too: ::ffff:7f00:1 is 127.0.0.1.
  if [ $(($1 + $2 + $3 + $4 + $5)) -eq 0 ] && { [ "$6" -eq 0 ] || [ "$6" -eq 65535 ]; }; then
    valid_ip4 "$(($7 / 256)).$(($7 % 256)).$(($8 / 256)).$(($8 % 256))" || return 1
  fi
  c6_sum=0
  for c6_x in "$@"; do c6_sum=$((c6_sum + c6_x)); done
  [ "$c6_sum" -ne 0 ] || return 1
  if [ "$c6_sum" -eq 1 ] && [ "$8" -eq 1 ]; then return 1; fi
  c6_i=0 c6_bs=-1 c6_bl=0 c6_cs=-1 c6_cl=0
  for c6_x in "$@"; do
    if [ "$c6_x" -eq 0 ]; then
      if [ "$c6_cs" -lt 0 ]; then
        c6_cs=$c6_i
        c6_cl=0
      fi
      c6_cl=$((c6_cl + 1))
      if [ "$c6_cl" -gt "$c6_bl" ]; then
        c6_bs=$c6_cs
        c6_bl=$c6_cl
      fi
    else
      c6_cs=-1
    fi
    c6_i=$((c6_i + 1))
  done
  [ "$c6_bl" -ge 2 ] || c6_bs=-1
  c6_out=""
  c6_i=0
  for c6_x in "$@"; do
    if [ "$c6_bs" -ge 0 ] && [ "$c6_i" -ge "$c6_bs" ] && [ "$c6_i" -lt $((c6_bs + c6_bl)) ]; then
      if [ "$c6_i" -eq "$c6_bs" ]; then c6_out="$c6_out:"; fi
    else
      if [ "$c6_i" -ne 0 ]; then c6_out="$c6_out:"; fi
      c6_out="$c6_out$(printf '%x' "$c6_x")"
    fi
    c6_i=$((c6_i + 1))
  done
  if [ "$c6_bs" -ge 0 ] && [ $((c6_bs + c6_bl)) -eq 8 ]; then c6_out="$c6_out:"; fi
  IPC=$c6_out
}

valid_ip() {
  case $1 in
    *:*) valid_ip6 "$1" ;;
    *) valid_ip4 "$1" ;;
  esac
}

# The DoH path of the resolver: one or two segments of [a-z0-9-] (the token, then the client label).
valid_dohpath() {
  case $1 in /*) ;; *) return 1 ;; esac
  case $1 in *[!a-z0-9/-]* | *//* | */) return 1 ;; esac
  [ "${#1}" -le 100 ] || return 1
  vd_rest=${1#/}
  case $vd_rest in */*/*) return 1 ;; esac
  return 0
}

# ---- the setup code ----------------------------------------------------------------------------------------------
read_code() {
  rc_code=""
  if [ -t 0 ]; then
    printf 'Setup code: ' >&2
    if stty -echo 2>/dev/null; then TTY_RESTORE=1; fi
    read -r rc_code || true
    if [ "$TTY_RESTORE" = 1 ]; then
      stty echo 2>/dev/null || true
      TTY_RESTORE=0
    fi
    printf '\n' >&2
  else
    read -r rc_code || true
  fi
  CODE=$rc_code
}

# base64url to text. The code is checked by its characters first, so nothing else reaches base64 -d.
decode_code() {
  dc_c=$(printf '%s' "$1" | tr -d ' \t\r\n')
  [ -n "$dc_c" ] || return 1
  [ "${#dc_c}" -le 16384 ] || return 1
  case $dc_c in *[!A-Za-z0-9_=-]*) return 1 ;; esac
  dc_c=$(printf '%s' "$dc_c" | tr -d '=')
  case $((${#dc_c} % 4)) in 0) dc_pad='' ;; 2) dc_pad='==' ;; 3) dc_pad='=' ;; *) return 1 ;; esac
  dc_std=$(printf '%s' "$dc_c" | tr '_-' '/+')
  printf '%s%s' "$dc_std" "$dc_pad" | base64 -d 2>/dev/null
}

jstr() { printf '%s' "$DOC" | sed -n 's/.*"'"$1"'":"\([^"]*\)".*/\1/p'; }

V_HOST="" V_PRIMARY="" V_FALLBACK="" V_DOH="" V_CA="" V_PREV="" V_ZONE=""
IPC=""

# Reads $DOC, the decoded JSON, into the V_ variables. Every refusal names the field and never shows its value.
parse_code() {
  case $DOC in '{'*'}') ;; *) return 1 ;; esac
  # Only these characters, and one line. A backslash is allowed only as the \n of ca_pem (checked below).
  if printf '%s' "$DOC" | grep -q '[^A-Za-z0-9 .:,"{}_/+=\\-]'; then return 1; fi
  [ "$(printf '%s' "$DOC" | wc -l | tr -d ' ')" = 0 ] || return 1
  # Known keys, each once, and nothing between them but commas: so no value hides another key.
  pc_keys=$(printf '%s' "$DOC" | grep -o '"[a-z_]*":') || return 1
  pc_n=0
  for pc_k in $pc_keys; do
    case $pc_k in
      '"v":' | '"host":' | '"primary":' | '"fallback":' | '"doh_path":' | '"ca_pem":' | '"prev_zone":') ;;
      *) return 1 ;;
    esac
    pc_n=$((pc_n + 1))
  done
  [ -z "$(printf '%s\n' "$pc_keys" | sort | uniq -d)" ] || return 1
  pc_rest=$(printf '%s' "$DOC" | sed 's/"[a-z_]*":"[^"]*"//g; s/"v":[0-9][0-9]*//g')
  pc_rest=${pc_rest#'{'}
  pc_rest=${pc_rest%'}'}
  case $pc_rest in *[!,]*) return 1 ;; esac
  [ "${#pc_rest}" -eq $((pc_n - 1)) ] || return 1
  pc_v=$(printf '%s' "$DOC" | sed -n 's/.*"v":\([0-9][0-9]*\)[,}].*/\1/p')
  [ "$pc_v" = 1 ] || { warn "this setup code is of another version (v), update this script"; return 2; }

  V_HOST=$(jstr host)
  V_PRIMARY=$(jstr primary | tr 'A-F' 'a-f')
  V_FALLBACK=$(jstr fallback | tr 'A-F' 'a-f')
  V_DOH=$(jstr doh_path)
  V_CA=$(jstr ca_pem)
  V_PREV=$(jstr prev_zone)

  valid_name "$V_HOST" || { warn "the setup code has a bad host"; return 2; }
  V_ZONE=${V_HOST#*.}
  valid_zone "$V_ZONE" || { warn "the setup code has a host outside a dns. zone"; return 2; }
  valid_ip "$V_PRIMARY" || { warn "the setup code has a bad primary address"; return 2; }
  V_PRIMARY=$IPC
  valid_ip "$V_FALLBACK" || { warn "the setup code has a bad fallback address"; return 2; }
  V_FALLBACK=$IPC
  if [ -n "$V_PREV" ]; then
    valid_zone "$V_PREV" || { warn "the setup code has a bad prev_zone"; return 2; }
  fi
  if [ -n "$V_DOH" ]; then
    case $V_DOH in /*) ;; *) V_DOH="/$V_DOH" ;; esac
    valid_dohpath "$V_DOH" || { warn "the setup code has a bad doh_path"; return 2; }
  fi
  if [ -n "$V_CA" ]; then
    # Only the \n of a PEM may carry a backslash.
    if printf '%s' "$V_CA" | sed 's/\\n//g' | grep -q '\\'; then
      warn "the setup code has a bad ca_pem"
      return 2
    fi
    case $V_CA in *[!A-Za-z0-9+/=\ \\-]*) warn "the setup code has a bad ca_pem"; return 2 ;; esac
  fi
  return 0
}

# ---- the private CA ----------------------------------------------------------------------------------------------
# Which CA the DNS client trusts is decided from the bytes of the certificate and from nothing anybody prints about
# it. `openssl x509 -ext`, `x509 -text` and `asn1parse` write the value of a string as it is, line feeds included, so the
# author of a certificate (who may be the stranger that sent the setup code) writes any line he likes into what they
# print: a CA whose one constraint excluded an e-mail address once spelt "Permitted: <zone>" and both all-address
# exclusions this way, and could sign for any web site (CLIENT-SCRIPT-1).

# The DER element of tag $1 (hex) and content $2 (hex), with the length in its shortest form.
der_tlv() {
  dt_n=$((${#2} / 2))
  if [ "$dt_n" -lt 128 ]; then
    printf '%s%02x%s' "$1" "$dt_n" "$2"
  elif [ "$dt_n" -lt 256 ]; then
    printf '%s81%02x%s' "$1" "$dt_n" "$2"
  else
    printf '%s82%04x%s' "$1" "$dt_n" "$2"
  fi
}

# The one value the name constraints of the CA may have, in hex, built from the zones of the code: what
# internal/hub/hubpki/zone.go and the encoder of crypto/x509 write. Permitted: the zones in byte order, each once, as
# <zone> and .<zone>. Excluded: all of IPv4, all of IPv6, the empty e-mail address and the empty URI, which by RFC 5280
# exclude every name of their kind (a kind with no permitted subtree is otherwise unconstrained).
nc_der() {
  nd_p=""
  # shellcheck disable=SC2086 # V_PREV is a checked hostname or nothing
  for nd_z in $(printf '%s\n' "$V_ZONE" $V_PREV | sort -u); do
    nd_p="$nd_p$(der_tlv 30 "$(der_tlv 82 "$(hexs "$nd_z")")")$(der_tlv 30 "$(der_tlv 82 "$(hexs ".$nd_z")")")"
  done
  nd_zero=00000000000000000000000000000000
  nd_x=300a87080000000000000000
  nd_x=${nd_x}30228720$nd_zero$nd_zero
  nd_x=${nd_x}3002810030028600
  der_tlv 30 "$(der_tlv a0 "$nd_p")$(der_tlv a1 "$nd_x")"
}

# Judges the DER certificate in the file $1, with $2 the hex of the only name constraints it may have, and prints one
# word: "ok" or the kind of thing that is wrong. It walks the certificate as strict DER (one-byte tags, definite lengths
# in their shortest form, every container filled exactly, nothing after the certificate, version 3) and then holds the
# extensions to what the hub writes: each at most once, with the criticality and the value the hub gives it, and no other.
# The subject, and the issuer equal to it, are the one name the hub writes (ZoneSubject): a tool that makes a list of
# certificates writes the name above each one as it is (`trust extract --comment`), so a name with a line feed and a second
# certificate in it put that second, unconstrained, CA into the list. The key is not read. Only POSIX awk: no strtonum, no
# interval in a pattern (old mawk), and the hex is read in the short lines od writes.
ca_judge() {
  od -An -v -tx1 "$1" | awk -v want_nc="$2" '
    function num(p) { return 16 * H[substr(b[p], 1, 1)] + H[substr(b[p], 2, 1)] }
    # The bytes from p to before q in hex, or "?" when there are more of them than any value compared here has.
    function hex(p, q,    s) {
      if (q - p > max) return "?"
      while (p < q) s = s b[p++]
      return s
    }
    # Reads the element that starts at p and must end at or before lim: its tag, the first byte of its content (from) and
    # the byte after it (to).
    function tlv(p, lim,    l) {
      if (p + 2 > lim || num(p) % 32 == 31) return 0
      l = num(p + 1)
      from = p + 2
      if (l == 129) {
        if (from >= lim) return 0
        l = num(from)
        from += 1
        if (l < 128) return 0
      } else if (l == 130) {
        if (from + 1 >= lim) return 0
        l = 256 * num(from) + num(from + 1)
        from += 2
        if (l < 256) return 0
      } else if (l > 127) return 0
      tag = b[p]
      to = from + l
      return to <= lim
    }
    function der(t, p, lim) { return tlv(p, lim) && tag == t }
    # One RDN of one attribute, the common name, a PrintableString: "Ctrl Z zone CA " and 12 lower-case hex digits.
    function hub_name(h,    i) {
      if (length(h) != 80 || substr(h, 1, 56) != "3026312430220603550403131b4374726c205a207a6f6e6520434120") return 0
      for (i = 57; i < 80; i += 2) if (substr(h, i, 2) !~ /^(3[0-9]|6[1-6])$/) return 0
      return 1
    }
    function judge(    p, lim, top, next_ext, k, v, oid, crit, issuer, subject) {
      if (!der("30", 0, n) || to != n) return "form"
      top = from
      if (!der("30", top, n)) return "form"
      p = from
      lim = to
      # The signature algorithm and the signature, and nothing after them.
      if (!der("30", lim, n)) return "form"
      if (!der("03", to, n) || to != n) return "form"
      if (!der("a0", p, lim) || hex(p, to) != "a003020102") return "form"
      p = to
      if (!der("02", p, lim)) return "form"
      p = to
      # Signature algorithm, issuer, validity, subject and public key.
      for (k = 0; k < 5; k++) {
        if (!der("30", p, lim)) return "form"
        if (k == 1) issuer = hex(p, to)
        if (k == 3) subject = hex(p, to)
        p = to
      }
      # The extensions, last: the hub writes no unique identifiers.
      if (!der("a3", p, lim) || to != lim) return "form"
      if (!der("30", from, lim) || to != lim) return "form"
      for (p = from; p < lim; p = next_ext) {
        if (!der("30", p, lim)) return "form"
        next_ext = to
        if (!der("06", from, next_ext)) return "form"
        oid = hex(from, to)
        p = to
        crit = "no"
        if (der("01", p, next_ext)) {
          # DER writes TRUE as ff and leaves FALSE out.
          if (to - from != 1 || b[from] != "ff") return "form"
          crit = "yes"
          p = to
        }
        if (!der("04", p, next_ext) || to != next_ext) return "form"
        v = from
        if (oid in seen) return "twice"
        seen[oid] = 1
        if (oid == "551d1e") {
          if (crit != "yes") return "critical"
          if (hex(v, next_ext) != want_nc) return "nc"
        } else if (oid == "551d13") {
          if (crit != "yes" || hex(v, next_ext) != "30060101ff020100") return "bc"
        } else if (oid == "551d25") {
          if (crit != "no" || hex(v, next_ext) != "300a06082b06010505070301") return "eku"
        } else if (oid == "551d0f") {
          if (crit != "yes" || hex(v, next_ext) != "03020204") return "ku"
        } else if (oid != "551d0e" || crit != "no" || !der("04", v, next_ext) || to != next_ext) {
          return "other"
        }
      }
      if (!("551d13" in seen)) return "bc"
      if (!("551d1e" in seen)) return "critical"
      if (!("551d25" in seen)) return "eku"
      if (!hub_name(subject) || issuer != subject) return "name"
      return "ok"
    }
    BEGIN {
      for (i = 0; i < 16; i++) H[substr("0123456789abcdef", i + 1, 1)] = i
      n = 0
      max = length(want_nc) / 2
      if (max < 16) max = 16
    }
    { for (i = 1; i <= NF; i++) b[n++] = $i }
    END { print judge() }
  '
}

# Checks that ca_pem is one certificate and, with --trust-ca, that it is the CA the hub issues for the zones of this code
# (P4 4.3). It runs before any file is written, so a code from a stranger installs no CA but one of that shape.
# Without --trust-ca nothing is installed, so only the text checks run (they need no openssl, and an expired CA that is
# never trusted is no reason to refuse a DoT or DoH install); the other checks belong to the option (p6-ops 9.9).
check_ca() {
  TMPD=$(mktemp -d "${TMPDIR:-/tmp}/ctrlz-linux.XXXXXX") || die "cannot make a scratch directory"
  CA_FILE="$TMPD/ca.pem"
  printf '%s' "$V_CA" | sed 's/\\n/\
/g' >"$CA_FILE"
  # One BEGIN, one END, base64 lines between them, nothing else.
  cc_bad=$(awk '
    NR == 1 { if ($0 != "-----BEGIN CERTIFICATE-----") bad = 1; next }
    $0 == "-----END CERTIFICATE-----" { ends++; if (seenend) bad = 1; seenend = 1; next }
    seenend { if ($0 != "") bad = 1; next }
    $0 !~ /^[A-Za-z0-9+\/]+=*$/ { bad = 1 }
    END { if (!seenend || ends != 1) bad = 1; print bad + 0 }
  ' "$CA_FILE")
  [ "$cc_bad" = 0 ] || die "ca_pem is not exactly one certificate"
  [ "$TRUST_CA" = 1 ] || return 0
  command -v openssl >/dev/null 2>&1 || die "openssl is needed to check the CA certificate; install it first"
  # The bytes the PEM holds are what is judged, all of them, and the file the client reads is written again from them: a
  # copy of the PEM as it came could hold what one decoder reads and another skips.
  cc_der="$TMPD/ca.der"
  grep -v '^-' "$CA_FILE" | tr -d '\n' | base64 -d >"$cc_der" 2>/dev/null || die "ca_pem is not a certificate"
  cc_want=$(nc_der)
  cc_why=$(ca_judge "$cc_der" "$cc_want") || die "the CA certificate could not be checked"
  [ "$cc_why" != form ] || die "ca_pem is not a certificate of version 3 in strict DER with nothing after it"
  openssl x509 -inform DER -in "$cc_der" -noout >/dev/null 2>&1 || die "ca_pem is not a certificate"
  openssl x509 -inform DER -in "$cc_der" -noout -checkend 0 >/dev/null 2>&1 || die "the CA certificate has expired"
  case $cc_why in
    ok) ;;
    bc) die "the CA certificate is not a CA with pathlen 0" ;;
    critical) die "the CA certificate has no critical name constraints" ;;
    nc) die "the CA certificate does not permit exactly the zone of this setup code and exclude every address, e-mail address and URI" ;;
    eku) die "the CA certificate is not limited to TLS servers" ;;
    ku) die "the CA certificate has a key usage our CA does not have" ;;
    twice) die "the CA certificate holds an extension twice" ;;
    other) die "the CA certificate has an extension our CA does not have" ;;
    name) die "the CA certificate has another issuer or subject than our CA has" ;;
    *) die "the CA certificate could not be checked" ;;
  esac
  CA_FILE="$TMPD/judged.pem"
  {
    line "-----BEGIN CERTIFICATE-----"
    base64 <"$cc_der" | awk '{ s = s $0; while (length(s) >= 64) { print substr(s, 1, 64); s = substr(s, 65) } } END { if (s != "") print s }'
    line "-----END CERTIFICATE-----"
  } >"$CA_FILE"
  CA_FPR=$(openssl x509 -in "$CA_FILE" -noout -fingerprint -sha256 2>/dev/null | sed 's/^[^=]*=//')
  [ -n "$CA_FPR" ] || die "cannot read the CA fingerprint"
}

# ---- who trusts the CA -------------------------------------------------------------------------------------------
# The CA never enters the system's certificate store. Its name constraints do not hold for every program that reads that
# store: a certificate with no subjectAltName and the common name "*.example.com" is outside them for OpenSSL, which still
# matches the common name against a host, so whoever holds such a CA (the author of a stranger's code, or a thief of the
# hub's key) could sign for any web site in those programs. Only the program that talks to the resolver reads it:
# systemd-resolved for DoT, our two dnscrypt-proxy for DoH, and both check the one host name of the code.
#
# That program reads the roots of the system and the zone's CA from one file, so a zone that later gets a public
# certificate keeps working. The file is a copy, and a copy that was made once would go on trusting a root the
# distribution has since removed. So the small script below writes it, at the install and again before every start of
# the program (an ExecStartPre of its unit), and a removed root is gone at the next start, as for any program that reads
# the system's file when it starts. A system file that is missing or empty leaves the copy as it was, and the unit
# ignores a failure of the script: the client starts with the earlier copy rather than not at all.
#
# Where the drop-in of resolved binds the copy over the system's file (see render_dropin_trust), systemd 249 makes that
# mount for the "+" command of the unit too. The script would then read its own copy under the system's name: a removed
# root would stay for good, a new one would never arrive and the zone's CA would be added once more at every start. So a
# candidate that is the copy itself (-ef: the same file) is read as process 1 sees it, outside the mounts of the unit, and
# the copy is never written from itself.
render_refresh() {
  line "$MARK: writes the roots the DNS client reads (the system's and the CA of your zone). Remove it with 'ctrlz-linux.sh uninstall'."
  line "set -eu"
  line "umask 022"
  line "new=\$(mktemp '$CA_BUNDLE.ctrlz-new.XXXXXX')"
  line "trap 'rm -f \"\$new\"' EXIT"
  line "for f in '$ROOT/etc/ssl/certs/ca-certificates.crt' '$ROOT/etc/pki/tls/certs/ca-bundle.crt' \\"
  line "  '$ROOT/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem' '$ROOT/etc/ssl/ca-bundle.pem' '$ROOT/etc/ssl/cert.pem'; do"
  line "  [ ! \"\$f\" -ef '$CA_BUNDLE' ] || f=/proc/1/root\$f"
  line "  if [ -s \"\$f\" ] && [ ! \"\$f\" -ef '$CA_BUNDLE' ]; then"
  line "    cat \"\$f\" >\"\$new\""
  line "    echo >>\"\$new\""
  line "    break"
  line "  fi"
  line "done"
  line "[ -s \"\$new\" ] || [ ! -s '$CA_BUNDLE' ] || exit 0"
  line "cat '$CA_PATH' >>\"\$new\""
  line "chmod 644 \"\$new\""
  line "mv -f \"\$new\" '$CA_BUNDLE'"
}

# "-" so a failure does not keep the client from starting, "+" because the client's own user cannot write the file.
refresh_pre() { line "ExecStartPre=-+/bin/sh $CA_REFRESH"; }

# The variable OpenSSL (systemd-resolved) and Go (dnscrypt-proxy) read in place of the system's file of roots.
trust_env() { line "Environment=\"SSL_CERT_FILE=$CA_BUNDLE\""; }

# True only when the program of systemd-resolved shows that its TLS is OpenSSL's: it names libssl and no GnuTLS. The
# names of the libraries a program is linked with (or loads) are NUL-ended strings in it; nothing is run to read them.
resolved_has_openssl_alone() {
  for ro_f in "$ROOT/usr/lib/systemd/systemd-resolved" "$ROOT/lib/systemd/systemd-resolved"; do
    [ -r "$ro_f" ] || continue
    if tr '\0' '\n' <"$ro_f" | grep -q 'libgnutls\.so'; then return 1; fi
    tr '\0' '\n' <"$ro_f" | grep -q 'libssl\.so'
    return
  done
  return 1
}

# A resolved built with GnuTLS (Ubuntu 22.04) reads no variable, only the file it was built with, so the service sees ours
# in that place. The mount is in the service's own view of the files; no other program sees it. A bind of one path on
# another also makes systemd insist on a mount namespace: where it cannot make one (a container without nesting) the
# service does not start at all. So the mount is left out where resolved is seen to use OpenSSL, which needs the variable
# alone, and kept wherever that cannot be seen.
render_dropin_trust() {
  line "$MARK: systemd-resolved trusts the CA of your zone; the system's certificate store does not change. Remove it with 'ctrlz-linux.sh uninstall'."
  line "[Service]"
  trust_env
  refresh_pre
  [ ! -e "$GNUTLS_ROOTS" ] || resolved_has_openssl_alone || line "BindReadOnlyPaths=$CA_BUNDLE:$GNUTLS_ROOTS"
}

# Only for the undo of an install of an earlier build, which put the CA into the system's store (A in its manifest).
ca_refresh() {
  case $1 in
    deb) update-ca-certificates ${2:-} >/dev/null 2>&1 || return 1 ;;
    rh) update-ca-trust >/dev/null 2>&1 || return 1 ;;
  esac
}

# ---- DNS stamps (the address stamps of internal/setup/stamp.go, without the bootstrap_ipi tail) -----------------------
hexs() { printf '%s' "$1" | od -An -v -tx1 | tr -d ' \n'; }
lp_hex() { printf '%02x%s' "${#1}" "$(hexs "$1")"; }

hex_to_b64url() {
  hb_h=$1
  {
    while [ -n "$hb_h" ]; do
      hb_b=${hb_h%"${hb_h#??}"}
      hb_h=${hb_h#??}
      # shellcheck disable=SC2059
      printf "\\$(printf '%03o' "0x$hb_b")"
    done
  } | base64 | tr -d '\n=' | tr '+/' '-_'
}

stamp_addr() {
  case $1 in *:*) printf '[%s]' "$1" ;; *) printf '%s' "$1" ;; esac
}

# One DoH address stamp for dnscrypt-proxy: no properties, no hashes, the node's address, the hostname and the path, and no
# bootstrap_ipi tail: dnscrypt-proxy does not read that optional tail (2.1.8 on Debian 13 and 2.1.14 on Fedora 44 and 45 both
# stop with "Invalid stamp (garbage after end)" and the client never starts, first red run of T-367, run 50591749960). The
# address is in the stamp, so nothing has to be looked up and the tail has no use here. The address stamps of the panel
# (internal/setup/stamp.go, SC 8a.8) are the same bytes, since T-367's review: TestClientScriptStampIsTheAddressStampOfThePanel
# holds the two together. The hostname stamp is not written: dnscrypt-proxy takes the address stamps.
doh_stamp() {
  ds_hex="02""0000000000000000"$(lp_hex "$(stamp_addr "$1")")"00"$(lp_hex "$V_HOST")$(lp_hex "$V_DOH")
  printf 'sdns://%s' "$(hex_to_b64url "$ds_hex")"
}

addr_port() {
  case $1 in *:*) printf '[%s]:53' "$1" ;; *) printf '%s:53' "$1" ;; esac
}

# ---- what is written ---------------------------------------------------------------------------------------------
# One line at a time, with echo: the secret-environment lint reads every line of a script as shell and takes a
# `Key=value rest` line of a here-document for an environment assignment.
line() { printf '%s\n' "$1"; }

render_dropin_dot() {
  line "$MARK: the resolver of this machine is Ctrl Z, over TLS. Remove it with 'ctrlz-linux.sh uninstall'."
  line "[Resolve]"
  line "DNS="
  line "DNS=$V_PRIMARY#$V_HOST $V_FALLBACK#$V_HOST"
  line "FallbackDNS="
  line "Domains=~."
  line "DNSOverTLS=yes"
  line "DNSSEC=no"
  # Without the stub listener resolved makes the stub file a link to its list of upstream servers (see check_resolv).
  line "DNSStubListener=yes"
}

# DNSOverTLS=no is for the loopback hop to our own two dnscrypt-proxy, which speak plain DNS on 127.0.53.53 and
# 127.0.53.54 only; what they send off this machine is DoH with the certificate checked. The setting is not limited to that
# hop: resolved takes it as the default of every link too, so a link that resolved may ask would be asked in plain text.
# That is why no link or other server may compete with these two (competing_links, check_global).
render_dropin_doh() {
  line "$MARK: the local DoH client of Ctrl Z is the only resolver. Remove it with 'ctrlz-linux.sh uninstall'."
  line "[Resolve]"
  line "DNS="
  line "DNS=$LOCAL_DOH $LOCAL_DOH2"
  line "FallbackDNS="
  line "Domains=~."
  line "DNSOverTLS=no"
  line "DNSSEC=no"
  line "DNSStubListener=yes"
}

# NetworkManager gives resolved the DNS servers and domains of each connection (DHCP, VPN). "dns=none" also keeps it from
# writing resolv.conf; "systemd-resolved=false" stops the push to resolved, which it does whatever "dns" says.
render_dropin_nm() {
  line "$MARK: NetworkManager gives no DNS server or domain to systemd-resolved. Remove it with 'ctrlz-linux.sh uninstall'."
  line "[main]"
  line "dns=none"
  line "systemd-resolved=false"
}

nm_active() { systemctl is-active --quiet NetworkManager 2>/dev/null; }

# What NetworkManager gave resolved before its reload stays there until it is reverted. Only the devices NetworkManager
# itself connected are reverted: a VPN or a bridge that another program configured keeps its settings (the undo could not
# give them back), and the check of the links refuses it if it competes.
nm_revert_links() {
  nr_devs=$(nmcli -t -f DEVICE,STATE device status 2>/dev/null | sed -n '/externally/d; s/^\([^:]*\):connected.*$/\1/p')
  for nr_dev in $nr_devs; do
    resolvectl revert "$nr_dev" >/dev/null 2>&1 || true
  done
}

# resolved asks every scope whose domain matches a name best. A link with its own DNS server and the domain "~."
# (NetworkManager gives that to the link of the default route) ties with our global "~.", so each query also goes to the
# server the network handed out, which may see it, answer first and answer what the filter blocks. A search domain of a link
# (DHCP hands those out) is longer than "~.", so that link alone gets the names below it. A link with a server and no domain
# is never asked while the global servers have "~.". systemd 258 and newer also has scopes of their own, the DNS delegates
# (dns-delegate.d), which resolvectl prints as "Delegate <id>:" and which compete the same way. Prints the links and
# delegates that have both, as "link <name>" and "delegate <id>"; fails when resolved cannot be asked. A list too long for
# one line goes on in indented lines, which belong to the entry above them.
competing_links() {
  ln_dns=$(resolvectl dns 2>/dev/null) || return 1
  ln_dom=$(resolvectl domain 2>/dev/null) || return 1
  printf '%s\n=\n%s\n' "$ln_dns" "$ln_dom" | awk '
    function mark(s) { if (s ~ /[^ \t]/) { if (second) dom[name] = 1; else dns[name] = 1 } }
    function scope(n_, s) { name = n_; if (!(name in seen)) { seen[name] = 1; order[++n] = name }; mark(s) }
    { gsub(/\033\[[0-9;]*m/, "") } # colour, which SYSTEMD_COLORS forces, must not hide a link
    $0 == "=" { second = 1; name = ""; next }
    /^[ \t]/ { if (name != "") mark($0); next }
    /^Link [0-9]+ \(/ {
      t = $0
      sub(/^Link [0-9]+ \(/, "", t)
      i = index(t, "):")
      if (i == 0) { name = ""; next }
      scope("link " substr(t, 1, i - 1), substr(t, i + 2))
      next
    }
    /^Delegate [^:]+:/ {
      i = index($0, ":")
      scope("delegate " substr($0, 10, i - 10), substr($0, i + 1))
      next
    }
    { name = "" }
    END { for (k = 1; k <= n; k++) if ((order[k] in dns) && (order[k] in dom)) printf "%s%s", (c++ ? ", " : ""), order[k] }
  '
}

# The words of the Global entry of `resolvectl dns` or `resolvectl domain` on standard input, one per line: the header line
# and the indented lines that go on with it.
global_words() {
  awk '
    { gsub(/\033\[[0-9;]*m/, "") }
    /^[ \t]/ { if (g) for (i = 1; i <= NF; i++) print $i; next }
    { g = 0 }
    /^Global:/ { g = 1; sub(/^Global:/, ""); for (i = 1; i <= NF; i++) print $i }
  '
}

# The Global section of `resolvectl status` on standard input: it ends at a blank line or at the next header. Its longest
# labels start in the first column, so an indent does not mark its lines.
global_section() {
  awk '
    { gsub(/\033\[[0-9;]*m/, "") }
    /^Global/ { g = 1; next }
    /^$/ || /^Link [0-9]+ \(/ || /^Delegate / { g = 0 }
    g
  '
}

# Prints the first drop-in of systemd-resolved that is read after ours and sets DNS= or DNSOverTLS=, or turns the stub
# listener off, or nothing. resolved merges the drop-ins of these directories in the order of their file names, and a name in
# an earlier directory of the list hides the same name in a later one (which is also how a drop-in is masked). A later DNS=
# appends to our servers, a later DNSOverTLS= replaces our strict setting with a value that may let resolved send plain
# text, and a later DNSStubListener= other than yes takes the stub away from the programs (check_resolv). An empty value or a
# yes keeps the listener and is let through.
later_dropin() {
  ld_ours=${DROPIN##*/}
  ld_dirs="etc run usr/local/lib usr/lib lib"
  for ld_d in $ld_dirs; do
    for ld_f in "$ROOT/$ld_d/systemd/resolved.conf.d"/*.conf; do
      [ -f "$ld_f" ] || continue
      ld_n=${ld_f##*/}
      [ "$ld_n" != "$ld_ours" ] || continue
      [ "$(printf '%s\n%s\n' "$ld_ours" "$ld_n" | sort | sed -n 2p)" = "$ld_n" ] || continue
      for ld_h in $ld_dirs; do
        [ "$ld_h" != "$ld_d" ] || break
        [ ! -e "$ROOT/$ld_h/systemd/resolved.conf.d/$ld_n" ] || continue 2
      done
      if grep -Eq '^[[:space:]]*(DNS|DNSOverTLS)[[:space:]]*=' "$ld_f" 2>/dev/null ||
        grep -E '^[[:space:]]*DNSStubListener[[:space:]]*=' "$ld_f" 2>/dev/null |
          grep -Eiqv '=[[:space:]]*(yes|y|true|t|on|1)?[[:space:]]*$'; then
        printf '%s' "$ld_f"
        return 0
      fi
    done
  done
}

# True when the file names a resolver and every one it names is the stub of systemd-resolved.
only_stub() {
  awk '$1 == "nameserver" { n++; if ($2 != "127.0.0.53") bad = 1 } END { exit (n == 0 || bad) }' "$1" 2>/dev/null
}

# check_resolv: what programs read leads to the stub of resolved. resolvectl talks to resolved over IPC, so a query by it
# succeeds while every program that reads /etc/resolv.conf asks somebody else in plain text: because something replaced the
# file (dhclient, a VPN client, an administrator), or because resolved runs without its stub listener (DNSStubListener=no,
# or another program on port 53), when the stub file is a link to the list of the upstream servers. /etc/resolv.conf is the
# link to the stub file (stub_ok), so the stub file holds what programs read. Sets VERIFY_WHY and VERIFY_STEP on a failure.
check_resolv() {
  if ! stub_ok; then
    VERIFY_STEP=resolv
    VERIFY_WHY="/etc/resolv.conf is not the link to the systemd-resolved stub any more, so programs that read it go past Ctrl Z"
    return 1
  fi
  if ! only_stub "$ROOT$STUB_TARGET"; then
    VERIFY_STEP=resolv
    VERIFY_WHY="/etc/resolv.conf names another server than the stub 127.0.0.53 (systemd-resolved runs without its stub listener), so programs that read it go past Ctrl Z"
    return 1
  fi
}

# check_global: the global settings of resolved are those of our drop-in and nothing more. resolved keeps one list of global
# servers and goes on to the next when one stops answering, so one more server in it, whatever set it (a drop-in, the kernel
# command line), is asked when our two are down, unfiltered, and stays in use until it fails itself. Reads MODE, V_HOST,
# V_PRIMARY and V_FALLBACK. Sets VERIFY_WHY on a failure, and VERIFY_STEP=global where something else configures resolved.
check_global() {
  if [ "$MODE" = doh ]; then
    gl_one=$LOCAL_DOH gl_two=$LOCAL_DOH2
    gl_no_one="resolvectl does not list $LOCAL_DOH" gl_no_two="resolvectl does not list $LOCAL_DOH2"
  else
    gl_one="$V_PRIMARY#$V_HOST" gl_two="$V_FALLBACK#$V_HOST"
    gl_no_one="resolvectl does not list the primary server with its name"
    gl_no_two="resolvectl does not list the fallback server with its name"
  fi
  gl_file=$(later_dropin)
  if [ -n "$gl_file" ]; then
    VERIFY_STEP=global
    VERIFY_WHY="$gl_file is read after the drop-in of Ctrl Z and sets DNS=, DNSOverTLS= or DNSStubListener=, so the settings of Ctrl Z do not hold"
    return 1
  fi
  check_resolv || return 1
  gl_dns=$(resolvectl dns 2>/dev/null) || { VERIFY_WHY="resolvectl dns failed"; return 1; }
  gl_dns=$(printf '%s\n' "$gl_dns" | global_words)
  printf '%s\n' "$gl_dns" | grep -qxF "$gl_one" || { VERIFY_WHY=$gl_no_one; return 1; }
  printf '%s\n' "$gl_dns" | grep -qxF "$gl_two" || { VERIFY_WHY=$gl_no_two; return 1; }
  gl_extra=$(printf '%s\n' "$gl_dns" | grep -vxF -e "$gl_one" -e "$gl_two" -e '' | tr '\n' ' ')
  if [ -n "$gl_extra" ]; then
    VERIFY_STEP=global
    VERIFY_WHY="the global DNS servers of systemd-resolved also hold ${gl_extra% }, so queries could go past Ctrl Z"
    return 1
  fi
  # Without our "~." a link with a server of its own takes queries too, and competing_links counts on it being there.
  gl_dom=$(resolvectl domain 2>/dev/null) || { VERIFY_WHY="resolvectl domain failed"; return 1; }
  printf '%s\n' "$gl_dom" | global_words | grep -qxF '~.' ||
    { VERIFY_STEP=global; VERIFY_WHY="the global DNS domains of systemd-resolved lack ~., so queries could go past Ctrl Z"; return 1; }
  if [ "$MODE" = dot ]; then
    # The Global section only: a link may show +DNSOverTLS of its own while the global servers do not use it.
    gl_st=$(resolvectl status 2>/dev/null) || { VERIFY_WHY="resolvectl status failed"; return 1; }
    printf '%s\n' "$gl_st" | global_section | grep -q '+DNSOverTLS' || { VERIFY_WHY="resolvectl does not show +DNSOverTLS"; return 1; }
  fi
}

# render_unit <configuration file> <description> <runtime directory name>: the unit of one of the two clients.
#
# dnscrypt-proxy parses remote TLS, HTTP and DNS data, so it never runs as root: uid 0 reads every root-owned 0600 file
# (shadow, host keys, our own manifest) as their owner, with no capability at all, and CapabilityBoundingSet does not change
# that. The unit is a DynamicUser service, and the configuration (which holds the DoH path token, root 0600 in /etc/ctrlz)
# reaches it by a copy that a root-run "+" ExecStartPre makes in the unit's own runtime directory, owned by the dynamic user,
# 0400, and that goes away when the unit stops. An earlier shape gave the file through LoadCredential; on Debian 13
# (systemd 257.13, in a container) the credentials directory of the unit was not there (third run of T-367), and the fourth
# run's answer, running as root, was refused by the security review (T367-S1-1: uid 0 can read everything the machine keeps). A
# runtime directory is a plain directory systemd makes and chowns itself, which no distribution lacks; it does not depend on
# systemd 247's credentials. The "+" prefix needs systemd 231 and the other directives 247 at most, under the floor of 248.
# The path of the file is no secret: no command line or environment of the service holds the token. In the unit file "$$" is
# one dollar sign and "%%" one percent sign, which is why the uid of the directory is read by a shell: a specifier
# of the unit (%U) is the uid of the manager, not of the dynamic user.
#
# The sandbox is the narrowest the client needs: it speaks IPv4 and IPv6 and binds port 53 (the one capability), it needs no
# device, no kernel setting, no namespace, no realtime scheduling, no set-id file, no other socket family (so no D-Bus and no
# private socket of systemd, which are also hidden), and it makes ordinary system calls of the native ABI only: on x86-64
# systemd cannot filter the address families of 32-bit calls, so without that line the family rule would not hold.
render_unit() {
  ru_conf=$1
  ru_run=/run/$3
  line "$MARK"
  line "[Unit]"
  line "Description=$2"
  line "After=network-online.target"
  line "Wants=network-online.target"
  line ""
  line "[Service]"
  line "Type=simple"
  line "DynamicUser=yes"
  line "RuntimeDirectory=$3"
  line "RuntimeDirectoryMode=0700"
  line "ExecStartPre=+/bin/sh -c 'install -m 0400 -o \$\$(stat -c %%u $ru_run) $ru_conf $ru_run/config.toml'"
  [ "$TRUST_CA" = 0 ] || refresh_pre
  line "ExecStart=$DOH_BIN -config $ru_run/config.toml"
  [ "$TRUST_CA" = 0 ] || trust_env
  line "Restart=on-failure"
  line "RestartSec=2"
  line "AmbientCapabilities=CAP_NET_BIND_SERVICE"
  line "CapabilityBoundingSet=CAP_NET_BIND_SERVICE"
  line "NoNewPrivileges=yes"
  line "ProtectSystem=strict"
  line "ProtectHome=yes"
  line "PrivateTmp=yes"
  line "PrivateDevices=yes"
  line "ProtectProc=invisible"
  line "ProtectKernelTunables=yes"
  line "ProtectKernelModules=yes"
  line "ProtectKernelLogs=yes"
  line "ProtectControlGroups=yes"
  line "RestrictAddressFamilies=AF_INET AF_INET6"
  line "RestrictNamespaces=yes"
  line "LockPersonality=yes"
  line "RestrictSUIDSGID=yes"
  line "RestrictRealtime=yes"
  line "SystemCallFilter=@system-service"
  line "SystemCallArchitectures=native"
  line "InaccessiblePaths=-/run/systemd/private -/run/dbus"
  line ""
  line "[Install]"
  line "WantedBy=multi-user.target"
}

# render_doh_conf <local address> <node address> <server name>: the configuration of one of the two clients, with one
# server. dnscrypt-proxy cannot be told "this server first, the other when it fails": 'first' takes whichever of the stamps
# had the lowest round-trip time at start-up (a tie of whole milliseconds goes to whichever probe ended first), the default
# 'p2' spreads queries over both, and with the estimator off a dead first server is never left (second run of T-367: the
# fallback node answered six of six queries on a healthy pair, and with the main node stopped no query reached the other
# node in nine minutes). So each node has its own client, and systemd-resolved, which keeps to the first of its servers
# until it fails and then goes on to the next, does the ordering as it does for DoT.
render_doh_conf() {
  # A failed stamp is caught here, not by set -e (it is off wherever the caller tests the status), and a stamp with no
  # body is never written: the caller refuses to write a partial configuration.
  rd_s=$(doh_stamp "$2") || return 1
  case $rd_s in sdns://?*) ;; *) return 1 ;; esac
  line "$MARK"
  line "# One node of this resolver as an address stamp: no server list is downloaded, no plain DNS server is listed, and the"
  line "# certificate is always checked against the hostname inside the stamp."
  line "listen_addresses = ['$1:53']"
  line "server_names = ['$3']"
  line "doh_servers = true"
  line "dnscrypt_servers = false"
  line "# The client's own log lines for a failed connection carry the request URL, and the URL is the DoH path token (the"
  line "# 13.8 risk of the spec): only the fatal ones are written, which hold no URL."
  line "log_level = 6"
  line "require_dnssec = false"
  line "require_nolog = false"
  line "require_nofilter = false"
  line "ignore_system_dns = true"
  line "bootstrap_resolvers = ['$(addr_port "$V_PRIMARY")', '$(addr_port "$V_FALLBACK")']"
  line "netprobe_address = '$(addr_port "$2")'"
  line "cache = false"
  line "use_syslog = false"
  line ""
  line "[static]"
  line "  [static.'$3']"
  line "  stamp = '$rd_s'"
}

# ---- the manifest and the undo -----------------------------------------------------------------------------------
record() { printf '%s\n' "$*" >>"$MANIFEST"; }

# A file we write: recorded first, written beside its place and renamed, so a half-written file is never read.
#
# The temporary file is made beside its place (so it takes the SELinux label of the directory, which a file moved in from
# /var/lib would not) and written through one exclusive open that already has the final mode: with noclobber the shell
# creates it with O_EXCL, so a link somebody planted at the name is refused and never written through, and nothing is done
# to the name afterwards but the rename (no chmod, which follows a link). The name is random, because
# /usr/local/share/ca-certificates is root:staff 2775 on Debian and Ubuntu and a member of that group must not know it
# before the file exists. Once it does, that member can swap it, but gains nothing they cannot do to the destination in
# that directory anyway: the rename moves a link and does not follow it, and -T keeps mv from going into a directory that a
# link at the destination points to. The names are <place>.ctrlz-new.XXXXXX, which the undo removes too.
put() {
  pu_path=$1
  pu_um=022
  [ "$2" != 600 ] || pu_um=077
  record "W $pu_path"
  pu_rand=$(rand_label)
  [ "${#pu_rand}" -eq 26 ] || die "no random name could be made"
  pu_tmp=$pu_path.ctrlz-new.${pu_rand#????????????????????}
  (
    umask "$pu_um"
    set -C
    cat >"$pu_tmp"
  ) || die "cannot write $pu_tmp"
  mv -fT "$pu_tmp" "$pu_path" || die "cannot rename $pu_tmp to $pu_path"
}

# Makes a directory this run needs, and only that: one that exists keeps its owner and mode (a system directory such as
# /usr/local/share/ca-certificates may be group-writable on purpose), and every level this run creates is recorded, parents
# first, so the undo removes them leaf first and a level it did not create is never touched. The mode is given by mkdir
# itself: a chmod by name afterwards would follow a link that was put there in between.
ensure_dir() {
  [ -d "$1" ] && return 0
  ensure_dir "$(dirname "$1")" 755
  record "D $1"
  ed_um=022
  [ "$2" != 700 ] || ed_um=077
  (
    umask "$ed_um"
    mkdir "$1"
  )
}

# A file at one of our paths that is not ours is never overwritten.
# A file the earlier install recorded as written (W in its manifest) is ours too even with no marker: the CA certificate is a bare
# PEM and cannot carry one, and a second install removes the first before it writes.
refuse_foreign() {
  if [ -e "$1" ] && ! grep -q "^$MARK" "$1" 2>/dev/null && ! grep -qxF "W $1" "$MANIFEST" 2>/dev/null; then
    die "$1 exists and was not written by this script; move it away first"
  fi
}

# A restart counts as a start toward systemd's start limit (five in ten seconds by default), and a unit past the limit refuses
# every start until the limit is reset. An install that is run again and again, or an install whose undo follows closely on
# its restart, can reach it; the refusal would then leave the resolver on the drop-in the failed install wrote and the undo
# unable to take it away. So the limit is reset before each try, one more try follows a refusal, and the reason systemd gives
# is printed (one line, systemctl prints no secret) so a machine that cannot restart its resolver says why.
restart_resolved() {
  rr_try=0
  while [ "$rr_try" -lt 2 ]; do
    systemctl reset-failed systemd-resolved.service >/dev/null 2>&1 || true
    if rr_err=$(systemctl restart systemd-resolved 2>&1); then return 0; fi
    rr_try=$((rr_try + 1))
    [ "$rr_try" -ge 2 ] || sleep 1
  done
  warn "systemctl restart systemd-resolved: $(printf '%s\n' "$rr_err" | head -n 1 | cut -c1-200)"
  return 1
}

warn_resolv() {
  warn "/etc/resolv.conf could not be replaced; it may be immutable: see 'lsattr /etc/resolv.conf', and take the i flag off with 'chattr -i /etc/resolv.conf'"
}

# Removes exactly what the manifest lists, last write first. Every step is allowed to fail on its own: an undo that
# stops at the first error leaves the rest of what we wrote behind.
undo() {
  [ -f "$MANIFEST" ] || return 0
  un_reload=0
  un_resolved=0
  un_nm=0
  un_ca=""
  un_fail=0
  un_units=""
  un_list=$(awk '{ a[NR] = $0 } END { for (i = NR; i > 0; i--) print a[i] }' "$MANIFEST")
  while read -r un_kind un_arg; do
    case $un_kind in
      U)
        # Stop and disable apart: `disable --now` gives up before the stop when the disable fails (a unit file somebody
        # deleted), and the client that keeps running keeps its copy of the token while the manifest that names it is gone.
        systemctl stop "$un_arg" >/dev/null 2>&1 || true
        systemctl disable "$un_arg" >/dev/null 2>&1 || true
        if systemctl is-active --quiet "$un_arg" 2>/dev/null; then
          warn "$un_arg is still running; stop it with 'systemctl stop $un_arg'"
          un_fail=1
        fi
        un_units="$un_units $un_arg"
        un_reload=1
        ;;
      W)
        rm -f "$un_arg" "$un_arg.ctrlz-new" "$un_arg".ctrlz-new.?????? || un_fail=1
        case $un_arg in
          */resolved.conf.d/zz-ctrlz.conf | */resolved.conf.d/90-ctrlz.conf) un_resolved=1 ;;
          */systemd-resolved.service.d/zz-ctrlz.conf) un_reload=1 un_resolved=1 ;;
          */NetworkManager/conf.d/zz-ctrlz.conf) un_nm=1 ;;
          */ctrlz-doh.service | */ctrlz-doh-fallback.service) un_reload=1 ;;
        esac
        ;;
      D) rmdir "$un_arg" 2>/dev/null || true ;;
      A) un_ca=$un_arg ;;
      L)
        # A link left by a kill between ln and mv would make this ln fail (EEXIST), and cp below would write through it.
        rm -f "$RESOLV.ctrlz-new"
        # A resolv.conf that is the old one already is left alone: where the install could not replace it (chattr +i) nothing
        # was changed, and a mv over it would fail the same way on every uninstall after.
        if ! { [ -L "$RESOLV" ] && [ "$(readlink "$RESOLV")" = "$un_arg" ]; }; then
          ln -s "$un_arg" "$RESOLV.ctrlz-new" && mv -f "$RESOLV.ctrlz-new" "$RESOLV" || { warn_resolv; un_fail=1; }
        fi
        ;;
      F)
        rm -f "$RESOLV.ctrlz-new"
        if [ -L "$RESOLV" ] || ! cmp -s "$STATE/resolv.conf.orig" "$RESOLV" 2>/dev/null; then
          if cp -p "$STATE/resolv.conf.orig" "$RESOLV.ctrlz-new" && mv -f "$RESOLV.ctrlz-new" "$RESOLV"; then
            :
          else
            warn_resolv
            un_fail=1
          fi
        fi
        ;;
      N) rm -f "$RESOLV" "$RESOLV.ctrlz-new" || un_fail=1 ;;
    esac
  done <<EOF
$un_list
EOF
  if [ "$un_reload" = 1 ]; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
  # A client that had failed stays listed as failed although its unit is gone.
  for un_u in $un_units; do
    systemctl reset-failed "$un_u" >/dev/null 2>&1 || true
  done
  if [ -n "$un_ca" ]; then ca_refresh "$un_ca" --fresh || { warn "the CA store was not refreshed; run its update tool by hand"; un_fail=1; }; fi
  if [ "$un_resolved" = 1 ]; then restart_resolved || { warn "systemd-resolved was not restarted"; un_fail=1; }; fi
  # After resolved, so what NetworkManager gives it again lands in the resolved that keeps running.
  if [ "$un_nm" = 1 ] && nm_active; then
    systemctl reload NetworkManager >/dev/null 2>&1 ||
      { warn "NetworkManager was not reloaded; reload it, or this machine may get no DNS server from the network"; un_fail=1; }
  fi
  if [ "$un_fail" = 0 ]; then
    rm -rf "$STATE"
  else
    warn "something could not be removed; the manifest $MANIFEST is kept, run uninstall again"
  fi
  return "$un_fail"
}

# ---- install -----------------------------------------------------------------------------------------------------
MODE=dot
TRUST_CA=0
LINK_STUB=0
DRY=0

stub_ok() {
  st_t=$(readlink "$RESOLV" 2>/dev/null) || return 1
  case $st_t in "$STUB_TARGET" | */run/systemd/resolve/stub-resolv.conf) return 0 ;; esac
  return 1
}

# True when an earlier install of ours linked resolv.conf (L, F or N in its manifest): resolv.conf is our stub link now, but
# the undo that comes first on a second install puts the old file back, and the install would link it again unasked.
earlier_linked() {
  [ -f "$MANIFEST" ] && grep -Eq '^(L .*|F|N)$' "$MANIFEST"
}

check_system() {
  command -v systemctl >/dev/null 2>&1 || die "systemd is needed: this machine has no systemctl"
  cs_ver=$(systemctl --version 2>/dev/null | { read -r _ v _; printf '%s' "$v"; })
  case $cs_ver in '' | *[!0-9]*) die "cannot read the systemd version" ;; esac
  [ "$cs_ver" -ge 248 ] || die "systemd $cs_ver is too old: DNS over TLS with a server name needs 248 or newer"
  systemctl is-active --quiet systemd-resolved || die "systemd-resolved is not running; this script does not replace another resolver"
  # A resolved started by hand is gone after a reboot, and resolv.conf would point at a stub nobody answers on: no DNS.
  case $(systemctl is-enabled systemd-resolved 2>/dev/null || true) in
    enabled | static) ;;
    *) die "systemd-resolved is not enabled, so there would be no DNS after a reboot; run 'sudo systemctl enable systemd-resolved', then run install again" ;;
  esac
  command -v resolvectl >/dev/null 2>&1 || die "resolvectl is missing"
  if [ "$LINK_STUB" = 0 ]; then
    if ! stub_ok; then
      die "/etc/resolv.conf is not the systemd-resolved stub; run again with --link-stub to link it (the old one is kept)"
    fi
    if earlier_linked; then
      die "the earlier install linked /etc/resolv.conf to the stub; run again with --link-stub to keep it linked (the old one stays kept)"
    fi
  fi
}

# True when $1 is a version that can be read and is older than 2.1. The one rule of the DoH client's version: the configuration
# uses bootstrap_resolvers and an address stamp without a tail, which 2.0.x (Ubuntu 22.04 and 24.04 ship 2.0.45) does not know. A
# package version may carry an epoch ("1:") and a suffix ("+ds1-1"); a version that cannot be read is never "old" (the check at
# the end of the install decides then).
doh_old() {
  do_v=${1#*:}
  case $do_v in [0-9]*.[0-9]*) ;; *) return 1 ;; esac
  do_major=${do_v%%.*}
  do_rest=${do_v#*.}
  do_minor=${do_rest%%[!0-9]*}
  case $do_major in '' | *[!0-9]*) return 1 ;; esac
  case $do_minor in '' | *[!0-9]*) return 1 ;; esac
  [ "$do_major" -lt 2 ] || { [ "$do_major" -eq 2 ] && [ "$do_minor" -lt 1 ]; }
}

# What a user can do when dnscrypt-proxy is not installed. DoH needs 2.1 or newer, so a package manager's answer is not offered
# blindly: Debian 12 has no such package (apt says "Unable to locate package") and Ubuntu 22.04 and 24.04 install 2.0.45, which
# this script then refuses as too old, so a user who followed a bare "apt install" would be sent into a second refusal. On Debian
# and Ubuntu the version apt would install is asked of apt-cache and the command is printed only when it is 2.1 or newer;
# otherwise the lines say that this release has no usable package and that DoT (this script without --doh) is the way.
# The text holds no address and no part of the setup code.
doh_install_hint() {
  dh_id=""
  dh_like=""
  if [ -r "$ROOT/etc/os-release" ]; then
    dh_id=$(sed -n 's/^ID=//p' "$ROOT/etc/os-release" | tr -d '"' | head -n1)
    dh_like=$(sed -n 's/^ID_LIKE=//p' "$ROOT/etc/os-release" | tr -d '"' | head -n1)
  fi
  case " $dh_id $dh_like " in
    *" debian "* | *" ubuntu "*)
      dh_cand=""
      if command -v apt-cache >/dev/null 2>&1; then
        dh_cand=$(apt-cache policy dnscrypt-proxy 2>/dev/null | sed -n 's/^ *Candidate: *//p' | head -n1)
        case $dh_cand in '' | '(none)') dh_cand=none ;; esac
      fi
      if [ "$dh_cand" = none ]; then
        say "  This release has no dnscrypt-proxy package (after 'sudo apt update', if the lists are old), and DoH needs dnscrypt-proxy 2.1 or newer."
        say "  Use DoT instead: run this script again without --doh."
      elif [ -n "$dh_cand" ] && doh_old "$dh_cand"; then
        say "  This release offers dnscrypt-proxy $dh_cand, which is older than the 2.1 that DoH needs, so installing it would not help."
        say "  Use DoT instead: run this script again without --doh."
      else
        say "  Install it, then run this again:"
        say "  sudo apt install dnscrypt-proxy"
        say "  (DoH needs dnscrypt-proxy 2.1 or newer; the script checks the version after it is installed.)"
      fi
      return 0
      ;;
    *" fedora "* | *" rhel "* | *" centos "*) dh_cmd="sudo dnf install dnscrypt-proxy" ;;
    *" arch "*) dh_cmd="sudo pacman -S dnscrypt-proxy" ;;
    *" suse "* | *" opensuse"*) dh_cmd="sudo zypper install dnscrypt-proxy" ;;
    *) dh_cmd="" ;;
  esac
  say "  Install it, then run this again (DoH needs dnscrypt-proxy 2.1 or newer):"
  say "  ${dh_cmd:-the dnscrypt-proxy package of your distribution}"
}

# The configuration uses bootstrap_resolvers, a key of dnscrypt-proxy 2.1; 2.0.x (Ubuntu 22.04 ships 2.0.45) calls it
# fallback_resolver and may refuse the unknown key, which would leave DoH not working on a common LTS with an error that
# says nothing of the cause. A version that cannot be read is let through: the verification still decides.
check_doh_version() {
  dv_out=$("$DOH_BIN" -version 2>/dev/null | head -n 1 || true)
  dv_v=${dv_out%% *}
  case $dv_v in
    [0-9]*.[0-9]*) ;;
    *)
      warn "cannot read the version of dnscrypt-proxy; continuing, the check at the end decides"
      return 0
      ;;
  esac
  if doh_old "$dv_v"; then
    die "dnscrypt-proxy $dv_v is too old: the DoH client needs 2.1 or newer (install a newer package, or use DoT: run again without --doh)"
  fi
}

rand_label() { tr -dc 'a-z2-7' </dev/urandom | head -c 26; }

VERIFY_WHY=""
VERIFY_STEP=""

# The units are active (DoH), the global settings of resolved are those of the script (check_global), and a fresh verify
# name answers with one of the two node addresses (the nodes answer the answering node's own address, TTL 0). Each way out
# sets VERIFY_WHY, the one line the failed check prints, so a machine that does not get answers says which step it stopped
# at; the line holds addresses and names of the setup code, names of links, delegates and drop-ins, addresses of other DNS
# servers of this machine and an error text of resolvectl, never the DoH path or the CA. Before the query, nothing may
# compete with our servers. VERIFY_STEP names the kind of step, for the hint that follows.
verify_once() {
  VERIFY_STEP=""
  if [ "$MODE" = doh ]; then
    systemctl is-active --quiet "$UNIT_NAME" || { VERIFY_WHY="$UNIT_NAME is not active"; return 1; }
    systemctl is-active --quiet "$UNIT_NAME2" || { VERIFY_WHY="$UNIT_NAME2 is not active"; return 1; }
  fi
  check_global || return 1
  vo_links=$(competing_links) || { VERIFY_WHY="resolvectl dns or resolvectl domain failed"; return 1; }
  if [ -n "$vo_links" ]; then
    VERIFY_STEP=links
    VERIFY_WHY="$vo_links has its own DNS server and a search or routing domain, so queries would go past Ctrl Z"
    return 1
  fi
  vo_label=$(rand_label)
  [ "${#vo_label}" -eq 26 ] || { VERIFY_WHY="no random name could be made"; return 1; }
  vo_out=$(resolvectl query --legend=no "$vo_label.verify.$V_ZONE" 2>&1) || {
    VERIFY_STEP=query
    VERIFY_WHY="a query for a fresh name failed: $(printf '%s\n' "$vo_out" | head -n 1 | cut -c1-200)"
    return 1
  }
  printf '%s\n' "$vo_out" | tr -c '0-9a-f:.' '\n' | grep -qx -e "$V_PRIMARY" -e "$V_FALLBACK" ||
    { VERIFY_WHY="the answer to a fresh name is not the address of one of the two nodes"; return 1; }
  # Once more by the way programs take (nsswitch.conf, then resolv.conf): resolvectl asks resolved directly, so it cannot
  # see another listener on 127.0.0.53 or a source of host names that comes before resolved.
  vo_label=$(rand_label)
  [ "${#vo_label}" -eq 26 ] || { VERIFY_WHY="no random name could be made"; return 1; }
  vo_out=$(getent ahosts "$vo_label.verify.$V_ZONE" 2>/dev/null) || {
    VERIFY_STEP=apps
    VERIFY_WHY="the lookup programs make (getent ahosts) of a fresh name failed"
    return 1
  }
  printf '%s\n' "$vo_out" | awk '{ print $1 }' | grep -qxF -e "$V_PRIMARY" -e "$V_FALLBACK" || {
    VERIFY_STEP=apps
    VERIFY_WHY="the lookup programs make (getent ahosts) of a fresh name did not return the address of one of the two nodes"
    return 1
  }
}

verify() {
  vf_n=0
  while ! verify_once; do
    vf_n=$((vf_n + 1))
    [ "$vf_n" -lt 10 ] || return 1
    sleep 1
  done
}

do_install() {
  command -v base64 >/dev/null 2>&1 || die "base64 is needed to read the setup code"
  for c in od tr sed awk grep sort mktemp getent; do
    command -v "$c" >/dev/null 2>&1 || die "$c is needed"
  done
  if [ -z "$ROOT" ] && [ "$(id -u)" != 0 ]; then die "run it as root: sudo sh ctrlz-linux.sh install"; fi

  read_code
  DOC=$(decode_code "$CODE") || die "this is not a Ctrl Z setup code"
  CODE=""
  pc_status=0
  parse_code || pc_status=$?
  DOC=""
  case $pc_status in
    0) ;;
    2) die "setup code refused" ;;
    *) die "this is not a Ctrl Z setup code" ;;
  esac

  if [ "$MODE" = doh ] && [ -z "$V_DOH" ]; then die "the setup code has no DoH path: copy the DoH one from the panel"; fi
  if [ "$TRUST_CA" = 1 ] && [ -z "$V_CA" ]; then die "--trust-ca given, but this setup code carries no CA certificate"; fi
  if [ -n "$V_CA" ]; then check_ca; fi
  check_system

  DOH_BIN=""
  if [ "$MODE" = doh ]; then
    DOH_BIN=$(command -v dnscrypt-proxy 2>/dev/null || true)
    if [ -z "$DOH_BIN" ]; then
      warn "dnscrypt-proxy is not installed, and this script downloads nothing."
      doh_install_hint >&2
      exit 1
    fi
    case $DOH_BIN in /*) ;; *) die "cannot find the path of dnscrypt-proxy" ;; esac
    case $DOH_BIN in *[!A-Za-z0-9/._+-]*) die "the path of dnscrypt-proxy has unusual characters" ;; esac
    check_doh_version
  fi
  NM=0
  if nm_active; then NM=1; fi

  # A refusal that is known in advance comes before the first write: found by Verify it would come after the earlier,
  # working install was removed.
  ld_found=$(later_dropin)
  [ -z "$ld_found" ] ||
    die "$ld_found is read after the drop-in of Ctrl Z and sets DNS=, DNSOverTLS= or DNSStubListener=, so the settings of Ctrl Z would not hold; nothing was changed: take that setting out, then run install again"

  # Nothing of ours or foreign is overwritten; this is the last check before the first write.
  refuse_foreign "$DROPIN"
  if [ "$NM" = 1 ]; then refuse_foreign "$NM_DROPIN"; fi
  if [ "$MODE" = doh ]; then
    refuse_foreign "$UNIT"
    refuse_foreign "$DOH_CONF"
    refuse_foreign "$UNIT2"
    refuse_foreign "$DOH_CONF2"
  fi
  if [ "$TRUST_CA" = 1 ]; then
    refuse_foreign "$CA_PATH"
    refuse_foreign "$CA_BUNDLE"
    refuse_foreign "$CA_REFRESH"
    if [ "$MODE" = dot ]; then refuse_foreign "$TRUST_DROPIN"; fi
  fi

  if [ "$DRY" = 1 ]; then
    say "ctrlz-linux: dry run, nothing is written."
    say "mode: $MODE, resolver: $V_HOST, primary $V_PRIMARY, fallback $V_FALLBACK"
    if [ -n "$CA_FPR" ]; then say "CA certificate sha256: $CA_FPR"; fi
    if [ "$LINK_STUB" = 1 ] && { ! stub_ok || earlier_linked; }; then say "would link $RESOLV to $STUB_TARGET (the old one is kept)"; fi
    if [ "$TRUST_CA" = 1 ]; then
      say "would write $CA_PATH and $CA_BUNDLE for the DNS client alone; the system's certificate store is not changed"
      say "would write $CA_REFRESH, which writes $CA_BUNDLE again before every start of the DNS client"
      if [ "$MODE" = dot ]; then
        say "would write $TRUST_DROPIN:"
        render_dropin_trust
      fi
    fi
    if [ "$MODE" = doh ]; then
      say "would write $DOH_CONF and $DOH_CONF2 (root 0600; they hold the DoH path, not shown) and the units $UNIT and $UNIT2:"
      render_unit "$DOH_CONF" "Ctrl Z DNS over HTTPS client, main address" ctrlz-doh
      render_unit "$DOH_CONF2" "Ctrl Z DNS over HTTPS client, fallback address" ctrlz-doh-fallback
    fi
    if [ "$NM" = 1 ]; then
      say "would write $NM_DROPIN and reload NetworkManager:"
      render_dropin_nm
    fi
    say "would write $DROPIN:"
    if [ "$MODE" = doh ]; then render_dropin_doh; else render_dropin_dot; fi
    return 0
  fi

  # Rendered before the first write: `render | put` cannot tell in POSIX sh that its first command failed, so a renderer that failed midway would
  # still have its partial output renamed into place.
  DOH_TEXT="" DOH_TEXT2=""
  if [ "$MODE" = doh ]; then
    DOH_TEXT=$(render_doh_conf "$LOCAL_DOH" "$V_PRIMARY" ctrlz-1) || die "cannot render the DoH configuration"
    DOH_TEXT2=$(render_doh_conf "$LOCAL_DOH2" "$V_FALLBACK" ctrlz-2) || die "cannot render the DoH configuration"
  fi

  if [ -f "$MANIFEST" ]; then
    say "ctrlz-linux: an earlier install is removed first."
    EARLIER=partly
    undo || die "the earlier install could not be removed"
    EARLIER=gone
  fi

  KEEP=$KEEP_REQ
  mkdir -p "$STATE"
  chmod 700 "$STATE"
  : >"$MANIFEST"
  INSTALL_ACTIVE=1

  if ! stub_ok; then
    # --link-stub: the old resolv.conf is kept (a link as its target, a file as a copy) and put back by uninstall.
    if [ -L "$RESOLV" ]; then
      record "L $(readlink "$RESOLV")"
    elif [ -e "$RESOLV" ]; then
      cp -p "$RESOLV" "$STATE/resolv.conf.orig"
      record "F"
    else
      record "N"
    fi
    rm -f "$RESOLV.ctrlz-new"
    ln -s "$STUB_TARGET" "$RESOLV.ctrlz-new"
    mv -f "$RESOLV.ctrlz-new" "$RESOLV" || { warn_resolv; die "cannot link /etc/resolv.conf to the stub"; }
  fi

  if [ "$TRUST_CA" = 1 ]; then
    say "CA certificate sha256: $CA_FPR"
    ensure_dir "$CA_DIR" 755
    put "$CA_PATH" 644 <"$CA_FILE"
    render_refresh | put "$CA_REFRESH" 644
    # Recorded here because the script below writes it, the same way as at every later start of the client.
    record "W $CA_BUNDLE"
    sh "$CA_REFRESH" || die "cannot read the certificate roots of this system"
  fi

  if [ "$MODE" = doh ]; then
    ensure_dir "$CONF_DIR" 700
    printf '%s\n' "$DOH_TEXT" | put "$DOH_CONF" 600
    ensure_dir "$(dirname "$UNIT")" 755
    render_unit "$DOH_CONF" "Ctrl Z DNS over HTTPS client, main address" ctrlz-doh | put "$UNIT" 644
    printf '%s\n' "$DOH_TEXT2" | put "$DOH_CONF2" 600
    render_unit "$DOH_CONF2" "Ctrl Z DNS over HTTPS client, fallback address" ctrlz-doh-fallback | put "$UNIT2" 644
    systemctl daemon-reload || die "systemctl daemon-reload failed"
    record "U $UNIT_NAME"
    systemctl enable --now "$UNIT_NAME" >/dev/null 2>&1 || die "the $UNIT_NAME service did not start; see: systemctl status $UNIT_NAME"
    record "U $UNIT_NAME2"
    systemctl enable --now "$UNIT_NAME2" >/dev/null 2>&1 || die "the $UNIT_NAME2 service did not start; see: systemctl status $UNIT_NAME2"
  fi

  # Before resolved restarts: a NetworkManager that still pushes would give the new resolved its links again.
  if [ "$NM" = 1 ]; then
    ensure_dir "$(dirname "$NM_DROPIN")" 755
    render_dropin_nm | put "$NM_DROPIN" 644
    systemctl reload NetworkManager >/dev/null 2>&1 || die "NetworkManager did not reload its configuration"
  fi

  # Written before the restart below, which is what gives resolved its new environment.
  if [ "$TRUST_CA" = 1 ] && [ "$MODE" = dot ]; then
    ensure_dir "$(dirname "$TRUST_DROPIN")" 755
    render_dropin_trust | put "$TRUST_DROPIN" 644
    systemctl daemon-reload || die "systemctl daemon-reload failed"
  fi

  ensure_dir "$DROPIN_DIR" 755
  if [ "$MODE" = doh ]; then render_dropin_doh | put "$DROPIN" 644; else render_dropin_dot | put "$DROPIN" 644; fi
  {
    line "version=$VERSION"
    line "mode=$MODE"
    line "host=$V_HOST"
    line "zone=$V_ZONE"
    line "primary=$V_PRIMARY"
    line "fallback=$V_FALLBACK"
    line "trust_ca=$TRUST_CA"
  } >"$INFO"
  restart_resolved || die "systemd-resolved did not restart"
  IN_USE=1
  # After the restart, which restores the settings of each link that resolved had saved.
  if [ "$NM" = 1 ]; then nm_revert_links; fi

  if ! verify; then
    warn "the check failed: this machine does not get answers from $V_HOST yet"
    [ -z "$VERIFY_WHY" ] || warn "the last step that failed: $VERIFY_WHY"
    if [ "$VERIFY_STEP" = links ]; then
      warn "take the DNS server or the domains off that link or delegate in the program that configures it, then run install again"
    fi
    if [ "$VERIFY_STEP" = global ]; then
      warn "take that DNS setting out of the drop-in or boot option that makes it, then run install again"
    fi
    if [ "$VERIFY_STEP" = resolv ]; then
      warn "see what else listens on port 53 (ss -lntup) and what rewrites /etc/resolv.conf, then run install again"
    fi
    if [ "$VERIFY_STEP" = apps ]; then
      warn "see what else listens on 127.0.0.53 and the hosts line of /etc/nsswitch.conf, then run install again"
    fi
    # The code carries ca_pem for every zone (p6-ops 9.9), so it does not say which zones need it.
    if [ -n "$V_CA" ] && [ "$TRUST_CA" = 0 ] && [ "$VERIFY_STEP" = query ]; then
      warn "if the panel says this zone uses a private certificate, run again with --trust-ca to install it"
    fi
    exit 1
  fi
  INSTALL_ACTIVE=0
  say "ctrlz-linux: done. This machine now uses $V_HOST ($MODE), primary $V_PRIMARY, fallback $V_FALLBACK."
  [ "$TRUST_CA" = 0 ] ||
    say "The CA of your zone is trusted by the DNS client only; it is not in the system's certificate store."
  say "Remove it with: sudo sh ctrlz-linux.sh uninstall"
}

# One value of the info file of the install.
info_value() { sed -n "s/^$1=//p" "$INFO" | head -n 1; }

do_status() {
  if [ ! -f "$INFO" ]; then
    # The info file is written near the end: a run killed before it, or left by --keep, holds the CA and the token already.
    if [ -f "$MANIFEST" ]; then
      say "ctrlz-linux: an install did not finish; run uninstall to remove it"
      return 4
    fi
    say "ctrlz-linux: not installed"
    return 3
  fi
  say "ctrlz-linux: installed"
  # The info file holds the host and the two addresses, never the DoH path or the CA.
  cat "$INFO"
  if command -v resolvectl >/dev/null 2>&1; then
    resolvectl status 2>/dev/null | grep -E 'Protocols|DNS Servers|Current DNS Server|DNS Domain' || true
  fi
  if [ -f "$UNIT" ] && command -v systemctl >/dev/null 2>&1; then
    printf 'unit %s: ' "$UNIT_NAME"
    systemctl is-active "$UNIT_NAME" 2>/dev/null || true
  fi
  if [ -f "$UNIT2" ] && command -v systemctl >/dev/null 2>&1; then
    printf 'unit %s: ' "$UNIT_NAME2"
    systemctl is-active "$UNIT_NAME2" 2>/dev/null || true
  fi
  # In DoH mode the two clients are what resolved asks, so one that does not run is not an install that holds: the check
  # at the end of an install refuses it too.
  if [ "$(info_value mode)" = doh ]; then
    st_down=0
    for st_u in "$UNIT_NAME" "$UNIT_NAME2"; do
      systemctl is-active --quiet "$st_u" 2>/dev/null ||
        { warn "$st_u is not active; see: systemctl status $st_u"; st_down=1; }
    done
    [ "$st_down" = 0 ] || return 4
  fi
  # A network or a configuration that changed since the install can bring another server, so it is looked for every time.
  if command -v resolvectl >/dev/null 2>&1; then
    MODE=$(info_value mode)
    V_HOST=$(info_value host)
    V_PRIMARY=$(info_value primary)
    V_FALLBACK=$(info_value fallback)
    check_global || { warn "$VERIFY_WHY"; return 4; }
    st_links=$(competing_links) || { warn "cannot ask systemd-resolved about the links"; return 4; }
    if [ -n "$st_links" ]; then
      warn "$st_links has its own DNS server and a search or routing domain: queries go past Ctrl Z"
      return 4
    fi
  else
    check_resolv || { warn "$VERIFY_WHY"; return 4; }
  fi
  return 0
}

do_uninstall() {
  if [ ! -f "$MANIFEST" ]; then
    say "ctrlz-linux: nothing to remove"
    return 0
  fi
  if [ "$DRY" = 1 ]; then
    say "ctrlz-linux: dry run, this would be removed:"
    awk '{ a[NR] = $0 } END { for (i = NR; i > 0; i--) print a[i] }' "$MANIFEST"
    return 0
  fi
  undo || die "not everything could be removed"
  say "ctrlz-linux: removed"
}

# ---- main --------------------------------------------------------------------------------------------------------
# The record of an install is in a root-only directory: without root it reads as "nothing installed", so say so instead.
need_root() {
  if [ -z "$ROOT" ] && [ "$(id -u)" != 0 ]; then die "run it as root: sudo sh ctrlz-linux.sh $1"; fi
}

[ "$#" -ge 1 ] || usage
CMD=$1
shift
KEEP_REQ=0
for a in "$@"; do
  case "$CMD:$a" in
    install:--doh) MODE=doh ;;
    install:--trust-ca) TRUST_CA=1 ;;
    install:--link-stub) LINK_STUB=1 ;;
    install:--keep) KEEP_REQ=1 ;;
    install:--dry-run | uninstall:--dry-run) DRY=1 ;;
    *) usage ;;
  esac
done

case $CMD in
  install) do_install ;;
  status)
    need_root status
    do_status
    ;;
  uninstall)
    need_root uninstall
    do_uninstall
    ;;
  *) usage ;;
esac
