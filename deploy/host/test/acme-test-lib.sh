#!/bin/bash
# Helpers of the tests of ../ctrlz-acme-renew. Sourced by acme-args-test.sh and acme-volume-test.sh, never run alone.
#
# The tests run on the server, as root, and only ever against a SCRATCH Docker volume that they create and remove: the lib
# refuses the name of the live Caddy volume. They need the helper image of the script (read from the script itself, so there is
# one place that names it), flock, and for the volume tests Docker and the env file of the server's layout (the three host
# names). acme-layout-test.sh needs no server: it runs a copy of the script against a tree and stubs of its own.
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
RENEW=${RENEW:-$HERE/../ctrlz-acme-renew}
[ -f "$RENEW" ] || { echo "no script at $RENEW" >&2; exit 2; }
V=${TEST_VOLUME:-ctrlz-acme-scratch-$$}
case "$V" in ctrlz_caddy_data | "") echo "refusing the live volume" >&2; exit 2 ;; esac
HELPER=$(sed -n "s/^HELPER='\([^']*\)'.*/\1/p" "$RENEW")
[ -n "$HELPER" ] || { echo "the helper image is not named in $RENEW" >&2; exit 2; }
T=$(mktemp -d /tmp/ctrlz-acme-test.XXXXXXXX) || exit 2
chmod 700 "$T"

# The env file and the domain-apply lock of the layout this server is on, as the script decides it: current means a release.
ENVF=/opt/ctrlz/deploy/compose/.env
[ ! -L /opt/ctrlz/current ] || ENVF=/etc/ctrlz/compose.env
APPLY_LK=$ENVF.domain-apply.lock
# The same plain-line read the script makes; the tests carry no host name of their own.
envv() { sed -n "s/^$1=//p" "$ENVF" | head -n1; }
load_hosts() { PANEL=$(envv CTRLZ_PANEL_HOST); ADMIN=$(envv CTRLZ_ADMIN_HOST); CLAIM=$(envv CLAIM_HOST); }

# Only a test that made a scratch volume removes one: the container-free tests call no Docker at all, not even on their way out.
MADE_VOLUME=0
cleanup_test() { [ "$MADE_VOLUME" = 0 ] || docker volume rm -f "$V" >/dev/null 2>&1; rm -rf -- "$T"; }
trap cleanup_test EXIT

PASS=0; FAILN=0
ok() { PASS=$((PASS + 1)); echo "ok   $*"; }
bad() { FAILN=$((FAILN + 1)); echo "FAIL $*"; }
# expect_rc <want> <label> <command...>: runs the command, keeps its output in OUT, compares the exit status.
OUT=""
expect_rc() {
  local want label rc
  want=$1; label=$2; shift 2
  OUT=$("$@" 2>&1); rc=$?
  if [ "$rc" = "$want" ]; then ok "$label (rc=$rc)"; else bad "$label: rc=$rc, wanted $want"; printf '%s\n' "$OUT" | head -n 5 | cut -c1-200; fi
}
expect_out() { # expect_out <fixed text> <label>: the text is in the output of the last expect_rc
  if printf '%s' "$OUT" | grep -qF -- "$1"; then ok "$2"; else bad "$2: \"$1\" is not in the output"; fi
}
expect_same() { # expect_same <label> <a> <b>
  if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: \"$2\" differs from \"$3\""; fi
}
finish() { echo "passed $PASS, failed $FAILN"; [ "$FAILN" = 0 ]; }

# run_renew [setting:value ...] [-- args...]: the script under test, with settings added to its environment. The settings are
# words of the form name:value (server, vol, dir, first, force, allow) so that no test line has the shape of a command with an
# environment; this is the one place that gives a command one (the lint of the environment lists the line, see
# internal/lint/secretenv_test.go). The values are test paths, a test CA address and switches, never a credential.
run_renew() {
  local vars=() k v
  while [ "$#" -gt 0 ] && [ "$1" != -- ]; do
    k=${1%%:*}; v=${1#*:}
    case "$k" in
      server) vars+=("CTRLZ_ACME_SERVER=$v") ;;
      vol) vars+=("CTRLZ_TLS_VOLUME=$v") ;;
      dir) vars+=("CTRLZ_ACME_DIR=$v") ;;
      first) vars+=("CTRLZ_ACME_FIRST=$v") ;;
      force) vars+=("CTRLZ_ACME_FORCE=$v") ;;
      allow) vars+=("CTRLZ_ACME_ALLOW_UNTRUSTED_LIVE=$v") ;;
      *) echo "run_renew: unknown setting $k" >&2; return 2 ;;
    esac
    shift
  done
  [ "$#" -eq 0 ] || shift
  env CTRLZ_TEST=1 "${vars[@]}" bash "$RENEW" "$@"
}

# ---- the scratch volume, as uid 65532 like the script's own helper -----------------------------------------------------------
new_volume() {
  MADE_VOLUME=1
  docker volume rm -f "$V" >/dev/null 2>&1
  docker volume create "$V" >/dev/null || return 1
  docker run --pull never --rm --entrypoint sh -v "$V:/data" "$HELPER" -c 'chown 65532:65532 /data' </dev/null
}
helper() { # helper <sh script>: runs as 65532 with the volume as /data
  docker run --pull never --rm -i --network none --user 65532:65532 --entrypoint sh -v "$V:/data" "$HELPER" -c "$1" </dev/null
}
snap() { # every entry of the TLS directory with a short hash of its content (a link shows as itself)
  helper 'cd /data/ctrlz-tls 2>/dev/null || exit 0; for f in .[!.]* *; do { [ -e "$f" ] || [ -L "$f" ]; } || continue; echo "$f $(cat "$f" 2>/dev/null | md5sum | cut -c1-8)"; done'
}
setsnip() { helper "umask 077; mkdir -p -m 700 /data/ctrlz-tls; cd /data/ctrlz-tls; echo 'tls /data/ctrlz-tls/$2.crt /data/ctrlz-tls/$2.key' > '$1.caddy'"; }
setpair() { helper "umask 077; mkdir -p -m 700 /data/ctrlz-tls; cd /data/ctrlz-tls; echo CERT-$1 > '$1.crt'; echo KEY-$1 > '$1.key'"; }
