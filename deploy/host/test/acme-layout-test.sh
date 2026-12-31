#!/bin/bash
# The whole of ../ctrlz-acme-renew in both layouts of the panel host, against a host tree and stubs of its own: the old hand-made
# one, the release one, the states in which the script must stand aside or cannot tell, and runs that are cut in the middle.
#
# No Docker, no root, no network and nothing of the machine it runs on: a COPY of the script is made whose directories and
# search path point into a temporary directory, and docker, systemctl, flock, curl, ss and logger are stubs found first there.
# openssl is real (a test CA of the run), except for s_client, which answers for the stub caddy. The volume scripts themselves
# run only in acme-volume-test.sh, on a real volume: here the stub answers their read, write, list and remove.
#
# Run (bash, openssl, GNU coreutils and findutils):   bash deploy/host/test/acme-layout-test.sh [release.yml]
# The argument is a release.yml as a release build writes it (the Go test internal/lint passes one rendered from this tree's
# docker-compose.yml); without it the test writes the same shape by hand.
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/acme-test-lib.sh"

REAL_SSL=$(command -v openssl) || { echo "no openssl" >&2; exit 2; }
H=$T/host
S=$T/renew
REL=$H/opt/ctrlz/releases/20261223.1
OLD=$H/opt/ctrlz/deploy/compose
MARKFILE=$H/var/lib/ctrlz-acme/caddy-stopped
ADOPT=$H/var/lib/ctrlz-ops/adopt.json
TLS=$T/vol/ctrlz-tls
OPEN='{"run":"r1","started_at":"2026-12-23T01:20:00Z","stopped_at":"2026-12-23T01:21:00Z","result":"","finished_at":""}'

# ---- the copy under test ---------------------------------------------------------------------------------------------------
sed -e "s|^OPT_DIR=.*|OPT_DIR=$H/opt/ctrlz|" -e "s|^ETC_DIR=.*|ETC_DIR=$H/etc/ctrlz|" -e "s|^OPS_DIR=.*|OPS_DIR=$H/var/lib/ctrlz-ops|" \
  -e "s|^BOOT_RULE=.*|BOOT_RULE=$H/etc/systemd/ctrlz-adopt.conf|" -e "s|^RUN_DIR=.*|RUN_DIR=$H/run|" -e "s|^CA_BUNDLE=.*|CA_BUNDLE=$T/pki/ca.crt|" \
  -e "s|^STATE_DIR=.*|STATE_DIR=$H/var/lib/ctrlz-acme|" -e "s|^export PATH=.*|PATH=$T/bin:/usr/local/bin:/usr/bin:/bin|" "$RENEW" >"$S"
# Fail before anything runs if one line was not rewritten: the copy would then look at the real host.
for want in "OPT_DIR=$H/" "ETC_DIR=$H/" "OPS_DIR=$H/" "BOOT_RULE=$H/" "RUN_DIR=$H/" "CA_BUNDLE=$T/" "STATE_DIR=$H/" "PATH=$T/bin:"; do
  grep -qF -- "$want" "$S" || { echo "the script has no line to rewrite for $want" >&2; exit 2; }
done
if grep -v '^[[:space:]]*#' "$S" | sed "s|$T[^\"' ]*||g" | grep -qE '/opt/ctrlz|/etc/ctrlz|/var/lib/ctrlz|/etc/systemd|[ ">=]/run/'; then
  echo "the script names a host path outside its constants" >&2; exit 2
fi
RENEW=$S

# ---- the stubs -------------------------------------------------------------------------------------------------------------
mkdir -p "$T/bin" "$T/pki"
stub() { { printf '#!/bin/bash\nT=%q\n' "$T"; cat; } >"$T/bin/$1"; chmod 755 "$T/bin/$1"; }
stub logger <<'STUB'
exit 0
STUB
stub ss <<'STUB'
exit 0
STUB
stub curl <<'STUB'
printf 'HTTP/2 200\r\ndate: %s\r\n\r\n' "$(date -u '+%a, %d %b %Y %H:%M:%S GMT')"
STUB
stub systemctl <<'STUB'
echo "$*" >>"$T/systemctl.calls"
case "$1" in is-active) exit 1 ;; *) exit 0 ;; esac
STUB
# fd 7 is the host lock. "host-busy" refuses it; "opens-while-waiting" holds a state file that appears while the run waits.
stub flock <<'STUB'
case "$*" in
  *" 7")
    echo host >>"$T/flock.calls"
    [ ! -f "$T/opens-while-waiting" ] || cp "$T/opens-while-waiting" "$T/host/var/lib/ctrlz-ops/adopt.json"
    [ ! -e "$T/host-busy" ] ;;
  *) exit 0 ;;
esac
STUB
{ printf '#!/bin/bash\nT=%q\nREAL_SSL=%q\n' "$T" "$REAL_SSL"; cat <<'STUB'
[ "$1" = s_client ] || exec "$REAL_SSL" "$@"
[ "$(cat "$T/caddy.state")" = running ] || exit 1
while [ $# -gt 1 ]; do [ "$1" != -servername ] || name=$2; shift; done
crt=$(sed -n 's|^tls /data/ctrlz-tls/\([^ ]*\.crt\) .*|\1|p' "$T/vol/ctrlz-tls/$name.caddy" 2>/dev/null)
[ -n "$crt" ] && cat "$T/vol/ctrlz-tls/$crt"
STUB
} >"$T/bin/openssl"
chmod 755 "$T/bin/openssl"
stub docker <<'STUB'
verb=$1
if [ "$verb" != run ]; then echo "$*" >>"$T/docker.calls"; fi
case "$verb" in
  ps) [ -e "$T/no-caddy" ] || echo cid0001 ;;
  inspect) if [ "$(cat "$T/caddy.state")" = running ]; then echo true; else echo false; fi ;;
  stop) echo stopped >"$T/caddy.state" ;;
  start | restart) echo running >"$T/caddy.state" ;;
  run)
    args=("$@"); i=0; mount=""; at=-1
    while [ "$i" -lt "${#args[@]}" ]; do
      case "${args[$i]}" in
        -v) mount=${args[$((i + 1))]} ;;
        -c) at=$i; break ;;
        -d) echo "${args[$((i + 1))]}" >>"$T/lego.names" ;;
      esac
      i=$((i + 1))
    done
    [ ! -f "$T/opens-during-run" ] || cp "$T/opens-during-run" "$T/host/var/lib/ctrlz-ops/adopt.json"
    if [ "$at" -lt 0 ]; then # lego
      echo lego >>"$T/docker.calls"
      dir=${mount%:/acme}
      mkdir -p "$dir/certificates"
      cp "$T/pki/good.crt" "$dir/certificates/ctrlz-web.crt"
      cp "$T/pki/good.key" "$dir/certificates/ctrlz-web.key"
      [ ! -f "$T/signal" ] || kill "-$(cat "$T/signal")" "$(cat "$T/pid")"
      exit 0
    fi
    echo "${args[$((at - 1))]}" >>"$T/helper.images"
    script=${args[$((at + 1))]}; name=${args[$((at + 3))]:-}; d=$T/vol/ctrlz-tls
    case "$script" in
      *'head -c "$max" "$f"'*) [ -f "$d/$name" ] || exit 66; cat "$d/$name" ;;
      *'mktemp "$d/.tmp-'*) mkdir -p "$d"; cat >"$d/$name" ;;
      *'keep=$1'*) exit 0 ;;
      *'rm -f -- "$d/$n"'*) rm -f -- "$d/$name" ;;
      *'ls -1A "$d"'*) ls -1A "$d" 2>/dev/null ;;
      *) echo "stub: an unknown volume script" >&2; exit 90 ;;
    esac ;;
esac
STUB

# ---- the certificates: one the host trusts, for the names of both layouts, and one it does not (which makes it due) ---------
# A config file and no -subj: Git Bash would read a leading slash as a path.
cat >"$T/pki/req.cnf" <<'CNF'
[req]
prompt = no
distinguished_name = dn
x509_extensions = ca
[dn]
CN = test
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign
[leaf]
basicConstraints = CA:FALSE
extendedKeyUsage = serverAuth
subjectAltName = DNS:panel.old.test,DNS:admin.old.test,DNS:claim.old.test,DNS:panel.new.test,DNS:admin.new.test,DNS:claim.new.test
CNF
newkey() { "$REAL_SSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }
make_ca() { newkey "$T/pki/$1.key" && "$REAL_SSL" req -x509 -new -config "$T/pki/req.cnf" -key "$T/pki/$1.key" -days 400 -out "$T/pki/$1.crt" 2>/dev/null; }
make_leaf() { # <name> <ca> <serial>
  newkey "$T/pki/$1.key" && "$REAL_SSL" req -new -config "$T/pki/req.cnf" -key "$T/pki/$1.key" -out "$T/pki/$1.csr" 2>/dev/null &&
    "$REAL_SSL" x509 -req -in "$T/pki/$1.csr" -CA "$T/pki/$2.crt" -CAkey "$T/pki/$2.key" -set_serial "$3" -days 90 \
      -extfile "$T/pki/req.cnf" -extensions leaf -out "$T/pki/$1.crt" 2>/dev/null
}
make_ca ca && make_ca other && make_leaf good ca 11 && make_leaf foreign other 12 || { echo "no test certificates" >&2; exit 2; }

# ---- the two host trees ------------------------------------------------------------------------------------------------------
SERVED=ctrlz-web-20261203010203
fresh_host() {
  rm -rf "$H" "$T/vol" "$T"/docker.calls "$T"/helper.images "$T"/lego.names "$T"/systemctl.calls "$T"/flock.calls "$T"/signal \
    "$T"/host-busy "$T"/no-caddy "$T"/opens-while-waiting "$T"/opens-during-run
  mkdir -p "$H/opt/ctrlz" "$H/etc/ctrlz" "$H/etc/systemd" "$H/var/lib/ctrlz-ops" "$H/var/lib/ctrlz-acme" "$H/run" "$TLS"
  echo running >"$T/caddy.state"
}
names_env() { printf '%s=%s\n' CTRLZ_ENV_FORMAT_3 1 CTRLZ_PANEL_HOST "panel.$1.test" CTRLZ_ADMIN_HOST "admin.$1.test" CLAIM_HOST "claim.$1.test" >"$2"; }
add_old() { mkdir -p "$OLD"; : >"$OLD/docker-compose.yml"; names_env old "$OLD/.env"; }
RELEASE_YML=${1:-}
add_release() {
  mkdir -p "$REL/deploy/compose"
  : >"$REL/deploy/compose/docker-compose.yml"
  if [ -n "$RELEASE_YML" ]; then cp "$RELEASE_YML" "$REL/deploy/compose/release.yml"
  else
    printf 'services:\n  caddy:\n    image: ctrlz/caddy:20261223.1\n  caddy-init:\n    image: ctrlz/busybox:20261223.1\n    pull_policy: never\n  web:\n    image: ctrlz/web:20261223.1\n' >"$REL/deploy/compose/release.yml"
  fi
  names_env "${1:-new}" "$H/etc/ctrlz/compose.env"
  ln -s "$REL" "$H/opt/ctrlz/current"
}
serve() { # <good|foreign> <old|new>: the pair and the three snippets of that layout's names
  cp "$T/pki/$1.crt" "$TLS/$SERVED.crt"; cp "$T/pki/$1.key" "$TLS/$SERVED.key"
  local h
  for h in panel admin claim; do echo "tls /data/ctrlz-tls/$SERVED.crt /data/ctrlz-tls/$SERVED.key" >"$TLS/$h.$2.test.caddy"; done
}
old_host() { fresh_host; add_old; serve "$1" old; }
release_host() { fresh_host; add_old; add_release; serve "$1" new; } # the old tree stays seven days after a conversion
calls() { cat "$T/docker.calls" 2>/dev/null; }
did() { calls | grep -cE "^($1)( |$)"; }
snapshot() { (cd "$TLS" && cksum ./* 2>/dev/null; cat "$T/caddy.state"); }
untouched() { expect_same "  no Docker call" "$(calls; cat "$T/helper.images" 2>/dev/null)" ""; }
# The run's own shell is the one a stub signals, so its pid is written down before the script takes its place.
run_in_own_shell() { bash -c 'echo $$ >"$1"; exec bash "$2"' run "$T/pid" "$S"; }

echo "== not due: each layout reads its own names, lock and helper image"
# catches: an env file, lock name or helper image of the other layout; a run that stops caddy when nothing is due
old_host good
expect_rc 0 "old layout" run_renew
expect_out "not due" "  it says so"
expect_same "  the helper is the pinned image" "$(sort -u "$T/helper.images")" "$HELPER"
expect_same "  the domain-apply lock beside the old .env" "$([ -e "$OLD/.env.domain-apply.lock" ] && echo yes)" "yes"
expect_same "  caddy was left alone" "$(did 'stop|start|restart')" "0"
expect_same "  the host lock names the run" "$(cat "$H/run/ctrlz-host.lock")" "ctrlz-acme-renew run"
release_host good
expect_rc 0 "release layout beside the old tree that is left over" run_renew
expect_out "not due" "  it says so"
# catches: the pinned digest reference on a release, whose loaded images have no digest
expect_same "  the helper is the release's local caddy-init image" "$(sort -u "$T/helper.images" | grep -cE '^ctrlz/busybox:[A-Za-z0-9._-]+$')/$(sort -u "$T/helper.images" | grep -c .)" "1/1"
expect_same "  the domain-apply lock beside compose.env" "$([ -e "$H/etc/ctrlz/compose.env.domain-apply.lock" ] && echo yes)" "yes"
expect_same "  and not beside the old .env" "$([ -e "$OLD/.env.domain-apply.lock" ] && echo yes || echo no)" "no"

echo "== due: an issuance stops and starts the caddy of the project, in both layouts"
# catches: a Compose call that needs a file of one layout; names of the other layout given to lego or to the snippets
for lay in old new; do
  if [ "$lay" = old ]; then old_host foreign; else release_host foreign; fi
  expect_rc 0 "$lay: issuance" run_renew
  expect_out "installed: ctrlz-web-" "  it installed a pair"
  expect_same "  lego ordered the three names of this layout" "$(tr '\n' ' ' <"$T/lego.names")" "panel.$lay.test admin.$lay.test claim.$lay.test "
  expect_same "  caddy stopped, then started, by its container" "$(calls | grep -E '^(stop|start|restart|compose) ' | tr '\n' ',')" "stop -t 10 cid0001,start cid0001,"
  expect_same "  found by the labels of the project and the service" "$(calls | grep '^ps ' | head -n1 | grep -cE 'project=ctrlz .*service=caddy .*oneoff=False')" "1"
  expect_same "  no stop marker and caddy running" "$([ -e "$MARKFILE" ] && echo marker)$(cat "$T/caddy.state")" "running"
  expect_same "  the three snippets name one new pair" "$(cat "$TLS"/{panel,admin,claim}."$lay".test.caddy | sort -u | grep -vc "$SERVED")" "1"
done
release_host foreign
mkdir -p "$H/var/lib/ctrlz-acme/production/certificates"
cp "$T/pki/good.crt" "$H/var/lib/ctrlz-acme/production/certificates/ctrlz-web.crt"
cp "$T/pki/good.key" "$H/var/lib/ctrlz-acme/production/certificates/ctrlz-web.key"
expect_rc 0 "release: lego's copy is valid, so it is installed again with a restart and no order" run_renew
expect_same "  one restart, no lego" "$(did restart)/$(did lego)" "1/0"

echo "== the layout cannot be told: one line, nothing touched"
# catches: a fall back to the other layout, or a guess between two
cannot_tell() { # <label> <text of the reason>
  local before; before=$(snapshot)
  expect_rc 1 "$1" run_renew
  expect_out "cannot tell which layout this host is on" "  it says so"
  expect_out "$2" "  and why"
  expect_same "  in one error line" "$(printf '%s\n' "$OUT" | grep -c ERROR)" "1"
  untouched
  expect_same "  the volume and caddy are as they were" "$(snapshot)" "$before"
}
release_host foreign; rm "$H/etc/ctrlz/compose.env"
cannot_tell "current without compose.env" "compose.env is not"
release_host foreign; rm "$REL/deploy/compose/release.yml"; : >"$REL/release.yml"
cannot_tell "a release with release.yml at its root only" "no release with deploy/compose/release.yml"
release_host foreign; rm -rf "$REL"
cannot_tell "current leads nowhere" "no release with deploy/compose/release.yml"
old_host foreign; mkdir "$H/opt/ctrlz/current"
cannot_tell "current is a directory" "is not a link"
release_host foreign; printf 'services:\n  caddy-init:\n    image: other/thing:1\n' >"$REL/deploy/compose/release.yml"
cannot_tell "a release.yml with no local caddy-init image" "names no local caddy-init image"
old_host foreign; names_env new "$H/etc/ctrlz/compose.env"
cannot_tell "compose.env without current" "current is not"
old_host foreign; echo '{"result":"adopted","finished_at":"2026-12-23T01:30:00Z"}' >"$ADOPT"
cannot_tell "adopted, and no current: the old tree is not what ran last" "was converted"
fresh_host
cannot_tell "neither tree" "there is neither"
old_host foreign; rm "$OLD/.env"
cannot_tell "an old tree with no .env" "there is neither"
# catches: a recovery that needs the layout, and so leaves the web server down
old_host good; rm "$OLD/.env"; : >"$MARKFILE"; echo stopped >"$T/caddy.state"
expect_rc 0 "--recover where the layout cannot be told" run_renew -- --recover
expect_same "  starts caddy and drops the marker" "$([ -e "$MARKFILE" ] && echo marker)$(cat "$T/caddy.state")" "running"

echo "== while the panel is being converted: nothing is done, and it says so"
# catches: a run that renews, recovers or arms the timer in the middle of a conversion
stands_aside() { # <label> <want rc> [-- args]
  local before label=$1 want=$2; shift 2
  before=$(snapshot)
  expect_rc "$want" "$label" run_renew "$@"
  expect_out "nothing done:" "  it says so"
  untouched
  expect_same "  the volume and caddy are as they were" "$(snapshot)" "$before"
  expect_same "  the renew timer was not started" "$(grep -c '^start ' "$T/systemctl.calls" 2>/dev/null)" ""
}
old_host foreign; echo "$OPEN" >"$ADOPT"
stands_aside "an open run, before the commit" 0
expect_same "  the host lock was not waited for" "$(cat "$T/flock.calls" 2>/dev/null)" ""
release_host foreign; echo '{"run":"r1","started_at":"x","result":"adopted","finished_at":""}' >"$ADOPT"
stands_aside "committed, its finish not done" 0
old_host foreign; echo '{"run":"r1","result":"reverted","finished_at":"pending"}' >"$ADOPT"
stands_aside "a finished_at that is no time" 0
old_host foreign; : >"$H/etc/systemd/ctrlz-adopt.conf"
stands_aside "the boot rule with no state file" 0
old_host foreign; printf '{"run":' >"$ADOPT"
stands_aside "a state file that cannot be read fails the run" 1
old_host foreign; echo "$OPEN" >"$ADOPT"; touch -d '2 days ago' "$ADOPT"
stands_aside "a run open for two days fails the run" 1
old_host foreign; echo "$OPEN" >"$T/opens-while-waiting"
stands_aside "a run that opens while this one waits for the host lock" 0
old_host foreign; echo "$OPEN" >"$ADOPT"; : >"$MARKFILE"; echo stopped >"$T/caddy.state"
stands_aside "--recover leaves caddy and the marker to the conversion" 0 -- --recover
expect_same "  the marker stays" "$([ -e "$MARKFILE" ] && echo yes)" "yes"
old_host foreign; echo "$OPEN" >"$ADOPT"
stands_aside "--backup is refused" 1 -- --backup "$T/kit"
expect_same "  no kit" "$([ -e "$T/kit" ] && echo there || echo none)" "none"
release_host foreign; echo '{"finished_at":""}' >"$H/var/lib/ctrlz-ops/restore.json"
stands_aside "an open restore" 1
# catches: a --restore that asks only before it waits for the host lock, and then writes under an open conversion
old_host foreign; echo "$OPEN" >"$T/opens-while-waiting"; : >"$MARKFILE"; echo stopped >"$T/caddy.state"
stands_aside "--restore, a run that opens while it waits for the host lock" 1 -- --restore "$T/kit"
expect_same "  the marker stays" "$([ -e "$MARKFILE" ] && echo yes)" "yes"
# catches: a finished run or restore that still holds the script off for ever
old_host good; echo '{"run":"r1","result":"reverted","finished_at":"2026-12-23T01:40:00Z"}' >"$ADOPT"
expect_rc 0 "a finished way back: the old layout renews again" run_renew
expect_out "not due" "  it says so"
release_host good; echo '{"run":"r1","result":"adopted","finished_at":"2026-12-23T01:40:00.5+03:30"}' >"$ADOPT"
echo '{"finished_at":"2026-12-24T01:00:00Z"}' >"$H/var/lib/ctrlz-ops/restore.json"
expect_rc 0 "a finished conversion and a finished restore" run_renew
expect_out "not due" "  it says so"

echo "== the host lock is held by another command"
# catches: caddy stopped or the volume written while an upgrade or a backup holds the host
old_host foreign; : >"$T/host-busy"
expect_rc 1 "a due renewal is skipped, loudly" run_renew
expect_out "the host is busy" "  it says so"
expect_same "  nothing stopped, nothing ordered" "$(did 'stop|start|restart|lego')" "0"
old_host good; : >"$T/host-busy"
expect_rc 0 "a run with nothing to change is no failure" run_renew
# catches: a recovery that starts caddy under a command that stopped the stack, from the run or from the stop step of its unit
for lay in old new; do
  if [ "$lay" = old ]; then old_host good; else release_host good; fi
  : >"$MARKFILE"; echo stopped >"$T/caddy.state"; : >"$T/host-busy"
  expect_rc 1 "$lay: a stop marker while another command holds the host" run_renew
  expect_out "the host is busy" "  it says so"
  expect_same "  caddy was not started" "$(did 'start|restart')" "0"
  expect_rc 0 "  --recover, as the stop step of that run" run_renew -- --recover
  expect_out "left to the command that holds it" "  it says so"
  expect_same "  caddy is still down, by that command's leave, and the marker stays" "$(did 'start|restart')/$([ -e "$MARKFILE" ] && echo marker)" "0/marker"
  rm "$T/host-busy"
  expect_rc 0 "  the next run has the host and recovers" run_renew
  expect_same "  caddy is up and the marker gone" "$([ -e "$MARKFILE" ] && echo marker)$(cat "$T/caddy.state")" "running"
done
# catches: a run without the host lock that arms the timer of a conversion that was opened while the run was under way
old_host good; : >"$T/host-busy"; echo "$OPEN" >"$T/opens-during-run"
expect_rc 0 "a run without the host lock, a conversion opens while it reads the volume" run_renew
expect_same "  the renew timer was not started" "$(grep -c '^start ' "$T/systemctl.calls" 2>/dev/null)" ""
# catches: a --recover that asks only before it waits for the host lock, and then starts caddy or the timer under a conversion
# that the holder opened meanwhile (whether the wait won the lock or not)
for holder in gone there; do
  old_host good; : >"$MARKFILE"; : >"$H/run/ctrlz-acme.host-busy"; echo stopped >"$T/caddy.state"; echo "$OPEN" >"$T/opens-while-waiting"
  [ "$holder" = gone ] || : >"$T/host-busy"
  expect_rc 0 "--recover, a run that opens while it waits for the host lock (holder $holder)" run_renew -- --recover
  expect_out "nothing done:" "  it says so"
  expect_same "  caddy was not started" "$(did 'start|restart')" "0"
  expect_same "  the marker stays" "$([ -e "$MARKFILE" ] && echo yes)" "yes"
  expect_same "  the renew timer was not started" "$(grep -c '^start ' "$T/systemctl.calls" 2>/dev/null)" ""
done
# catches: a --recover that waits for the host lock on its own, after a kill or a boot, while a long command holds it
old_host good; : >"$MARKFILE"; echo stopped >"$T/caddy.state"; : >"$T/host-busy"
expect_rc 0 "--recover with no skipped run before it starts caddy, whoever holds the host" run_renew -- --recover
expect_same "  caddy is up and the marker gone" "$([ -e "$MARKFILE" ] && echo marker)$(cat "$T/caddy.state")" "running"

echo "== no caddy container"
old_host foreign; : >"$T/no-caddy"
expect_rc 1 "a due renewal with no caddy to start again" run_renew
expect_out "no caddy container" "  it says so"
expect_same "  nothing ordered, no marker" "$(did lego)$([ -e "$MARKFILE" ] && echo marker)" "0"

echo "== an interrupted run never leaves the web server down, in both layouts"
# catches: a trap or a recovery that does not start the caddy of this layout again
for lay in old new; do
  if [ "$lay" = old ]; then old_host foreign; else release_host foreign; fi
  echo TERM >"$T/signal"
  expect_rc 143 "$lay: stopped while lego runs" run_in_own_shell
  expect_same "  the trap started caddy and dropped the marker" "$([ -e "$MARKFILE" ] && echo marker)$(cat "$T/caddy.state")" "running"
  expect_same "  the snippets still name the served pair" "$(cat "$TLS"/{panel,admin,claim}."$lay".test.caddy | sort -u | grep -c "$SERVED")" "1"
  if [ "$lay" = old ]; then old_host foreign; else release_host foreign; fi
  echo KILL >"$T/signal"
  expect_rc 137 "$lay: killed while lego runs" run_in_own_shell
  expect_same "  caddy is down and the marker says who did it" "$([ -e "$MARKFILE" ] && echo marker)$(cat "$T/caddy.state")" "markerstopped"
  rm "$T/signal"
  expect_rc 0 "  --recover, as the unit and the boot run it" run_renew -- --recover
  expect_same "  caddy is up and the marker gone" "$([ -e "$MARKFILE" ] && echo marker)$(cat "$T/caddy.state")" "running"
done
# A power cut in the old layout, and the conversion happens before anything recovers. It keeps the host names.
old_host foreign; echo KILL >"$T/signal"
run_in_own_shell >/dev/null 2>&1
rm "$T/signal"; add_release old
expect_rc 0 "a marker of the old layout, recovered on the release" run_renew -- --recover
expect_same "  caddy is up" "$([ -e "$MARKFILE" ] && echo marker)$(cat "$T/caddy.state")" "running"

finish
