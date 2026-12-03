#!/bin/bash
# --backup, --restore and the skip paths of ../ctrlz-acme-renew against a scratch Docker volume. The live Caddy volume is never
# named, Caddy is never stopped (no case reaches an issuance), and the production lego state is compared before and after.
#
# Run as root on the server (Docker, the helper image of the script, /opt/ctrlz/deploy/compose/.env):
#   bash deploy/host/test/acme-volume-test.sh
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/acme-test-lib.sh"
load_hosts
[ -n "$PANEL" ] && [ -n "$ADMIN" ] && [ -n "$CLAIM" ] || { echo "the three host names are not in /opt/ctrlz/deploy/compose/.env" >&2; exit 2; }
new_volume || { echo "no scratch volume" >&2; exit 2; }
PROD_BEFORE=$(find /var/lib/ctrlz-acme/production -type f -printf '%p %s %T@\n' 2>/dev/null | sort | sha256sum)
renew() { run_renew vol:"$V" "$@"; }

PA=ctrlz-web-20261128000001
PB=ctrlz-web-20261203000009
echo "== a volume as the install leaves it: one pair, two snippets, an uploaded certificate of domain-apply, a file outside"
setpair $PA; setsnip "$PANEL" $PA; setsnip "$ADMIN" $PA
helper 'echo other >/data/ctrlz-tls/uploaded-by-admin.pem; echo VICTIM >/data/victim'
snap >"$T/s0"

echo "== backup"
expect_rc 0 "backup" renew -- --backup "$T/bk1"
expect_same "the backup holds the pair and the two snippets and nothing else" "$(ls -1 "$T/bk1" | tr '\n' ' ')" "$(printf '%s\n' "$PA.crt" "$PA.key" "$ADMIN.caddy" "$PANEL.caddy" | sort | tr '\n' ' ')"
expect_same "the backup directory is closed" "$(stat -c %u:%a "$T/bk1")" "0:700"
expect_rc 1 "backup into a directory that exists" renew -- --backup "$T/bk1"
expect_rc 1 "backup into a relative directory" renew -- --backup rel
expect_rc 1 "backup into a name that ends in a dot" renew -- --backup "$T/bkdot/."
if [ -e "$T/bkdot" ]; then bad "backup into a name that ends in a dot left a directory behind"; else ok "no directory was left behind by the dotted name"; fi

echo "== backup and restore wait for the lock of domain-apply, which writes the same directory"
LK=/opt/ctrlz/deploy/compose/.env.domain-apply.lock
( flock "$LK" sleep 6 ) &
sleep 1
t0=$(date +%s); expect_rc 0 "backup while domain-apply holds its lock" renew -- --backup "$T/bk5"; t1=$(date +%s)
[ $((t1 - t0)) -ge 3 ] && ok "  it waited for the lock" || bad "  it did not wait ($((t1 - t0)) s)"
wait
( flock "$LK" sleep 6 ) &
sleep 1
t0=$(date +%s); expect_rc 0 "restore while domain-apply holds its lock" renew -- --restore "$T/bk5"; t1=$(date +%s)
[ $((t1 - t0)) -ge 3 ] && ok "  it waited for the lock" || bad "  it did not wait ($((t1 - t0)) s)"
wait

echo "== restore puts the state back, removes what the backup does not hold, and follows no link"
helper "cd /data/ctrlz-tls
echo 'tls /data/ctrlz-tls/$PB.crt /data/ctrlz-tls/$PB.key' >'$PANEL.caddy'; cp '$PANEL.caddy' '$CLAIM.caddy'
echo NEW >$PB.crt; echo NEW >$PB.key
rm -f '$ADMIN.caddy'; ln -s /data/victim '$ADMIN.caddy'"
expect_rc 0 "restore" renew -- --restore "$T/bk1"
expect_same "the directory is as it was" "$(snap)" "$(cat "$T/s0")"
expect_same "the file a planted link pointed at is untouched" "$(helper 'cat /data/victim')" "VICTIM"
expect_rc 0 "restore twice" renew -- --restore "$T/bk1"

echo "== a backup of a volume with a planted link fails and leaves no half copy"
helper "cd /data/ctrlz-tls; rm -f $PA.key; ln -s /data/victim $PA.key"
expect_rc 1 "backup with a link under a safe name" renew -- --backup "$T/bk2"
[ ! -e "$T/bk2" ] && ok "  no directory was left" || bad "  $T/bk2 was left"
helper "cd /data/ctrlz-tls; rm -f $PA.key; echo KEY-$PA >$PA.key"
helper 'mv /data/ctrlz-tls /data/real-tls && ln -s real-tls /data/ctrlz-tls'
expect_rc 1 "backup when the TLS directory is a link" renew -- --backup "$T/bk3"
[ ! -e "$T/bk3" ] && ok "  no directory was left" || bad "  $T/bk3 was left"
helper 'rm /data/ctrlz-tls && mv /data/real-tls /data/ctrlz-tls'

echo "== a restore from a source it should not trust"
install -d -m 700 "$T/empty"
expect_rc 1 "restore from an empty directory" renew -- --restore "$T/empty"
install -d -m 700 "$T/bad"; echo x >"$T/bad/passwd"
expect_rc 1 "restore from a directory with a foreign name" renew -- --restore "$T/bad"
cp -a "$T/bk1" "$T/open"; chmod 777 "$T/open"
expect_rc 1 "restore from a directory others can write" renew -- --restore "$T/open"
ln -s "$T/bk1" "$T/link"
expect_rc 1 "restore from a link to a directory" renew -- --restore "$T/link"
expect_rc 1 "restore from a link to a directory, spelled with a trailing slash" renew -- --restore "$T/link/"
expect_rc 1 "restore from a directory spelled with a final dot" renew -- --restore "$T/bk1/."
expect_same "none of them changed the volume" "$(snap)" "$(cat "$T/s0")"

echo "== a restore refuses a snippet whose pair would be gone (an uploaded pair that domain-apply pruned)"
helper "cd /data/ctrlz-tls; echo 'tls /data/ctrlz-tls/wildcard.up1.crt /data/ctrlz-tls/wildcard.up1.key' >'$CLAIM.caddy'; echo C >wildcard.up1.crt; echo K >wildcard.up1.key"
expect_rc 0 "backup with a snippet that names an uploaded pair" renew -- --backup "$T/bk4"
helper "rm -f /data/ctrlz-tls/wildcard.up1.crt /data/ctrlz-tls/wildcard.up1.key"
snap >"$T/s4"
expect_rc 1 "restore of it, with the pair gone" renew -- --restore "$T/bk4"
expect_out "neither in the backup nor on the volume" "  it says which file"
expect_same "  nothing was written or removed" "$(snap)" "$(cat "$T/s4")"
helper "cd /data/ctrlz-tls; echo C >wildcard.up1.crt; echo K >wildcard.up1.key"
expect_rc 0 "restore of it, with the pair still on the volume" renew -- --restore "$T/bk4"
helper "rm -f /data/ctrlz-tls/wildcard.up1.crt /data/ctrlz-tls/wildcard.up1.key '/data/ctrlz-tls/$CLAIM.caddy'"

echo "== a run that must skip, on the scratch volume with the real CA word"
setsnip "$PANEL" $PA; setsnip "$ADMIN" $PA; setsnip "$CLAIM" $PB
snap >"$T/before"
expect_rc 1 "snippets that name different pairs" renew
expect_out "skipped" "  it says skipped"
expect_same "  nothing was written" "$(snap)" "$(cat "$T/before")"
helper "rm -f '/data/ctrlz-tls/$CLAIM.caddy'"
snap >"$T/before"
expect_rc 1 "the claim snippet is missing" renew
expect_out "skipped" "  it says skipped"
expect_same "  nothing was written" "$(snap)" "$(cat "$T/before")"
( flock /run/ctrlz-acme.lock sleep 8 ) &
sleep 1
expect_rc 1 "another run holds the lock" renew
expect_out "another run holds the lock" "  it says so"
wait

echo "== a scratch volume never orders from the real CA, and never touches the production state"
expect_rc 1 "a first installation on the scratch volume" renew first:1 dir:"$T/lego"
expect_out "does not order from the real CA" "  it says so"
[ ! -e /var/lib/ctrlz-acme/caddy-stopped ] && ok "  caddy was not stopped" || bad "  the stop marker exists"
expect_same "  the production lego state is as it was" "$(find /var/lib/ctrlz-acme/production -type f -printf '%p %s %T@\n' 2>/dev/null | sort | sha256sum)" "$PROD_BEFORE"

finish
