#!/bin/sh
# The restore, end to end, on the real Compose stack (T-353, p7-admin-ops 9.6 and 9.10): `backup init`, the WAL, base and
# ClickHouse runs, `restore rehearse --here` with all ten checks ok, and `restore full --to`, with the rows and facts checked
# afterwards. It then damages the database and takes the documented way back (content/*/tech/restore.mdx): the end of the WAL,
# then the time. Last it plays a new server that has nothing of the old one but a copy of the repository, and takes the same way
# there, once as the restore guide says and once as the compromise guide says for a stolen server (--last), and ends by starting
# the repository again with `backup init --new` and restoring from the new one. The copy of the new server is the one the off-site
# pull of p7-admin-ops 9.5 makes, from a second root directory over a real sshd on the loopback address; the pull is cut once and
# run again, and the pull key is tried for what it must refuse. Then `restore tenant` (9.9) brings back what one customer removed,
# and that customer's purged account (--undo-erasure), while a second customer is compared row by row and in what the API answers.
# The fake runners of the Go tests cannot prove what this does: the verbs of host-backup.sh and host-rehearsal.sh, the gate, rrsync
# and rsync of the pull, a recovery PostgreSQL that starts, the WAL feeder through its bind mount, the promotion at a point in time,
# the replay of the facts and the end test of the stack. It ends with the key commands of the host (p7-admin-ops 10.10.9): `keys
# status`, `rekey` and `keys declare-lost` on the running stack, whose verbs, one-off containers, database logins and recreated
# services no fake can prove.
#
# The installer is not part of it (the VM lab covers it): the release tree, compose.env, the trust directory and the secrets are
# laid out by hand where an install puts them. It writes /opt/ctrlz, /etc/ctrlz, /srv/ctrlz, /var/lib/ctrlz-ops,
# /var/backups/ctrlz and the Compose project `ctrlz`, so it runs only on a throw-away CI runner and refuses a machine that has
# any of them.
#
#   CTRLZ_CI=1 sh scripts/compose-restore-e2e.sh    after ctrlz/panel:dev is built; needs Go, Node, sudo, sshd and rsync; Ubuntu 24.04
set -eu
fail() { echo "restore-e2e: $*" >&2; exit 1; }
[ "${CTRLZ_CI:-}" = 1 ] || fail "only on a CI runner (CTRLZ_CI=1): it writes /opt/ctrlz, /etc/ctrlz, /srv/ctrlz and /var/backups/ctrlz"
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"

# The tools are built as the CI user, whose Go caches they are; everything else needs root, as on a panel.
if [ "$(id -u)" != 0 ]; then
  built=$(mktemp -d)
  CGO_ENABLED=0 go build -trimpath -o "$built/" ./cmd/ctrlz-host ./cmd/ctrlz ./internal/vmlab/mkpanelfile
  exec sudo env CTRLZ_CI=1 CTRLZ_E2E_BIN="$built" CTRLZ_IMAGE="${CTRLZ_IMAGE:-ctrlz/panel:dev}" PATH="$PATH" sh "$here/scripts/compose-restore-e2e.sh"
fi
bin=${CTRLZ_E2E_BIN:?start it as the CI user, not as root: it builds its tools first}
image=${CTRLZ_IMAGE:-ctrlz/panel:dev}
command -v node >/dev/null 2>&1 || fail "node is not on the PATH"
# The off-site pull runs against a real sshd of the runner with the rsync of the distribution; both are asked for before the long part.
for p in ssh rsync rrsync; do
  command -v "$p" >/dev/null 2>&1 || fail "$p is not on the PATH"
done
[ -x /usr/sbin/sshd ] || fail "there is no /usr/sbin/sshd"
docker image inspect "$image" >/dev/null 2>&1 || fail "image $image not found; build it first"

for p in /etc/ctrlz/compose.env /opt/ctrlz /srv/ctrlz/secrets /var/backups/ctrlz /var/lib/ctrlz-ops /usr/local/sbin/ctrlz; do
  [ ! -e "$p" ] || fail "$p exists: this machine is not a throw-away runner"
done
if docker volume ls -q | grep -q '^ctrlz_'; then fail "volumes of the Compose project ctrlz exist: this machine is not a throw-away runner"; fi

tag=1.0.0
rel=/opt/ctrlz/releases/$tag
cur=/opt/ctrlz/current
pgdata=/var/lib/docker/volumes/ctrlz_pgdata/_data/18/docker
h=/usr/local/sbin/ctrlz
work=$(mktemp -d /root/ctrlz-restore-e2e.XXXXXX)
# The pinned busybox of the Compose file, the one place that names it (compose-smoke.sh does the same).
bb=$(awk '/^  caddy-init:/ {f=1; next} f && /^    image:/ {print $2; exit}' deploy/compose/docker-compose.yml)
[ -n "$bb" ] || fail "the Compose file has no image for caddy-init"
machine2=$work/machine2
relay=
sshunits=

dc() { docker compose -f "$cur/deploy/compose/docker-compose.yml" -f "$cur/deploy/compose/release.yml" --env-file /etc/ctrlz/compose.env "$@"; }
# A log line may name a one-time password's shape; it is masked, as compose-smoke.sh masks it.
mask() { sed -E 's/[A-Z2-7]{24}/<masked>/g' | cut -c1-300; }
cleanup() {
  rc=$?
  if [ "$rc" != 0 ] && [ -e "$cur" ]; then
    dc ps -a 2>&1 | mask >&2 || true
    dc logs --no-color --tail 40 api admin worker hub postgres 2>&1 | mask >&2 || true
  fi
  umount /var/backups/ctrlz/repo >/dev/null 2>&1 || true
  [ -z "$relay" ] || kill "$relay" >/dev/null 2>&1 || true
  [ ! -s "$work/sshd.pid" ] || kill "$(cat "$work/sshd.pid")" >/dev/null 2>&1 || true
  umount "$machine2" >/dev/null 2>&1 || true
  # What listened on port 22 before the test's sshd took it: a throw-away machine may be one that is reached over SSH alone.
  [ -z "$sshunits" ] || systemctl start $sshunits >/dev/null 2>&1 || true
  if [ -e "$cur" ]; then
    docker rm -f ctrlz-restore ctrlz-scratch ctrlz-rehearsal >/dev/null 2>&1 || true
    dc down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
  exit "$rc"
}
trap cleanup EXIT

# The root of trust and a signed panel file for the rehearsal, made offline as the owner makes a release.
install -d -m 0755 /etc/ctrlz /etc/ctrlz/trust
"$bin/ctrlz" root keygen --out "$work/policy.key" --i-understand-online >/dev/null
"$bin/ctrlz" root init --out-dir "$work/root" --policy-pub "$work/policy.key.pub" --i-understand-online >/dev/null
install -m 0644 "$work/root/root.json" /etc/ctrlz/trust/root.json
printf '{"panel":"%s","node":0,"os_debs":0,"reboot_required":false}\n' "$tag" > /etc/ctrlz/trust/versions.json
"$bin/mkpanelfile" --tag "$tag" --root /etc/ctrlz/trust/root.json --key "$work/root/root-1.key" --key "$work/root/root-2.key" --out "$work/panel.ctrlz"
root_hash=$(sha256sum /etc/ctrlz/trust/root.json | cut -d' ' -f1)

# The release tree, as an install leaves it. The web containers run the busybox placeholder (ci-placeholder.yml).
install -d -m 0755 /opt/ctrlz /opt/ctrlz/releases "$rel" "$rel/internal" "$rel/internal/ratelimit" /var/lib/ctrlz-host
cp -R scripts deploy migrations "$rel/"
cp -R internal/ratelimit/lua "$rel/internal/ratelimit/"
cp "$rel/deploy/compose/ci-placeholder.yml" "$rel/deploy/compose/release.yml"
chown -R root:root /opt/ctrlz
chmod -R go-w /opt/ctrlz
ln -s "releases/$tag" "$cur"
install -m 0755 "$bin/ctrlz-host" "$h"

# The ports stay 80 and 443: the end test of a restore asks https on 127.0.0.1:443. They are published on that address alone, because the
# hosted runner has a process of its own (outbound-proxy) on 127.0.0.2:443 on some machines, and a bind of 0.0.0.0:443 is then refused.
{
  grep -v '^#' deploy/compose/.env.example | grep -v '^$' | grep -v '^CTRLZ_HTTP_PORT\|^CTRLZ_HTTPS_PORT\|^CTRLZ_IMAGE\|^CTRLZ_SECRETS_DIR'
  grep -v '^#' deploy/compose/profiles/small.env | grep -v '^$'
  echo "CTRLZ_HTTP_PORT=127.0.0.1:80"
  echo "CTRLZ_HTTPS_PORT=127.0.0.1:443"
  echo "CTRLZ_IMAGE=$image"
  echo "CTRLZ_WEB_PANEL_IMAGE=$bb"
  echo "CTRLZ_WEB_ADMIN_IMAGE=$bb"
  echo "CTRLZ_SECRETS_DIR=/srv/ctrlz/secrets"
  # The worker's pinned resolver: TEST-NET-1, which answers nothing. Nothing here resolves an outside name.
  echo "CTRLZ_WORKER_DNS1=192.0.2.53"
} > /etc/ctrlz/compose.env
install -d -m 0755 /srv/ctrlz
for d in bundles catalog geoip inbox hostfw; do install -d -o 65532 -g 65532 "/srv/ctrlz/$d"; done
CTRLZ_IMAGE="$image" sh "$cur/scripts/gen-secrets.sh" /srv/ctrlz/secrets >/dev/null || fail "gen-secrets failed"
# The owner's copy of kek_root: no backup holds it (9.3), and `rekey` at the end needs it on a server that was restored.
install -m 0400 /srv/ctrlz/secrets/kek_root "$work/kek_root"

# Who holds the ports of the stack, in any TCP state. Run 51585181739 failed once because 443 was in use before Caddy asked for it, and
# nothing in its log named the holder.
port_holders() { ss -Htanp "( sport = :80 or sport = :443 or sport = :9443 )" 2>&1 | sed "s/^/restore-e2e: port in use: /" >&2; }
port_holders
echo "restore-e2e: starting the stack"
sh "$cur/scripts/host-compose.sh" up 600 >"$work/up.log" 2>&1 || { tail -n 30 "$work/up.log" | mask >&2; port_holders; fail "the stack did not come up"; }

# The first admin, then data made through the APIs.
install -d -m 0777 "$work/out"
dc run --rm --no-deps -v "$work/out:/out" admin-cli ctrlz-admin bootstrap --username e2e-admin --out-file /out/otp >/dev/null 2>"$work/bootstrap.err" \
  || { tail -n 20 "$work/bootstrap.err" | mask >&2; fail "the bootstrap failed"; }
i=0
until dc cp caddy:/data/caddy/pki/authorities/local/root.crt "$work/ca.crt" >/dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -lt 60 ] || fail "Caddy's root certificate never appeared"; sleep 1
done
api() { node "$here/scripts/restore-e2e-api.mjs" "$@" --dir "$work" --ca "$work/ca.crt"; }
api seed --otp "$work/out/otp"
rm -f "$work/out/otp"

sql() { sh "$cur/scripts/host-backup.sh" psql; }
q() { echo "$1" | sql; }
want() { # expected actual what
  [ "$2" = "$1" ] || fail "$3: got '$2', want '$1'"
}
# Switch the WAL, wait for the archiver to queue the segment, and drain the queue: what was committed is then recoverable.
archive() {
  seg=$(q "SELECT pg_walfile_name(pg_switch_wal());")
  i=0
  until [ "$(q "SELECT coalesce(last_archived_wal, '') >= '$seg' FROM pg_stat_archiver;")" = t ]; do
    i=$((i + 1)); [ "$i" -lt 90 ] || fail "segment $seg was not archived"; sleep 2
  done
  "$h" backup run wal
}

# The owner's identities are made where no server is: in a container without a Docker socket (9.3).
install -d -m 0700 "$work/keys"
docker run --pull never --rm --network none -v "$bin/ctrlz-host:/ctrlz-host:ro" -v "$work/keys:/out" "$bb" /ctrlz-host backup keygen --out-dir /out >/dev/null
identity=$work/keys/identity-1.txt

# svc-stop (9.6 step 2) against real containers: a paused service and one that restarts in a loop are not "running", and
# `restart: unless-stopped` would bring either back onto the restored database before the replay. The looping service is added to
# release.yml for this check only, so that the verb finds it where it finds every service.
echo "restore-e2e: svc-stop leaves no service but postgres"
cp "$rel/deploy/compose/release.yml" "$work/release.yml.keep"
printf '  e2e-crashloop:\n    image: %s\n    command: ["false"]\n    restart: unless-stopped\n    network_mode: none\n' "$bb" >>"$rel/deploy/compose/release.yml"
dc up -d --no-deps e2e-crashloop >/dev/null 2>&1 || fail "the looping service did not start"
i=0
until dc ps --services --status restarting | grep -qx e2e-crashloop; do
  i=$((i + 1)); [ "$i" -lt 60 ] || fail "the looping service was never seen restarting"; sleep 1
done
dc pause worker >/dev/null 2>&1 || fail "the worker could not be paused"
sh "$cur/scripts/host-backup.sh" svc-stop >"$work/svc-stop.log" 2>&1 || { cat "$work/svc-stop.log" >&2; fail "svc-stop failed"; }
[ "$(dc ps --services --status running --status restarting --status paused)" = postgres ] \
  || { dc ps -a >&2; fail "svc-stop left a service beside postgres running, restarting or paused"; }
dc rm -f -s e2e-crashloop >/dev/null 2>&1 || fail "the looping service could not be removed"
cp "$work/release.yml.keep" "$rel/deploy/compose/release.yml"
sh "$cur/scripts/host-compose.sh" up 600 >"$work/up.log" 2>&1 || { tail -n 30 "$work/up.log" | mask >&2; fail "the stack did not come up again after svc-stop"; }

echo "restore-e2e: backups"
"$h" backup init --recipients "$work/keys/recipients.txt" >"$work/init.log"
# A new server has no key of its own: the owner brings verify.pub, the line `backup init` printed.
tail -n +2 "$work/init.log" >"$work/verify.pub"
# The off-site copy is set up as content/*/tech/backup.mdx says, so that a restore must leave the repository readable by its account (9.5).
# The second machine is a root directory of its own, which holds its key, the pinned host key of the server, the verify key and the copy.
# It is a tmpfs because a pull stops under 20 percent of free disk, and a hosted runner's disk can be fuller than that.
mkdir -m 0700 "$machine2"
mount -t tmpfs -o size=1g,mode=0700 tmpfs "$machine2"
mkdir -m 0700 "$machine2/.ssh"
ssh-keygen -q -t ed25519 -N '' -C e2e -f "$machine2/.ssh/ctrlz-pull"
install -m 0644 "$work/verify.pub" "$machine2/verify.pub"
"$h" backup allow-pull --from 127.0.0.1 --key "$machine2/.ssh/ctrlz-pull.pub"
"$h" backup run wal
"$h" backup run base
"$h" backup run clickhouse
archive

sleep 2
target=$(date -u +%Y-%m-%dT%H:%M:%SZ)
sleep 2
keep=$(api id --name keep); del=$(api id --name del); b_endpoint=$(api id --name other)
keep_state=$(q "SELECT admin_state FROM ctrlz.endpoints WHERE id = '$keep';")
[ -n "$keep_state" ] || fail "the endpoint made before the target is not in the database"
api after
late=$(api id --name late)
archive

echo "restore-e2e: rehearsal to $target"
"$h" restore rehearse --release "$work/panel.ctrlz" --root-hash "$root_hash" --root-file /etc/ctrlz/trust/root.json --here \
  --identity "$identity" --to "$target" >"$work/rehearse.log" 2>&1 || { cat "$work/rehearse.log" >&2; fail "the rehearsal failed"; }
cat "$work/rehearse.log"
ok=$(grep -c '^check [ 0-9]* [a-z_]* *ok$' "$work/rehearse.log" || true)
want 10 "$ok" "rehearsal checks that are ok"

# restore full: the plan first, then the same command with the value it prints (9.6 step 1).
restore_full() { # label, then the flags
  label=$1; shift
  now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  rc=0
  "$h" restore full "$@" --last-worked "$now" --identity "$identity" >"$work/$label.plan" 2>&1 || rc=$?
  [ "$rc" = 2 ] || { cat "$work/$label.plan" >&2; fail "$label: the plan exited $rc, want 2"; }
  confirm=$(sed -n 's/.*--confirm \([^ ]*\)$/\1/p' "$work/$label.plan" | tail -n 1)
  [ -n "$confirm" ] || fail "$label: the plan printed no --confirm value"
  "$h" restore full "$@" --last-worked "$now" --identity "$identity" --confirm "$confirm" >"$work/$label.log" 2>&1 \
    || { cat "$work/$label.log" >&2; fail "$label: restore full failed"; }
  cat "$work/$label.log"
}

# The timeline the last restore made (restore.json), and the line of its history file in the server's repository. A restore keeps that
# file itself: the server it has just started may drop it (no `walarchive/.on` on a new server), and the next restore then takes the same
# timeline again.
new_timeline() {
  n=$(sed -n 's/.*"new_timeline":\([0-9]*\).*/\1/p' /var/lib/ctrlz-ops/restore.json)
  [ -n "$n" ] || fail "restore.json names no new timeline"
  echo "$n"
}
has_history() { # timeline, what
  name=$(printf '%08X.history.zst.age' "$1")
  grep -qF "\"name\":\"$name\"" /var/backups/ctrlz/repo/catalog-*.jsonl || fail "$2: the repository has no line of $name"
}

# What the restore to the target must give, whichever way it got there.
check_rows() {
  want "$keep_state" "$(q "SELECT admin_state FROM ctrlz.endpoints WHERE id = '$keep';")" "the endpoint made before the target"
  want 1 "$(q "SELECT count(*) FROM ctrlz.endpoints WHERE id = '$b_endpoint';")" "the other tenant's endpoint"
  want 0 "$(q "SELECT count(*) FROM ctrlz.endpoints WHERE id = '$late';")" "an endpoint made after the target"
  want 3 "$(q "SELECT count(*) FROM ctrlz.users;")" "users"
  want suspended "$(q "SELECT status FROM ctrlz.tenants WHERE id = '$(api id --name b)';")" "the tenant suspended after the target"
  want 1 "$(q "SELECT count(*) FROM ctrlz.audit_log WHERE action = 'tenant.suspend';")" "the audit row of the suspension"
  api verify
}

echo "restore-e2e: restore full --to $target"
restore_full to-target --to "$target"
has_history "$(new_timeline)" "the restore to the target"
# PostgreSQL itself says how far the recovery came, which the restore prints and compares with the time asked (p7-admin-ops 9.13 item 30):
# only a real server shows that it still knows this after its promotion.
grep -q 'the newest change that came back is of' "$work/to-target.log" || fail "the restore to a time does not say how far it came"
if grep -q 'WARNING: the newest change that came back' "$work/to-target.log"; then fail "a restore that reached its time says it fell short"; fi
# Deleted after the target: it is back in the restored rows and the facts do not have it, so it comes back hard_disabled (9.7).
want hard_disabled "$(q "SELECT admin_state FROM ctrlz.endpoints WHERE id = '$del';")" "the endpoint deleted after the target"
check_rows
want 1 "$(q "SELECT count(*) FROM ctrlz.audit_log WHERE action = 'system.restore';")" "the audit row of the restore"

# What the timers do after a restore: the new timeline's WAL and a base.
"$h" backup run wal
"$h" backup run base
api more
damaged=$(api id --name damaged)
archive

# The database is damaged: PostgreSQL cannot be asked, so a restore to a time is refused. The way the restore guide gives: keep
# the broken data directory aside, restore to the end of the WAL, then restore to the time; the restored database gives the facts.
echo "restore-e2e: the database is damaged"
sh "$cur/scripts/host-backup.sh" pg-stop
# The segments PostgreSQL handed over while stopping are still queued, and the restore drains none once the data directory is gone.
"$h" backup run wal
mv "$pgdata" "$pgdata.broken"
rc=0
"$h" restore full --to "$target" --last-worked "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --identity "$identity" >"$work/refused.log" 2>&1 || rc=$?
want 1 "$rc" "restore full --to with no database"
grep -q 'leave out --to' "$work/refused.log" || { cat "$work/refused.log" >&2; fail "the refusal names no way out"; }
restore_full end-of-wal
want 1 "$(q "SELECT count(*) FROM ctrlz.endpoints WHERE id = '$damaged';")" "the newest endpoint after the restore to the end of the WAL"
"$h" backup run wal
"$h" backup run base
restore_full again --to "$target"
want 0 "$(q "SELECT count(*) FROM ctrlz.endpoints WHERE id = '$damaged';")" "an endpoint made after the target, after the second restore"
check_rows

# The way out of a restore that cannot finish (9.6): the database refuses the replay, `restore abort` is refused because the data has
# moved, and `restore abort --put-data-back` starts the stack on the data of before the restore. The rule is a trigger that only the
# superuser of the replay meets, on a table that every replay updates. It is made before the point and dropped after it, so the restored
# database has it and the newest one does not; a table made after the drop tells the two apart.
echo "restore-e2e: a replay the database refuses, and the data put back"
"$h" backup run wal
"$h" backup run base
sql <<'SQL'
CREATE FUNCTION public.e2e_refuse() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION USING ERRCODE = '23514', TABLE = 'tenants', CONSTRAINT = 'e2e_refuse';
END $$;
CREATE TRIGGER e2e_refuse BEFORE UPDATE ON ctrlz.tenants FOR EACH ROW WHEN (current_user = 'postgres') EXECUTE FUNCTION public.e2e_refuse();
SQL
archive
sleep 2
trap_target=$(date -u +%Y-%m-%dT%H:%M:%SZ)
sleep 2
q "DROP TRIGGER e2e_refuse ON ctrlz.tenants;"
q "DROP FUNCTION public.e2e_refuse();"
q "CREATE TABLE public.e2e_newest (x int);"
archive
now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
rc=0
"$h" restore full --to "$trap_target" --last-worked "$now" --identity "$identity" >"$work/trap.plan" 2>&1 || rc=$?
[ "$rc" = 2 ] || { cat "$work/trap.plan" >&2; fail "the plan of the refused restore exited $rc, want 2"; }
confirm=$(sed -n 's/.*--confirm \([^ ]*\)$/\1/p' "$work/trap.plan" | tail -n 1)
rc=0
"$h" restore full --to "$trap_target" --last-worked "$now" --identity "$identity" --confirm "$confirm" >"$work/trap.log" 2>&1 || rc=$?
cat "$work/trap.log"
want 1 "$rc" "restore full over a rule that refuses the replay"
grep -q 'table tenants, rule e2e_refuse' "$work/trap.log" || fail "the failure does not name the table and the rule"
grep -q 'No fact is ever left out' "$work/trap.log" || fail "the failure does not say that no fact is left out"
grep -q -- 'restore abort --put-data-back' "$work/trap.log" || fail "the failure names no way out"
rc=0
"$h" restore abort >"$work/trap-abort.log" 2>&1 || rc=$?
want 1 "$rc" "restore abort after the data moved"
"$h" restore abort --put-data-back >"$work/trap-back.log" 2>&1 || { cat "$work/trap-back.log" >&2; fail "putting the data back failed"; }
cat "$work/trap-back.log"
want 1 "$(q "SELECT count(*) FROM pg_tables WHERE tablename = 'e2e_newest';")" "the data of before the refused restore"
want 0 "$(q "SELECT count(*) FROM pg_trigger WHERE tgname = 'e2e_refuse';")" "the restored database is gone"
if ls -d "$pgdata".discarded-restore-* >/dev/null 2>&1; then fail "what the refused restore built is still on the disk"; fi
[ ! -e /var/lib/ctrlz-ops/restore.json ] || fail "the undone restore is still recorded as open"
if ls /var/lib/ctrlz-ops/facts-*.jsonl >/dev/null 2>&1; then fail "the facts of the undone restore are still on the disk"; fi
grep -q '"undone_at"' /var/lib/ctrlz-ops/restore.*.aborted.json || fail "the record of the undo does not say that the services came up"
rc=0
"$h" restore abort --put-data-back >"$work/trap-again.log" 2>&1 || rc=$?
want 1 "$rc" "a second restore abort --put-data-back"
grep -q 'no restore is recorded' "$work/trap-again.log" || fail "a finished undo is not reported as no restore"
check_rows
q "DROP TABLE public.e2e_newest;"
archive

# A new server that takes its backups from a copy made elsewhere (content/*/tech/restore.mdx): the whole copy goes into the
# server's repository first and both restores run without --repo. No volume, state, key or secret of the old server is left; the
# release tree, compose.env and the trust directory stay, since an install lays them out again.
echo "restore-e2e: a new server from a copy"
# What a restore with no facts must end (T407-backup-C2): the sign-ins above left sessions open, and this claim is active. The new server
# takes no facts, so only its own statements can end them.
q "INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, source, proof_method, proven_at) SELECT tenant_id, id, '198.51.100.77/32', 'active', 'link', 'link', now() FROM ctrlz.endpoints WHERE id = '$keep';"
# A refresh token needs a sign-in with "Remember me", which this run never makes; TestRestoreWithNoFactsEndsWhatWasOpen proves that table.
for t in sessions admin_sessions; do
  [ "$(q "SELECT count(*) FROM ctrlz.$t WHERE revoked_at IS NULL;")" -ge 1 ] || fail "nothing is open in $t before the new server: the check would prove nothing"
done
"$h" backup run wal
"$h" backup run base
archive

# The copy that the new server gets is made by the product's own pull (p7-admin-ops 9.5), over a real sshd on the loopback address with
# the key restricted as `backup allow-pull` wrote it. Only a real sshd, rrsync and rsync show that the forced command serves what the pull
# asks for, that the account can read every object the runs wrote, and that the gate refuses the rest.
echo "restore-e2e: the off-site pull"
authorized=/var/lib/ctrlz-pull/.ssh/authorized_keys
ack=/var/lib/ctrlz-pull/state/ack
want 1 "$(wc -l <"$authorized")" "the lines of authorized_keys"
grep -q '^restrict,from="127\.0\.0\.1",command="/usr/local/lib/ctrlz/pull-gate\.sh" ssh-ed25519 ' "$authorized" \
  || fail "the key line of the pull account is not restrict, from= and the gate"
# The pull has no port option, so the test's sshd takes port 22; a system sshd is stopped, which a throw-away runner can afford.
for u in ssh.socket ssh.service; do if systemctl is-active --quiet "$u"; then sshunits="$sshunits $u"; fi; done
systemctl stop ssh.socket ssh.service >/dev/null 2>&1 || true
[ -z "$(ss -Htln 'sport = :22')" ] || fail "port 22 is taken, so the test's sshd cannot have it"
ssh-keygen -A >/dev/null
mkdir -p /run/sshd
cat >"$work/sshd_config" <<EOF
Port 22
ListenAddress 127.0.0.1
HostKey /etc/ssh/ssh_host_ed25519_key
PidFile $work/sshd.pid
UsePAM yes
PasswordAuthentication no
KbdInteractiveAuthentication no
EOF
/usr/sbin/sshd -f "$work/sshd_config" -E "$work/sshd.log"
# Between the pull machine and sshd stands a relay that cuts the line once, in the middle of the objects (restore-e2e-relay.mjs).
node "$here/scripts/restore-e2e-relay.mjs" 127.0.0.4 127.0.0.1 1048576 "$machine2/cut" >"$work/relay.log" 2>&1 &
relay=$!
i=0
until grep -q '^ready' "$work/relay.log" && [ -s "$work/sshd.pid" ] && [ -n "$(ss -Htln 'src 127.0.0.1 and sport = :22')" ]; do
  i=$((i + 1)); [ "$i" -lt 60 ] || { cat "$work/relay.log" "$work/sshd.log" >&2; fail "sshd and the relay did not start"; }; sleep 1
done
# The server's host key, pinned as the guide says: the name, then the first two words of the public key file.
hostkey=$(cut -d' ' -f1,2 </etc/ssh/ssh_host_ed25519_key.pub)
printf '%s %s\n' 127.0.0.4 "$hostkey" 127.0.0.1 "$hostkey" >"$machine2/.ssh/ctrlz-known"
pull() {
  "$bin/ctrlz-host" backup pull --from 127.0.0.4 --dir "$machine2/copy" --verify-key "$machine2/verify.pub" \
    --key "$machine2/.ssh/ctrlz-pull" --known-hosts "$machine2/.ssh/ctrlz-known"
}
rc=0
pull >"$work/pull-cut.log" 2>&1 || rc=$?
cat "$work/pull-cut.log"
want 1 "$rc" "a pull whose line is cut"
[ -s "$machine2/cut" ] || { cat "$work/sshd.log" >&2; fail "the relay cut nothing, so the pull failed for another reason"; }
grep -q 'pull: objects failed' "$work/pull-cut.log" || fail "the cut did not fall among the objects"
[ -z "$(find "$machine2/copy" -mindepth 1 -print -quit)" ] || fail "the cut pull left something in the copy"
[ ! -e "$ack" ] || fail "a pull that was cut was acknowledged"
pull >"$work/pull.log" 2>&1 || { cat "$work/pull.log" "$work/sshd.log" >&2; fail "the pull run again after the cut failed"; }
cat "$work/pull.log"
# The copy is whole: the server's catalog files and objects, each byte for byte, and no other.
repo_files() { (cd "$1" && find . -type f \( -name 'catalog-*.jsonl' -o -path './base/*' -o -path './wal/*' -o -path './clickhouse/*' -o -path './secrets/*' \) ! -name '.*' | sort); }
repo_files /var/backups/ctrlz/repo >"$work/server.files"
repo_files "$machine2/copy" >"$work/copy.files"
cmp -s "$work/server.files" "$work/copy.files" || { diff "$work/server.files" "$work/copy.files" >&2 || true; fail "the copy and the repository hold different files"; }
grep -q '^\./base/' "$work/copy.files" && grep -q '^\./wal/' "$work/copy.files" || fail "the copy holds no base or no WAL"
while read -r f; do
  cmp -s "/var/backups/ctrlz/repo/$f" "$machine2/copy/$f" || fail "the copy of $f differs from the repository's"
done <"$work/copy.files"
# What was acknowledged is the last line of the copy.
n=$(cat "$machine2"/copy/catalog-*.jsonl | tail -n 1 | sed 's/^{"n":\([0-9]*\),.*/\1/')
line=$(cat "$machine2"/copy/catalog-*.jsonl | tail -n 1)
want "ack $n $(printf '%s' "$line" | sha256sum | cut -d' ' -f1)" "$(cat "$ack")" "the acknowledgement on the server"

# What a thief of the second machine holds is its key. With it the server takes an acknowledgement and gives the repository, and nothing
# else. A directory that the account itself may write is made inside the repository, so that a write the gate let through would succeed.
echo "restore-e2e: the pull key does nothing else"
writable=/var/backups/ctrlz/repo/e2e-writable
install -d -m 0777 "$writable"
echo keep >"$writable/keep"
chmod 0644 "$writable/keep"
runuser -u ctrlz-pull -- sh -c ': >/var/backups/ctrlz/repo/e2e-writable/own && rm /var/backups/ctrlz/repo/e2e-writable/own' \
  || fail "the account cannot write the directory of the check, so a refused write would prove nothing"
rsh="ssh -i $machine2/.ssh/ctrlz-pull -o BatchMode=yes -o IdentitiesOnly=yes -o UserKnownHostsFile=$machine2/.ssh/ctrlz-known -o StrictHostKeyChecking=yes"
mkdir "$machine2/got"
rsync --rsh="$rsh" ctrlz-pull@127.0.0.4:e2e-writable/keep "$machine2/got/" >"$work/read.log" 2>&1 \
  || { cat "$work/read.log" >&2; fail "the account's own reading fails, so a refusal would prove nothing"; }
cmp -s "$writable/keep" "$machine2/got/keep" || fail "the file that was read differs"
rm "$machine2/got/keep"
cp "$ack" "$work/ack.before"
# A refusal by the server ends ssh with the command's status; 255 would be a connection that never got there.
refused() { # what, then a command for ssh
  what=$1
  shift
  rc=0
  # shellcheck disable=SC2086
  $rsh ctrlz-pull@127.0.0.4 "$@" </dev/null >"$work/refused.log" 2>&1 || rc=$?
  { [ "$rc" != 0 ] && [ "$rc" != 255 ]; } || { cat "$work/refused.log" >&2; fail "$what: ssh exited $rc, want the server's refusal"; }
}
refused "a command" "touch $writable/planted"
refused "a shell"
refused "a command behind an ack" "ack 1 0; touch $writable/planted"
refused "an ack with no hash" "ack 1 $writable/planted"
rc=0
rsync --rsh="$rsh" "$machine2/verify.pub" ctrlz-pull@127.0.0.4:e2e-writable/planted >"$work/refused.log" 2>&1 || rc=$?
[ "$rc" != 0 ] || fail "the gate took a write"
[ ! -e "$writable/planted" ] || fail "something the account was told to do was done"
rc=0
rsync --rsh="$rsh" ctrlz-pull@127.0.0.4:../../../../etc/hostname "$machine2/got/" >"$work/refused.log" 2>&1 || rc=$?
[ "$rc" != 0 ] && [ -z "$(ls -A "$machine2/got")" ] || fail "the gate read outside the repository"
# A read that asks the server to delete what it sent must leave the file where it was. It asks for the file of the directory that the
# account may write, since the repository itself is not the account's to delete from, whatever the gate lets through.
rsync --remove-source-files --rsh="$rsh" ctrlz-pull@127.0.0.4:e2e-writable/keep "$machine2/got/" >"$work/refused.log" 2>&1 || true
[ -f "$writable/keep" ] || fail "a pull key removed a file of the server"
rm -f "$machine2/got/keep"
cmp -s "$ack" "$work/ack.before" || fail "a refused command changed the acknowledgement"
# from=: the same key from another address is no key at all. sshd itself is asked here, without the relay, which would hide the
# address; the same read from 127.0.0.1 shows that only the address makes the difference.
rc=0
rsync --rsh="$rsh -b 127.0.0.2" ctrlz-pull@127.0.0.1:e2e-writable/keep "$machine2/got/" >"$work/refused.log" 2>&1 || rc=$?
[ "$rc" != 0 ] && [ ! -e "$machine2/got/keep" ] || fail "the key was taken from an address that from= does not name"
rsync --rsh="$rsh" ctrlz-pull@127.0.0.1:e2e-writable/keep "$machine2/got/" >"$work/read.log" 2>&1 \
  || { cat "$work/read.log" >&2; fail "the key is not taken from the address that from= names either"; }
rm -rf "$writable"
kill "$relay" "$(cat "$work/sshd.pid")"
relay=
rm -f "$work/sshd.pid"

# Nothing of the server is left but the release tree, compose.env and the trust directory.
new_server() {
  docker rm -f ctrlz-restore ctrlz-scratch ctrlz-rehearsal >/dev/null 2>&1 || true
  dc down -v --remove-orphans >/dev/null
  rm -rf /var/backups/ctrlz /var/lib/ctrlz-ops /etc/ctrlz/backup /srv/ctrlz/secrets
  if docker volume ls -q | grep -q '^ctrlz_'; then fail "the new server still has a volume of the old one"; fi
  install -d -m 0700 /var/lib/ctrlz-ops
}
# A new server's Caddy has a new local authority.
new_ca() {
  i=0
  until dc cp caddy:/data/caddy/pki/authorities/local/root.crt "$work/ca.crt" >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -lt 60 ] || fail "Caddy's root certificate never appeared on the new server"; sleep 1
  done
}
new_server
# The two commands of the guide, with the copy that the pull made.
mkdir -p -m 0750 /var/backups/ctrlz/repo
cp -r --update=none "$machine2/copy/." /var/backups/ctrlz/repo/
restore_full new-end --verify-key "$work/verify.pub" --stale-facts mistake
for t in sessions refresh_tokens admin_sessions; do
  want 0 "$(q "SELECT count(*) FROM ctrlz.$t WHERE revoked_at IS NULL;")" "open rows of $t after a restore with no facts"
done
want released "$(q "SELECT state FROM ctrlz.ip_claims WHERE cidr = '198.51.100.77/32';")" "the claim after a restore with no facts and --stale-facts"
grep -q 'no facts: sessions_ended' "$work/new-end.log" || fail "the restore with no facts does not print what it ended"
grep -q 'revoke again every node' "$work/new-end.log" || fail "the restore with no facts does not say what a person must repeat"
# The secrets set went in, the hub's keys with it, so the restore says to make them again if the old server was stolen; a restore that
# kept the live keys does not.
grep -q 'ctrlz rotate hub-identity' "$work/new-end.log" || fail "the restore on a new server does not name ctrlz rotate hub-identity"
if grep -q 'ctrlz rotate hub-identity' "$work/to-target.log"; then fail "a restore that kept the live keys asks for new hub keys"; fi
first=$(new_timeline)
has_history "$first" "the first restore on the new server"
"$h" backup run wal
restore_full new-again --to "$target"
second=$(new_timeline)
[ "$second" -gt "$first" ] || fail "the second restore on the new server made timeline $second, and the first had made $first"
has_history "$second" "the second restore on the new server"
new_ca
want 0 "$(q "SELECT count(*) FROM ctrlz.endpoints WHERE id = '$damaged';")" "an endpoint made after the target, on the new server"
check_rows
# The WAL of the newest timeline is archived beside everything before it and the chain verifies: two histories under one timeline number
# would leave queued segments that differ from their lines.
archive
"$h" backup verify --all >"$work/verify.log" 2>&1 || { cat "$work/verify.log" >&2; fail "the repository does not verify after the restores"; }
# The two commands of the guide made this repository as root's own, and no `backup init` or `allow-pull` ran on it since. The account's
# home is what is left of the old server, so this is the server whose repository was moved aside: the restores gave it back.
runuser -u ctrlz-pull -- sh -c 'cat /var/backups/ctrlz/repo/catalog-*.jsonl >/dev/null' \
  || fail "the pull account cannot read the repository after the restores"

# The compromise guide takes LINE:HASH of `--last` from the catalog text of the off-site copy, which has the form of this repository. Its two
# commands, run here, must give the hash the tool knows the line by: a guide that hashed the newline too would be refused.
n=$(cat /var/backups/ctrlz/repo/catalog-*.jsonl | tail -n 1 | sed 's/^{"n":\([0-9]*\),.*/\1/')
line=$(cat /var/backups/ctrlz/repo/catalog-*.jsonl | grep "^{\"n\":$n,")
anchor="$n:$(printf '%s' "$line" | sha256sum | cut -d' ' -f1)"
"$h" backup verify --verify-key "$work/verify.pub" --last "$anchor" >"$work/verify-last.log" 2>&1 \
  || { cat "$work/verify-last.log" >&2; fail "backup verify refuses the --last value made as the compromise guide says"; }

# A stolen server (content/*/tech/compromise.mdx): a new server restores from the copy up to the last line the owner trusts, and
# then to a time. The second restore cannot be given the copy again: the database records the first one, the copy has no line of
# it, and the audit check of step 8 would stop the run after the data moved. So the guide adds the copy's backups to the server's
# repository, removes what only lines after --last name, and runs without --repo. The commands below are the guide's.
echo "restore-e2e: a stolen server, restored up to a trusted line"
n=$(cat /var/backups/ctrlz/repo/catalog-*.jsonl | tail -n 1 | sed 's/^{"n":\([0-9]*\),.*/\1/')
line=$(cat /var/backups/ctrlz/repo/catalog-*.jsonl | grep "^{\"n\":$n,")
anchor="$n:$(printf '%s' "$line" | sha256sum | cut -d' ' -f1)"
api more --name stolen
stolen=$(api id --name stolen)
archive
"$h" backup run base
cp -a /var/backups/ctrlz/repo "$work/stolen-copy"
new_server
restore_full theft-end --repo "$work/stolen-copy" --last "$anchor" --verify-key "$work/verify.pub"
want 0 "$(q "SELECT count(*) FROM ctrlz.endpoints WHERE id = '$stolen';")" "an endpoint made after --last"
"$h" backup run wal
"$h" backup run base
# The guide stops the WAL and base timers around the copy and the removal. The installer, which lays the units, is not part of this run, so
# there may be none to stop.
systemctl stop ctrlz-backup-wal.timer ctrlz-backup-base.timer 2>/dev/null || true
for d in base wal clickhouse secrets; do
  if [ -d "$work/stolen-copy/$d" ]; then
    mkdir -p "/var/backups/ctrlz/repo/$d"
    cp -r --update=none "$work/stolen-copy/$d/." "/var/backups/ctrlz/repo/$d/"
  fi
done
"$h" backup verify 2>&1 | sed -n 's/^problem: an object has no line: //p' | while read -r o; do rm -- "/var/backups/ctrlz/repo/$o"; done
"$h" backup verify --all >"$work/verify-theft.log" 2>&1 \
  || { cat "$work/verify-theft.log" >&2; fail "the repository does not verify once the copy's backups are in it"; }
systemctl start ctrlz-backup-wal.timer ctrlz-backup-base.timer 2>/dev/null || true
restore_full theft-again --to "$target"
new_ca
want 0 "$(q "SELECT count(*) FROM ctrlz.endpoints WHERE id = '$stolen';")" "an endpoint made after --last, after the second restore"
check_rows
second=$(new_timeline)
archive

# A repository that is a mount point cannot be renamed (the kernel answers EBUSY), so `init --new` refuses before it writes
# anything. A bind mount of the same disk is the case that a comparison of device numbers would miss.
echo "restore-e2e: backup init --new refuses a mount point"
mount --bind /var/backups/ctrlz/repo /var/backups/ctrlz/repo
rc=0
"$h" backup init --new --verify-key "$work/verify.pub" >"$work/mounted.log" 2>&1 || rc=$?
umount /var/backups/ctrlz/repo
want 1 "$rc" "backup init --new on a mount point"
grep -q 'is a mount point' "$work/mounted.log" || { cat "$work/mounted.log" >&2; fail "the refusal names no mount point"; }
[ ! -e /var/backups/ctrlz/repo.1 ] && [ ! -e /var/lib/ctrlz-ops/reinit.json ] || fail "the refused run left a plan or a moved repository"

# A server that was broken into (p7-admin-ops 9.4): the repository starts again under a new key, and a restore works from the new one. The
# database is past timeline 1 here, so recovery needs the timeline's history file, which the new repository has only inside its base.
echo "restore-e2e: backup init --new"
"$h" backup init --new --verify-key "$work/verify.pub" >"$work/new.log" 2>&1 || { cat "$work/new.log" >&2; fail "backup init --new failed"; }
cat "$work/new.log"
grep '^ctrlz-catalog-pub1 ' "$work/new.log" >"$work/verify-new.pub" || fail "backup init --new printed no verify key"
[ -d /var/backups/ctrlz/repo.1 ] || fail "the old repository was not moved aside"
"$h" backup verify --verify-key "$work/verify-new.pub" --all >"$work/verify-new.log" 2>&1 \
  || { cat "$work/verify-new.log" >&2; fail "the new repository does not verify under the new key"; }
if "$h" backup verify --verify-key "$work/verify.pub" >/dev/null 2>&1; then fail "the old key still opens the chain"; fi
runuser -u ctrlz-pull -- sh -c 'cat /var/backups/ctrlz/repo/catalog-*.jsonl >/dev/null' \
  || fail "the pull account cannot read the new repository"
archive
# A change that no `wal` run has archived: PostgreSQL hands it to the queue as step 3 stops it, the drain of the restore records it, and a
# restore to the end of the WAL must replay it (9.6 step 3), although the catalog that the plan was made from does not name that segment.
api more --name undrained
undrained=$(api id --name undrained)
restore_full from-new-chain --verify-key "$work/verify-new.pub"
[ "$(new_timeline)" -gt "$second" ] || fail "the restore from the new repository made no new timeline"
want 1 "$(q "SELECT count(*) FROM ctrlz.endpoints WHERE id = '$undrained';")" "the endpoint that only the drain of the restore archived"
check_rows
archive
"$h" backup verify --all >"$work/verify.log" 2>&1 || { cat "$work/verify.log" >&2; fail "the new repository does not verify after a restore from it"; }

# After a stolen server (p7-admin-ops 9.13 item 26): the hub's keys are made again. The command ends well only when the recreated hub
# shows the new key, so this proves that the new container loads the replaced secret files and that the hub starts over the restored
# database with them, which a fake cannot.
echo "restore-e2e: rotate hub-identity"
pinfile=/var/lib/docker/volumes/ctrlz_hub_public/_data/hub_tls.spki
old_pin=$(cat "$pinfile")
zone_ca() { q "SELECT md5(chain_pem) FROM ctrlz.certificates WHERE kind = 'zone_ca' AND state = 'active' AND source = 'issued' ORDER BY not_before DESC, id DESC LIMIT 1;"; }
old_zone=$(zone_ca)
[ -n "$old_pin" ] && [ -n "$old_zone" ] || fail "the hub has no pin or no zone CA before the rotation"
"$h" rotate hub-identity --yes >"$work/identity.log" 2>&1 || { cat "$work/identity.log" >&2; fail "rotate hub-identity failed"; }
cat "$work/identity.log"
new_pin=$(cat "$pinfile")
[ "$new_pin" != "$old_pin" ] || fail "the hub's pin did not change"
grep -qF "(pin $new_pin)" "$work/identity.log" || fail "the pin file and the command disagree"
want 1 "$(q "SELECT count(*) FROM ctrlz.certificates WHERE kind = 'node_ca' AND state = 'active' AND rtrim(chain_pem, chr(10)) = '$(cat /srv/ctrlz/secrets/node_ca_pem)';")" "the node_ca row of the new node CA"
[ "$(zone_ca)" != "$old_zone" ] || fail "the zone CA of the old key is still active"
want 1 "$(q "SELECT count(*) FROM ctrlz.audit_log WHERE action = 'key.hub_identity_rotated';")" "the audit row of the new hub keys"

# A base whose later WAL is gone (T407-backup-C1, what retention leaves of a Friday base): the windows call it a point, a time after it
# is refused before anything stops, with the point by name, and the point is restored by a PostgreSQL that stops where the base is
# consistent. Only a real recovery proves the last part: a recovery to a time over that WAL ends before its target and fails.
echo "restore-e2e: a base whose later WAL was removed"
last_line() { cat /var/backups/ctrlz/repo/catalog-*.jsonl | grep '"kind":"base"' | tail -n 1; }
field() { last_line | sed "s/.*\"$1\":\"\([^\"]*\)\".*/\1/"; }
"$h" backup run wal
"$h" backup run base
point=$(field end_time)
first=$(q "SELECT pg_walfile_name('$(field start_lsn)'::pg_lsn);")
last=$(q "SELECT pg_walfile_name('$(field end_lsn)'::pg_lsn);")
archive
sleep 2
q "CREATE TABLE public.e2e_after_point (x int);"
archive
sleep 2
hole=$(date -u +%Y-%m-%dT%H:%M:%SZ)
sleep 2
"$h" backup run base
next=$(q "SELECT pg_walfile_name('$(field start_lsn)'::pg_lsn);")
archive
removed=0
for f in /var/backups/ctrlz/repo/wal/"${last%????????????????}"/*.zst.age; do
  s=${f##*/}
  s=${s%.zst.age}
  [ "${#s}" = 24 ] || continue
  if [ "$s" \> "$last" ] && [ "$s" \< "$next" ]; then
    rm -- "$f"
    removed=$((removed + 1))
  elif [ "$s" \< "$first" ]; then
    rm -- "$f" # and the older WAL, so that no window of an earlier base runs on up to this one
  fi
done
[ "$removed" -ge 1 ] || fail "no segment between the two bases: the check would prove nothing"
"$h" backup status >"$work/point-status.log" 2>&1 || { cat "$work/point-status.log" >&2; fail "backup status failed"; }
grep -qF "the point $point alone" "$work/point-status.log" || { cat "$work/point-status.log" >&2; fail "backup status does not list the point $point"; }
before=$(sha256sum /var/lib/ctrlz-ops/restore.json 2>/dev/null || echo none)
rc=0
"$h" restore full --to "$hole" --last-worked "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --identity "$identity" >"$work/hole.log" 2>&1 || rc=$?
want 1 "$rc" "restore full to a time whose WAL is gone"
grep -qF -- "--to $point" "$work/hole.log" || { cat "$work/hole.log" >&2; fail "the refusal does not name the point $point"; }
grep -q 'off-site copy' "$work/hole.log" || fail "the refusal does not name the off-site copy"
want "$before" "$(sha256sum /var/lib/ctrlz-ops/restore.json 2>/dev/null || echo none)" "restore.json after a refusal"
restore_full point --to "$point"
grep -q 'point restore' "$work/point.plan" || fail "the plan does not say that it is a point restore"
want 0 "$(q "SELECT count(*) FROM pg_tables WHERE tablename = 'e2e_after_point';")" "a table made after the point"
has_history "$(new_timeline)" "the point restore"
check_rows
"$h" backup run wal
"$h" backup run base

# One customer's data brought back beside the live stack (`restore tenant`, p7-admin-ops 9.9, content/*/tech/restore.mdx), while
# another customer is shown untouched. x and y are made alike, with the same names and patterns. y also removes things of its own
# after each point that x goes back to: the copy only inserts and leaves a row that is still there, so a statement that lost the
# tenant shows in y only by bringing back what y removed. It comes after every check that counts the three users of the seed.
echo "restore-e2e: restore tenant"
api customers
x=$(api id --name x)
y=$(api id --name y)
xkeep=$(api id --name xkeep)
xgone=$(api id --name xgone)
xphone=$(api id --name xphone)

# Every row of a tenant in every tenant table that the catalog of tables names, one line a row. The rows hold password hashes, so
# they go to files of the work directory and only table names are ever printed.
tenant_tables=$(awk '/^tenant:/ {f=1; next} /^[a-z]/ {f=0} f && /^  - / {print $2}' "$here/migrations/catalog/tables.yaml")
echo "$tenant_tables" | grep -qx rules || fail "the list of tenant tables was not read"
# The queries go through a file, so that one that fails stops the script: in a pipe into sort its status would be lost, and two
# equally short lists would compare as equal.
sorted_rows() { # file of queries, file of the rows
  sql <"$1" >"$2.unsorted" || fail "a query of the rows of a tenant failed"
  sort "$2.unsorted" >"$2"
}
rows_of() { # tenant id, file
  for t in $tenant_tables; do
    col=tenant_id
    [ "$t" != tenants ] || col=id
    echo "SELECT '$t|' || to_jsonb(r)::text FROM ctrlz.$t r WHERE r.$col = '$1';"
  done >"$work/rows.sql"
  sorted_rows "$work/rows.sql" "$2"
}
wait_for() { # what, a query that answers t once it holds
  i=0
  until [ "$(q "$2")" = t ]; do
    i=$((i + 1)); [ "$i" -lt 90 ] || fail "waited too long for $1"; sleep 2
  done
}
# The compiler and the workers have taken what a change of the tenant left for them, so its rows are no longer about to change.
settled() { # tenant id
  wait_for "the work of a tenant" "SELECT NOT EXISTS (SELECT 1 FROM ctrlz.policy_outbox WHERE tenant_id = '$1') AND NOT EXISTS (SELECT 1 FROM ctrlz.job_outbox WHERE tenant_id = '$1');"
}
# y as it is, in what the API answers it and then row by row, in that order because asking signs in, which writes rows.
before_y() {
  settled "$y"
  api view --name y --out "$work/y.view"
  rows_of "$y" "$work/y.rows"
  for t in tenants users profiles rules endpoints; do
    grep -q "^$t|" "$work/y.rows" || fail "the other customer has no row of $t: its comparison would prove nothing"
  done
}
unchanged_y() { # after what
  rows_of "$y" "$work/y.rows.now"
  cmp -s "$work/y.rows" "$work/y.rows.now" || {
    diff "$work/y.rows" "$work/y.rows.now" | sed -n 's/^[<>] \([a-z_0-9]*\)|.*/\1/p' | sort | uniq -c >&2
    fail "$1: rows of the other customer changed, in the tables above"
  }
  api view --name y --out "$work/y.view.now"
  cmp -s "$work/y.view" "$work/y.view.now" || fail "$1: the API answers the other customer differently"
}
identity_of() { q "SELECT resolver_id || ' ' || coalesce(encode(doh_token_hash, 'hex'), '-') FROM ctrlz.endpoints WHERE tenant_id = '$x' AND id = '$xphone';"; }

settled "$x"
api view --name x --out "$work/x.view"
old_identity=$(identity_of)
# A base just before the points of this part, so that each scratch recovery replays little.
"$h" backup run base
archive
sleep 2
before_loss=$(date -u +%Y-%m-%dT%H:%M:%SZ)
sleep 2
api lose
api lose --name y
settled "$x"
archive
before_y

# The command of the guide. Its exit and its words are the caller's to judge.
restore_of_x() { # log name, the point, then the flags
  log=$1
  point_of_x=$2
  shift 2
  rc=0
  "$h" restore tenant --tenant "$x" --to "$point_of_x" --identity "$identity" "$@" >"$work/$log.log" 2>&1 || rc=$?
  cat "$work/$log.log"
}
refused_restore() { # log name, words of the refusal, then as restore_of_x from the point on
  words=$2
  name=$1
  shift 2
  restore_of_x "$name" "$@"
  want 1 "$rc" "restore tenant ($name)"
  grep -qF -- "$words" "$work/$name.log" || fail "restore tenant ($name) does not say: $words"
}
# Nothing of a scratch is left, neither the container, the plain data directory, the staging schema nor the dump.
no_scratch_left() {
  want 0 "$(docker ps -aq --filter name=ctrlz-scratch | wc -l)" "containers of the scratch recovery"
  want 0 "$(q "SELECT count(*) FROM pg_namespace WHERE nspname = 'tenant_extract';")" "the staging schema in the live database"
  want "" "$(find /var/lib/ctrlz-ops -name 'tenant-stage-*' -o -name '*.tenant-scratch' -o -name tenant-restore.json)" "files of a tenant restore"
}

refused_restore no-only "needs --only" "$before_loss"
rows_of "$x" "$work/x.rows"
restore_of_x dry "$before_loss" --only "endpoint:$xphone" --only "profile:$xgone" --only "rules:$xkeep" --dry-run
want 0 "$rc" "restore tenant --dry-run"
grep -q 'dry run: nothing was changed' "$work/dry.log" || fail "the dry run does not say that it changed nothing"
rows_of "$x" "$work/x.rows.now"
cmp -s "$work/x.rows" "$work/x.rows.now" || fail "the dry run changed rows of the tenant"
restore_of_x only "$before_loss" --only "endpoint:$xphone" --only "profile:$xgone" --only "rules:$xkeep"
want 0 "$rc" "restore tenant --only"
grep -q 'the copy is committed' "$work/only.log" || fail "restore tenant does not say that it committed"
grep -q '^1 Endpoints were rotated' "$work/only.log" || fail "the restored endpoint was not rotated"
no_scratch_left
want hard_disabled "$(q "SELECT admin_state FROM ctrlz.endpoints WHERE tenant_id = '$x' AND id = '$xphone';")" "the restored endpoint"
new_identity=$(identity_of)
[ "${new_identity%% *}" != "${old_identity%% *}" ] || fail "the restored endpoint has its old resolver id"
[ "${new_identity#* }" = - ] || [ "${new_identity#* }" != "${old_identity#* }" ] || fail "the restored endpoint has its old token"
want 1 "$(q "SELECT count(*) FROM ctrlz.audit_log WHERE action = 'tenant.restore' AND target = 'tenant:$x';")" "the audit row of the tenant restore"
want 1 "$(q "SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = '$x' AND kind = 'tenant_restored';")" "the notice to the tenant"
unchanged_y "restore tenant --only"
api back --before "$work/x.view"

# An erased account. The seven days of its grace cannot be waited for, so the time of its deletion is moved back past them; the purge
# itself is the worker's own.
echo "restore-e2e: restore tenant --undo-erasure"
settled "$x"
ids_of_x() { # file
  for t in users profiles rule_folders rules endpoints; do
    echo "SELECT '$t|' || id FROM ctrlz.$t WHERE tenant_id = '$x';"
  done >"$work/ids.sql"
  sorted_rows "$work/ids.sql" "$1"
}
ids_of_x "$work/x.ids"
archive
sleep 2
before_erase=$(date -u +%Y-%m-%dT%H:%M:%SZ)
sleep 2
api erase
api lose-again --name y
settled "$x"
q "UPDATE ctrlz.tenants SET deleted_at = deleted_at - interval '169 hours' WHERE id = '$x' AND status = 'deleting';" >/dev/null
# The worker's account job runs when the worker starts and every ten minutes after: a restart with its lease dropped runs it now.
# It takes two runs, one to note what the nodes must have applied and one to purge.
account_job() {
  dc stop worker >/dev/null 2>&1 || fail "the worker did not stop"
  q "DELETE FROM ctrlz.leases WHERE name = 'account_purge';" >/dev/null
  dc start worker >/dev/null 2>&1 || fail "the worker did not start"
}
account_job
wait_for "the purge sequence of the ending account" "SELECT NOT EXISTS (SELECT 1 FROM ctrlz.tenants WHERE id = '$x' AND purge_seq IS NULL);"
account_job
wait_for "the purge of the account" "SELECT NOT EXISTS (SELECT 1 FROM ctrlz.tenants WHERE id = '$x');"
want 0 "$(q "SELECT count(*) FROM ctrlz.users WHERE tenant_id = '$x';")" "the users of the erased account"
want 1 "$(q "SELECT count(*) FROM ctrlz.account_erasures WHERE tenant_id = '$x' AND undone_at IS NULL;")" "the record of the erasure"
archive
before_y

refused_restore erased "restoring it needs --undo-erasure" "$before_erase"
refused_restore erased-only "--only is for a tenant that exists" "$before_erase" --undo-erasure user_request --only "profile:$xkeep"
# No SMS gateway is set up on this stack, so the account could not be signed in to: the run stops until the operator says so.
refused_restore erased-no-sign-in "--accept-no-sign-in" "$before_erase" --undo-erasure user_request
want 0 "$(q "SELECT count(*) FROM ctrlz.tenants WHERE id = '$x';")" "the erased account after the refusals"
restore_of_x undo "$before_erase" --undo-erasure user_request --accept-no-sign-in
want 0 "$rc" "restore tenant --undo-erasure"
grep -q 'mode new' "$work/undo.log" || fail "the erased account was not brought back whole"
grep -q '^2 Endpoints were rotated' "$work/undo.log" || fail "the two endpoints of the account were not rotated"
no_scratch_left
want active "$(q "SELECT status FROM ctrlz.tenants WHERE id = '$x';")" "the account that came back"
ids_of_x "$work/x.ids.now"
cmp -s "$work/x.ids" "$work/x.ids.now" || fail "the users, profiles, folders, rules and endpoints that came back are not those that were erased"
want 0 "$(q "SELECT count(*) FROM ctrlz.users WHERE tenant_id = '$x' AND (password_hash IS NOT NULL OR totp_secret_ct IS NOT NULL);")" "proofs of a person that came back"
want 0 "$(q "SELECT count(*) FROM ctrlz.endpoints WHERE tenant_id = '$x' AND admin_state <> 'hard_disabled';")" "endpoints that came back switched on"
want 0 "$(q "SELECT count(*) FROM ctrlz.account_erasures WHERE tenant_id = '$x' AND undone_at IS NULL;")" "the erasure left open"
want 2 "$(q "SELECT count(*) FROM ctrlz.audit_log WHERE action = 'tenant.restore' AND target = 'tenant:$x';")" "the audit rows of the two tenant restores"
unchanged_y "restore tenant --undo-erasure"
api returned
"$h" backup run wal

# The key commands of the host (p7-admin-ops 10.10.9), on the restored stack.
echo "restore-e2e: the key commands"
api enrol
install -m 0400 "$work/kek_root" /srv/ctrlz/secrets/kek_root
# The exit code and the output of one ctrlz command; a wrong code prints the output.
ctrlz_want() { # code, label, then the arguments
  code=$1
  label=$2
  shift 2
  rc=0
  "$h" "$@" >"$work/keys-$label.log" 2>&1 </dev/null || rc=$?
  cat "$work/keys-$label.log"
  [ "$rc" = "$code" ] || fail "ctrlz $*: exit $rc, want $code"
}
numbers() { sed -n 's/^\([0-9][0-9]*\) .*/\1/p' "/srv/ctrlz/secrets/kek_$1" | tr '\n' ' '; }
ctrlz_want 0 before keys status
# Stored seeds: rewrapped in the containers, and the older key goes because a backup holds the new one.
ctrlz_want 0 user-totp rekey user_totp --yes
want "2 " "$(numbers user_totp)" "the key numbers of user_totp after its rekey"
ctrlz_want 0 admin-totp rekey admin_totp --yes
want "2 " "$(numbers admin_totp)" "the key numbers of admin_totp after its rekey"
ctrlz_want 0 sms-cred rekey sms_cred --yes
ctrlz_want 0 invite rekey invite_sign --yes --early
grep -q '^2 ' /srv/ctrlz/secrets/pub_invite_sign || fail "the public half of invite_sign does not hold key 2"
# Values no table counts keep the older key until they expire. --early ends that wait and not the claim links: every endpoint of
# the seed has one under key 1, and only the typed line ends them. --yes does not answer it.
ctrlz_want 13 auth-wait rekey auth_mac --yes
want "1 2 " "$(numbers auth_mac)" "the key numbers of auth_mac while it waits"
ctrlz_want 13 auth-links rekey auth_mac --yes --early
want "1 2 " "$(numbers auth_mac)" "the key numbers of auth_mac while claim links name key 1"
grep -q 'no new key is made' "$work/keys-auth-links.log" || fail "--early over a waiting key does not say that it made no key"
links=$(q "SELECT count(*) FROM ctrlz.endpoints WHERE claim_link_key = 1;")
[ "$links" -ge 1 ] || fail "no claim link names key 1 of auth_mac"
ctrlz_want 32 auth-unconfirmed rekey auth_mac --yes --early --end-claim-links
rc=0
echo "end claim links $links" | "$h" rekey auth_mac --yes --early --end-claim-links >"$work/keys-auth-end.log" 2>&1 || rc=$?
cat "$work/keys-auth-end.log"
want 0 "$rc" "rekey auth_mac --end-claim-links"
want "2 " "$(numbers auth_mac)" "the key numbers of auth_mac after the claim links ended"
# The DoH tokens of the endpoints name key 1 and nothing re-encrypts them: no flag takes it out.
ctrlz_want 13 doh rekey doh_token --yes --early --no-backup
want "1 2 " "$(numbers doh_token)" "the key numbers of doh_token"
api signin
ctrlz_want 13 pending keys status

# A lost key: the file holds another key under the number that the user's seed names.
{
  echo '# ctrlz keyring domain=user_totp'
  printf '2 %s\n' "$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=')"
} >"$work/kek_user_totp"
install -m 0444 "$work/kek_user_totp" /srv/ctrlz/secrets/kek_user_totp
rm -f "$work/kek_user_totp"
# The number is the one the seed names, so only the tools container can tell that the key does not open it.
ctrlz_want 14 unopened keys status
grep -q 'do NOT open' "$work/keys-unopened.log" || fail "keys status does not say that the seed does not open"
ctrlz_want 32 lost-no keys declare-lost user_totp --key-number 2
rc=0
echo "lose user_totp 2" | "$h" keys declare-lost user_totp --key-number 2 >"$work/keys-lost.log" 2>&1 || rc=$?
cat "$work/keys-lost.log"
want 0 "$rc" "keys declare-lost user_totp"
want 1 "$(q "SELECT count(*) FROM ctrlz.audit_log WHERE action = 'key.declared_lost' AND target = 'domain:user_totp';")" "the audit row of the declared loss"
want 0 "$(q "SELECT count(*) FROM ctrlz.users WHERE totp_secret_ct IS NOT NULL;")" "the seeds left after the declared loss"
api signin --totp no
# The key in the file is not one kek_root gives, so a plain rekey refuses before it changes anything.
ctrlz_want 1 wrong-root rekey user_totp --yes
want "2 " "$(numbers user_totp)" "the key numbers of user_totp after the refused rekey"
ctrlz_want 0 new-root rekey user_totp --yes --new-root
want "3 " "$(numbers user_totp)" "the key numbers of user_totp after --new-root"
# The key just made comes from the root in place, so another --new-root has nothing to move away from and is refused.
ctrlz_want 1 same-root rekey user_totp --yes --new-key --new-root
want "3 " "$(numbers user_totp)" "the key numbers of user_totp after the refused --new-root"
[ "$(q "SELECT count(*) FROM ctrlz.audit_log WHERE action = 'key.rotated';")" -ge 6 ] || fail "the rotations have no audit rows"
rm -f /srv/ctrlz/secrets/kek_root
echo "restore-e2e: ok"
