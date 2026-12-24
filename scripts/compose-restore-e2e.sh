#!/bin/sh
# The restore, end to end, on the real Compose stack (T-353, p7-admin-ops 9.6 and 9.10): `backup init`, the WAL, base and
# ClickHouse runs, `restore rehearse --here` with all ten checks ok, and `restore full --to`, with the rows and facts checked
# afterwards. It then damages the database and takes the documented way back (content/*/tech/restore.mdx): the end of the WAL,
# then the time. Last it plays a new server that has nothing of the old one but a copy of the repository, and takes the same way
# there. The fake runners of the Go tests cannot prove what this does: the verbs of host-backup.sh and
# host-rehearsal.sh, a recovery PostgreSQL that starts, the WAL feeder through its bind mount, the promotion at a point in time,
# the replay of the facts and the end test of the stack.
#
# The installer is not part of it (the VM lab covers it): the release tree, compose.env, the trust directory and the secrets are
# laid out by hand where an install puts them. It writes /opt/ctrlz, /etc/ctrlz, /srv/ctrlz, /var/lib/ctrlz-ops,
# /var/backups/ctrlz and the Compose project `ctrlz`, so it runs only on a throw-away CI runner and refuses a machine that has
# any of them.
#
#   CTRLZ_CI=1 sh scripts/compose-restore-e2e.sh    after ctrlz/panel:dev is built; needs Go, Node and sudo; Ubuntu 24.04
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

dc() { docker compose -f "$cur/deploy/compose/docker-compose.yml" -f "$cur/deploy/compose/release.yml" --env-file /etc/ctrlz/compose.env "$@"; }
# A log line may name a one-time password's shape; it is masked, as compose-smoke.sh masks it.
mask() { sed -E 's/[A-Z2-7]{24}/<masked>/g' | cut -c1-300; }
cleanup() {
  rc=$?
  if [ "$rc" != 0 ] && [ -e "$cur" ]; then
    dc ps -a 2>&1 | mask >&2 || true
    dc logs --no-color --tail 40 api admin worker hub postgres 2>&1 | mask >&2 || true
  fi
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

# The ports stay 80 and 443: the end test of a restore asks https on 127.0.0.1:443.
{
  grep -v '^#' deploy/compose/.env.example | grep -v '^$' | grep -v '^CTRLZ_IMAGE\|^CTRLZ_SECRETS_DIR'
  grep -v '^#' deploy/compose/profiles/small.env | grep -v '^$'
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

echo "restore-e2e: starting the stack"
sh "$cur/scripts/host-compose.sh" up 600 >"$work/up.log" 2>&1 || { tail -n 30 "$work/up.log" | mask >&2; fail "the stack did not come up"; }

# The first admin, then data made through the APIs.
install -d -m 0777 "$work/out"
dc run --rm --no-deps -v "$work/out:/out" admin ctrlz-admin bootstrap --username e2e-admin --out-file /out/otp >/dev/null 2>"$work/bootstrap.err" \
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

echo "restore-e2e: backups"
"$h" backup init --recipients "$work/keys/recipients.txt" >"$work/init.log"
# A new server has no key of its own: the owner brings verify.pub, the line `backup init` printed.
tail -n +2 "$work/init.log" >"$work/verify.pub"
# The off-site copy is set up, so that a restore must leave the repository readable by its account (9.5).
ssh-keygen -q -t ed25519 -N '' -C e2e -f "$work/pull"
"$h" backup allow-pull --from 127.0.0.1 --key "$work/pull.pub"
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

# A new server that takes its backups from a copy made elsewhere (content/*/tech/restore.mdx): the whole copy goes into the
# server's repository first and both restores run without --repo. No volume, state, key or secret of the old server is left; the
# release tree, compose.env and the trust directory stay, since an install lays them out again.
echo "restore-e2e: a new server from a copy"
"$h" backup run wal
"$h" backup run base
archive
cp -a /var/backups/ctrlz/repo "$work/offsite"
docker rm -f ctrlz-restore ctrlz-scratch ctrlz-rehearsal >/dev/null 2>&1 || true
dc down -v --remove-orphans >/dev/null
rm -rf /var/backups/ctrlz /var/lib/ctrlz-ops /etc/ctrlz/backup /srv/ctrlz/secrets
if docker volume ls -q | grep -q '^ctrlz_'; then fail "the new server still has a volume of the old one"; fi
install -d -m 0700 /var/lib/ctrlz-ops
# The two commands of the guide.
mkdir -p -m 0750 /var/backups/ctrlz/repo
cp -r --update=none "$work/offsite/." /var/backups/ctrlz/repo/
restore_full new-end --verify-key "$work/verify.pub"
first=$(new_timeline)
has_history "$first" "the first restore on the new server"
"$h" backup run wal
restore_full new-again --to "$target"
second=$(new_timeline)
[ "$second" -gt "$first" ] || fail "the second restore on the new server made timeline $second, and the first had made $first"
has_history "$second" "the second restore on the new server"
# The new server's Caddy has a new local authority.
i=0
until dc cp caddy:/data/caddy/pki/authorities/local/root.crt "$work/ca.crt" >/dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -lt 60 ] || fail "Caddy's root certificate never appeared on the new server"; sleep 1
done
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
echo "restore-e2e: ok"
