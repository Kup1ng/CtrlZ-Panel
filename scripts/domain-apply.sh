#!/bin/sh
# Apply a domain change on the server (spec p4-nodes 10.4). Run it by hand after the admin saved a new panel host, admin
# host or zone, or uploaded a new panel or admin certificate: the old hosts keep serving until it runs.
#
# What it does, in this order:
#   1. runs the one-shot `domain-apply` (role ctrlz_domain_apply): it picks the hosts and the certificates, writes the
#      certificate pairs and the Caddy snippets into the Caddy data volume and prints the new .env on its standard
#      output. It changes no database row;
#   2. checks that output and renames it over deploy/compose/.env (the old file is kept as .env.prev, and only when the
#      .env really changes). The container runs as the Caddy user and reads the .env read-only, so the file is replaced
#      here, by the user who owns it, with one rename;
#   3. runs `domain-apply --commit`: it checks the new .env and the snippets hold what it plans, then sets the applied_*
#      columns. Those columns are what the api's Host gate reads, so they move only now, after the .env is in place. The
#      old .env is mounted beside it, so a host nobody requested is read from the file the first run read. The old .env is
#      put back only when the commit says (exit code 3) that it recorded nothing: a host nobody requested is the .env's
#      own, and a later run must not read the refused one as the host that works. Any other failure leaves the outcome
#      unknown (a lost answer, a dropped link): the commit is asked once more, it is safe to repeat, and if that does not
#      answer either the NEW .env stays, since the columns may name it, and the script says to run it again. INT, TERM and
#      HUP are ignored from the rename until the outcome is known, so a stop cannot put the old .env back over columns that
#      moved;
#   4. recreates caddy, web-panel, api and admin together, so the Host gates, Caddy and the web tier change at one moment,
#      then brings hub and worker to the new .env (each replaced only when its variables changed);
#   5. runs `domain-apply --prune`: only now, with the old containers gone, are the files nothing reads any more removed,
#      the old host's private key among them. A failure here is only reported: the next run removes them. Once it answers
#      that all three hosts are on the panel's own snippets, the stopgap ctrlz-acme-renew.timer is turned off (p6-ops 5.11).
#
# A failure before step 3 leaves the database, the running containers and the files they read as they were (the new pair
# and snippet files are written beside the old ones, and no run removes an old one before step 5). A refusal in step 3
# puts the old .env back; a step 3 whose outcome is unknown keeps the new .env and the script says to run it again. A failure in step 4 leaves the new .env and the recorded hosts, with some of the old
# containers possibly still running: running the script again repairs it, it is safe to repeat.
# The stack must be up (the one-shot reaches the database over the compose network and the Caddy volume must exist).
#
# `domain-apply.sh --certs-only` (p6-ops 5.6) is the hourly timer's run (deploy/host/units/ctrlz-cert-apply.*): for hosts that are
# already applied it picks the certificates again, and only a renewal's new pair and snippet change. The one-shot keeps the snippet
# it replaces as <host>.caddy.prev; the script validates the Caddyfile inside the running caddy, restarts caddy only when a
# file changed, waits 30 s for it, and records applied_panel_cert_id and applied_admin_cert_id. After a failure the kept snippets are
# put back and caddy is restarted on them. It never touches the .env or a host. Both modes take the host lock (/run/ctrlz-host.lock),
# and a restore or a run of `ctrlz adopt` that is open ends the timer's run without a change and refuses a typed one.
#
# Where "the .env" above is: in a checkout it is deploy/compose/.env. On a release install the tree has no .env, and the file is
# /etc/ctrlz/compose.env (p6-ops 9.2), kept outside the release so that an upgrade keeps it; the script then reads and writes that
# one, with .prev and its lock beside it, and gives every Compose command release.yml too.
set -eu
umask 077
here=$(cd "$(dirname "$0")/.." && pwd)
dir="$here/deploy/compose"
cd "$dir"

die() { echo "domain-apply: $*" >&2; exit 1; }

mode=full
lock_wait=
# --lock-wait=SECONDS is how the timer's unit asks for its long wait: a unit of this tree sets no environment (a lint
# refuses the keys), and an argument is plain and visible in `systemctl cat`.
for arg in "$@"; do
  case "$arg" in
    --certs-only) mode=certs ;;
    --lock-wait=[0-9]*) lock_wait=${arg#--lock-wait=}
      case "$lock_wait" in *[!0-9]*) echo "usage: domain-apply.sh [--certs-only] [--lock-wait=SECONDS]" >&2; exit 2 ;; esac ;;
    *) echo "usage: domain-apply.sh [--certs-only] [--lock-wait=SECONDS]" >&2; exit 2 ;;
  esac
done
# A release is told from a checkout by the release.yml its builder generates beside the Compose file. Compose needs it there:
# without it the images are the ones of a build this host never made, and `ps` would fail on the variables compose.env holds.
if [ -f release.yml ]; then
  envfile=${CTRLZ_COMPOSE_ENV:-/etc/ctrlz/compose.env}
  [ -f "$envfile" ] || die "$envfile is missing: install the panel first (ctrlz-host install)"
  dc() { docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" "$@"; }
else
  envfile="$dir/.env"
  [ -f "$envfile" ] || die "deploy/compose/.env is missing: run scripts/select-profile.sh first"
  dc() { docker compose "$@"; }
fi

# The host lock of p6-ops 9.7 and P7 9.1, one file for every command that changes the host: an exclusive flock, with the holder's
# command written into it. A typed run waits 10 s and ends with the holder's name; the timer's run waits for --lock-wait=7200 (CTRLZ_LOCK_WAIT, for a test), which
# its unit sets to 2 hours because the ClickHouse backup holds the lock at 04:30. Both modes take it, before the local lock below.
host_lock="${CTRLZ_HOST_LOCK:-/run/ctrlz-host.lock}"
if command -v flock >/dev/null 2>&1; then
  exec 8>>"$host_lock" || die "cannot open the host lock $host_lock"
  if ! flock -w "${lock_wait:-${CTRLZ_LOCK_WAIT:-10}}" 8; then
    die "the host lock is held by: $(head -c 120 "$host_lock" 2>/dev/null | tr -c '[:print:]' ' ')"
  fi
  printf 'domain-apply.sh %s\n' "$mode" >"$host_lock" 2>/dev/null || true
fi

# A restore that is open, or that crashed, owns the host: the database is half back and no service may be started on it (P7 9.6).
# The timer ends without a change, and a typed run is refused with the same word the other commands use.
restore_json="${CTRLZ_RESTORE_JSON:-/var/lib/ctrlz-ops/restore.json}"
# The rule is the one of internal/hostlock RestoreOpen: open unless the file is a small JSON object whose finished_at is a
# non-empty string. A null or empty finished_at (a restore writes the key from its start), a file that is not an object, and a
# file over 1 MiB are open too, so this check never says "finished" where the Go one says "open". The shell cannot parse JSON;
# it asks for the shape, and a document that only looks finished is the Go check's to refuse at the next typed command.
restore_open() {
  [ -e "$restore_json" ] || return 1
  [ -f "$restore_json" ] || return 0
  [ "$(wc -c <"$restore_json" | tr -d '[:space:]')" -le 1048576 ] || return 0
  tr -d '[:space:]' <"$restore_json" | grep -Eq '^\{.*\}$' || return 0
  tr -d '\n\r' <"$restore_json" | grep -Eq '"finished_at"[[:space:]]*:[[:space:]]*"[^"[:space:]][^"]*"' || return 0
  return 1
}
if restore_open; then
  if [ "$mode" = certs ]; then
    echo "domain-apply: a restore is open; no certificate was applied" >&2
    exit 0
  fi
  die "restore_open: a restore is open (or crashed); finish it first"
fi

# A run of `ctrlz adopt` (P7 panel conversion 6.4) owns the host the same way: the old stack and the release may not run together,
# and only that run decides which one does. Its adopt.json lies beside restore.json.
adopt_json="$(dirname "$restore_json")/adopt.json"
# The rule is the one of internal/hostlock CheckAdopt: open unless the file is a small plain file, a JSON object, whose result is one
# of the two ends and whose finished_at is a time. A link, another result and every doubt are open.
adopt_open() {
  [ -e "$adopt_json" ] || [ -L "$adopt_json" ] || return 1
  [ -f "$adopt_json" ] && [ ! -L "$adopt_json" ] || return 0
  [ "$(wc -c <"$adopt_json" | tr -d '[:space:]')" -le 1048576 ] || return 0
  tr -d '[:space:]' <"$adopt_json" | grep -Eq '^\{.*\}$' || return 0
  tr -d '\n\r' <"$adopt_json" | grep -Eq '"result"[[:space:]]*:[[:space:]]*"(adopted|reverted)"' || return 0
  tr -d '\n\r' <"$adopt_json" |
    grep -Eq '"finished_at"[[:space:]]*:[[:space:]]*"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}' || return 0
  return 1
}
if adopt_open; then
  if [ "$mode" = certs ]; then
    echo "domain-apply: an adopt run is open; no certificate was applied" >&2
    exit 0
  fi
  die "adopt_open: an adopt run is open; see /var/lib/ctrlz-host/adopt/ctrlz adopt status"
fi

# One run at a time: two would write the same files and race on the rename. In a checkout the name matches the .env.* ignore rule.
if command -v flock >/dev/null 2>&1; then
  exec 9>"$envfile.domain-apply.lock"
  flock -n 9 || die "another domain-apply is running"
fi

# The stopgap of p6-ops 5.6 (deploy/host/ctrlz-acme-renew) is over once all three hosts are on snippets of the one-shot (5.11
# item 7): its --prune answers `own` then. Left on, the stopgap's timer would find snippets that are not its own and fail once a
# day for ever. Best effort: a failure here loses nothing, and the next run tries again.
end_stopgap() {
  [ "$1" = own ] || return 0
  command -v systemctl >/dev/null 2>&1 || return 0
  systemctl is-enabled --quiet ctrlz-acme-renew.timer 2>/dev/null || systemctl is-active --quiet ctrlz-acme-renew.timer 2>/dev/null || return 0
  if systemctl disable --now ctrlz-acme-renew.timer >/dev/null 2>&1; then
    echo "domain-apply: all three hosts are on the panel's own certificates; ctrlz-acme-renew.timer is turned off"
  else
    echo "domain-apply: warning: ctrlz-acme-renew.timer could not be turned off" >&2
  fi
}

# --certs-only (p6-ops 5.6): the hourly timer's run. It applies the certificate a renewal changed, for hosts that are already
# applied, and nothing else: no .env, no host, no recreate. The one-shot picks with the one rule of 4.3, writes each changed file by
# rename and keeps the snippet it replaced as <host>.caddy.prev; this script then validates the Caddyfile with those files inside
# the running caddy, which reads the Caddyfile and the volume a restart would read, restarts caddy only when a file changed, waits
# 30 s for it, and has the one-shot set applied_panel_cert_id and applied_admin_cert_id. After a failure the .prev files are put
# back and caddy is started on them.
if [ "$mode" = certs ]; then
  # caddy not running: an upgrade, a stop or a crash is somebody else's step, and a restart here would fight it.
  # A Compose that cannot answer is not a stopped caddy: ending 0 on it would hide from systemd that no certificate is ever applied.
  running=$(dc ps --status running --services) || die "docker compose cannot list the running services; no certificate was applied"
  if ! printf '%s\n' "$running" | grep -qx caddy; then
    echo "domain-apply: caddy is not running; no certificate was applied" >&2
    exit 0
  fi
  # One word only ("$1"): every call passes the single mode flag, and a function that passes all its words on is read by the image-pin lint as a compose wrapper whose first word is a subcommand.
  oneshot() { dc --profile tools run --rm -T --no-deps domain-apply domain-apply "$1"; }
  # restore puts the kept snippets back and gets caddy running on them. Each part says so when it fails, and none stops the next.
  certs_back() {
    oneshot --certs-restore >/dev/null || echo "domain-apply: the kept snippets could not be put back: look at the Caddy volume" >&2
    dc restart caddy >/dev/null 2>&1 || echo "domain-apply: caddy could not be restarted on the old files" >&2
    dc up -d --wait --wait-timeout 30 --no-deps caddy >/dev/null 2>&1 || true
  }
  rc=0
  out=$(oneshot --certs-only) || rc=$?
  if [ "$rc" -eq 4 ]; then
    echo "domain-apply: the hosts are not applied yet (or a domain change is pending); run scripts/domain-apply.sh by hand" >&2
    exit 0
  fi
  if [ "$rc" -ne 0 ]; then
    # The run may have written files before it failed; the kept snippets say what to put back, and with none this is a no-op.
    oneshot --certs-restore >/dev/null 2>&1 || true
    die "the certificate step failed; nothing was recorded"
  fi
  case "$out" in
    changed)
      # Never a one-off of the caddy service: Compose gives it the service's fixed address on `app`, which the running caddy holds,
      # so Docker refuses to start it. Standard error stays open: it says whether Caddy refused the files or Docker could not run it.
      if ! dc exec -T caddy caddy validate --config /etc/caddy/Caddyfile >/dev/null; then
        oneshot --certs-restore >/dev/null 2>&1 || true
        die "caddy validate did not pass (the lines above say why); the new files were taken back and caddy was not restarted"
      fi
      if ! { dc restart caddy >/dev/null && dc up -d --wait --wait-timeout 30 --no-deps caddy >/dev/null; }; then
        certs_back
        die "caddy did not come back on the new files within 30 s; the old files are back and caddy was restarted on them"
      fi
      ;;
    unchanged) ;;
    *) oneshot --certs-restore >/dev/null 2>&1 || true; die "the certificate step printed something unexpected; nothing was recorded" ;;
  esac
  # Caddy serves what the snippets name (or nothing changed). Record it; a lost answer is asked once more, and a failure leaves the
  # kept snippets so the next run restarts caddy before it records anything.
  rc=0
  oneshot --certs-commit >/dev/null || rc=$?
  if [ "$rc" -ne 0 ]; then
    rc=0
    oneshot --certs-commit >/dev/null || rc=$?
  fi
  [ "$rc" -eq 0 ] || die "caddy serves the new files but the applied certificates were not recorded; the next run records them"
  # Only now is nothing reading the pair a renewal replaced: its private key leaves the volume. A failure is a warning.
  pruned=$(oneshot --prune) || echo "domain-apply: warning: stale certificate files were not removed; the next run removes them" >&2
  end_stopgap "$pruned"
  echo "domain-apply: certificates applied"
  exit 0
fi

new=$(mktemp "$envfile.new.XXXXXX")
# swapped is 1 from the rename on and says the .env was replaced (the commit mounts the old one only then). asked is 1 from
# the moment the commit is first asked for: from then on the columns may name the new host, so only the exit code 3 of the
# one-shot (nothing recorded) may put the old .env back, never an exit of this script, whatever ended it (R34-r4-3).
swapped=0
asked=0
restore() {
  swapped=0
  # The diagnostics may fail on a hung-up tty; under set -e that must not end the script before the file is back.
  if mv -f "$envfile.prev" "$envfile"; then
    echo "domain-apply: the previous .env was put back" >&2 || true
  else
    echo "domain-apply: could not put the previous .env back: copy $envfile.prev over $envfile by hand" >&2 || true
  fi
}
onexit() {
  # Before the commit is asked for, a failed rename or a stop records nothing: the old .env goes back.
  if [ "$swapped" = 1 ] && [ "$asked" = 0 ]; then restore; fi
  rm -f "$new"
}
trap onexit EXIT
# A signal must end the script: a trap that only removes the file would let the run go on to the rename with a partial one.
trap 'exit 1' INT TERM HUP
# After the commit has been asked for, a stop may leave the hosts recorded: say so.
stopped() { echo "domain-apply: stopped; the hosts may already be recorded: run this script again" >&2 || true; exit 1; }
# The copy keeps the owner and mode of the .env; the redirect below truncates it and fills it.
cp -p "$envfile" "$new"

# stdout is the new .env and nothing else (compose writes its progress to stderr). --no-deps: the stack is up, and a run
# must not start the migrator again.
dc --profile tools run --rm -T --no-deps domain-apply >"$new"

# Refuse an output that is not a .env before it replaces one: empty, without the layout marker, or with a line that is
# neither a comment, a blank line nor an assignment. The one-shot refuses the same shapes before it writes a file
# (internal/domainapply envLineShape): keep the two expressions equal.
[ -s "$new" ] || die "the one-shot printed no .env; nothing was replaced"
grep -q '^CTRLZ_ENV_FORMAT_3=' "$new" || die "the printed .env lacks the layout marker; nothing was replaced"
if grep -v -E '^(#.*|[A-Za-z_][A-Za-z0-9_]*=.*|)$' "$new" | grep -q .; then
  die "the printed .env has a line that is not an assignment; nothing was replaced"
fi

# An unchanged .env (a certificate change only, or the run after a failed recreate) is not replaced, and .env.prev keeps
# the file the last real change replaced.
if ! cmp -s "$envfile" "$new"; then
  # No stop from here until the commit's outcome is known: a signal handled after a commit that went through would put the
  # old .env back over columns that name the new host. The docker client may still die with the link (a Go program
  # installs its own handler even over an inherited ignore), but the container it started commits on its own, and the exit
  # code of a client that died is never 3: it counts as an unknown outcome and the new .env stays.
  trap '' INT TERM HUP
  cp -p "$envfile" "$envfile.prev"
  swapped=1
  mv "$new" "$envfile"
fi

# The columns move only now. No output is expected from this call. When the script replaced the .env, the old file is mounted
# beside the new one for the commit (the one-shot looks for /compose/.env.prev), so a host nobody requested is judged from
# the file the first run read.
commit() {
  if [ "$swapped" = 1 ]; then
    dc --profile tools run --rm -T --no-deps -v "$envfile.prev:/compose/.env.prev:ro" \
      domain-apply domain-apply --commit >/dev/null
  else
    dc --profile tools run --rm -T --no-deps domain-apply domain-apply --commit >/dev/null
  fi
}
# An unchanged .env has nothing to put back, but a stop may still leave the hosts recorded: say so.
[ "$swapped" = 1 ] || trap stopped INT TERM HUP
# Exit code 3 of the one-shot is "nothing was recorded" (internal/domainapply exitNothingRecorded); only then does the old
# .env go back (R34-r3-2).
rc=0
asked=1
commit || rc=$?
if [ "$rc" -eq 3 ]; then
  restore
  die "the applied hosts were not recorded; run this script again"
fi
if [ "$rc" -ne 0 ]; then
  echo "domain-apply: the commit ended without a clear answer; asking once more" >&2 || true
  rc=0
  commit || rc=$?
  if [ "$rc" -ne 0 ]; then
    # The columns may name the new host, so the new .env stays: the next run repairs it, and the old one would not.
    swapped=0
    trap stopped INT TERM HUP
    die "the applied hosts may or may not be recorded and the new .env stays; run this script again"
  fi
fi
swapped=0
trap stopped INT TERM HUP

dc up -d --force-recreate --no-deps caddy web-panel api admin \
  || die "the hosts are recorded but the services were not recreated; run this script again"
# The hub and the worker also read the two hosts from their environment, which is all that names a host no column does (one changed
# by hand in the .env): the hub keeps every block page intermediate from signing for them, the worker issues their certificates.
# Without --force-recreate each is replaced only when its variables changed, so the node streams are not cut for nothing.
dc up -d --no-deps hub worker \
  || die "the hosts are recorded but the hub and worker were not brought to the new environment; run this script again"
# The old containers are gone: what only they read can go now. Nothing depends on it, so a failure is a warning.
pruned=$(dc --profile tools run --rm -T --no-deps domain-apply domain-apply --prune) \
  || echo "domain-apply: warning: stale certificate files were not removed; the next run removes them" >&2
end_stopgap "$pruned"
echo "domain-apply: done; the previous .env is kept as $envfile.prev"
