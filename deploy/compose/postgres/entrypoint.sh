#!/bin/sh
# The postgres container's entrypoint (P1 auth review round 15, db-r15-7; reshaped in round 16,
# db-r16-4 and db-r16-10): the official one, with the watchdog beside it.
#
# The watchdog is NOT a child of the postmaster. Before round 16 this script ran
# `watchdog.sh &` and then `exec docker-entrypoint.sh`, so the postmaster became PID 1 and the parent of
# the watchdog's shell. A child that the postmaster did not fork and that ends by a signal (the OOM
# killer inside the memory limit, an operator's pkill) is an "untracked child process that crashed":
# Postgres then terminates EVERY backend and runs crash recovery, and every tenant's connections are cut
# at once. Here this shell stays PID 1 and starts Postgres as its child, so the watchdog's death is only
# the shell's business, and the shell starts it again.
#
# What PID 1 owes the container, which Postgres did when it was PID 1: the stop signal is passed on
# (the image's STOPSIGNAL is SIGINT, Postgres' fast shutdown; TERM is passed as INT too, because TERM is
# the smart shutdown that waits for every client to leave), a reload (HUP) and an immediate stop (QUIT)
# likewise, and the container ends with Postgres' own exit status.
#
# It refuses to start at all when the watchdog's settings are not valid, because a stack that runs with no
# watchdog (and says one stderr line) is the failure this file exists to prevent. The healthcheck of the
# Compose file asks `watchdog.sh --healthy`, which needs a recent sweep.
#
# Everything after the root phase runs as the postgres user, and the container has no CAP_KILL (p6-ops 9.5), so a `docker compose
# exec postgres pkill ...` as root fails with EPERM: signal the watchdog as the server user, `exec -u postgres postgres pkill ...`.
set -eu

# Root for the length of this block, and no longer. The official entrypoint does the same two steps (it creates the data directory,
# gives it to the server user, and re-runs itself as that user), but it would do them as a child of this shell, which would then
# stay root, with the capabilities of the container, for as long as the container lives: a shell that parses the watchdog's output,
# next to the tenants' unencrypted database sessions. So the directories are made ready here, the way docker_create_db_directories
# of the image does it, and this shell is replaced by itself as the server user. After that no process of the container holds a
# capability (the image's other steps need none), and the container keeps CHOWN, FOWNER, DAC_OVERRIDE, SETUID and SETGID
# only for this block (docker-compose.yml). The healthcheck runs as root too, for one command at a time, and uses gosu.
if [ "$(id -u)" = 0 ]; then
	: "${PGDATA:?the image sets PGDATA}"
	mkdir -p "$PGDATA" /var/run/postgresql
	chmod 00700 "$PGDATA" || :
	chmod 03775 /var/run/postgresql || :
	find "$PGDATA" ! -user postgres -exec chown postgres '{}' +
	find /var/run/postgresql ! -user postgres -exec chown postgres '{}' +
	# The two backup volumes (p7-admin-ops 9.2). A new named volume is root's, and archive.sh and pg_basebackup run as the server
	# user, so each directory is given to it here, in the root phase, and not by a host script. Only the top directory: what lies in
	# it is made by the server user, or by the host tool, which is root. 0700 because nothing but that user and the host's root
	# reads it; the repository, with its group for the pull account, is a directory of the host and not of this container.
	for d in /walarchive /backup-staging; do
		mkdir -p "$d"
		chown postgres "$d"
		chmod 0700 "$d"
	done
	exec gosu postgres sh "$0" "$@"
fi

if ! sh /ctrlz-postgres/watchdog.sh --check; then
	echo "ctrlz postgres: the watchdog settings are not valid, not starting" >&2
	exit 1
fi

# The lock files of an earlier life of this container (GitHub run 51702224912: after a power cut Postgres never came back).
#
# A stop that ran no shutdown (a power cut, an OOM kill, `docker kill`) leaves $PGDATA/postmaster.pid in the volume and the lock of the
# socket in the container's own layer. Postgres reads the PID in each and refuses to start when a process of that number is alive and
# is neither itself nor its parent. In the image alone it is PID 1 and always finds its own number. Here it is a child, the numbers of a
# start are nearly the same every time, and an old number that is off by one or two is the watchdog's shell or the watchdog: "lock file
# already exists", the container ends, Docker starts it again, and the same numbers meet again, for ever.
#
# As PID 1 this shell is the first process of a new PID namespace, and nothing it started is still running at this line, so no live
# process of this container can own either file: both are left over. PID 1 is therefore the guard: run anywhere else (by hand in a
# running container) this script could meet a live server's files. So is the command: a one-off container over the volume that runs
# something else (`postgres --version` is one) must not take the lock from under the server, which shuts itself down when
# postmaster.pid is gone; the own command of the stack starts with `postgres -c`. What this gives up is nothing: Postgres looks a PID
# up in its own namespace, so the file never kept a second container off the same volume.
#
# rm -f takes no directory and removes a link itself and not its target; whatever it cannot remove Postgres judges, and names.
if [ "$$" = 1 ]; then
	case "${1:-} ${2:-}" in
	"postgres -c") rm -f "$PGDATA/postmaster.pid" /var/run/postgresql/.s.PGSQL.5432.lock || : ;;
	esac
fi

docker-entrypoint.sh "$@" &
pg=$!

# The loop restarts the watchdog whatever ended it. It is a child of this shell, not of Postgres.
(
	while :; do
		sh /ctrlz-postgres/watchdog.sh || :
		echo "ctrlz postgres watchdog: ended, starting it again" >&2
		sleep 1
	done
) &
wd=$!

trap 'kill -s INT "$pg" 2>/dev/null || :' INT TERM
trap 'kill -s QUIT "$pg" 2>/dev/null || :' QUIT
trap 'kill -s HUP "$pg" 2>/dev/null || :' HUP

# wait returns early, with a status above 128, when a trapped signal arrives while Postgres is still
# shutting down; the loop waits again until Postgres itself is gone, and its last status is the one kept.
set +e
wait "$pg"
status=$?
while kill -0 "$pg" 2>/dev/null; do
	wait "$pg"
	status=$?
done
kill "$wd" 2>/dev/null
exit "$status"
