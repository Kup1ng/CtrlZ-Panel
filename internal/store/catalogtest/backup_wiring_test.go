package catalogtest_test

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// The backup layout of p7-admin-ops 9.2, run in the container the Compose file starts (package B0): the real entrypoint, postgresql.conf,
// pg_hba.conf and archive.sh, in the pinned image, with the capabilities of the service. It proves the three things the host tool relies on
// and that only a running server shows:
//
//   - archive_command reaches archive.sh and the queue follows its rules: nothing is kept without `.on`, a finished segment lands under its
//     own name with `.on`, and nothing is kept (and nothing fails) under `.gap`;
//   - the two volume directories are the server user's after the root phase of the entrypoint, so a new empty named volume is writable;
//   - `pg_basebackup -X stream` and `pg_verifybackup` run over the local socket as the superuser, and the one replication line of
//     pg_hba.conf lets nobody else in.
//
// It runs on GitHub only (D69). The directories are made in the image's own filesystem here (the wiring copies files and mounts no
// volume), which is what a fresh volume looks like to the entrypoint: owned by root, with no content.
func TestTheBackupLayoutRunsInTheContainerTheComposeFileStarts(t *testing.T) {
	testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, err := testpg.StartWiring(ctx, "../../..", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Terminate(context.Background())

	sh := func(user, script string) (string, int) {
		t.Helper()
		out, code, err := w.Exec(ctx, user, "sh", "-c", script)
		if err != nil {
			t.Fatalf("exec %q: %v", script, err)
		}
		return strings.TrimSpace(out), code
	}
	psql := func(sql string) string {
		t.Helper()
		out, code, err := w.Exec(ctx, "postgres", "psql", "-h", "/var/run/postgresql", "-U", "postgres", "-d", "postgres", "-X", "-At", "-c", sql)
		if err != nil || code != 0 {
			t.Fatalf("psql %q: %q exit %d: %v", sql, out, code, err)
		}
		return strings.TrimSpace(out)
	}
	// The first start of an empty data directory runs the image's entrypoint in two steps: a temporary server on the same socket takes the
	// init scripts and is shut down, and only then does the real server start. The temporary one is started with the container's own
	// arguments (so it reads our postgresql.conf and reports archive_mode on too) plus -c listen_addresses='': it answers a "SELECT 1" or a
	// "SHOW archive_mode", and the first statement after can meet its shutdown (run 49586739546: "the database system is shutting down").
	// listen_addresses is empty only on the temporary server and '*' on the real one, the check the compose healthcheck uses, so waiting
	// for it to be non-empty waits for the real server and nothing earlier.
	waitFor(t, "the real server (listen_addresses set) to accept the superuser on the socket", 90*time.Second, func() bool {
		out, code, err := w.Exec(ctx, "postgres", "psql", "-h", "/var/run/postgresql", "-U", "postgres", "-d", "postgres", "-X", "-At", "-c", "SHOW listen_addresses")
		return err == nil && code == 0 && strings.TrimSpace(out) != ""
	})

	// 1. The settings the file gives, as the server reads them.
	for sql, want := range map[string]string{
		"SHOW archive_mode":    "on",
		"SHOW archive_command": "sh /ctrlz-postgres/archive.sh %p %f",
		"SHOW archive_timeout": "1min",
		"SHOW wal_level":       "replica",
		"SHOW wal_keep_size":   "1GB",
	} {
		if got := psql(sql); got != want {
			t.Errorf("%s = %q, want %q", sql, got, want)
		}
	}

	// 2. The two directories belong to the server user and nobody else may enter them.
	if out, code := sh("", `stat -c '%U %a %n' /walarchive /backup-staging`); code != 0 || out != "postgres 700 /walarchive\npostgres 700 /backup-staging" {
		t.Fatalf("the backup directories after the root phase: %q (exit %d), want both owned by postgres with mode 700", out, code)
	}

	archived := func() int {
		n, err := strconv.Atoi(psql("SELECT archived_count FROM pg_stat_archiver"))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	segments := func() []string {
		out, _ := sh("", `ls -A /walarchive | grep -E '^[0-9A-F]{24}$' || true`)
		if out == "" {
			return nil
		}
		return strings.Split(out, "\n")
	}
	// switchWAL writes a row and closes the segment, so there is always one to archive, and waits until the archiver has taken it.
	switchWAL := func(what string) {
		t.Helper()
		before := archived()
		psql("CREATE TABLE IF NOT EXISTS backup_probe (i int)")
		psql("INSERT INTO backup_probe VALUES (1)")
		psql("SELECT pg_switch_wal()")
		waitFor(t, "the archiver to take a segment "+what, 90*time.Second, func() bool { return archived() > before })
	}

	// 3. No `.on`: the segment is dropped, with success, and nothing is queued.
	switchWAL("with no .on")
	if got := segments(); len(got) != 0 {
		t.Errorf("segments were queued with no .on: %v", got)
	}

	// 4. `.on` (the host tool makes it when it holds a valid recipient): the segment lands under its own name and the archiver reports no failure.
	if out, code := sh("postgres", "touch /walarchive/.on"); code != 0 {
		t.Fatalf("touch .on: %q exit %d", out, code)
	}
	switchWAL("with .on")
	queued := segments()
	if len(queued) == 0 {
		t.Fatal("no segment was queued with .on")
	}
	if out, code := sh("", "stat -c %s /walarchive/"+queued[0]); code != 0 || out != "16777216" {
		t.Errorf("the queued segment %s has size %q (exit %d), want 16777216: a copy that was cut is archived as a whole segment", queued[0], out, code)
	}
	if got := psql("SELECT failed_count FROM pg_stat_archiver"); got != "0" {
		t.Errorf("the archiver failed %s times", got)
	}

	// 5. `.gap`: the queue is past its limit, so the segment is dropped with success and the queue does not grow.
	if out, code := sh("postgres", "touch /walarchive/.gap"); code != 0 {
		t.Fatalf("touch .gap: %q exit %d", out, code)
	}
	switchWAL("under .gap")
	if got := segments(); len(got) != len(queued) {
		t.Errorf("the queue grew under .gap: %v, was %v", got, queued)
	}
	if got := psql("SELECT failed_count FROM pg_stat_archiver"); got != "0" {
		t.Errorf("the archiver failed %s times under .gap: it must drop with success, or pg_wal fills the disk", got)
	}

	// 6. The base backup of the host tool, over the local socket as the superuser, and its check.
	if out, code := sh("postgres", "pg_basebackup -h /var/run/postgresql -U postgres -D /backup-staging/probe -F t -X stream --manifest-checksums=SHA256 -c fast"); code != 0 {
		t.Fatalf("pg_basebackup: %q exit %d (the replication line of pg_hba.conf, or max_wal_senders)", out, code)
	}
	if out, code := sh("postgres", "pg_verifybackup -F tar -n /backup-staging/probe"); code != 0 {
		t.Fatalf("pg_verifybackup: %q exit %d", out, code)
	}
	if out, code := sh("", "ls /backup-staging/probe"); code != 0 || !strings.Contains(out, "base.tar") || !strings.Contains(out, "pg_wal.tar") || !strings.Contains(out, "backup_manifest") {
		t.Errorf("the base backup holds %q (exit %d), want base.tar, pg_wal.tar and backup_manifest", out, code)
	}

	// 7. Nobody else gets a replication connection: another role over the socket, and the superuser over TCP.
	for name, conninfo := range map[string]string{
		"another role over the socket": "host=/var/run/postgresql user=somebody replication=true dbname=postgres",
		"the superuser over TCP":       "host=127.0.0.1 user=postgres replication=true dbname=postgres",
	} {
		out, code, err := w.Exec(ctx, "postgres", "psql", conninfo, "-X", "-At", "-c", "IDENTIFY_SYSTEM")
		if err != nil {
			t.Fatal(err)
		}
		if code == 0 {
			t.Errorf("%s got a replication connection: %q", name, out)
		}
		if !strings.Contains(out, "no pg_hba.conf entry") {
			t.Errorf("%s was refused, but not by pg_hba.conf (a refusal for another reason proves nothing about the file): %q", name, out)
		}
	}
}
