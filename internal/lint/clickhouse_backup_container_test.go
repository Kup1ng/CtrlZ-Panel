package lint_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// The ClickHouse half of the backup of p7-admin-ops 9.2 (package B0), on the real image, the real wrapper, users.xml and ctrlz.xml, and the
// real migrations. It proves what the grants and the disk are for: ctrlz_backup backs up the tables it is granted to the disk `backups` and
// to nothing else, reads no row through SQL, cannot back up dns_raw, and logs in from the loopback of the container only; and that a copy it
// made holds the rows of every tenant although the row policies would show it none. It runs on GitHub only (D69).
//
// The source rights of a BACKUP and a RESTORE are settled and in users.xml: ctrlz_backup holds GRANT BACKUP on each table plus the global
// WRITE ON DISK (the answer of the first GitHub run), and the restoring user ctrlz_migrator holds the global READ ON DISK (P7B0-r2-1). Both are
// confined to the disk `backups` by backups.allowed_disk, which the refusals below prove. If a later ClickHouse asks for another right, the
// first assertion fails with ACCESS_DENIED and names it, and the right goes into users.xml and the lint TestBackupClickHouseSettings in the
// same change, never as a SELECT.

// chExec runs one statement with clickhouse-client inside the container, as the lab does for a login, and returns what it printed with the
// error text of the server on failure. The password is an argument here, which a test with a throw-away value may do.
func (l *clickhouseLab) chExec(name, user, password, query string) (string, bool) {
	l.t.Helper()
	out, err := deploy.Docker(context.Background(), "exec", name, "clickhouse-client", "--user", user, "--password", password, "--query", query).CombinedOutput()
	return strings.TrimSpace(string(out)), err == nil
}

func TestClickHouseBackupUser(t *testing.T) {
	lab := newClickHouseLab(t)
	files := map[string][]byte{}
	pw := map[string]string{}
	for _, u := range chUserNames {
		pw[u] = "Pw" + uuid.NewString() + "-" + u
		files[u] = []byte(pw[u] + "\n")
	}
	name := lab.runWith(files, false, true)
	for _, u := range chUserNames {
		lab.wantReady(name, "ctrlz_"+u, pw[u])
	}
	addr := lab.nativeAddr(name)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()

	mdb := migrate.OpenAnalytics(migrate.AnalyticsConfig{Addr: addr, User: "ctrlz_migrator", Password: secret.New(pw["migrator"])})
	defer func() { _ = mdb.Close() }()
	if _, err := migrate.UpAnalytics(ctx, mdb); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	mig := chConn(t, addr, "ctrlz_migrator", pw["migrator"])

	// Two tenants in the table that is backed up, and one in dns_raw, which is not.
	tenA, tenB := uuid.New(), uuid.New()
	for i, ten := range []uuid.UUID{tenA, tenA, tenA, tenB, tenB} {
		if err := mig.Exec(ctx, "INSERT INTO ctrlz.counts_5m (tenant_id, ts, endpoint_id, protocol, action, ttl_months, queries) VALUES (?, now() - toIntervalMinute(?), generateUUIDv4(), 'doh', 'block', 12, 1)", ten, i*5); err != nil {
			t.Fatalf("insert into counts_5m: %v", err)
		}
	}
	want := perTenant(t, mig, "counts_5m")
	if len(want) != 2 || want[tenA] != 3 || want[tenB] != 2 {
		t.Fatalf("the fixture is %v, want 3 rows for one tenant and 2 for the other", want)
	}

	bk := func(q string) (string, bool) { return lab.chExec(name, "ctrlz_backup", pw["backup"], q) }
	refused := func(what, q string) {
		t.Helper()
		out, ok := bk(q)
		if ok {
			t.Errorf("%s: the server accepted it: %s", what, out)
			return
		}
		if !strings.Contains(out, "ACCESS_DENIED") && !strings.Contains(out, "Not enough privileges") && !strings.Contains(out, "not allowed") && !strings.Contains(out, "BAD_ARGUMENTS") {
			t.Errorf("%s: refused, but not as a denial (a failure of another kind proves nothing): %s", what, out)
		}
	}

	t.Run("it backs up the granted tables and the metadata database to the disk", func(t *testing.T) {
		for file, q := range map[string]string{
			"counts.zip": "BACKUP TABLE ctrlz.counts_5m TO Disk('backups', 'counts.zip')",
			"meta.zip":   "BACKUP DATABASE ctrlz_meta TO Disk('backups', 'meta.zip')",
			"agg.zip":    "BACKUP TABLE ctrlz.agg_counts TO Disk('backups', 'agg.zip')",
		} {
			out, ok := bk(q)
			if !ok || !strings.Contains(out, "BACKUP_CREATED") {
				t.Errorf("%s: %q (ok %v); if this is a missing right, the pinned version asks for a source grant: see the note at the top of this file", file, out, ok)
			}
		}
		ls, err := deploy.Docker(ctx, "exec", name, "ls", "/backups").CombinedOutput()
		if err != nil {
			t.Fatalf("ls /backups: %v: %s", err, ls)
		}
		for _, f := range []string{"counts.zip", "meta.zip", "agg.zip"} {
			if !strings.Contains(string(ls), f) {
				t.Errorf("the disk backups lacks %s: %q", f, ls)
			}
		}
	})

	t.Run("it may do nothing else", func(t *testing.T) {
		refused("backing up dns_raw (open question 4: the raw log is not backed up)", "BACKUP TABLE ctrlz.dns_raw TO Disk('backups', 'raw.zip')")
		refused("backing up the whole database", "BACKUP DATABASE ctrlz TO Disk('backups', 'all.zip')")
		refused("writing outside the disk", "BACKUP TABLE ctrlz.counts_5m TO File('/tmp/outside.zip')")
		// The only thing that confines the global WRITE ON DISK is backups.allowed_disk (P7B0-r2-3); a File target is refused for other reasons.
		refused("writing to another disk", "BACKUP TABLE ctrlz.counts_5m TO Disk('default', 'x.zip')")
		refused("reading a backup back (the restore is the migrator's)", "RESTORE TABLE ctrlz.counts_5m AS ctrlz.counts_5m_nope FROM Disk('backups', 'counts.zip')")
		refused("reading a row", "SELECT count() FROM ctrlz.counts_5m")
		refused("reading the system tables", "SELECT name FROM system.disks")
		refused("inserting", "INSERT INTO ctrlz.counts_5m (tenant_id, ts, endpoint_id, protocol, action, ttl_months, queries) VALUES (generateUUIDv4(), now(), generateUUIDv4(), 'doh', 'block', 12, 1)")
		refused("creating a table", "CREATE TABLE ctrlz.nope (x UInt8) ENGINE = Memory")
	})

	t.Run("the copy holds the rows of every tenant", func(t *testing.T) {
		// A row policy never applies to a BACKUP, which copies parts, and ctrlz_backup has no policy at all, which would show it no row through SELECT.
		// The proof is the copy itself: restored into a table of another name, it has every row of both tenants. The restore runs as the real
		// restoring user, ctrlz_migrator, with the grants users.xml gives it (READ ON DISK among them, P7B0-r2-1), so the test fails if production
		// could not restore. A probe user with every right would hide a missing grant.
		if out, ok := lab.chExec(name, "ctrlz_migrator", pw["migrator"], "RESTORE TABLE ctrlz.counts_5m AS ctrlz.counts_5m_restored FROM Disk('backups', 'counts.zip')"); !ok || !strings.Contains(out, "RESTORED") {
			t.Fatalf("restore of the copy as ctrlz_migrator: %q (ok %v)", out, ok)
		}
		// The global READ ON DISK is confined to the disk backups by backups.allowed_disk, as the global WRITE ON DISK of ctrlz_backup is.
		if out, ok := lab.chExec(name, "ctrlz_migrator", pw["migrator"], "RESTORE TABLE ctrlz.counts_5m AS ctrlz.counts_5m_other FROM Disk('default', 'counts.zip')"); ok || !strings.Contains(out, "not allowed") {
			t.Errorf("a restore from the disk default: %q (ok %v); want a refusal that names allowed_disk", out, ok)
		}
		got := perTenant(t, mig, "counts_5m_restored")
		if len(got) != len(want) || got[tenA] != want[tenA] || got[tenB] != want[tenB] {
			t.Errorf("the copy holds %v, the table held %v", got, want)
		}
	})

	t.Run("it logs in from the loopback of the container only", func(t *testing.T) {
		// The published port reaches the server from the bridge, not from 127.0.0.1 inside the container: the right password is still refused.
		conn := chConn(t, addr, "ctrlz_backup", pw["backup"])
		wantServerRefusal(t, "ctrlz_backup over the network with its own password", conn.Exec(ctx, "SELECT 1"))
	})
}
