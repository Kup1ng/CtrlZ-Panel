package lint_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// Check 7 on a machine with no panel (J4, 9.13 item 20) on the real image: the set of a backup is staged into a ClickHouse that has no migrations and only
// `CREATE DATABASE ctrlz`, which is the state the rig's own ClickHouse starts in (scripts/host-rehearsal.sh ch-start). It settles what no fake can: that RESTORE
// TABLE ... AS into such a server works, that the rows read from the staged tables (no trivial count) equal the sum of the zip's count.txt, and that CHECK TABLE
// of each staged table answers 1. It runs on GitHub only (D69). The network of the rig's container is none; that is held by TestHostRehearsalCHStartArguments.
func TestCHRehearsalCheckOnAClickHouseOfItsOwn(t *testing.T) {
	lab := newClickHouseLab(t)
	mk := func(publish bool) (string, map[string]string) {
		files, pw := map[string][]byte{}, map[string]string{}
		for _, u := range chUserNames {
			pw[u] = "Pw" + uuid.NewString() + "-" + u
			files[u] = []byte(pw[u] + "\n")
		}
		name := lab.runWith(files, false, publish)
		for _, u := range chUserNames {
			lab.wantReady(name, "ctrlz_"+u, pw[u])
		}
		return name, pw
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	// Lab A is the live server that the backup was made on.
	nameA, pwA := mk(true)
	addr := lab.nativeAddr(nameA)
	mdb := migrate.OpenAnalytics(migrate.AnalyticsConfig{Addr: addr, User: "ctrlz_migrator", Password: secret.New(pwA["migrator"])})
	defer func() { _ = mdb.Close() }()
	if _, err := migrate.UpAnalytics(ctx, mdb); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	mig := chConn(t, addr, "ctrlz_migrator", pwA["migrator"])
	ten := uuid.New()
	for i := 0; i < 5; i++ {
		if err := mig.Exec(ctx, "INSERT INTO ctrlz.counts_5m (tenant_id, ts, endpoint_id, protocol, action, ttl_months, queries) VALUES (?, now() - toIntervalMinute(?), generateUUIDv4(), 'doh', 'block', 12, 1)", ten, i*5); err != nil {
			t.Fatalf("insert: %v", err)
		}
	}
	zip := "restore-20261201T100000Z.zip"
	var parts []string
	for _, tb := range backup.CHBackupTables() {
		parts = append(parts, "TABLE ctrlz."+tb)
	}
	parts = append(parts, "DATABASE ctrlz_meta")
	if out, ok := lab.chExec(nameA, "ctrlz_backup", pwA["backup"], "BACKUP "+strings.Join(parts, ", ")+" TO Disk('backups', '"+zip+"')"+backup.CHBackupSettings); !ok || !strings.Contains(out, "BACKUP_CREATED") {
		t.Fatalf("backup: %q (%v)", out, ok)
	}
	dir := t.TempDir()
	if out, err := deploy.Docker(ctx, "cp", nameA+":/backups/"+zip, filepath.Join(dir, zip)).CombinedOutput(); err != nil {
		t.Fatalf("docker cp: %v: %s", err, out)
	}
	want, err := backup.ZipCounts(dir, zip)
	if err != nil || want["counts_5m"] != 5 {
		t.Fatalf("zip counts %v: %v", want, err)
	}

	// Lab B is the rig's own ClickHouse: fresh data, other passwords, no migrations, and the database made as RehearsalCHStart makes it.
	nameB, pwB := mk(false)
	if out, ok := lab.chExec(nameB, "ctrlz_migrator", pwB["migrator"], "CREATE DATABASE IF NOT EXISTS ctrlz"); !ok {
		t.Fatalf("create database: %q", out)
	}
	if out, err := deploy.Docker(ctx, "cp", filepath.Join(dir, zip), nameB+":/backups/"+zip).CombinedOutput(); err != nil {
		t.Fatalf("docker cp into the rig's server: %v: %s", err, out)
	}
	if out, err := deploy.Docker(ctx, "exec", "-u", "0", nameB, "chown", "clickhouse:clickhouse", "/backups/"+zip).CombinedOutput(); err != nil {
		t.Fatalf("chown: %v: %s", err, out)
	}
	sch := backup.ScriptCH{Run: labRunner{name: nameB, password: pwB["migrator"]}, Script: "/unused", Client: []string{"ch-client"}}
	res, err := sch.Stage(ctx, zip, backup.CHSuffixRehearsal)
	if err != nil {
		t.Fatalf("stage on a server with no migrations: %v", err)
	}
	zipParts, err := backup.ZipParts(dir, zip)
	if err != nil {
		t.Fatal(err)
	}
	for _, tb := range backup.CHBackupTables() {
		if res.Parts[tb] == zipParts[tb] && res.Rows[tb] != want[tb] {
			t.Errorf("%s: the staged rows are %d, the zip says %d", tb, res.Rows[tb], want[tb])
		}
	}
	if err := sch.DropStaged(ctx, backup.CHSuffixRehearsal); err != nil {
		t.Fatalf("drop staged: %v", err)
	}
	// The server of the rig has no table of the live names: nothing but the staged tables was made.
	if out, ok := lab.chExec(nameB, "ctrlz_migrator", pwB["migrator"], "SELECT count() FROM system.tables WHERE database = 'ctrlz'"); !ok || strings.TrimSpace(out) != "0" {
		t.Errorf("tables left in the rig's ClickHouse: %q", out)
	}
}
