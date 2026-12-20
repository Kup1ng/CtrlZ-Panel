package lint_test

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The ClickHouse restore of p7-admin-ops 9.6 step 9 (as built in 9.13 item 17), on the real image and the real migrations: stage as ctrlz.<t>__restore,
// compare the definitions, TRUNCATE and ATTACH PARTITION ID ... FROM, never INSERT. It runs on GitHub only (D69). It also settles two things that no
// fake can: that ATTACH ... FROM fires no materialized view (so agg_counts is not doubled by mv_counts), and that the sum of the parts' count.txt in
// the zip is count() of the table (the layout ZipCounts and check 7 of the rehearsal rely on).

// labRunner runs the migrator's client in the lab container the way scripts/host-backup.sh `chclient migrator` does: the statements on standard input,
// --multiquery, the password never on a command line of the host.
type labRunner struct {
	name, password string
}

func (l labRunner) Run(context.Context, string, ...string) ([]byte, error) { return nil, io.EOF }

func (l labRunner) RunStdin(ctx context.Context, in io.Reader, _ string, args ...string) ([]byte, error) {
	// deploy.Docker has no standard input, so the statements go as --query; the password of a throw-away lab on a command line is what chExec does too.
	sql, err := io.ReadAll(in)
	if err != nil {
		return nil, err
	}
	return deploy.Docker(ctx, "exec", l.name, "clickhouse-client", "--user", "ctrlz_migrator", "--password", l.password, "--multiquery", "--query", string(sql)).Output()
}

func TestClickHouseRestoreStagesAndSwaps(t *testing.T) {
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
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	mdb := migrate.OpenAnalytics(migrate.AnalyticsConfig{Addr: addr, User: "ctrlz_migrator", Password: pw["migrator"]})
	defer func() { _ = mdb.Close() }()
	if _, err := migrate.UpAnalytics(ctx, mdb); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	mig := chConn(t, addr, "ctrlz_migrator", pw["migrator"])
	tenA, tenB := uuid.New(), uuid.New()
	insert := func(ten uuid.UUID, n int) {
		for i := 0; i < n; i++ {
			if err := mig.Exec(ctx, "INSERT INTO ctrlz.counts_5m (tenant_id, ts, endpoint_id, protocol, action, ttl_months, queries) VALUES (?, now() - toIntervalMinute(?), generateUUIDv4(), 'doh', 'block', 12, 1)", ten, i*5); err != nil {
				t.Fatalf("insert: %v", err)
			}
		}
	}
	// A purge the way the janitor makes one, made FIRST: a lightweight DELETE masks a row and the part keeps it. count.txt of the part still counts the row and
	// a plain count() does not, which is what check 7 of the rehearsal compares (C1R-5). It runs before SYSTEM STOP MERGES on purpose: ClickHouse runs a
	// mutation (a lightweight DELETE is one) in the pool of the background merges, and a table whose merges are stopped never runs it, so the synchronous
	// DELETE waited until the deadline of the whole test (run 50571954140: "lightweight delete: context deadline exceeded" after 482 s). Tenant B's two
	// parts are the only parts of the table when it runs, so no merge can drop the masked row before the merges are stopped, and a part that a merge
	// of the two made first is the one the delete masks.
	insert(tenB, 2)
	var oldest time.Time
	if err := mig.QueryRow(ctx, "SELECT min(ts) FROM ctrlz.counts_5m WHERE tenant_id = ?", tenB).Scan(&oldest); err != nil {
		t.Fatalf("oldest: %v", err)
	}
	delCtx, delCancel := context.WithTimeout(ctx, 2*time.Minute)
	if err := mig.Exec(delCtx, "DELETE FROM ctrlz.counts_5m WHERE tenant_id = ? AND ts = ?", tenB, oldest); err != nil {
		t.Fatalf("lightweight delete: %v", err)
	}
	delCancel()
	// Merges of the live tables stay off for the rest of the fixture, so the rows (and the summed roll-ups) are what the inserts made and not what a
	// background merge of equal keys left (C1R-r3 R2-3).
	for _, tb := range backup.CHBackupTables() {
		if err := mig.Exec(ctx, "SYSTEM STOP MERGES ctrlz."+tb); err != nil {
			t.Fatalf("stop merges %s: %v", tb, err)
		}
	}
	insert(tenA, 3)
	// Two more inserts of tenant A with one and the same key: parts of a SummingMergeTree that a merge would collapse, in counts_5m and in every roll-up
	// that mv_counts and its siblings feed. The set has several parts per partition that share keys, as a hub's batches make them.
	// The two blocks must differ in a value (queries 1 and 2): the tables set non_replicated_deduplication_window, so a second block with the same values is
	// dropped as a retry and the fixture then holds one row of tenant A fewer than the asserts below count (run 50593191041: counts_5m 5, raw 6, not 6 and 7).
	dupEndpoint, dupTS := uuid.New(), time.Now().UTC().Truncate(5*time.Minute)
	for i := 0; i < 2; i++ {
		if err := mig.Exec(ctx, "INSERT INTO ctrlz.counts_5m (tenant_id, ts, endpoint_id, protocol, action, ttl_months, queries) VALUES (?, ?, ?, 'doh', 'block', 12, ?)", tenA, dupTS, dupEndpoint, i+1); err != nil {
			t.Fatalf("insert a duplicate key: %v", err)
		}
	}
	count := func(table string) uint64 {
		var n uint64
		if err := mig.QueryRow(ctx, "SELECT count() FROM ctrlz."+table).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		return n
	}
	rawCount := func(table string) uint64 {
		var n uint64
		if err := mig.QueryRow(ctx, "SELECT count() FROM ctrlz."+table+" SETTINGS apply_deleted_mask = 0").Scan(&n); err != nil {
			t.Fatalf("raw count %s: %v", table, err)
		}
		return n
	}
	// A SummingMergeTree merge collapses rows of one key and keeps their sum, and the staged table of a restore is not one whose merges are stopped, so a
	// count() after the restore may be lower by the rows a merge joined (run 50607296097: 5 of 6, with the pair of one key). What a restore must keep, and what
	// a materialized view that fired on ATTACH would double, is the sum of queries, which no merge changes.
	sumQ := func(table string, ten uuid.UUID) uint64 {
		q, args := "SELECT sum(queries) FROM ctrlz."+table, []any{}
		if ten != uuid.Nil {
			q, args = q+" WHERE tenant_id = ?", []any{ten}
		}
		var n uint64
		if err := mig.QueryRow(ctx, q, args...).Scan(&n); err != nil {
			t.Fatalf("sum %s: %v", table, err)
		}
		return n
	}
	beforeSum := map[string]uint64{}
	before, raw := map[string]uint64{}, map[string]uint64{}
	for _, tb := range backup.CHBackupTables() {
		before[tb], raw[tb] = count(tb), rawCount(tb)
	}
	for _, tb := range backup.CHBackupTables() {
		beforeSum[tb] = sumQ(tb, uuid.Nil)
	}
	sumA, sumB := sumQ("counts_5m", tenA), sumQ("counts_5m", tenB)
	if before["counts_5m"] != 6 || raw["counts_5m"] != 7 || before["agg_counts"] == 0 {
		t.Fatalf("the fixture is %v (raw %v): one masked row of tenant B is expected", before, raw)
	}

	// The set, as the backup makes it (the copy has the name of a restore copy so the restore accepts it).
	zip := "restore-20261201T100000Z.zip"
	var parts []string
	for _, tb := range backup.CHBackupTables() {
		parts = append(parts, "TABLE ctrlz."+tb)
	}
	parts = append(parts, "DATABASE ctrlz_meta")
	if out, ok := lab.chExec(name, "ctrlz_backup", pw["backup"], "BACKUP "+strings.Join(parts, ", ")+" TO Disk('backups', '"+zip+"')"+backup.CHBackupSettings); !ok || !strings.Contains(out, "BACKUP_CREATED") {
		t.Fatalf("backup: %q (%v)", out, ok)
	}
	// What the set says it holds: the sum of the parts' count.txt is count() of each table.
	dir := t.TempDir()
	if out, err := deploy.Docker(ctx, "cp", name+":/backups/"+zip, filepath.Join(dir, zip)).CombinedOutput(); err != nil {
		t.Fatalf("docker cp: %v: %s", err, out)
	}
	fromZip, err := backup.ZipCounts(dir, zip)
	if err != nil {
		t.Fatalf("zip counts: %v", err)
	}
	for _, tb := range backup.CHBackupTables() {
		if uint64(fromZip[tb]) != raw[tb] {
			t.Errorf("%s: the zip says %d rows, the table holds %d with its masked rows (the count.txt layout changed?)", tb, fromZip[tb], raw[tb])
		}
	}

	// Check 7 of the rehearsal: stage the set beside the live tables and count it. The masked row is counted on both sides, no reader holds a grant on a
	// staged table, and nothing live is touched (C1R-5, C1R-SEC-4).
	sch := backup.ScriptCH{Run: labRunner{name: name, password: pw["migrator"]}, Script: "/unused"}
	zipParts, err := backup.ZipParts(dir, zip)
	if err != nil {
		t.Fatalf("zip parts: %v", err)
	}
	staged7, err := sch.Stage(ctx, zip, backup.CHSuffixRehearsal)
	if err != nil {
		t.Fatalf("stage: %v", err)
	}
	for _, tb := range backup.CHBackupTables() {
		// A staged table that still has the zip's parts has the zip's rows. One that a background merge joined first has fewer parts, and check 7 then
		// stages again instead of judging it (R2-3); the lab asserts only what the check relies on.
		if staged7.Parts[tb] == zipParts[tb] && uint64(staged7.Rows[tb]) != uint64(fromZip[tb]) {
			t.Errorf("%s: the staged table has the zip's %d parts and counts %d rows, the zip says %d", tb, zipParts[tb], staged7.Rows[tb], fromZip[tb])
		}
		if staged7.Parts[tb] > zipParts[tb] {
			t.Errorf("%s: the staged table has %d parts, the zip %d", tb, staged7.Parts[tb], zipParts[tb])
		}
	}
	if zipParts["counts_5m"] < 3 {
		t.Errorf("counts_5m has %d parts in the zip: the fixture should hold several parts that share a key", zipParts["counts_5m"])
	}
	api := chConn(t, addr, "ctrlz_api", pw["api"])
	{
		c, cancel := chTenantCtx(tenA, "rs", 0, nil)
		var n uint64
		if err := api.QueryRow(c, "SELECT count() FROM ctrlz.counts_5m__rehearsal").Scan(&n); err == nil {
			t.Errorf("a reader read a staged table (%d rows)", n)
		}
		cancel()
	}
	if err := sch.DropStaged(ctx, backup.CHSuffixRehearsal); err != nil {
		t.Fatalf("drop staged: %v", err)
	}
	if got := count("counts_5m"); got != before["counts_5m"] {
		t.Fatalf("staging changed the live table: %d rows", got)
	}

	// The live tables change after the backup: the restore must put the backup's rows back and nothing else.
	insert(tenA, 4)
	if count("counts_5m") != 10 {
		t.Fatalf("the later rows are missing")
	}
	meta := func() string {
		var s string
		if err := mig.QueryRow(ctx, "SELECT toString(count()) FROM system.tables WHERE database = 'ctrlz_meta'").Scan(&s); err != nil {
			t.Fatalf("meta: %v", err)
		}
		return s
	}
	metaBefore := meta()

	if err := sch.Restore(ctx, zip); err != nil {
		t.Fatalf("restore: %v", err)
	}
	for _, tb := range backup.CHBackupTables() {
		if got := sumQ(tb, uuid.Nil); got != beforeSum[tb] {
			t.Errorf("%s sums %d queries after the restore, the backup held %d (agg_counts doubled by a materialized view would show here)", tb, got, beforeSum[tb])
		}
		if got := count(tb); got > before[tb] || got == 0 && before[tb] > 0 {
			t.Errorf("%s holds %d rows after the restore, the backup held %d (a merge may join rows of one key, nothing may add one)", tb, got, before[tb])
		}
	}
	if meta() != metaBefore {
		t.Error("ctrlz_meta changed: the restore must never touch it")
	}
	var leftover uint64
	if err := mig.QueryRow(ctx, "SELECT count() FROM system.tables WHERE database = 'ctrlz' AND (name LIKE '%__restore' OR name LIKE '%__rehearsal' OR name LIKE '%__probe')").Scan(&leftover); err != nil || leftover != 0 {
		t.Errorf("a staged table or probe of either suffix is left after the restore: %d (%v)", leftover, err)
	}
	var staged uint64
	if err := mig.QueryRow(ctx, "SELECT count() FROM system.tables WHERE database = 'ctrlz' AND name LIKE '%__restore'").Scan(&staged); err != nil || staged != 0 {
		t.Errorf("staged tables left: %d (%v)", staged, err)
	}
	if a, b := sumQ("counts_5m", tenA), sumQ("counts_5m", tenB); a != sumA || b != sumB {
		t.Errorf("queries per tenant after the restore: A %d (was %d), B %d (was %d)", a, sumA, b, sumB)
	}
	// Two-tenant rule 13.1: after the restore a reader with the tenant of A sees no row of B, in the restored table as in the roll-ups.
	{
		c, cancel := chTenantCtx(tenA, "rs2", 0, nil)
		var n uint64
		if err := api.QueryRow(c, "SELECT count() FROM ctrlz.counts_5m WHERE tenant_id = ?", tenB).Scan(&n); err != nil || n != 0 {
			t.Errorf("tenant A reads %d rows of tenant B after the restore (%v)", n, err)
		}
		var all uint64
		if err := api.QueryRow(c, "SELECT sum(queries) FROM ctrlz.counts_5m").Scan(&all); err != nil || all != sumA {
			t.Errorf("tenant A sees %d queries of counts_5m after the restore, want its own %d (%v)", all, sumA, err)
		}
		cancel()
	}

	// Every roll-up too (C1R gap: ClickHouse two-tenant over the aggregates): a reader that carries the tenant of A reads only A's rows of each restored table,
	// and none of B's. A table the restore left with the rows of both tenants, or that the row policy no longer covers, fails here.
	for _, tb := range backup.CHBackupTables() {
		c, cancel := chTenantCtx(tenA, "rs-"+tb, 0, nil)
		var ofB, all uint64
		if err := api.QueryRow(c, "SELECT count() FROM ctrlz."+tb+" WHERE tenant_id = ?", tenB).Scan(&ofB); err != nil || ofB != 0 {
			t.Errorf("%s: tenant A reads %d rows of tenant B after the restore (%v)", tb, ofB, err)
		}
		if err := api.QueryRow(c, "SELECT count() FROM ctrlz."+tb).Scan(&all); err != nil {
			t.Errorf("%s: tenant A cannot read the restored table: %v", tb, err)
		} else if want := perTenant(t, mig, tb)[tenA]; all != want {
			t.Errorf("%s: tenant A sees %d rows, the table holds %d of its own", tb, all, want)
		}
		cancel()
	}

	// A live table with another definition refuses the restore before anything is truncated: no row changes and no staged table stays (C1R-SEC-4).
	if err := mig.Exec(ctx, "ALTER TABLE ctrlz.counts_5m ADD COLUMN probe UInt8 DEFAULT 0"); err != nil {
		t.Fatalf("add column: %v", err)
	}
	insert(tenA, 2)
	liveBefore := count("counts_5m")
	if err := sch.Restore(ctx, zip); err == nil || !strings.Contains(err.Error(), "counts_5m") {
		t.Errorf("a restore over another definition: %v", err)
	}
	if got := count("counts_5m"); got != liveBefore {
		t.Errorf("a refused restore changed the live table: %d rows, was %d", got, liveBefore)
	}
	if err := mig.QueryRow(ctx, "SELECT count() FROM system.tables WHERE database = 'ctrlz' AND name LIKE '%__restore'").Scan(&staged); err != nil || staged != 0 {
		t.Errorf("staged tables left after a refusal: %d (%v)", staged, err)
	}

	// A live table with a key, columns and engine that equal the backup's but with a data-skipping index that the backup lacks passes every comparison of
	// definitions. The attach would fail after the TRUNCATE, on every resume (C1R-SEC-r2-1), so the restore must prove the attach first: it is refused, the
	// live rows are as they were and no staged table or probe is left.
	// DROP COLUMN and DROP INDEX are mutations: ClickHouse rewrites the parts in the pool of the background merges, and a table whose merges are stopped never
	// runs one, so the ALTER (which always waits for its mutation) sat until the deadline of the whole test (run 50607296097: "drop column: context deadline
	// exceeded" after 482 s). Merges of this one table start again here, after the fixture is no longer counted in rows: what the next checks compare is the
	// sum of queries, which a merge of equal keys does not change. Each ALTER has a bound of its own, so a hang names itself.
	if err := mig.Exec(ctx, "SYSTEM START MERGES ctrlz.counts_5m"); err != nil {
		t.Fatalf("start merges: %v", err)
	}
	alter := func(what, stmt string) {
		c, done := context.WithTimeout(ctx, 2*time.Minute)
		defer done()
		if err := mig.Exec(c, stmt); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	alter("drop column", "ALTER TABLE ctrlz.counts_5m DROP COLUMN probe")
	alter("add index", "ALTER TABLE ctrlz.counts_5m ADD INDEX ix_probe queries TYPE minmax GRANULARITY 1")
	liveSum := sumQ("counts_5m", uuid.Nil)
	// What the server answers to this is the server's to say, so the test holds the restore to its invariant and not to one answer: ClickHouse 26.8 attaches
	// parts that lack an index to a table that has one (run 50621388985: the probe and the attach both passed and the live table held the backup's 7 queries),
	// which is no defect, as the parts are read without the index until a merge or a MATERIALIZE INDEX builds it. What may never happen is the state the probe
	// exists for: an error that comes after the live rows are gone. So an error must name the table and leave the live rows alone, and an acceptance must leave
	// exactly the backup's rows, with the table readable through its index.
	rerr := sch.Restore(ctx, zip)
	if got := sumQ("counts_5m", uuid.Nil); rerr != nil {
		if !strings.Contains(rerr.Error(), "counts_5m") {
			t.Errorf("a refused restore over a live table with an index the backup lacks does not name the table: %v", rerr)
		}
		if got != liveSum {
			t.Errorf("a refused restore changed the live table: %d queries, was %d", got, liveSum)
		}
	} else {
		if got != beforeSum["counts_5m"] {
			t.Errorf("an accepted restore over a live table with an index the backup lacks left %d queries, the backup held %d", got, beforeSum["counts_5m"])
		}
		// The two reads below must see one and the same set of rows. Merges of this table run again since the ALTERs above, and a merge of the parts that share a key
		// sums them (the fixture holds two rows of one key, queries 1 and 2, in two parts): the max read first then no longer exists as a row, and the second read gave 0
		// where the first gave 1 (run 50643057992: "gave 1 rows, without it 0"). That is the table's engine at work and no defect of the restore, so merges stop
		// here, a merge that is already running is waited for, and they start again for the DROP INDEX below, which is a mutation and needs the pool.
		if err := mig.Exec(ctx, "SYSTEM STOP MERGES ctrlz.counts_5m"); err != nil {
			t.Fatalf("stop merges: %v", err)
		}
		testwait.UntilEvery(t, 2*time.Minute, time.Second, "the running merges of counts_5m to end", func() bool {
			var running uint64
			return mig.QueryRow(ctx, "SELECT count() FROM system.merges WHERE database = 'ctrlz' AND table = 'counts_5m'").Scan(&running) == nil && running == 0
		})
		// A predicate that is always true (queries is UInt64) prunes nothing, so it cannot show the index at work (JN3-2). A selective one on a value that the
		// backup holds is answered with the skip indexes and without them, and the two answers must be the same, and not zero: parts that lack the index file
		// must neither fail the query nor change its rows.
		var v uint64
		if err := mig.QueryRow(ctx, "SELECT max(queries) FROM ctrlz.counts_5m").Scan(&v); err != nil || v == 0 {
			t.Fatalf("a value of the backup to look for: %d, %v", v, err)
		}
		sel := "SELECT count() FROM ctrlz.counts_5m WHERE queries = " + strconv.FormatUint(v, 10)
		var withIndex, withoutIndex uint64
		if err := mig.QueryRow(ctx, sel).Scan(&withIndex); err != nil {
			t.Errorf("the restored table is not readable through its index: %v", err)
		}
		if err := mig.QueryRow(ctx, sel+" SETTINGS use_skip_indexes = 0").Scan(&withoutIndex); err != nil {
			t.Errorf("the restored table is not readable without its index: %v", err)
		}
		if withIndex == 0 || withIndex != withoutIndex {
			t.Errorf("a selective read through the index gave %d rows, without it %d", withIndex, withoutIndex)
		}
		if err := mig.Exec(ctx, "SYSTEM START MERGES ctrlz.counts_5m"); err != nil {
			t.Fatalf("start merges: %v", err)
		}
	}
	if err := mig.QueryRow(ctx, "SELECT count() FROM system.tables WHERE database = 'ctrlz' AND (name LIKE '%__restore' OR name LIKE '%__probe')").Scan(&staged); err != nil || staged != 0 {
		t.Errorf("staged tables or probes left after a refusal: %d (%v)", staged, err)
	}
	alter("drop index", "ALTER TABLE ctrlz.counts_5m DROP INDEX ix_probe")

	// A staged leftover is dropped by the sweep, whichever suffix.
	if err := mig.Exec(ctx, "CREATE TABLE ctrlz.counts_5m__rehearsal AS ctrlz.counts_5m"); err != nil {
		t.Fatalf("create a leftover: %v", err)
	}
	if err := (backup.ScriptCH{Run: labRunner{name: name, password: pw["migrator"]}, Script: "/unused"}).DropStaged(ctx, backup.CHSuffixRehearsal); err != nil {
		t.Fatalf("drop staged: %v", err)
	}
	if err := mig.QueryRow(ctx, "SELECT count() FROM system.tables WHERE database = 'ctrlz' AND name LIKE '%__rehearsal'").Scan(&staged); err != nil || staged != 0 {
		t.Errorf("the rehearsal leftover stays: %d (%v)", staged, err)
	}
	_ = os.Remove(filepath.Join(dir, zip))
}

// A new server after `install --restore` has an empty ClickHouse volume: no ctrlz table exists until the release's analytics migrations ran, and the set restores
// no ctrlz_meta. Step 9 runs migrate-analytics first (the verb of host-backup.sh); this is the state after it, and the restore must then work with the
// definitions that the migrations made, and bring the backup's rows into tables that were emptied (C1R-r3 R2-2).
func TestClickHouseRestoreIntoAFreshServer(t *testing.T) {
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
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	sch := backup.ScriptCH{Run: labRunner{name: name, password: pw["migrator"]}, Script: "/unused"}
	zip := "restore-20261201T100000Z.zip"
	mdb := migrate.OpenAnalytics(migrate.AnalyticsConfig{Addr: addr, User: "ctrlz_migrator", Password: pw["migrator"]})
	defer func() { _ = mdb.Close() }()
	if _, err := migrate.UpAnalytics(ctx, mdb); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	mig := chConn(t, addr, "ctrlz_migrator", pw["migrator"])
	ten := uuid.New()
	for i := 0; i < 3; i++ {
		if err := mig.Exec(ctx, "INSERT INTO ctrlz.counts_5m (tenant_id, ts, endpoint_id, protocol, action, ttl_months, queries) VALUES (?, now() - toIntervalMinute(?), generateUUIDv4(), 'doh', 'block', 12, 1)", ten, i*5); err != nil {
			t.Fatalf("insert: %v", err)
		}
	}
	var parts []string
	for _, tb := range backup.CHBackupTables() {
		parts = append(parts, "TABLE ctrlz."+tb)
	}
	if out, ok := lab.chExec(name, "ctrlz_backup", pw["backup"], "BACKUP "+strings.Join(parts, ", ")+" TO Disk('backups', '"+zip+"')"+backup.CHBackupSettings); !ok || !strings.Contains(out, "BACKUP_CREATED") {
		t.Fatalf("backup: %q (%v)", out, ok)
	}
	// The new server: the same tables, empty.
	if err := mig.Exec(ctx, "TRUNCATE TABLE ctrlz.counts_5m SYNC"); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if err := sch.Restore(ctx, zip); err != nil {
		t.Fatalf("restore into the migrated, empty tables: %v", err)
	}
	var n uint64
	if err := mig.QueryRow(ctx, "SELECT count() FROM ctrlz.counts_5m").Scan(&n); err != nil || n != 3 {
		t.Errorf("counts_5m holds %d rows after the restore, want 3 (%v)", n, err)
	}
}
