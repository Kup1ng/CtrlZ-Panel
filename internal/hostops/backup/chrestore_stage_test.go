package backup

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// chScript is a runner that answers the statements of a ClickHouse restore the way a server whose live tables match the backup would,
// and records every statement in order. A test turns one answer into a refusal.
type chScript struct {
	stmts    []string
	defsDiff bool   // the staged counts_5m has a column of another type
	parts    string // the answer of the partitions query (default: one partition `all` for every table)
	failAt   string // a substring of the statement that fails with exit 1
	counts   string
	check    string     // the answer of CHECK TABLE (default 1)
	clients  [][]string // the verb and arguments of every call after the script
	nParts   string     // the part count of every staged table ("" is 1)
}

func (c *chScript) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return c.RunStdin(ctx, nil, name, args...)
}

func (c *chScript) RunStdin(_ context.Context, in io.Reader, _ string, args ...string) ([]byte, error) {
	if len(args) > 1 {
		c.clients = append(c.clients, args[1:])
	}
	b, _ := io.ReadAll(in)
	sql := string(b)
	c.stmts = append(c.stmts, sql)
	if c.failAt != "" && strings.Contains(sql, c.failAt) {
		return []byte("a row: secret-row-value\n"), &exitErr{}
	}
	switch {
	case strings.HasPrefix(sql, "CHECK TABLE"):
		if c.check != "" {
			return []byte(c.check + "\n"), nil
		}
		return []byte("1\n"), nil
	case strings.HasPrefix(sql, "DROP TABLE IF EXISTS") && strings.Contains(sql, "RESTORE TABLE"):
		return []byte("id\tRESTORED\n"), nil
	case strings.Contains(sql, "FROM system.columns"):
		var sb strings.Builder
		for _, suffix := range []string{"", CHSuffixRestore} {
			for _, t := range CHBackupTables() {
				typ := "UInt64"
				if c.defsDiff && t == "counts_5m" && suffix != "" {
					typ = "Int64"
				}
				sb.WriteString("col\t" + t + suffix + "\t1\tn\t" + typ + "\n")
				sb.WriteString("tbl\t" + t + suffix + "\tSummingMergeTree\ttoYYYYMM(ts)\ttenant_id, ts\n")
			}
		}
		return []byte(sb.String()), nil
	case strings.Contains(sql, "apply_deleted_mask = 0"):
		// The rows of the staged tables with the lightweight-delete mask not applied, the way count.txt counts them (C1R-5), then the part counts.
		var sb strings.Builder
		if c.counts != "" {
			sb.WriteString(c.counts)
		} else {
			for _, t := range CHBackupTables() {
				sb.WriteString("n\t" + t + "\t5\n")
			}
		}
		if strings.Contains(sql, "uniqExact(_part)") {
			for _, t := range CHBackupTables() {
				sb.WriteString("p\t" + t + "\t" + c.partN() + "\n")
			}
		}
		return []byte(sb.String()), nil
	case strings.Contains(sql, "_partition_id"):
		if c.parts != "" {
			return []byte(c.parts), nil
		}
		var sb strings.Builder
		for _, t := range CHBackupTables() {
			sb.WriteString("part\t" + t + CHSuffixRestore + "\tall\n")
		}
		return []byte(sb.String()), nil
	}
	return nil, nil
}

type exitErr struct{}

func (*exitErr) Error() string { return "exit 1" }

func chRestoreAll(c *chScript) error {
	return ScriptCH{Run: c, Script: "/s/host-backup.sh"}.Restore(context.Background(), "restore-20261201T100000Z.zip")
}

func idx(stmts []string, sub string) int {
	for i, s := range stmts {
		if strings.Contains(s, sub) {
			return i
		}
	}
	return -1
}

// The order of a restore is stage, compare, partitions, and only then truncate, attach and drop per table, counts_5m first. It fails when the
// TRUNCATE moves before the comparison, and when ctrlz_meta is restored again.
func TestCHRestoreStagesThenChecksThenAttaches(t *testing.T) {
	c := &chScript{}
	if err := chRestoreAll(c); err != nil {
		t.Fatal(err)
	}
	stage, defs, parts, probe, trunc, attach := idx(c.stmts, "RESTORE TABLE"), idx(c.stmts, "FROM system.columns"), idx(c.stmts, "_partition_id"),
		idx(c.stmts, "CREATE TABLE ctrlz.counts_5m__probe"), idx(c.stmts, "TRUNCATE TABLE"), idx(c.stmts, "TRUNCATE TABLE ctrlz.counts_5m SYNC;\nALTER TABLE ctrlz.counts_5m ATTACH PARTITION ID")
	if !(stage == 0 && stage < defs && defs < parts && parts < probe && probe < trunc && trunc == attach) {
		t.Fatalf("order stage=%d defs=%d parts=%d probe=%d truncate=%d attach=%d", stage, defs, parts, probe, trunc, attach)
	}
	// Every table is proved before the first one is truncated.
	for i, s := range c.stmts {
		if strings.Contains(s, "TRUNCATE TABLE") && i < probe+len(CHBackupTables())-1 {
			t.Fatalf("statement %d truncates before every table was probed", i)
		}
	}
	if !strings.HasPrefix(c.stmts[0], "DROP TABLE IF EXISTS ctrlz.counts_5m__restore SYNC;") {
		t.Fatalf("what an earlier try left is not dropped first: %q", c.stmts[0])
	}
	for _, s := range c.stmts {
		if strings.Contains(s, "ctrlz_meta") {
			t.Fatalf("the goose ledger is restored: %s", s)
		}
	}
	first := c.stmts[trunc]
	for _, want := range []string{"TRUNCATE TABLE ctrlz.counts_5m SYNC;", "ALTER TABLE ctrlz.counts_5m ATTACH PARTITION ID 'all' FROM ctrlz.counts_5m__restore;", "DROP TABLE ctrlz.counts_5m__restore SYNC;"} {
		if !strings.Contains(first, want) {
			t.Errorf("the first swap lacks %q: %s", want, first)
		}
	}
	if len(c.stmts) != 3+2*len(CHBackupTables()) { // stage, definitions, partitions, a probe and a swap per table
		t.Fatalf("%d statements", len(c.stmts))
	}
}

// A staged table with another definition refuses the restore, sends no TRUNCATE and no ATTACH, drops the staged tables and names the table
// and no value. It fails when compareDefs ignores the type.
func TestCHRestoreRefusesAnotherDefinitionAndLeavesLive(t *testing.T) {
	c := &chScript{defsDiff: true}
	err := chRestoreAll(c)
	if err == nil || !strings.Contains(err.Error(), "counts_5m") || strings.Contains(err.Error(), "secret") {
		t.Fatalf("%v", err)
	}
	for _, s := range c.stmts {
		if strings.Contains(s, "TRUNCATE") || strings.Contains(s, "ATTACH") {
			t.Fatalf("the live table was touched: %s", s)
		}
	}
	if last := c.stmts[len(c.stmts)-1]; !strings.HasPrefix(last, "DROP TABLE IF EXISTS ctrlz.counts_5m__restore SYNC;") {
		t.Fatalf("the staged tables were not dropped: %q", last)
	}
}

// No statement of the restore is an INSERT: parts are attached, so mv_counts never feeds agg_counts a second time. Fails on an
// INSERT ... SELECT swap.
func TestCHRestoreAttachesPartsNeverInserts(t *testing.T) {
	c := &chScript{}
	if err := chRestoreAll(c); err != nil {
		t.Fatal(err)
	}
	for _, s := range c.stmts {
		if strings.Contains(strings.ToUpper(s), "INSERT") {
			t.Fatalf("an insert: %s", s)
		}
	}
}

// A partition id that holds a quote or a space is refused before any SQL is sent for it. Fails if the pattern is dropped.
func TestCHPartitionIDIsChecked(t *testing.T) {
	for _, bad := range []string{"a'b", "a b", "", "x;DROP", strings.Repeat("a", 65), "a\nb"} {
		if _, err := CHSwapSQL("counts_5m", []string{bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if _, err := CHSwapSQL("dns_raw", nil); err == nil {
		t.Error("a table outside the set was accepted")
	}
	c := &chScript{parts: "part\tcounts_5m__restore\ta'b\n"}
	err := chRestoreAll(c)
	if err == nil {
		t.Fatal("a hostile partition id went through")
	}
	for _, s := range c.stmts {
		if strings.Contains(s, "TRUNCATE") {
			t.Fatal("a table was truncated before the partition ids were judged")
		}
	}
}

// Stage counts through the migrator and a suffix of its own, never swaps, and refuses a suffix that is not one of the two constants.
func TestCHStageIsStagingOnly(t *testing.T) {
	c := &chScript{}
	res, err := ScriptCH{Run: c}.Stage(context.Background(), "restore-20261201T100000Z.zip", CHSuffixRehearsal)
	counts := res.Rows
	if err != nil || counts["agg_domain"] != 5 {
		t.Fatalf("%v %v", counts, err)
	}
	for _, s := range c.stmts {
		if strings.Contains(s, "TRUNCATE") || strings.Contains(s, "ATTACH") || strings.Contains(s, "__restore") {
			t.Fatalf("a staging run did more: %s", s)
		}
	}
	if _, err := (ScriptCH{Run: c}).Stage(context.Background(), "restore-20261201T100000Z.zip", "_x; DROP"); err == nil {
		t.Fatal("a free suffix was accepted")
	}
	c.counts = "n\tcounts_5m__rehearsal\tabc\n"
	if _, err := (ScriptCH{Run: c}).Stage(context.Background(), "restore-20261201T100000Z.zip", CHSuffixRehearsal); err == nil {
		t.Fatal("a count that is no number was accepted")
	}
}

func writeZip(t *testing.T, dir, name string, files map[string]string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for n, c := range files {
		w, _ := zw.Create(n)
		_, _ = w.Write([]byte(c))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// ZipCounts sums count.txt of the parts of a table, ignores tables outside the set, and refuses a count file that is not a plain decimal.
// Fails if the sum is not taken over parts, or a non-decimal file is read.
func TestZipCounts(t *testing.T) {
	dir := t.TempDir()
	writeZip(t, dir, "a.zip", map[string]string{
		"data/ctrlz/counts_5m/all_1_1_0/count.txt": "10", "data/ctrlz/counts_5m/all_2_2_0/count.txt": "32",
		"data/ctrlz/agg_domain/all_1_1_0/count.txt": "7", "data/ctrlz/dns_raw/all_1_1_0/count.txt": "999",
		"data/ctrlz/counts_5m/all_1_1_0/other.txt": "5",
	})
	got, err := ZipCounts(dir, "a.zip")
	if err != nil || got["counts_5m"] != 42 || got["agg_domain"] != 7 || got["agg_geo"] != 0 {
		t.Fatalf("%v %v", got, err)
	}
	if _, ok := got["dns_raw"]; ok {
		t.Fatal("a table outside the set is counted")
	}
	writeZip(t, dir, "b.zip", map[string]string{"data/ctrlz/counts_5m/all_1_1_0/count.txt": "1e9"})
	if _, err := ZipCounts(dir, "b.zip"); err == nil {
		t.Fatal("a count file that is no decimal was read")
	}
	writeZip(t, dir, "c.zip", map[string]string{"data/ctrlz/counts_5m/all_1_1_0/count.txt": strings.Repeat("1", 40)})
	if _, err := ZipCounts(dir, "c.zip"); err == nil {
		t.Fatal("an oversize count file was read")
	}
	if _, err := ZipCounts(dir, "../a.zip"); err == nil {
		t.Fatal("a name that leaves the directory was opened")
	}
	if err := os.WriteFile(filepath.Join(dir, "d.zip"), []byte("not a zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ZipCounts(dir, "d.zip"); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%v", err)
	}
}

// ClickHouse that is not wired for a restore is an error that names the problem, and the SQL is closed to names this tool does not make.
func TestCHRestoreNeedsARestorerAndAClosedName(t *testing.T) {
	r, _ := chRig(t)
	if _, err := r.env.CHRestore(testCtx(), r.ids, nil, time.Time{}); err == nil || !strings.Contains(err.Error(), "no ClickHouse restore is wired") {
		t.Fatalf("%v", err)
	}
	for _, bad := range []string{"", "ch-20261201T100000Z.zip", "restore-x.zip", "restore-20261201T100000Z.zip'; DROP", "../restore-20261201T100000Z.zip", "restore-20261201T100000Z.zip\n"} {
		if _, err := CHStageSQL(bad, CHSuffixRestore); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	sql, err := CHStageSQL("restore-20261201T100000Z.zip", CHSuffixRestore)
	if err != nil || !strings.Contains(sql, "RESTORE TABLE ctrlz.counts_5m AS ctrlz.counts_5m__restore, TABLE ctrlz.agg_category AS ") ||
		!strings.Contains(sql, " FROM Disk('backups', 'restore-20261201T100000Z.zip');") {
		t.Fatalf("%q %v", sql, err)
	}
}

// A failure of a swap names the table and keeps what the client printed out. Once the first TRUNCATE has run, the staged tables that were not
// swapped yet stay (a resume stages the set again), where a refusal before it drops them (C1R-SEC-8). Fails when the deferred drop runs after the
// swap began, or when a refusal before it does not drop.
func TestCHRestoreSwapFailureKeepsStagedTables(t *testing.T) {
	c := &chScript{failAt: "TRUNCATE TABLE ctrlz.agg_counts"}
	err := chRestoreAll(c)
	if err == nil || !strings.Contains(err.Error(), "agg_counts") || strings.Contains(err.Error(), "secret-row-value") {
		t.Fatalf("%v", err)
	}
	if last := c.stmts[len(c.stmts)-1]; strings.HasPrefix(last, "DROP TABLE IF EXISTS") {
		t.Fatalf("the staged tables were dropped in the middle of the swap: %q", last)
	}
	// A refusal of the stage itself, before any TRUNCATE, drops what was made.
	c = &chScript{failAt: "RESTORE TABLE"}
	if err := chRestoreAll(c); err == nil {
		t.Fatal("a failed stage went through")
	}
	if last := c.stmts[len(c.stmts)-1]; !strings.HasPrefix(last, "DROP TABLE IF EXISTS") {
		t.Fatalf("no drop after a stage that failed: %q", last)
	}
}

// Stage counts the rows the way count.txt does (apply_deleted_mask = 0): a lightweight DELETE masks rows that count.txt still holds (C1R-5). It reads
// no system table: the migrator holds no grant on system.parts (select_from_system_db_requires_grant). Fails when the setting is dropped or system.parts
// comes back.
func TestCHStageCountsMaskedRowsAndReadsNoSystemParts(t *testing.T) {
	c := &chScript{}
	res, err := ScriptCH{Run: c}.Stage(context.Background(), "restore-20261201T100000Z.zip", CHSuffixRehearsal)
	counts := res.Rows
	if err != nil || counts["counts_5m"] != 5 {
		t.Fatalf("%v %v", counts, err)
	}
	if idx(c.stmts, "apply_deleted_mask = 0") < 0 {
		t.Fatal("the count leaves masked rows out")
	}
	if idx(c.stmts, "SYSTEM STOP MERGES ctrlz.counts_5m__rehearsal") < 0 {
		t.Fatal("the merges of the staged tables were not stopped")
	}
	for _, s := range c.stmts {
		if strings.Contains(s, "system.parts") {
			t.Fatalf("system.parts is read: %s", s)
		}
	}
	c = &chScript{counts: "n\tcounts_5m\t12\n"}
	if _, err := (ScriptCH{Run: c}).Stage(context.Background(), "restore-20261201T100000Z.zip", CHSuffixRehearsal); err == nil {
		t.Fatal("an answer with no count for most tables was accepted")
	}
}

// The plain zip and the staged parts are written on the Docker disk, so a disk without room for them refuses before a byte is written there
// (C1R-SEC-2). Fails when the guard is dropped from WithCHZip.
func TestWithCHZipRefusesWhenTheDiskIsTooFull(t *testing.T) {
	r, f := chRig(t)
	f.body = zipBody(t, 7)
	if _, err := r.env.CHRun(testCtx()); err != nil {
		t.Fatal(err)
	}
	line := r.lineKinds(catalog.KindClickHouse)[0]
	var asked string
	r.env.Disk = func(path string) (uint64, uint64, error) { asked = path; return MinFreeBytes + 10, 1 << 40, nil }
	called := false
	err := r.env.WithCHZip(testCtx(), r.ids, line, func(string) error { called = true; return nil })
	if !errors.Is(err, ErrNoSpace) || called {
		t.Fatalf("%v called=%v", err, called)
	}
	if asked != r.env.Paths.CHBackups {
		t.Fatalf("the disk of %q was asked", asked)
	}
	if got := leftOnDisk(t, r.env.Paths.CHBackups); len(got) != 0 {
		t.Fatalf("something was written before the guard held: %v", got)
	}
	r.env.Disk = func(string) (uint64, uint64, error) { return 1 << 40, 1 << 41, nil }
	if err := r.env.WithCHZip(testCtx(), r.ids, line, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

// The server itself must agree that the staged parts attach before anything live is truncated (C1R-SEC-r2-1): a live table that a later migration gave an
// index or a projection passes the comparison of columns and keys, and without the probe the TRUNCATE would run and the ATTACH fail on every resume. A
// refusal of the probe of the last table still leaves the live tables alone, drops the staged ones and the probes, and names the table.
// Fails when the probe moves after the first TRUNCATE or its failure is not a refusal.
func TestCHRestoreProbesTheAttachBeforeTruncating(t *testing.T) {
	c := &chScript{failAt: "CREATE TABLE ctrlz.agg_domain__probe"}
	err := chRestoreAll(c)
	if err == nil || !strings.Contains(err.Error(), "agg_domain") || strings.Contains(err.Error(), "secret-row-value") {
		t.Fatalf("%v", err)
	}
	for _, s := range c.stmts {
		if strings.Contains(s, "TRUNCATE") {
			t.Fatalf("a table was truncated although the probe of another one failed: %s", s)
		}
	}
	last := c.stmts[len(c.stmts)-1]
	if !strings.HasPrefix(last, "DROP TABLE IF EXISTS ctrlz.counts_5m__restore SYNC;") || !strings.Contains(last, "ctrlz.counts_5m__probe") {
		t.Fatalf("the staged tables and the probes were not dropped: %q", last)
	}
	probe, _ := CHProbeSQL("counts_5m", []string{"202612"})
	for _, want := range []string{"CREATE TABLE ctrlz.counts_5m__probe AS ctrlz.counts_5m;", "ATTACH PARTITION ID '202612' FROM ctrlz.counts_5m__restore;", "DROP TABLE ctrlz.counts_5m__probe SYNC;"} {
		if !strings.Contains(probe, want) {
			t.Errorf("the probe lacks %q: %s", want, probe)
		}
	}
	if _, err := CHProbeSQL("counts_5m", []string{"a'b"}); err == nil {
		t.Error("a hostile partition id reached the probe")
	}
}

// A part count below the zip's, read with the counts, is what check 7 uses to tell a merged table from a wrong one; the stage must read it after the rows, in
// the same invocation. Fails when the part query is missing or runs before the count.
func TestCHStageReadsThePartsAfterTheRows(t *testing.T) {
	c := &chScript{}
	res, err := ScriptCH{Run: c}.Stage(context.Background(), "restore-20261201T100000Z.zip", CHSuffixRehearsal)
	if err != nil || res.Parts["agg_geo"] != 1 {
		t.Fatalf("%v %v", res, err)
	}
	i := idx(c.stmts, "uniqExact(_part)")
	if i < 0 || strings.Index(c.stmts[i], "toString(count())") > strings.Index(c.stmts[i], "uniqExact(_part)") {
		t.Fatalf("the parts are not read after the rows: %q", c.stmts)
	}
}

// ZipParts counts the parts that hold a row, which is what a staged table has until a merge joins two of them.
func TestZipParts(t *testing.T) {
	dir := t.TempDir()
	writeZip(t, dir, "a.zip", map[string]string{
		"data/ctrlz/counts_5m/all_1_1_0/count.txt": "10", "data/ctrlz/counts_5m/all_2_2_0/count.txt": "32", "data/ctrlz/counts_5m/all_3_3_0/count.txt": "0",
		"data/ctrlz/agg_domain/all_1_1_0/count.txt": "7",
	})
	got, err := ZipParts(dir, "a.zip")
	if err != nil || got["counts_5m"] != 2 || got["agg_domain"] != 1 || got["agg_geo"] != 0 {
		t.Fatalf("%v %v", got, err)
	}
}

// J4: the rig's own ClickHouse is reached by another verb. With Client set the migrator's client is that verb and `chclient` is never run; without it the
// ClickHouse of the live stack is used as before. Mutation: ignoring Client would stage the rehearsal on the live ClickHouse of a machine that has none.
func TestScriptCHUsesTheClientVerbItIsGiven(t *testing.T) {
	c := &chScript{}
	if _, err := (ScriptCH{Run: c, Script: "/s/host-rehearsal.sh", Client: []string{"ch-client"}}).Stage(context.Background(), "restore-20261201T100000Z.zip", CHSuffixRehearsal); err != nil {
		t.Fatal(err)
	}
	if len(c.clients) == 0 {
		t.Fatal("no call")
	}
	for _, cl := range c.clients {
		if len(cl) != 1 || cl[0] != "ch-client" {
			t.Fatalf("a call ran %v", cl)
		}
	}
	c = &chScript{}
	if _, err := (ScriptCH{Run: c}).Stage(context.Background(), "restore-20261201T100000Z.zip", CHSuffixRehearsal); err != nil {
		t.Fatal(err)
	}
	for _, cl := range c.clients {
		if strings.Join(cl, " ") != "chclient migrator" {
			t.Fatalf("the default client is %v", cl)
		}
	}
}

// J4-D2: the rehearsal's count reads the rows (no trivial count from the parts' metadata, which is count.txt itself), the restore's does not change.
func TestTheRehearsalCountReadsTheRows(t *testing.T) {
	reh, err := CHCountSQL(CHSuffixRehearsal)
	if err != nil || !strings.Contains(reh, "SETTINGS apply_deleted_mask = 0, optimize_trivial_count_query = 0;") {
		t.Fatalf("%q %v", reh, err)
	}
	res, err := CHCountSQL(CHSuffixRestore)
	if err != nil || strings.Contains(res, "optimize_trivial_count_query") || !strings.Contains(res, "SETTINGS apply_deleted_mask = 0;") {
		t.Fatalf("%q %v", res, err)
	}
}

// J4-D2: every staged table of a rehearsal is CHECKed, one statement a call, and an answer other than 1 fails with the table's name. The restore suffix is
// never checked, and CHECK TABLE refuses a table or a suffix that is not the tool's own.
func TestCheckTableMustAnswerOne(t *testing.T) {
	c := &chScript{}
	if _, err := (ScriptCH{Run: c}).Stage(context.Background(), "restore-20261201T100000Z.zip", CHSuffixRehearsal); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range c.stmts {
		if strings.HasPrefix(s, "CHECK TABLE ") {
			n++
			if strings.Count(s, "CHECK TABLE") != 1 || !strings.HasSuffix(strings.TrimSpace(s), "__rehearsal SETTINGS check_query_single_value_result = 1;") {
				t.Errorf("%q", s)
			}
		}
	}
	if n != len(CHBackupTables()) {
		t.Errorf("%d tables were checked", n)
	}
	for _, ans := range []string{"0", "2", "1 1"} {
		c = &chScript{check: ans}
		_, err := (ScriptCH{Run: c}).Stage(context.Background(), "restore-20261201T100000Z.zip", CHSuffixRehearsal)
		if err == nil || !strings.Contains(err.Error(), "counts_5m") {
			t.Errorf("answer %q: %v", ans, err)
		}
	}
	c = &chScript{failAt: "CHECK TABLE ctrlz.agg_geo"}
	if _, err := (ScriptCH{Run: c}).Stage(context.Background(), "restore-20261201T100000Z.zip", CHSuffixRehearsal); err == nil || !strings.Contains(err.Error(), "agg_geo") || strings.Contains(err.Error(), "secret-row-value") {
		t.Errorf("a failing CHECK: %v", err)
	}
	if err := chRestoreAll(&chScript{check: "0"}); err != nil {
		t.Errorf("the restore is judged by CHECK TABLE: %v", err)
	}
	for _, bad := range [][2]string{{"counts_5m", CHSuffixRestore}, {"dns_raw", CHSuffixRehearsal}, {"counts_5m", "_x"}} {
		if _, err := CHCheckTableSQL(bad[0], bad[1]); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
}

func (c *chScript) partN() string {
	if c.nParts != "" {
		return c.nParts
	}
	return "1"
}
