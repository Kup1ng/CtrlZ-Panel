package backup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

// CHRestorer is the ClickHouse side of `restore full --clickhouse` (p7-admin-ops 9.6 step 9, 9.13 item 17): the set of a zip on the disk
// `backups` is staged beside the live tables, compared with them, and attached to them, all as ctrlz_migrator. The real one is ScriptCH,
// which uses the same host-backup.sh verb as the BACKUP with the other user.
type CHRestorer interface {
	// Restore stages the six tables from the file `name` (a zip) below the disk as ctrlz.<t>__restore, refuses a definition that differs
	// from the live table (nothing live is touched then), and swaps each live table for the staged parts. It returns when it has finished.
	Restore(ctx context.Context, name string) error
}

// CHStager is the staging half alone, which check 7 of the rehearsal runs on the live ClickHouse: it never truncates or attaches anything.
type CHStager interface {
	// Stage restores the six tables as ctrlz.<t><suffix> and answers what they hold. The caller drops them with DropStaged.
	Stage(ctx context.Context, name, suffix string) (StageResult, error)
	// DropStaged drops the staged tables of that suffix, whether or not they exist.
	DropStaged(ctx context.Context, suffix string) error
}

// StageResult is what a staged set holds, read once merges of the staged tables were stopped. Rows is count() of each table with the lightweight-delete mask not
// applied (the way count.txt counts). Parts is the number of distinct parts that hold a row, read after Rows: a SummingMergeTree merge joins parts and sums
// equal keys, so a table whose Parts is below the zip's was merged before it was counted and its Rows says nothing about the zip (C1R-r3 R2-3).
type StageResult struct {
	Rows, Parts map[string]int64
}

// The two suffixes of a staged table. Nothing is dropped by a name pattern: the suffixes are constants, never input.
const (
	CHSuffixRestore   = "__restore"
	CHSuffixRehearsal = "__rehearsal"
)

func chSuffixOK(s string) bool { return s == CHSuffixRestore || s == CHSuffixRehearsal }

// chRestoreRe is a plain copy that a restore puts on the disk, which removeOldCHCopies already treats as this tool's own ("restore-").
var chRestoreRe = regexp.MustCompile(`^restore-[0-9]{8}T[0-9]{6}Z[.]zip$`)

func chRestoreName(t time.Time) string {
	return "restore-" + t.UTC().Format("20060102T150405Z") + ".zip"
}

// chPartitionRe is what a partition id may look like before it is put into a statement. ClickHouse makes the id itself (`all`, a number, a
// hash), so anything else is a hostile answer and never reaches SQL.
var chPartitionRe = regexp.MustCompile(`^[0-9A-Za-z_-]{1,64}$`)

func chNames(suffix string) []string {
	var out []string
	for _, t := range CHBackupTables() {
		out = append(out, t+suffix)
	}
	return out
}

var errSuffix = errors.New("backup: not a suffix of a staged ClickHouse table")

// CHDropStagedSQL drops the staged tables of one suffix. SYNC, so a following RESTORE of the same names finds them gone.
func CHDropStagedSQL(suffix string) (string, error) {
	if !chSuffixOK(suffix) {
		return "", errSuffix
	}
	var sb strings.Builder
	for _, n := range chNames(suffix) {
		sb.WriteString("DROP TABLE IF EXISTS ctrlz." + n + " SYNC;\n")
	}
	// The probes of an attach that was tried and failed go with the staged tables of a restore.
	if suffix == CHSuffixRestore {
		for _, n := range chNames(chProbeSuffix) {
			sb.WriteString("DROP TABLE IF EXISTS ctrlz." + n + " SYNC;\n")
		}
	}
	return sb.String(), nil
}

// chProbeSuffix names the throw-away twin of a live table that CHProbeSQL attaches the staged parts to. It is not a suffix of CHStager: nothing stages under it.
const chProbeSuffix = "__probe"

// CHProbeSQL proves, before anything live is truncated, that the staged parts of a table attach to the live one. ATTACH PARTITION ... FROM needs the same
// columns, engine, partition key, primary and sorting key, storage policy, data-skipping indices and projections, and a comparison of some of those
// (compareDefs) would pass a table that a later migration gave an index or a projection, after which the TRUNCATE has emptied the live table and the ATTACH
// fails on every resume. A table made AS the live one carries the whole definition, so attaching every staged partition to it asks the server the real
// question. It holds the parts by hard link and no row policy or view of the live table, so nothing reads it or feeds from it; it is dropped on every way out.
func CHProbeSQL(table string, partitionIDs []string) (string, error) {
	if !chTableKnown(table) {
		return "", errors.New("backup: not a table of the ClickHouse set")
	}
	for _, id := range partitionIDs {
		if !chPartitionRe.MatchString(id) {
			return "", errors.New("backup: a partition id is not a plain word")
		}
	}
	probe := "ctrlz." + table + chProbeSuffix
	var sb strings.Builder
	sb.WriteString("DROP TABLE IF EXISTS " + probe + " SYNC;\nCREATE TABLE " + probe + " AS ctrlz." + table + ";\n")
	for _, id := range partitionIDs {
		sb.WriteString("ALTER TABLE " + probe + " ATTACH PARTITION ID '" + id + "' FROM ctrlz." + table + CHSuffixRestore + ";\n")
	}
	sb.WriteString("DROP TABLE " + probe + " SYNC;\n")
	return sb.String(), nil
}

func chTableKnown(table string) bool {
	for _, t := range CHBackupTables() {
		if t == table {
			return true
		}
	}
	return false
}

// CHStageSQL drops what an earlier try left and restores the six tables under the staged names. It never names ctrlz_meta: the live goose
// ledger describes the live tables, and a ledger from the backup would make migrate-analytics skip or repeat migrations. The name is the
// tool's own, checked, because it becomes part of a SQL string.
func CHStageSQL(name, suffix string) (string, error) {
	if !chRestoreRe.MatchString(name) {
		return "", errors.New("backup: not a name of a ClickHouse restore copy")
	}
	drop, err := CHDropStagedSQL(suffix)
	if err != nil {
		return "", err
	}
	var parts []string
	for _, t := range CHBackupTables() {
		parts = append(parts, "TABLE ctrlz."+t+" AS ctrlz."+t+suffix)
	}
	// No SETTINGS: the targets are new tables, so there is nothing to allow.
	return drop + "RESTORE " + strings.Join(parts, ", ") + " FROM Disk('backups', '" + name + "');\n", nil
}

func chInList(suffix string) string {
	var q []string
	for _, t := range CHBackupTables() {
		q = append(q, "'"+t+"'", "'"+t+suffix+"'")
	}
	return strings.Join(q, ", ")
}

// CHDefsSQL lists, for each live table and its staged twin, the columns by position, name and type, and the engine, partition key and
// sorting key. Fields are tab separated (ClickHouse's default format).
func CHDefsSQL(suffix string) (string, error) {
	if !chSuffixOK(suffix) {
		return "", errSuffix
	}
	in := chInList(suffix)
	return "SELECT 'col', table, toString(position), name, type FROM system.columns WHERE database = 'ctrlz' AND table IN (" + in + ") ORDER BY table, position;\n" +
		"SELECT 'tbl', name, engine, partition_key, sorting_key FROM system.tables WHERE database = 'ctrlz' AND name IN (" + in + ") ORDER BY name;\n", nil
}

// CHPartitionsSQL lists the partitions of each staged table by the virtual column _partition_id. It does not read system.parts: the migrator holds no
// grant there (select_from_system_db_requires_grant is true, ctrlz.xml), and the grant belongs to the janitor alone. The migrator owns ctrlz.* and
// its row policy "maintenance" lets it read every row, so a read of the table itself is what it may do. A partition whose rows are all masked by a
// lightweight DELETE does not appear, which loses nothing: it holds no row.
func CHPartitionsSQL(suffix string) (string, error) {
	if !chSuffixOK(suffix) {
		return "", errSuffix
	}
	var sb strings.Builder
	for _, n := range chNames(suffix) {
		sb.WriteString("SELECT 'part', '" + n + "', _partition_id FROM ctrlz." + n + " GROUP BY _partition_id ORDER BY _partition_id;\n")
	}
	return sb.String(), nil
}

// CHCountSQL answers the rows of each staged table the way the zip's count.txt counts them, masked rows included: count() with apply_deleted_mask = 0.
// A plain count() leaves out the rows that a lightweight DELETE masked (the janitor's way of purging) while count.txt keeps them, so a set taken between
// a purge and the mutation that applies it would fail check 7 on a healthy server (C1R-5). system.parts would give the same number but the migrator may
// not read it (see CHPartitionsSQL).
func CHCountSQL(suffix string) (string, error) {
	if !chSuffixOK(suffix) {
		return "", errSuffix
	}
	settings := "apply_deleted_mask = 0"
	if suffix == CHSuffixRehearsal {
		// With the trivial-count optimisation on, count() may be answered from the parts' metadata, which is count.txt itself, and the comparison with the zip would
		// prove only that the parts attached. Reading the rows is what check 7 is for (J4-D2). The restore's own count keeps the setting it had.
		settings += ", optimize_trivial_count_query = 0"
	}
	var sb strings.Builder
	for _, t := range CHBackupTables() {
		sb.WriteString("SELECT 'n', '" + t + "', toString(count()) FROM ctrlz." + t + suffix + " SETTINGS " + settings + ";\n")
	}
	return sb.String(), nil
}

// CHCheckTableSQL is CHECK TABLE of one staged table of the rehearsal, which reads the staged data and its checksums once (J4-D2). check_query_single_value_result = 1
// makes the answer one number, 1 when every part passes. The suffix is the rehearsal's alone: the live restore swaps the parts in and is judged by the probe of its attach.
func CHCheckTableSQL(table, suffix string) (string, error) {
	if suffix != CHSuffixRehearsal || !chTableKnown(table) {
		return "", errors.New("backup: not a staged table of a rehearsal")
	}
	return "CHECK TABLE ctrlz." + table + suffix + " SETTINGS check_query_single_value_result = 1;\n", nil
}

// CHPartCountSQL answers how many distinct parts of each staged table hold a row (the mask not applied, as in CHCountSQL). It is read in the same
// invocation as the counts and after them, so a merge that landed before the end of the read shows as fewer parts than the zip has.
func CHPartCountSQL(suffix string) (string, error) {
	if !chSuffixOK(suffix) {
		return "", errSuffix
	}
	var sb strings.Builder
	for _, t := range CHBackupTables() {
		sb.WriteString("SELECT 'p', '" + t + "', toString(uniqExact(_part)) FROM ctrlz." + t + suffix + " SETTINGS apply_deleted_mask = 0;\n")
	}
	return sb.String(), nil
}

// CHStopMergesSQL keeps the background merges away from a staged table while it is counted: a SummingMergeTree merge sums rows of the same key and
// so changes the row count between the stage and the count. Best effort; a refusal only leaves the small window it always had.
func CHStopMergesSQL(suffix string) (string, error) {
	if !chSuffixOK(suffix) {
		return "", errSuffix
	}
	var sb strings.Builder
	for _, n := range chNames(suffix) {
		sb.WriteString("SYSTEM STOP MERGES ctrlz." + n + ";\n")
	}
	return sb.String(), nil
}

// CHSwapSQL replaces the live table by the staged parts: truncate, attach each partition, drop the staged table. ATTACH and not INSERT SELECT,
// because mv_counts reads counts_5m and an insert would feed agg_counts a second time. A partition id that is not a plain word is refused.
func CHSwapSQL(table string, partitionIDs []string) (string, error) {
	if !chTableKnown(table) {
		return "", errors.New("backup: not a table of the ClickHouse set")
	}
	for _, id := range partitionIDs {
		if !chPartitionRe.MatchString(id) {
			return "", errors.New("backup: a partition id is not a plain word")
		}
	}
	var sb strings.Builder
	sb.WriteString("TRUNCATE TABLE ctrlz." + table + " SYNC;\n")
	for _, id := range partitionIDs {
		sb.WriteString("ALTER TABLE ctrlz." + table + " ATTACH PARTITION ID '" + id + "' FROM ctrlz." + table + CHSuffixRestore + ";\n")
	}
	sb.WriteString("DROP TABLE ctrlz." + table + CHSuffixRestore + " SYNC;\n")
	return sb.String(), nil
}

// compareDefs reads the answer of CHDefsSQL and says whether every staged table has the definition of its live table. The error names the
// table and nothing the answer held.
func compareDefs(out, suffix string) error {
	type def struct {
		cols []string
		tbl  string
	}
	defs := map[string]*def{}
	get := func(n string) *def {
		if defs[n] == nil {
			defs[n] = &def{}
		}
		return defs[n]
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		switch {
		case len(f) == 5 && f[0] == "col":
			d := get(f[1])
			d.cols = append(d.cols, f[2]+"\x00"+f[3]+"\x00"+f[4])
		case len(f) == 5 && f[0] == "tbl":
			get(f[1]).tbl = f[2] + "\x00" + f[3] + "\x00" + f[4]
		}
	}
	for _, t := range CHBackupTables() {
		live, staged := defs[t], defs[t+suffix]
		if live == nil || staged == nil || len(live.cols) == 0 || len(staged.cols) == 0 || live.tbl == "" || staged.tbl == "" {
			return fmt.Errorf("backup: the definition of ClickHouse table %s could not be compared", t)
		}
		if strings.Join(live.cols, "\n") != strings.Join(staged.cols, "\n") || live.tbl != staged.tbl {
			return fmt.Errorf("backup: the backed-up ClickHouse table %s has another definition than the live one", t)
		}
	}
	return nil
}

// chRows is the rows of one kind in an answer, split on tabs, without the kind.
func chRows(out, kind string) [][]string {
	var rows [][]string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(f) > 1 && f[0] == kind {
			rows = append(rows, f[1:])
		}
	}
	return rows
}

func (s ScriptCH) exec(ctx context.Context, sql string) (string, error) {
	client := s.Client
	if len(client) == 0 {
		client = []string{"chclient", "migrator"}
	}
	out, err := s.Run.RunStdin(ctx, strings.NewReader(sql), "sh", append([]string{s.script()}, client...)...)
	if err != nil {
		// What the client printed can hold a row: only the exit code is kept.
		return "", fmt.Errorf("backup: the ClickHouse statement failed (%d)", hostops.ExitCode(err))
	}
	return string(out), nil
}

// DropStaged implements CHStager.
func (s ScriptCH) DropStaged(ctx context.Context, suffix string) error {
	sql, err := CHDropStagedSQL(suffix)
	if err != nil {
		return err
	}
	_, err = s.exec(ctx, sql)
	return err
}

// Stage implements CHStager. ClickHouse answers `<id>\tRESTORED`; anything else is a failure, whatever the exit code said.
func (s ScriptCH) Stage(ctx context.Context, name, suffix string) (StageResult, error) {
	sql, err := CHStageSQL(name, suffix)
	if err != nil {
		return StageResult{}, err
	}
	out, err := s.exec(ctx, sql)
	if err != nil {
		return StageResult{}, err
	}
	if !strings.Contains(out, "RESTORED") {
		return StageResult{}, errors.New("backup: ClickHouse did not report the restore as done")
	}
	// A merge that ran between the RESTORE and this statement cannot be undone, and the migrator may not stop merges server-wide before the tables exist, so
	// what ran is told by the part count that follows the row count.
	if msql, merr := CHStopMergesSQL(suffix); merr == nil {
		_, _ = s.exec(ctx, msql)
	}
	csql, err := CHCountSQL(suffix)
	if err != nil {
		return StageResult{}, err
	}
	psql, err := CHPartCountSQL(suffix)
	if err != nil {
		return StageResult{}, err
	}
	cout, err := s.exec(ctx, csql+psql)
	if err != nil {
		return StageResult{}, err
	}
	res := StageResult{Rows: map[string]int64{}, Parts: map[string]int64{}}
	for kind, dst := range map[string]map[string]int64{"n": res.Rows, "p": res.Parts} {
		for _, r := range chRows(cout, kind) {
			if len(r) != 2 {
				continue
			}
			n, perr := strconv.ParseInt(r[1], 10, 64)
			if perr != nil || n < 0 {
				return StageResult{}, errors.New("backup: a ClickHouse count is not a number")
			}
			dst[r[0]] = n
		}
	}
	for _, t := range CHBackupTables() {
		if _, ok := res.Rows[t]; !ok {
			return StageResult{}, fmt.Errorf("backup: ClickHouse gave no count for %s", t)
		}
		if _, ok := res.Parts[t]; !ok {
			return StageResult{}, fmt.Errorf("backup: ClickHouse gave no part count for %s", t)
		}
	}
	if suffix == CHSuffixRehearsal {
		// One statement a call, so the table that fails is the one named and no answer is mixed with another's.
		for _, t := range CHBackupTables() {
			csql, cerr := CHCheckTableSQL(t, suffix)
			if cerr != nil {
				return StageResult{}, cerr
			}
			ans, cerr := s.exec(ctx, csql)
			if cerr != nil {
				return StageResult{}, fmt.Errorf("backup: CHECK TABLE of the staged %s did not run: %w", t, cerr)
			}
			if strings.TrimSpace(ans) != "1" {
				return StageResult{}, fmt.Errorf("backup: CHECK TABLE of the staged %s did not answer 1: a part of the set is damaged", t)
			}
		}
	}
	return res, nil
}

// Restore implements CHRestorer: stage, check the definitions, then swap table by table (counts_5m first). Every way out after the stage
// that did not finish the swap drops the staged tables, so a refusal leaves the live tables as they were and nothing behind.
func (s ScriptCH) Restore(ctx context.Context, name string) (err error) {
	sql, err := CHStageSQL(name, CHSuffixRestore)
	if err != nil {
		return err
	}
	// A statement that failed half way may have made some of the staged tables, so the drop is deferred before the first statement runs. It stops
	// at the first TRUNCATE: from then on the live tables are part restored, and the staged tables not swapped yet are what a resume would fetch
	// again. They are dropped by that resume's own first statement, or by `restore cleanup` once the restore is closed (C1R-SEC-8).
	swapping := false
	defer func() {
		if err != nil && !swapping {
			_ = s.DropStaged(context.WithoutCancel(ctx), CHSuffixRestore)
		}
	}()
	out, err := s.exec(ctx, sql)
	if err != nil {
		return err
	}
	if !strings.Contains(out, "RESTORED") {
		return errors.New("backup: ClickHouse did not report the restore as done")
	}
	dsql, err := CHDefsSQL(CHSuffixRestore)
	if err != nil {
		return err
	}
	dout, err := s.exec(ctx, dsql)
	if err != nil {
		return err
	}
	// Order matters: nothing live is truncated before this comparison has held (TestCHRestoreStagesThenChecksThenAttaches).
	if err = compareDefs(dout, CHSuffixRestore); err != nil {
		return err
	}
	psql, err := CHPartitionsSQL(CHSuffixRestore)
	if err != nil {
		return err
	}
	pout, err := s.exec(ctx, psql)
	if err != nil {
		return err
	}
	ids := map[string][]string{}
	for _, r := range chRows(pout, "part") {
		if len(r) != 2 || !strings.HasSuffix(r[0], CHSuffixRestore) || !chPartitionRe.MatchString(r[1]) {
			return errors.New("backup: ClickHouse answered a partition that is not one")
		}
		t := strings.TrimSuffix(r[0], CHSuffixRestore)
		ids[t] = append(ids[t], r[1])
	}
	// Every statement is built before the first one runs, so a refusal of any of them (a partition id) leaves the live tables alone.
	swaps := map[string]string{}
	for _, t := range CHBackupTables() {
		if swaps[t], err = CHSwapSQL(t, ids[t]); err != nil {
			return err
		}
	}
	// The last proof before the first TRUNCATE: the server itself attaches every staged partition to a twin of the live table. A refusal here (an index, a
	// projection, a storage policy or a key that the comparison above does not read) leaves the live tables as they are and drops the staged ones.
	for _, t := range CHBackupTables() {
		probe, perr := CHProbeSQL(t, ids[t])
		if perr != nil {
			return perr
		}
		if _, err = s.exec(ctx, probe); err != nil {
			return fmt.Errorf("backup: the backed-up ClickHouse table %s does not attach to the live one (nothing live was changed): %w", t, err)
		}
	}
	// The restore records that the swap begins before anything is truncated; if that cannot be written, nothing is truncated (R3-7).
	if err = restore.MarkSwapBegun(ctx); err != nil {
		return fmt.Errorf("backup: the start of the ClickHouse swap could not be recorded (nothing live was changed): %w", err)
	}
	swapping = true
	for _, t := range CHBackupTables() {
		if _, err = s.exec(ctx, swaps[t]); err != nil {
			return fmt.Errorf("ClickHouse table %s: %w (the swap has begun: the live tables are part restored until `restore full --resume` stages the set again)", t, err)
		}
	}
	return nil
}

// ChooseCHSet is the newest ClickHouse set of the catalog written at or before the target (zero is the newest of all): restore.ChooseCHSet, which
// step 9 uses to pin the line before it truncates anything.
func ChooseCHSet(lines []catalog.Line, to time.Time) (catalog.Line, error) {
	l, err := restore.ChooseCHSet(lines, to)
	if err != nil {
		return l, fmt.Errorf("backup: %w", err)
	}
	return l, nil
}

// WithCHZip opens the object of line with the identities, holds it to the hash its signed line carries, writes the plain zip into the volume
// that the clickhouse container reads as the disk `backups` as a file created without following a link (that directory belongs to the
// container, the same hostile place putCHCopy reads from), gives it to the owner of the directory so the container can read it, calls fn with
// its name, and removes it on every way out. The restore and check 7 of the rehearsal share it.
func (e *Env) WithCHZip(ctx context.Context, ids []age.Identity, line catalog.Line, fn func(name string) error) error {
	if e.Paths.CHBackups == "" {
		return errors.New("backup: the ClickHouse volume is not known")
	}
	obj, err := os.Open(e.Paths.Repo + "/" + catalog.ObjectPath(line))
	if err != nil {
		return fmt.Errorf("backup: the ClickHouse object of line %d is not in the repository: %w", line.N, err)
	}
	defer obj.Close()
	root, err := os.OpenRoot(e.Paths.CHBackups)
	if err != nil {
		return err
	}
	defer root.Close()
	// A plain copy that a killed run left goes first (13.2 X6); the host lock is held, so no BACKUP is writing one.
	if err := removeOldCHCopies(e.Paths.CHBackups, ""); err != nil {
		return err
	}
	// The plain zip lies on the Docker disk beside the live databases, and the staged tables are a second copy of it there: a full disk stops
	// PostgreSQL and ClickHouse, as it does for the BACKUP (guardDisk). The object's size is the best guess of the zip (zstd barely shrinks it),
	// twice for the staged parts, with the margin of newestObjectSize (C1R-SEC-2).
	if line.Size > 0 {
		if err := e.guardDisk(e.Paths.CHBackups, uint64(line.Size)/5*6*2, "the volume of the ClickHouse copy"); err != nil {
			return err
		}
	}
	name := chRestoreName(e.Now())
	_ = root.Remove(name) // a killed run's copy of the same second
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|untrustedOpenFlags, 0o600)
	if err != nil {
		return fmt.Errorf("backup: the plain copy cannot be made on the ClickHouse volume: %w", err)
	}
	defer func() { _ = root.Remove(name) }()
	res, err := seal.Open(f, obj, ids, 1<<42)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("backup: the ClickHouse object of line %d does not open: %w", line.N, err)
	}
	if res.CipherSHA256 != line.SHA256 {
		return fmt.Errorf("backup: the ClickHouse object of line %d does not match its line", line.N)
	}
	if dirInfo, serr := os.Stat(e.Paths.CHBackups); serr == nil {
		if uid, gid, ok := ownerOf(dirInfo); ok {
			if err := root.Chown(name, uid, gid); err != nil {
				return fmt.Errorf("backup: the plain copy cannot be given to the ClickHouse volume's owner: %w", err)
			}
		}
	}
	return fn(name)
}

// CHRestoreLine brings the set of one catalog line back (9.6 step 9, `--clickhouse`). The line is chosen by the caller and kept in
// restore.json, so a resumed run restores the same set. ClickHouse is not a source of truth (no tenant data is here that PostgreSQL does
// not have), so a missing set is an error that names the flag, never a silent skip.
func (e *Env) CHRestoreLine(ctx context.Context, ids []age.Identity, line catalog.Line) error {
	rs, ok := e.CH.(CHRestorer)
	if !ok || e.CH == nil {
		return errors.New("backup: no ClickHouse restore is wired")
	}
	return e.WithCHZip(ctx, ids, line, func(name string) error { return rs.Restore(ctx, name) })
}

// CHRestore chooses the newest set at or before the target and restores it. It returns the line it chose.
func (e *Env) CHRestore(ctx context.Context, ids []age.Identity, lines []catalog.Line, to time.Time) (catalog.Line, error) {
	if _, ok := e.CH.(CHRestorer); !ok || e.CH == nil {
		return catalog.Line{}, errors.New("backup: no ClickHouse restore is wired")
	}
	if e.Paths.CHBackups == "" {
		return catalog.Line{}, errors.New("backup: the ClickHouse volume is not known")
	}
	line, err := ChooseCHSet(lines, to)
	if err != nil {
		return line, err
	}
	return line, e.CHRestoreLine(ctx, ids, line)
}
