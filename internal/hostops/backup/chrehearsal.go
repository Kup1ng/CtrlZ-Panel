package backup

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// chStageTries is how often check 7 stages the set again when a staged table was merged before it was counted.
const chStageTries = 3

// CHRehearsalCheck is check 7 of the rehearsal (p7-admin-ops 9.10, as built in 9.13 item 17): the newest ClickHouse set is restored on the live server's
// ClickHouse as ctrlz.<t>__rehearsal by the staging half of the restore, so it never truncates or attaches anything, and for each table count() must equal the
// sum of the parts' count.txt in the zip. The staged tables are dropped on every exit. It answers the counts per table (numbers only).
//
// A SummingMergeTree merge joins parts and sums equal keys, so count() falls below the sum of count.txt when a background merge ran between the RESTORE and the
// count, and a healthy server would fail. Merges cannot be stopped before the tables exist (that needs a grant the migrator does not hold), so the stage also
// reads how many parts each staged table has: fewer than the zip's means a merge came first, and the set is staged again (at most chStageTries times) instead of
// being judged on a number that says nothing. Equal parts with merges stopped afterwards mean the counts are the zip's or the table is wrong.
//
// A set written before CHBackupSettings (default file deduplication) stores most count.txt files as references, so its zip names fewer rows than the table holds. Such a zip is
// told, table by table, by its part directories outnumbering its count files (zipSums.dedupedTable, JN4-3); staged rows above the zip's sum of such a table then answer ErrCHCountsLowerBound, and rows below it are still a failure.
//
// Deviation, written in the spec: this puts temporary tables into the live ClickHouse, which no reader can see, in place of a ClickHouse of its own.
func (e *Env) CHRehearsalCheck(ctx context.Context, ids []age.Identity, lines []catalog.Line) (facts map[string]int, err error) {
	st, ok := e.CH.(CHStager)
	if !ok {
		return nil, errors.New("backup: no ClickHouse staging is wired")
	}
	line, err := ChooseCHSet(lines, time.Time{})
	if err != nil {
		return nil, err
	}
	// A leftover of a killed rehearsal goes first, and the staged tables go on every way out, even when the context is already done.
	if err := st.DropStaged(ctx, CHSuffixRehearsal); err != nil {
		return nil, err
	}
	defer func() {
		if derr := st.DropStaged(context.WithoutCancel(ctx), CHSuffixRehearsal); derr != nil && err == nil {
			err = derr
		}
	}()
	var got StageResult
	var sums zipSums
	err = e.WithCHZip(ctx, ids, line, func(name string) error {
		var zerr error
		if sums, zerr = zipTotals(e.Paths.CHBackups, name); zerr != nil {
			return zerr
		}
		for try := 1; ; try++ {
			var serr error
			if got, serr = st.Stage(ctx, name, CHSuffixRehearsal); serr != nil {
				return serr
			}
			if len(mergedTables(got, sums)) == 0 {
				return nil
			}
			if try == chStageTries {
				return fmt.Errorf("the staged tables did not have the parts of the zip in %d tries (a merge ran before they were counted?): %s", try, strings.Join(mergedTables(got, sums), ", "))
			}
		}
	})
	if err != nil {
		return nil, err
	}
	facts = map[string]int{}
	var bad, over []string
	for _, t := range CHBackupTables() {
		facts[t] = int(got.Rows[t])
		switch {
		case got.Rows[t] == sums.rows[t]:
		case sums.dedupedTable[t] && got.Rows[t] > sums.rows[t]:
			// The zip names fewer rows than the table can hold, because its count.txt files were written once (JN3-1): the staged table is no proof of a fault.
			over = append(over, t)
		default:
			bad = append(bad, t)
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return facts, fmt.Errorf("the staged tables do not hold the rows of the zip: %s", strings.Join(bad, ", "))
	}
	if len(over) > 0 {
		return facts, ErrCHCountsLowerBound
	}
	return facts, nil
}

// ErrCHCountsLowerBound is what check 7 answers for a set whose zip was written with ClickHouse's default file deduplication (every set before CHBackupSettings): the
// restore and CHECK TABLE of every staged table held, and no table holds fewer rows than the zip names, but the zip's count.txt files cannot say how many more it should
// hold, so the rows are not proven. It is not a damaged copy, and the next ClickHouse backup writes a set that can be judged (JN3-1). The caller turns it into `partial`.
var ErrCHCountsLowerBound = errors.New("the newest ClickHouse set was written with file deduplication, so its count files only give a lower bound of the rows")

// mergedTables are the tables whose staged part count differs from the zip's: a merge joined parts (fewer) or the restore made another set of parts (more). A deduplicated
// zip names its parts by their directories, and a part whose every file was a reference has none, so there only fewer is a merge.
func mergedTables(got StageResult, sums zipSums) []string {
	var out []string
	for _, t := range CHBackupTables() {
		if sums.dedupedTable[t] {
			if got.Parts[t] < sums.dirs[t] {
				out = append(out, t)
			}
		} else if got.Parts[t] != sums.parts[t] {
			out = append(out, t)
		}
	}
	return out
}
