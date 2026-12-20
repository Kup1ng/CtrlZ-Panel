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
	var want, wantParts map[string]int64
	err = e.WithCHZip(ctx, ids, line, func(name string) error {
		var zerr error
		if want, wantParts, zerr = zipTotals(e.Paths.CHBackups, name); zerr != nil {
			return zerr
		}
		for try := 1; ; try++ {
			var serr error
			if got, serr = st.Stage(ctx, name, CHSuffixRehearsal); serr != nil {
				return serr
			}
			if len(mergedTables(got, wantParts)) == 0 {
				return nil
			}
			if try == chStageTries {
				return fmt.Errorf("the staged tables did not have the parts of the zip in %d tries (a merge ran before they were counted?): %s", try, strings.Join(mergedTables(got, wantParts), ", "))
			}
		}
	})
	if err != nil {
		return nil, err
	}
	facts = map[string]int{}
	var bad []string
	for _, t := range CHBackupTables() {
		facts[t] = int(got.Rows[t])
		if got.Rows[t] != want[t] {
			bad = append(bad, t)
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return facts, fmt.Errorf("the staged tables do not hold the rows of the zip: %s", strings.Join(bad, ", "))
	}
	return facts, nil
}

// mergedTables are the tables whose staged part count differs from the zip's: a merge joined parts (fewer) or the restore made another set of parts (more).
func mergedTables(got StageResult, wantParts map[string]int64) []string {
	var out []string
	for _, t := range CHBackupTables() {
		if got.Parts[t] != wantParts[t] {
			out = append(out, t)
		}
	}
	return out
}
