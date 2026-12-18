package catalogtest_test

import (
	"sort"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// X8 of p7-admin-ops 13.2, the half that needs the migrated database: restore.yaml places every column that schema ctrlz has, and names no
// column that it does not have. A migration that adds a column fails here until the column is placed (fact, ended, rebuilt or point with
// the reason of its table), and one that drops or renames a column fails until the file follows. The unit test of internal/hostops/restore/
// facts holds the file to tables.yaml and to the Sources of the facts.
func TestRestoreYamlPlacesEveryColumnOfTheMigratedSchema(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	p, err := facts.LoadPlacement()
	if err != nil {
		t.Fatal(err)
	}
	var problems []string
	for table, cols := range h.columns {
		if table == "schema_migrations" {
			continue
		}
		tb, ok := p.Tables[table]
		if !ok {
			problems = append(problems, "table "+table+" has no place in restore.yaml")
			continue
		}
		have := map[string]bool{}
		for _, c := range cols {
			have[c] = true
			if _, ok := tb.Columns[c]; !ok {
				problems = append(problems, table+"."+c+" has no place in restore.yaml")
			}
		}
		for c := range tb.Columns {
			if !have[c] {
				problems = append(problems, "restore.yaml places "+table+"."+c+", which the database does not have")
			}
		}
	}
	for table := range p.Tables {
		if _, ok := h.columns[table]; !ok {
			problems = append(problems, "restore.yaml names table "+table+", which the database does not have")
		}
	}
	sort.Strings(problems)
	if len(problems) > 0 {
		t.Fatalf("%d differences between restore.yaml and the schema:\n%s", len(problems), strings.Join(problems, "\n"))
	}
}
