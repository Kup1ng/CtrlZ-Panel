package migrategen_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migrategen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/migratelint"
)

// The lint is internal/migratelint (text only, with its own tests). What stays here is what needs the generator or the
// directory of migrations.

// floorFile creates schema_compat (P7 spec 3 item 14) with its first value, the number of the file.
func floorFile() migratelint.SQLFile {
	return migratelint.SQLFile{Name: "0100_compat.sql", Text: "-- +goose Up\nCREATE TABLE ctrlz.schema_compat (singleton boolean PRIMARY KEY, min_code integer NOT NULL);\nINSERT INTO ctrlz.schema_compat VALUES (true, 100);\n"}
}

func problems(r migratelint.Result) string {
	var s []string
	for _, p := range r.Problems {
		s = append(s, p.String())
	}
	return strings.Join(s, "\n")
}

func TestExpansionOfTheMacrosPassesTheLint(t *testing.T) {
	// A new tenant table the way the sources write it: the policy, RLS and the touch trigger are on a table made here.
	src := "-- ctrlz:expand\n-- +goose Up\nCREATE TABLE ctrlz.things (\n  {{tid}},\n  id uuid NOT NULL,\n  {{ts}},\n  PRIMARY KEY (tenant_id, id)\n);\n{{rls \"ctrlz.things\"}}\n{{touch \"ctrlz.things\"}}\nGRANT SELECT ON ctrlz.things TO ctrlz_tenant;\n"
	out, err := migrategen.Expand("0101_things.sql", src)
	if err != nil {
		t.Fatal(err)
	}
	r := migratelint.LintFiles([]migratelint.SQLFile{floorFile(), {Name: "0101_things.sql", Text: out}})
	if len(r.Problems) != 0 {
		t.Errorf("a new table with its policy and trigger is an expand file:\n%s", problems(r))
	}
}

func TestAFindingNamesTheLineOfTheExpandedFile(t *testing.T) {
	out, err := migrategen.Expand("0101_x.sql", "-- ctrlz:expand\n-- +goose Up\n\nGRANT SELECT ON ctrlz.old TO ctrlz_admin;\n\nDROP TABLE ctrlz.old;\n")
	if err != nil {
		t.Fatal(err)
	}
	r := migratelint.LintFiles([]migratelint.SQLFile{floorFile(), {Name: "0101_x.sql", Text: out}})
	if len(r.Problems) != 1 {
		t.Fatalf("the generated header lines are not the author's first line:\n%s", problems(r))
	}
	lines := strings.Split(out, "\n")
	if got := lines[r.Problems[0].Line-1]; !strings.HasPrefix(got, "DROP TABLE") {
		t.Errorf("line %d of the expanded file is %q", r.Problems[0].Line, got)
	}
}

func TestTheRealTreeIsLinted(t *testing.T) {
	// Today no migration creates schema_compat, so the lint is dormant and says nothing. When the migration of 3 item 14 lands
	// this test starts to judge every file above it, which is the point: a file of the tree that breaks the rule fails here
	// and in genmig -check.
	res, err := migrategen.LintDir("../../migrations/postgres")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Problems) != 0 {
		t.Errorf("floor %d:\n%s", res.Floor, problems(res))
	}
	ch, err := migrategen.LintClickHouseDir("../../migrations/clickhouse", migrategen.ClickHouseLintFloor)
	if err != nil {
		t.Fatal(err)
	}
	if res.Floor > 0 && len(ch) != 0 {
		t.Errorf("ClickHouse:\n%v", ch)
	}
}

// A name that does not start with 0 is read too (migration 1000 and up); the old filter skipped it.
func TestTheDirectoryReadTakesEveryNumberedFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := writeFile(dir, name, text); err != nil {
			t.Fatal(err)
		}
	}
	write("0100_compat.sql", floorFile().Text)
	write("1000_drop.sql", "-- ctrlz:expand\n-- +goose Up\nDROP TABLE ctrlz.old;\n")
	res, err := migrategen.LintDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Problems) != 1 || res.Problems[0].File != "1000_drop.sql" {
		t.Errorf("a DROP in migration 1000 must be judged:\n%s", problems(res))
	}
}

func writeFile(dir, name, text string) error {
	return os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600)
}
