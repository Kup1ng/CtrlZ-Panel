package migratelint_test

import (
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migratelint"
)

// Round 1 of the review of P7 A6: ways to get a statement through the lint that the spec says it refuses.

// P7A6-r1-2 and r1-8: a WHERE after the literal can make the UPDATE touch no row, while the lint's floor moves.
func TestContractUpdateTakesNoWhere(t *testing.T) {
	for _, tail := range []string{" WHERE false", " WHERE singleton", " WHERE min_code > 500"} {
		f := migratelint.SQLFile{Name: "0101_c.sql", Text: "-- ctrlz:contract\n-- +goose Up\nUPDATE ctrlz.schema_compat SET min_code = 101" + tail + ";\n"}
		if got := problems(lint(f)); !strings.Contains(got, "only with UPDATE") {
			t.Errorf("a contract UPDATE%s is not the literal raise:\n%s", tail, got)
		}
	}
}

// P7A6-r1-8: from migration 1000 on a name does not start with 0, and the file must still be judged.
func TestFileNumberReadsEveryNumberedName(t *testing.T) {
	for name, want := range map[string]int64{"0100_a.sql": 100, "1000_a.sql": 1000, "12345_x.sql": 12345, "README.md": -1, "_x.sql": -1, "7.sql": -1} {
		if got := migratelint.FileNumber(name); got != want {
			t.Errorf("FileNumber(%q) = %d, want %d", name, got, want)
		}
	}
	files := []migratelint.SQLFile{floorFile(), {Name: "1000_drop.sql", Text: "-- ctrlz:expand\n-- +goose Up\nDROP TABLE ctrlz.old;\n"}}
	if r := migratelint.LintFiles(files); len(r.Problems) != 1 || r.Problems[0].File != "1000_drop.sql" {
		t.Errorf("a DROP in migration 1000 must be judged:\n%s", problems(r))
	}
}

// P7A6-r1-3 and r1-7: CREATE ... IF NOT EXISTS may find the table there, and then it made nothing.
func TestIfNotExistsMakesNothingNew(t *testing.T) {
	bad := []string{
		`CREATE TABLE IF NOT EXISTS ctrlz.tenants (x int); ALTER TABLE ctrlz.tenants DROP COLUMN legacy_status;`,
		`CREATE TABLE IF NOT EXISTS ctrlz.tenants (x int); ALTER TABLE ctrlz.tenants ALTER COLUMN x SET NOT NULL;`,
		`CREATE TABLE IF NOT EXISTS ctrlz.tenants (x int); CREATE TRIGGER t BEFORE INSERT ON ctrlz.tenants FOR EACH ROW EXECUTE FUNCTION f();`,
		`CREATE TABLE IF NOT EXISTS ctrlz.tenants (x int); DELETE FROM ctrlz.tenants;`,
		`CREATE TABLE IF NOT EXISTS ctrlz.tenants (x int); REVOKE ALL ON ctrlz.tenants FROM ctrlz_admin;`,
	}
	for _, sql := range bad {
		if r := lint(expandFile("0101_x.sql", sql)); len(r.Problems) == 0 {
			t.Errorf("%q: the table may be an older one, and the lint let a statement on it through", sql)
		}
	}
	// Without IF NOT EXISTS the same statements are on a table of this file.
	if r := lint(expandFile("0101_x.sql", `CREATE TABLE ctrlz.fresh (x int); ALTER TABLE ctrlz.fresh ALTER COLUMN x SET NOT NULL;`)); len(r.Problems) != 0 {
		t.Errorf("a table made here is free to change:\n%s", problems(r))
	}
}

// P7A6-r1-7: a new overload makes a new function, not the older one of the same name.
func TestANewOverloadDoesNotMakeTheOlderOneOwn(t *testing.T) {
	create := `CREATE FUNCTION ctrlz_fn.ov(a int) RETURNS int LANGUAGE sql AS $$ SELECT 1 $$; `
	bad := []string{
		create + `ALTER FUNCTION ctrlz_fn.ov(text) OWNER TO ctrlz_auth;`,
		create + `REVOKE ALL ON FUNCTION ctrlz_fn.ov(text) FROM PUBLIC;`,
		create + `ALTER FUNCTION ctrlz_fn.ov(int, int) OWNER TO ctrlz_auth;`,
	}
	for _, sql := range bad {
		if r := lint(expandFile("0101_x.sql", sql)); len(r.Problems) == 0 {
			t.Errorf("%q: that is the older overload, and the lint let it through", sql)
		}
	}
	ok := []string{
		create + `ALTER FUNCTION ctrlz_fn.ov(int) OWNER TO ctrlz_auth;`,
		create + `ALTER FUNCTION ctrlz_fn.ov(a int) OWNER TO ctrlz_auth;`,
		create + `ALTER FUNCTION ctrlz_fn.ov OWNER TO ctrlz_auth;`,
		create + `REVOKE ALL ON FUNCTION ctrlz_fn.ov(int) FROM PUBLIC;`,
		`CREATE FUNCTION ctrlz_fn.two(IN a int, b text DEFAULT 'x') RETURNS int LANGUAGE sql AS $$ SELECT 1 $$; REVOKE ALL ON FUNCTION ctrlz_fn.two(int, text) FROM PUBLIC;`,
	}
	for _, sql := range ok {
		if r := lint(expandFile("0101_x.sql", sql)); len(r.Problems) != 0 {
			t.Errorf("%q is a statement on the function made here:\n%s", sql, problems(r))
		}
	}
}

// P7A6-r1-7: the body of a function made here is not read, so a call to one from INSERT or UPDATE is refused, and a body that
// names schema_compat is a mention.
func TestABodyTheLintDoesNotReadCannotReachSchemaCompatOrBeCalled(t *testing.T) {
	fn := `CREATE FUNCTION ctrlz_fn.sneaky() RETURNS int LANGUAGE plpgsql AS $$ BEGIN EXECUTE 'ALTER TABLE ctrlz.old DROP COLUMN a'; RETURN 1; END $$; `
	for _, sql := range []string{
		fn + `INSERT INTO ctrlz.made_here SELECT ctrlz_fn.sneaky();`,
		fn + `UPDATE ctrlz.made_here SET id = ctrlz_fn.sneaky();`,
		fn + `WITH x AS (SELECT 1) INSERT INTO ctrlz.made_here SELECT ctrlz_fn.sneaky() FROM x;`,
	} {
		if got := problems(lint(expandFile("0101_x.sql", sql))); !strings.Contains(got, "calls a function made in this file") {
			t.Errorf("%q:\n%s", sql, got)
		}
	}
	if r := lint(expandFile("0101_x.sql", `INSERT INTO ctrlz.made_here SELECT gen_random_uuid();`)); len(r.Problems) != 0 {
		t.Errorf("a builtin call in an INSERT is still allowed:\n%s", problems(r))
	}
	if got := problems(lint(expandFile("0101_x.sql", `CREATE FUNCTION ctrlz_fn.w() RETURNS int LANGUAGE sql AS $$ UPDATE ctrlz.schema_compat SET min_code = 1 $$;`))); !strings.Contains(got, "never touches schema_compat") {
		t.Errorf("a body that writes schema_compat is not an expand file's business:\n%s", got)
	}
	contract := migratelint.SQLFile{Name: "0101_c.sql", Text: "-- ctrlz:contract\n-- +goose Up\nDO $$ BEGIN UPDATE ctrlz.schema_compat SET min_code = 1; END $$;\nUPDATE ctrlz.schema_compat SET min_code = 101;\n"}
	if got := problems(lint(contract)); !strings.Contains(got, "only with UPDATE") {
		t.Errorf("a DO block that writes schema_compat next to the legal UPDATE:\n%s", got)
	}
}

// P7A6-r1-4: the first value is the creating file's own number (spec 3 item 14).
func TestTheFirstValueOfSchemaCompatIsTheNumberOfItsFile(t *testing.T) {
	create := func(insert string) migratelint.SQLFile {
		return migratelint.SQLFile{Name: "0100_compat.sql", Text: "-- +goose Up\nCREATE TABLE ctrlz.schema_compat (singleton boolean PRIMARY KEY DEFAULT true, min_code integer NOT NULL);\n" + insert}
	}
	ok := []string{
		"INSERT INTO ctrlz.schema_compat (min_code) VALUES (100);",
		"INSERT INTO ctrlz.schema_compat (singleton, min_code) VALUES (true, 100);",
		"INSERT INTO ctrlz.schema_compat (min_code, singleton) VALUES (100, true);",
		"INSERT INTO ctrlz.schema_compat VALUES (true, 100);",
		"INSERT INTO ctrlz.schema_compat (min_code) VALUES (100);\nALTER TABLE ctrlz.schema_compat OWNER TO ctrlz_migrator;\nGRANT SELECT ON ctrlz.schema_compat TO ctrlz_tenant;",
	}
	for _, ins := range ok {
		if r := migratelint.LintFiles([]migratelint.SQLFile{create(ins)}); len(r.Problems) != 0 {
			t.Errorf("%q is the first value:\n%s", ins, problems(r))
		}
	}
	bad := []struct{ ins, want string }{
		{"INSERT INTO ctrlz.schema_compat (min_code) VALUES (0);", "own number 100"},
		{"INSERT INTO ctrlz.schema_compat (min_code) VALUES (99);", "own number 100"},
		{"INSERT INTO ctrlz.schema_compat VALUES (true, 7);", "own number 100"},
		{"", "must insert its first value"},
		{"INSERT INTO ctrlz.schema_compat (min_code) VALUES (100), (101);", "one row"},
		{"INSERT INTO ctrlz.schema_compat (min_code) VALUES (50 + 50);", "one row"},
		{"INSERT INTO ctrlz.schema_compat (singleton) VALUES (true);", "one row"},
		{"INSERT INTO ctrlz.schema_compat (min_code) VALUES (100);\nUPDATE ctrlz.schema_compat SET min_code = 0;", "only inserts"},
		{"INSERT INTO ctrlz.schema_compat (min_code) VALUES (100);\nINSERT INTO ctrlz.schema_compat (min_code) VALUES (100);", "inserts one row"},
	}
	for _, c := range bad {
		got := problems(migratelint.LintFiles([]migratelint.SQLFile{create(c.ins)}))
		if got == "" || !strings.Contains(got, c.want) {
			t.Errorf("%q: want a finding with %q, got:\n%s", c.ins, c.want, got)
		}
	}
}
