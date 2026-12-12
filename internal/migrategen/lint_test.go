package migrategen_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migrategen"
)

// floorFile is the migration that creates schema_compat (P7 spec 3 item 14): the lint reads the files above it.
func floorFile() migrategen.SQLFile {
	return migrategen.SQLFile{Name: "0100_compat.sql", Text: "-- +goose Up\nCREATE TABLE ctrlz.schema_compat (singleton boolean PRIMARY KEY, min_code integer NOT NULL);\nINSERT INTO ctrlz.schema_compat VALUES (true, 100);\n"}
}

func lint(files ...migrategen.SQLFile) migrategen.Result {
	return migrategen.LintFiles(append([]migrategen.SQLFile{floorFile()}, files...))
}

// prelude makes the objects that "made in this file" cases refer to. The statements of a case use ctrlz.old, an object of an
// earlier migration.
const prelude = "CREATE TABLE ctrlz.made_here (id uuid);\nCREATE FUNCTION ctrlz_fn.made_fn() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;\n"

func expandFile(name, body string) migrategen.SQLFile {
	return migrategen.SQLFile{Name: name, Text: "-- ctrlz:expand\n-- +goose Up\n" + prelude + body + "\n"}
}

func problems(r migrategen.Result) string {
	var s []string
	for _, p := range r.Problems {
		s = append(s, p.String())
	}
	return strings.Join(s, "\n")
}

func TestExpandAllowsTheAdditionsOfTheSpec(t *testing.T) {
	ok := []string{
		`CREATE TABLE ctrlz.t2 (id uuid PRIMARY KEY, x text CHECK (x <> ''), tenant_id uuid REFERENCES ctrlz.tenants (id));`,
		`ALTER TABLE ctrlz.old ADD COLUMN a text;`,
		`ALTER TABLE ctrlz.old ADD COLUMN IF NOT EXISTS a int NOT NULL DEFAULT 0;`,
		`ALTER TABLE ctrlz.old ADD COLUMN a text NOT NULL DEFAULT '';`,
		`ALTER TABLE ctrlz.old ADD COLUMN a boolean NOT NULL DEFAULT false, ADD COLUMN b jsonb NOT NULL DEFAULT '{}'::jsonb;`,
		`ALTER TABLE ctrlz.old ADD COLUMN a timestamptz NOT NULL DEFAULT now();`,
		`ALTER TABLE ctrlz.old ADD COLUMN a int NOT NULL DEFAULT -1;`,
		`ALTER TABLE ctrlz.old ADD COLUMN a numeric(10,2) NOT NULL DEFAULT 1.5;`,
		`ALTER TABLE ctrlz.old ADD COLUMN a uuid DEFAULT gen_random_uuid();`,
		`ALTER TABLE "ctrlz"."old" ADD COLUMN "drop" text;`,
		`CREATE INDEX i ON ctrlz.old (a);`,
		`CREATE UNIQUE INDEX i ON ctrlz.made_here (id);`,
		`CREATE POLICY p ON ctrlz.old FOR SELECT TO ctrlz_admin USING (true);`,
		`CREATE TRIGGER t BEFORE UPDATE ON ctrlz.made_here FOR EACH ROW EXECUTE FUNCTION f();`,
		`ALTER TABLE ctrlz.made_here ENABLE ROW LEVEL SECURITY;`,
		`ALTER TABLE ctrlz.made_here ADD CONSTRAINT c CHECK (id IS NOT NULL);`,
		`GRANT SELECT ON ctrlz.old TO ctrlz_admin;`,
		`GRANT SELECT (a) ON ctrlz.old TO ctrlz_admin;`,
		`REVOKE ALL ON FUNCTION ctrlz_fn.made_fn() FROM PUBLIC;`,
		`REVOKE INSERT, UPDATE ON ctrlz.made_here, ctrlz.made_here FROM ctrlz_admin;`,
		`INSERT INTO ctrlz.old (a) VALUES (1);`,
		`UPDATE ctrlz.old SET a = 1;`,
		`CREATE OR REPLACE FUNCTION ctrlz_fn.f() RETURNS int LANGUAGE sql AS $body$ SELECT 1; DROP TABLE x; $body$;`,
		`SET LOCAL search_path = pg_catalog; SET ROLE ctrlz_auth; RESET ROLE;`,
		`COMMENT ON TABLE ctrlz.old IS 'x';`,
		`WITH r AS (SELECT 1) UPDATE ctrlz.old SET a = 1;`,
		`DELETE FROM ctrlz.made_here;`,
		`ALTER FUNCTION ctrlz_fn.made_fn() OWNER TO ctrlz_auth;`,
		`CREATE VIEW ctrlz.v AS SELECT 1;`,
		`CREATE ROLE ctrlz_new NOLOGIN;`,
		`SELECT pg_temp.grant_dsl('t', 'ctrlz_x', 'S');`,
		// What a naive reader trips over: a ";" or a keyword inside a string, a comment or a quoted name.
		`INSERT INTO ctrlz.old (a) VALUES ('; DROP TABLE ctrlz.old');`,
		`INSERT INTO ctrlz.old (a) VALUES (E'it\'s; DROP TABLE x');`,
		"-- DROP TABLE x;\n/* DROP TABLE y; /* nested; */ DROP TABLE z; */ GRANT SELECT ON ctrlz.old TO ctrlz_admin;",
	}
	for _, sql := range ok {
		if r := lint(expandFile("0101_x.sql", sql)); len(r.Problems) != 0 {
			t.Errorf("an expand file may hold %q, the lint said:\n%s", sql, problems(r))
		}
	}
}

func TestExpandRefusesWhatTheSpecRefuses(t *testing.T) {
	bad := []struct{ sql, want string }{
		{`DROP TABLE ctrlz.old;`, "DROP"},
		{`DROP FUNCTION ctrlz_fn.f();`, "DROP"},
		{`DROP TABLE ctrlz.made_here;`, "DROP"},
		{`ALTER TABLE ctrlz.old DROP COLUMN a;`, "DROP"},
		{`ALTER TABLE ctrlz.old RENAME COLUMN a TO b;`, "RENAME"},
		{`ALTER TABLE ctrlz.old RENAME TO other;`, "RENAME"},
		{`ALTER TABLE ctrlz.old ALTER COLUMN a TYPE bigint;`, "ALTER"},
		{`ALTER TABLE ctrlz.old ALTER COLUMN a SET NOT NULL;`, "ALTER"},
		{`ALTER TABLE ctrlz.old ADD COLUMN a int NOT NULL;`, "without a default"},
		{`ALTER TABLE ctrlz.old ADD COLUMN a uuid NOT NULL DEFAULT gen_random_uuid();`, "constant default"},
		{`ALTER TABLE ctrlz.old ADD COLUMN a int NOT NULL DEFAULT NULL;`, "constant default"},
		{`ALTER TABLE ctrlz.old ADD COLUMN a text CHECK (a <> '');`, "CHECK"},
		{`ALTER TABLE ctrlz.old ADD COLUMN a text UNIQUE;`, "UNIQUE"},
		{`ALTER TABLE ctrlz.old ADD COLUMN a uuid REFERENCES ctrlz.tenants (id);`, "foreign key"},
		{`ALTER TABLE ctrlz.old ADD COLUMN a int GENERATED ALWAYS AS IDENTITY;`, "generated"},
		{`ALTER TABLE ctrlz.old ADD CONSTRAINT c CHECK (a > 0);`, "ADD CONSTRAINT"},
		{`ALTER TABLE ctrlz.old ADD CONSTRAINT c CHECK (a > 0) NOT VALID;`, "ADD CONSTRAINT"},
		{`ALTER TABLE ctrlz.old ADD CHECK (a > 0);`, "ADD CHECK"},
		{`ALTER TABLE ctrlz.old ADD UNIQUE (a);`, "ADD UNIQUE"},
		{`ALTER TABLE ctrlz.old ADD FOREIGN KEY (a) REFERENCES ctrlz.tenants (id);`, "ADD FOREIGN"},
		{`ALTER TABLE ctrlz.old ADD PRIMARY KEY (a);`, "ADD PRIMARY"},
		{`ALTER TABLE ctrlz.old ADD COLUMN a int, DROP COLUMN b;`, "DROP"},
		{`ALTER TABLE ctrlz.old ADD COLUMN a int NOT NULL, ADD COLUMN b int;`, "without a default"},
		{`ALTER TABLE ctrlz.old ENABLE ROW LEVEL SECURITY;`, "ENABLE"},
		{`ALTER TABLE ctrlz.old OWNER TO ctrlz_auth;`, "OWNER"},
		{`CREATE UNIQUE INDEX i ON ctrlz.old (a);`, "UNIQUE index"},
		{`CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS i ON ONLY ctrlz.old (a);`, "UNIQUE index"},
		{`CREATE TRIGGER t BEFORE INSERT ON ctrlz.old FOR EACH ROW EXECUTE FUNCTION f();`, "trigger"},
		{`CREATE CONSTRAINT TRIGGER t AFTER INSERT ON ctrlz.old DEFERRABLE FOR EACH ROW EXECUTE FUNCTION f();`, "trigger"},
		{`CREATE POLICY p ON ctrlz.old AS RESTRICTIVE USING (true);`, "restrictive"},
		{`REVOKE ALL ON ctrlz.old FROM ctrlz_admin;`, "REVOKE"},
		{`REVOKE SELECT ON ctrlz.made_here, ctrlz.old FROM ctrlz_admin;`, "REVOKE"},
		{`REVOKE ctrlz_x FROM ctrlz_y;`, "REVOKE"},
		{`REVOKE ALL ON ALL TABLES IN SCHEMA ctrlz FROM ctrlz_x;`, "REVOKE"},
		{`CREATE OR REPLACE FUNCTION ctrlz_fn.older() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$; REVOKE ALL ON FUNCTION ctrlz_fn.older() FROM PUBLIC;`, "REVOKE"},
		{`DELETE FROM ctrlz.old;`, "DELETE"},
		{`WITH d AS (DELETE FROM ctrlz.old RETURNING 1) INSERT INTO ctrlz.x SELECT 1 FROM d;`, "deletes"},
		{`WITH r AS (SELECT 1) SELECT ctrlz_fn.f() FROM r;`, "WITH"},
		{`DO $$ BEGIN NULL; END $$;`, "DO block"},
		{`SELECT ctrlz_fn.something();`, "SELECT"},
		{`TRUNCATE ctrlz.old;`, "TRUNCATE"},
		{`ALTER FUNCTION ctrlz_fn.older() OWNER TO ctrlz_auth;`, "ALTER FUNCTION"},
		{`ALTER POLICY p ON ctrlz.old USING (false);`, "ALTER POLICY"},
		{`ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;`, "ALTER DEFAULT"},
		{`CREATE EXTENSION pgcrypto;`, "CREATE EXTENSION"},
	}
	for _, c := range bad {
		r := lint(expandFile("0101_x.sql", c.sql))
		if len(r.Problems) == 0 {
			t.Errorf("an expand file may not hold %q, and the lint let it through", c.sql)
			continue
		}
		if !strings.Contains(problems(r), c.want) {
			t.Errorf("%q: the finding should name %q:\n%s", c.sql, c.want, problems(r))
		}
	}
}

func TestACompatibleMarkerLetsOneStatementThrough(t *testing.T) {
	// The line directly above, with goose's own directive lines in between, names an object of the statement.
	ok := "-- ctrlz:compatible old.a\nALTER TABLE ctrlz.old ADD CONSTRAINT old_a_wider CHECK (a > -1);"
	if r := lint(expandFile("0101_x.sql", ok)); len(r.Problems) != 0 {
		t.Errorf("a marked statement should pass:\n%s", problems(r))
	}
	viaGoose := "-- ctrlz:compatible ctrlz_fn.older\n-- +goose StatementBegin\nDROP FUNCTION ctrlz_fn.older();\n-- +goose StatementEnd"
	if r := lint(expandFile("0101_x.sql", viaGoose)); len(r.Problems) != 0 {
		t.Errorf("goose's directive lines are not a gap:\n%s", problems(r))
	}
	cases := []struct{ name, body, want string }{
		{"a blank line is a gap", "-- ctrlz:compatible old\n\nDROP TABLE ctrlz.old;", "directly above"},
		{"the marker covers one statement only", "-- ctrlz:compatible old\nDROP TABLE ctrlz.old;\nDROP TABLE ctrlz.old2;", "DROP"},
		{"the object must be in the statement", "-- ctrlz:compatible users\nDROP TABLE ctrlz.old;", "names nothing"},
		{"a marker over a statement that passes", "-- ctrlz:compatible old\nGRANT SELECT ON ctrlz.old TO ctrlz_admin;", "allows anyway"},
		{"a marker over nothing", "-- ctrlz:compatible old\n-- a comment\nGRANT SELECT ON ctrlz.old TO ctrlz_admin;", "directly above"},
		{"a marker with no object", "-- ctrlz:compatible\nDROP TABLE ctrlz.old;", "DROP"},
	}
	for _, c := range cases {
		r := lint(expandFile("0101_x.sql", c.body))
		if !strings.Contains(problems(r), c.want) {
			t.Errorf("%s: want a finding with %q, got:\n%s", c.name, c.want, problems(r))
		}
	}
}

func TestNoMarkerLetsAnExpandFileTouchSchemaCompat(t *testing.T) {
	for _, body := range []string{
		"UPDATE ctrlz.schema_compat SET min_code = 101;",
		"-- ctrlz:compatible schema_compat\nUPDATE ctrlz.schema_compat SET min_code = 101;",
		"INSERT INTO ctrlz.schema_compat VALUES (false, 1);",
	} {
		if r := lint(expandFile("0101_x.sql", body)); !strings.Contains(problems(r), "schema_compat") {
			t.Errorf("%q: an expand file never touches schema_compat, got:\n%s", body, problems(r))
		}
	}
}

func TestEveryFileAboveTheFloorNeedsAHeader(t *testing.T) {
	r := lint(
		migrategen.SQLFile{Name: "0101_none.sql", Text: "-- +goose Up\nGRANT SELECT ON ctrlz.old TO ctrlz_admin;\n"},
		migrategen.SQLFile{Name: "0102_late.sql", Text: "-- a first line\n-- ctrlz:expand\nGRANT SELECT ON ctrlz.old TO ctrlz_admin;\n"},
		migrategen.SQLFile{Name: "0103_typo.sql", Text: "-- ctrlz:expands\nGRANT SELECT ON ctrlz.old TO ctrlz_admin;\n"},
		migrategen.SQLFile{Name: "0104_crlf.sql", Text: "-- ctrlz:expand  \r\n-- +goose Up\r\nGRANT SELECT ON ctrlz.old TO ctrlz_admin;\r\n"},
	)
	got := problems(r)
	for _, n := range []string{"0101_none.sql", "0102_late.sql", "0103_typo.sql"} {
		if !strings.Contains(got, n) {
			t.Errorf("%s has no header on its first line and the lint did not say so:\n%s", n, got)
		}
	}
	if strings.Contains(got, "0104_crlf.sql") {
		t.Errorf("trailing spaces and CRLF after the header are fine:\n%s", got)
	}
}

func TestFilesUpToTheFloorAreNeverRead(t *testing.T) {
	// The published migrations stay as they are, so a file at or below the floor holds anything and has no header.
	r := lint(
		migrategen.SQLFile{Name: "0007_old.sql", Text: "DROP TABLE ctrlz.everything;\n"},
	)
	if len(r.Problems) != 0 || r.Floor != 100 {
		t.Errorf("floor=%d problems:\n%s", r.Floor, problems(r))
	}
}

func TestTheLintIsDormantUntilSchemaCompatExists(t *testing.T) {
	r := migrategen.LintFiles([]migrategen.SQLFile{
		{Name: "0001_a.sql", Text: "DROP TABLE x;\n"},
		{Name: "0002_b.sql", Text: "'unterminated"},
	})
	if r.Floor != 0 || len(r.Problems) != 0 {
		t.Errorf("no migration creates schema_compat, so nothing is linted: %+v", r)
	}
}

func TestTwoFilesCreatingSchemaCompatAreRefused(t *testing.T) {
	r := lint(migrategen.SQLFile{Name: "0105_again.sql", Text: "-- ctrlz:expand\nCREATE TABLE IF NOT EXISTS ctrlz.schema_compat (min_code int);\n"})
	if !strings.Contains(problems(r), "must be one migration") {
		t.Errorf("a second creator moves the floor:\n%s", problems(r))
	}
}

func TestCompatMigrationIgnoresTheWordInsideTextAndBodies(t *testing.T) {
	files := []migrategen.SQLFile{
		{Name: "0001_a.sql", Text: "-- schema_compat will come later\nCREATE FUNCTION f() RETURNS int LANGUAGE sql AS $$ CREATE TABLE schema_compat (x int) $$;\nCOMMENT ON TABLE t IS 'CREATE TABLE schema_compat';\n"},
	}
	if _, _, found, err := migrategen.CompatMigration(files); err != nil || found {
		t.Errorf("found=%v err=%v: a comment, a string and a body create nothing", found, err)
	}
	name, n, found, err := migrategen.CompatMigration(append(files, migrategen.SQLFile{Name: "0042_c.sql", Text: "create unlogged table if not exists \"ctrlz\".\"schema_compat\" (x int);"}))
	if err != nil || !found || n != 42 || name != "0042_c.sql" {
		t.Errorf("name=%s n=%d found=%v err=%v", name, n, found, err)
	}
}

func TestAnUnreadableFileIsAFindingNotAPass(t *testing.T) {
	for _, body := range []string{"INSERT INTO ctrlz.old VALUES ('never closed);", "SELECT $$ never closed;", "/* never closed", `GRANT "never closed`} {
		r := lint(expandFile("0101_x.sql", body))
		if !strings.Contains(problems(r), "never closed") {
			t.Errorf("%q: everything after it would be read as part of it:\n%s", body, problems(r))
		}
	}
}

func TestAFindingNamesTheLineOfTheExpandedFile(t *testing.T) {
	out, err := migrategen.Expand("0101_x.sql", "-- ctrlz:expand\n-- +goose Up\n\nGRANT SELECT ON ctrlz.old TO ctrlz_admin;\n\nDROP TABLE ctrlz.old;\n")
	if err != nil {
		t.Fatal(err)
	}
	r := lint(migrategen.SQLFile{Name: "0101_x.sql", Text: out})
	if len(r.Problems) != 1 {
		t.Fatalf("the generated header lines are not the author's first line:\n%s", problems(r))
	}
	lines := strings.Split(out, "\n")
	if got := lines[r.Problems[0].Line-1]; !strings.HasPrefix(got, "DROP TABLE") {
		t.Errorf("line %d of the expanded file is %q", r.Problems[0].Line, got)
	}
}

func TestContractFile(t *testing.T) {
	contract := func(name, body string) migrategen.SQLFile {
		return migrategen.SQLFile{Name: name, Text: "-- ctrlz:contract\n-- +goose Up\n" + body}
	}
	ok := lint(contract("0101_c.sql", "DROP TABLE ctrlz.old;\nUPDATE ctrlz.schema_compat SET min_code = 101;\n"))
	if len(ok.Problems) != 0 {
		t.Errorf("a contract file may hold anything and sets min_code once:\n%s", problems(ok))
	}
	cases := []struct {
		name  string
		files []migrategen.SQLFile
		want  string
	}{
		{"no update", []migrategen.SQLFile{contract("0101_c.sql", "DROP TABLE ctrlz.old;\n")}, "must raise schema_compat.min_code"},
		{"twice", []migrategen.SQLFile{contract("0101_c.sql", "UPDATE ctrlz.schema_compat SET min_code = 101;\nUPDATE ctrlz.schema_compat SET min_code = 101;\n")}, "once"},
		{"above its own number", []migrategen.SQLFile{contract("0101_c.sql", "UPDATE ctrlz.schema_compat SET min_code = 102;\n")}, "above this file's own number"},
		{"below the first value", []migrategen.SQLFile{contract("0101_c.sql", "UPDATE ctrlz.schema_compat SET min_code = 99;\n")}, "only goes up"},
		{"a floor that falls", []migrategen.SQLFile{
			contract("0105_c.sql", "UPDATE ctrlz.schema_compat SET min_code = 104;\n"),
			contract("0106_c.sql", "UPDATE ctrlz.schema_compat SET min_code = 103;\n"),
		}, "only goes up"},
		{"another statement on it", []migrategen.SQLFile{contract("0101_c.sql", "UPDATE ctrlz.schema_compat SET min_code = 101;\nDELETE FROM ctrlz.schema_compat;\n")}, "only with UPDATE"},
		{"not a number", []migrategen.SQLFile{contract("0101_c.sql", "UPDATE ctrlz.schema_compat SET min_code = min_code + 1;\n")}, "only with UPDATE"},
		{"a marker has no place", []migrategen.SQLFile{contract("0101_c.sql", "-- ctrlz:compatible old\nDROP TABLE ctrlz.old;\nUPDATE ctrlz.schema_compat SET min_code = 101;\n")}, "directly above"},
	}
	for _, c := range cases {
		if got := problems(lint(c.files...)); !strings.Contains(got, c.want) {
			t.Errorf("%s: want %q, got:\n%s", c.name, c.want, got)
		}
	}
	// The floor rises from one contract file to the next and stays where it is for an expand file.
	rising := lint(
		contract("0105_c.sql", "UPDATE ctrlz.schema_compat SET min_code = 104;\n"),
		expandFile("0106_e.sql", "GRANT SELECT ON ctrlz.old TO ctrlz_admin;"),
		contract("0107_c.sql", "UPDATE ctrlz.schema_compat SET min_code = 104;\n"),
		contract("0108_c.sql", "UPDATE ctrlz.schema_compat SET min_code = 106;\n"),
	)
	if len(rising.Problems) != 0 {
		t.Errorf("a floor that rises or stays is fine:\n%s", problems(rising))
	}
}

func TestExpansionOfTheMacrosPassesTheLint(t *testing.T) {
	// A new tenant table the way the sources write it: the policy, RLS and the touch trigger are on a table made here.
	src := "-- ctrlz:expand\n-- +goose Up\nCREATE TABLE ctrlz.things (\n  {{tid}},\n  id uuid NOT NULL,\n  {{ts}},\n  PRIMARY KEY (tenant_id, id)\n);\n{{rls \"ctrlz.things\"}}\n{{touch \"ctrlz.things\"}}\nGRANT SELECT ON ctrlz.things TO ctrlz_tenant;\n"
	out, err := migrategen.Expand("0101_things.sql", src)
	if err != nil {
		t.Fatal(err)
	}
	if r := lint(migrategen.SQLFile{Name: "0101_things.sql", Text: out}); len(r.Problems) != 0 {
		t.Errorf("a new table with its policy and trigger is an expand file:\n%s", problems(r))
	}
}

func TestPublishedMigrationsReadByTheLint(t *testing.T) {
	// Two published files stand for the real thing: 0138 replaces a function (an expand file), and 0135 adds a column with
	// a CHECK (which the rule says needs a marker). They are read here as if they sat above the floor.
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", "migrations", "postgres", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	asExpand := func(name, text string) migrategen.SQLFile {
		return migrategen.SQLFile{Name: name, Text: "-- ctrlz:expand\n" + text}
	}
	if r := lint(asExpand("0138_replace.sql", read("0138_p5_purge_tenant_traces_after_purge.sql"))); len(r.Problems) != 0 {
		t.Errorf("CREATE OR REPLACE FUNCTION under SET ROLE is an expand file:\n%s", problems(r))
	}
	if r := lint(asExpand("0135_column.sql", read("0135_p3_apple_profile_root.sql"))); !strings.Contains(problems(r), "CHECK") {
		t.Errorf("a column with a CHECK needs the marker:\n%s", problems(r))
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

func TestClickHouseHeader(t *testing.T) {
	files := []migrategen.SQLFile{
		{Name: "0003_old.sql", Text: "-- +goose NO TRANSACTION\n-- +goose Up\nSELECT 1;\n"},
		{Name: "0004_ok.sql", Text: "-- +goose NO TRANSACTION\n-- ctrlz:expand\n-- +goose Up\nSELECT 1;\n"},
		{Name: "0005_ok.sql", Text: "-- ctrlz:contract\n-- +goose Up\nSELECT 1;\n"},
		{Name: "0006_none.sql", Text: "-- +goose NO TRANSACTION\n-- +goose Up\nSELECT 1;\n"},
		{Name: "0007_late.sql", Text: "-- +goose Up\n-- ctrlz:expand\nSELECT 1;\n"},
	}
	got := migrategen.LintClickHouseFiles(files, 3)
	var names []string
	for _, p := range got {
		names = append(names, p.File)
	}
	if strings.Join(names, ",") != "0006_none.sql,0007_late.sql" {
		t.Errorf("findings: %v", got)
	}
}
