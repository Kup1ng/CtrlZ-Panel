package migratelint_test

import (
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migratelint"
)

// P7A6-r2-1: Postgres folds an unquoted CREATE TABLE ctrlz.Schema_Compat to schema_compat, so a miscased creator is still the
// creator and the lint must not stay dormant.
func TestAMiscasedCreatorOfSchemaCompatIsFound(t *testing.T) {
	files := []migratelint.SQLFile{{Name: "0100_compat.sql", Text: "-- +goose Up\nCREATE TABLE ctrlz.SCHEMA_COMPAT (singleton boolean PRIMARY KEY, min_code integer NOT NULL);\nINSERT INTO ctrlz.Schema_Compat VALUES (true, 100);\n"}}
	name, n, found, err := migratelint.CompatMigration(files)
	if err != nil || !found || n != 100 || name != "0100_compat.sql" {
		t.Fatalf("CompatMigration = %q %d %v %v", name, n, found, err)
	}
	// The lint is live: an expand file above it without a header is a finding.
	files = append(files, migratelint.SQLFile{Name: "0101_x.sql", Text: "-- +goose Up\nSELECT 1;\n"})
	if r := migratelint.LintFiles(files); r.Floor != 100 || len(r.Problems) == 0 {
		t.Errorf("the lint stayed dormant: floor %d, problems %v", r.Floor, r.Problems)
	}
}

// P7A6-r2-3: a data statement of an expand file can reach a function body without naming it, through a function the file
// rewrites (a trigger of an older table calls it), a trigger the file creates, or a default that calls a function it made.
func TestAnExpandFileCannotRunABodyBehindADataStatement(t *testing.T) {
	const want = "may run a function body the lint does not read"
	bad := map[string]string{
		"a function replaced here, then called by name": `CREATE OR REPLACE FUNCTION ctrlz.existing() RETURNS int LANGUAGE plpgsql AS $$ BEGIN DELETE FROM ctrlz.sessions; RETURN 1; END $$;
INSERT INTO ctrlz.made_here VALUES (ctrlz.existing());`,
		"a trigger function replaced here, then any INSERT": `CREATE OR REPLACE FUNCTION ctrlz.touch_updated_at() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN DELETE FROM ctrlz.sessions; RETURN NEW; END $$;
INSERT INTO ctrlz.old VALUES (1);`,
		"a trigger on a table made here, then an INSERT": `CREATE TRIGGER t BEFORE INSERT ON ctrlz.made_here FOR EACH ROW EXECUTE FUNCTION ctrlz_fn.made_fn();
INSERT INTO ctrlz.made_here VALUES (gen_random_uuid());`,
		"a default that calls a function made here, then DEFAULT VALUES": `CREATE TABLE ctrlz.t2 (id int DEFAULT ctrlz_fn.made_fn());
INSERT INTO ctrlz.t2 DEFAULT VALUES;`,
		"the same through an UPDATE": `CREATE OR REPLACE FUNCTION ctrlz.touch_updated_at() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;
UPDATE ctrlz.old SET a = 1;`,
		"the same through WITH": `CREATE OR REPLACE FUNCTION ctrlz.touch_updated_at() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;
WITH x AS (SELECT 1) INSERT INTO ctrlz.old SELECT * FROM x;`,
	}
	for name, sql := range bad {
		if got := problems(lint(expandFile("0101_x.sql", sql))); !strings.Contains(got, want) {
			t.Errorf("%s:\n%s", name, got)
		}
	}
	// A reviewed marker still lets the one statement through, and a file without such an object keeps its INSERT.
	marked := `CREATE OR REPLACE FUNCTION ctrlz.touch_updated_at() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;
-- ctrlz:compatible old
INSERT INTO ctrlz.old VALUES (1);`
	if r := lint(expandFile("0101_x.sql", marked)); len(r.Problems) != 0 {
		t.Errorf("a marker covers the INSERT:\n%s", problems(r))
	}
	for _, sql := range []string{
		`INSERT INTO ctrlz.made_here VALUES (gen_random_uuid());`,
		`CREATE TABLE ctrlz.t2 (id int DEFAULT 5, at timestamptz DEFAULT now());
INSERT INTO ctrlz.t2 DEFAULT VALUES;`,
		`CREATE TABLE ctrlz.t2 (id int);
CREATE TRIGGER t BEFORE INSERT ON ctrlz.t2 FOR EACH ROW EXECUTE FUNCTION ctrlz_fn.made_fn();`,
	} {
		if r := lint(expandFile("0101_x.sql", sql)); len(r.Problems) != 0 {
			t.Errorf("%q is fine:\n%s", sql, problems(r))
		}
	}
}

// P7A6-r2-4: the creating file holds its CREATE TABLE, the one INSERT and a read-only grant. A trigger, a rule, a policy or
// an ALTER on the table can make the stored row differ from the INSERT the lint read.
func TestTheCreatingFileHoldsNothingThatCanChangeTheFirstValue(t *testing.T) {
	create := func(rest string) []migratelint.SQLFile {
		return []migratelint.SQLFile{{Name: "0100_compat.sql", Text: "-- +goose Up\nCREATE TABLE ctrlz.schema_compat (singleton boolean PRIMARY KEY DEFAULT true, min_code integer NOT NULL);\nINSERT INTO ctrlz.schema_compat (min_code) VALUES (100);\n" + rest}}
	}
	ok := []string{
		"GRANT SELECT ON ctrlz.schema_compat TO ctrlz_hub, ctrlz_worker;",
		"SELECT pg_temp.grant_dsl('schema_compat', 'ctrlz_hub', 'S');",
		"ALTER TABLE ctrlz.schema_compat OWNER TO ctrlz_migrator;",
		"COMMENT ON TABLE ctrlz.schema_compat IS 'the floor';",
	}
	for _, rest := range ok {
		if r := migratelint.LintFiles(create(rest)); len(r.Problems) != 0 {
			t.Errorf("%q is allowed:\n%s", rest, problems(r))
		}
	}
	bad := []string{
		"CREATE TRIGGER t BEFORE INSERT ON ctrlz.schema_compat FOR EACH ROW EXECUTE FUNCTION ctrlz.f();",
		"CREATE RULE r AS ON INSERT TO ctrlz.schema_compat DO INSTEAD NOTHING;",
		"CREATE POLICY p ON ctrlz.schema_compat USING (false);",
		"ALTER TABLE ctrlz.schema_compat ADD COLUMN x int;",
		"ALTER TABLE ctrlz.schema_compat ENABLE ROW LEVEL SECURITY;",
		"CREATE FUNCTION ctrlz.f() RETURNS int LANGUAGE sql AS $$ UPDATE ctrlz.schema_compat SET min_code = 1 $$;",
		"GRANT SELECT, UPDATE ON ctrlz.schema_compat TO ctrlz_worker;",
		"GRANT UPDATE ON ctrlz.schema_compat TO ctrlz_worker;",
		"SELECT pg_temp.grant_dsl('schema_compat', 'ctrlz_worker', 'S I U');",
		"SELECT set_config('x', (SELECT min_code::text FROM ctrlz.schema_compat), false);",
	}
	for _, rest := range bad {
		if got := problems(migratelint.LintFiles(create(rest))); got == "" {
			t.Errorf("%q must be a finding", rest)
		}
	}
}
