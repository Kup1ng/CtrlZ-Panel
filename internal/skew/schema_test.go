package skew_test

// The services of release N-1 on the schema of N, which is what `ctrlz rollback` runs (p7-admin-ops 10.5, 13.5). There are no images of N-1
// here: the test sends PostgreSQL the statements N-1's services hold, on a database migrated as far as N-1 did and on one migrated as far as
// this tree does, and compares what each role may do on the two.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// skewColumns lists every column of the schema and whether an INSERT has to name it.
const skewColumns = `SELECT table_name, column_name, is_nullable = 'NO' AND column_default IS NULL AND is_identity = 'NO' AND is_generated = 'NEVER'
FROM information_schema.columns WHERE table_schema = 'ctrlz'`

// skewPrivileges lists what each service role may do, as "role privilege object".
const skewPrivileges = `SELECT grantee::text || ' ' || privilege_type::text || ' ' || table_name || '.' || column_name
  FROM information_schema.column_privileges WHERE table_schema = 'ctrlz' AND grantee LIKE 'ctrlz\_%'
UNION SELECT grantee::text || ' ' || privilege_type::text || ' ' || table_name
  FROM information_schema.table_privileges WHERE table_schema = 'ctrlz' AND privilege_type = 'DELETE' AND grantee LIKE 'ctrlz\_%'
UNION SELECT r.rolname::text || ' EXECUTE ' || p.oid::regprocedure::text
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace CROSS JOIN pg_roles r
  WHERE n.nspname IN ('ctrlz', 'ctrlz_fn') AND r.rolname LIKE 'ctrlz\_%' AND has_function_privilege(r.oid, p.oid, 'EXECUTE')`

// skewFunctions lists every function, so that one all roles lost EXECUTE on is still known to exist.
const skewFunctions = `SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname IN ('ctrlz', 'ctrlz_fn')`

type schemaSide struct {
	conn *pgx.Conn
	// required maps table.column to whether an INSERT has to name it; tables and objects are what exists.
	required   map[string]bool
	objects    map[string]bool
	privileges map[string]bool
}

func readSchemaSide(ctx context.Context, t *testing.T, d *testpg.DB) schemaSide {
	t.Helper()
	conn, err := d.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	// The search_path of every service role (migrations/postgres/bootstrap/15-role-bounds.sql).
	if _, err := conn.Exec(ctx, "SET search_path = pg_catalog, ctrlz"); err != nil {
		t.Fatal(err)
	}
	s := schemaSide{conn: conn, required: map[string]bool{}, objects: map[string]bool{}, privileges: map[string]bool{}}
	rows, err := conn.Query(ctx, skewColumns)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var table, column string
		var required bool
		if err := rows.Scan(&table, &column, &required); err != nil {
			t.Fatal(err)
		}
		s.required[table+"."+column] = required
		s.objects[table], s.objects[table+"."+column] = true, true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows, err = conn.Query(ctx, skewPrivileges)
	if err != nil {
		t.Fatal(err)
	}
	privileges, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range privileges {
		s.privileges[p] = true
	}
	rows, err = conn.Query(ctx, skewFunctions)
	if err != nil {
		t.Fatal(err)
	}
	functions, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range functions {
		s.objects[f] = true
	}
	return s
}

// Catches: a migration after release N-1 that drops, renames or retypes what an N-1 statement reads or writes, changes a function N-1
// calls, takes a privilege from a role, adds a column an INSERT of N-1 does not name and cannot leave out, changes what the database
// enforces on a table of N-1 (rules_test.go), or raises schema_compat.min_code
// above N-1 (the way back closed). A statement counts only when it is accepted on N-1's schema, so a fragment of a statement cannot fail.
func TestPreviousReleaseRunsOnThisSchema(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	var meta metaRecord
	loadPrevious(t, "meta.json", &meta)
	var statements []string
	loadPrevious(t, "sql.json", &statements)

	oldDB := c.NewEmptyDB(ctx, t)
	db, err := oldDB.MigratorDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := migrate.UpTo(ctx, db, meta.Code); err != nil {
		t.Fatal(err)
	}
	old, now := readSchemaSide(ctx, t, oldDB), readSchemaSide(ctx, t, c.NewDB(ctx, t))

	var floor int64
	if err := now.conn.QueryRow(ctx, "SELECT min_code FROM ctrlz.schema_compat").Scan(&floor); err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	if floor > meta.Code {
		found["floor"] = "schema_compat.min_code is above release N-1: `ctrlz rollback` is closed after this upgrade"
	}

	// EXPLAIN plans and runs nothing; GENERIC_PLAN takes a statement with its $n parameters unbound.
	accepts := func(conn *pgx.Conn, sql string) error {
		_, err := conn.Exec(ctx, "EXPLAIN (GENERIC_PLAN) "+sql)
		return err
	}
	ran := 0
	for _, sql := range statements {
		// With no argument the statement goes as one simple query, where a second command after a semicolon would run.
		if strings.Contains(strings.TrimRight(sql, " \t\n;"), ";") || accepts(old.conn, sql) != nil {
			continue
		}
		ran++
		if err := accepts(now.conn, sql); err != nil {
			found["sql "+strings.Join(strings.Fields(sql), " ")] = "release N-1's statement is refused on this schema: " + err.Error()
		}
	}
	t.Logf("%d of %d recorded statements are accepted on the schema of release N-1", ran, len(statements))
	// A schema set up wrongly would refuse everything on both sides and pass.
	if ran < len(statements)/2 || ran < 200 {
		t.Fatalf("only %d of %d statements are accepted on the schema of release N-1", ran, len(statements))
	}

	for column, required := range now.required {
		table, _, _ := strings.Cut(column, ".")
		if required && old.objects[table] && !old.required[column] {
			found["column "+column] = "an INSERT has to name it now, and release N-1 does not know that"
		}
	}
	if len(old.privileges) < 500 {
		t.Fatalf("only %d privileges were read from the schema of release N-1", len(old.privileges))
	}
	for p := range old.privileges {
		if now.privileges[p] {
			continue
		}
		// A privilege that went with its column, table or function is a contract step: a statement that used it is refused above.
		parts := strings.SplitN(p, " ", 3)
		if len(parts) == 3 && now.objects[parts[2]] {
			found["privilege "+p] = "release N-1 had it and this schema does not give it"
		}
	}
	for key, why := range ruleFindings(readSchemaRules(ctx, t, old.conn), readSchemaRules(ctx, t, now.conn), old.objects, now.objects) {
		found[key] = why
	}
	judge(t, "schema-n1", found)
}
