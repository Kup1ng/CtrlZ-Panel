package skew_test

// What the database enforces on a row whatever statement brings it (p7-admin-ops 13.5). The statement check of schema_test.go plans and runs
// nothing, so a policy that now filters differently, a CHECK that now refuses a value release N-1 writes, or a trigger that does something
// else would all stay green there and show only after `ctrlz rollback`.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// skewRules lists row-level security (the policies and the two flags), the constraints, the unique indexes that no constraint owns, the
// triggers with a digest of the function each one runs, and what each column itself takes and fills in: its type, NOT NULL, identity,
// generation and default. NOT NULL is read from the column: the constraint rows PostgreSQL 18 keeps for it (contype n) would report every new
// NOT NULL column with a default, which release N-1 lives with. A function that a trigger function calls is not followed.
const skewRules = `
SELECT 'policy ' || tablename || '.' || policyname, tablename::text, format('%s %s to %s using (%s) check (%s)', permissive, cmd, roles, qual, with_check)
  FROM pg_policies WHERE schemaname = 'ctrlz'
UNION ALL
SELECT 'rls ' || relname, relname::text, format('enabled %s forced %s', relrowsecurity, relforcerowsecurity)
  FROM pg_class WHERE relnamespace = 'ctrlz'::regnamespace AND relkind IN ('r', 'p')
UNION ALL
SELECT 'constraint ' || c.relname || '.' || n.conname, c.relname::text, pg_get_constraintdef(n.oid)
  FROM pg_constraint n JOIN pg_class c ON c.oid = n.conrelid
  WHERE c.relnamespace = 'ctrlz'::regnamespace AND n.contype IN ('c', 'f', 'p', 'u', 'x')
UNION ALL
SELECT 'index ' || t.relname || '.' || i.relname, t.relname::text, pg_get_indexdef(x.indexrelid)
  FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid JOIN pg_class t ON t.oid = x.indrelid
  WHERE t.relnamespace = 'ctrlz'::regnamespace AND x.indisunique
    AND NOT EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conindid = x.indexrelid AND k.contype IN ('p', 'u', 'x'))
UNION ALL
SELECT 'trigger ' || c.relname || '.' || g.tgname, c.relname::text, format('%s enabled %s body %s', pg_get_triggerdef(g.oid), g.tgenabled, md5(p.prosrc))
  FROM pg_trigger g JOIN pg_class c ON c.oid = g.tgrelid JOIN pg_proc p ON p.oid = g.tgfoid
  WHERE c.relnamespace = 'ctrlz'::regnamespace AND NOT g.tgisinternal
UNION ALL
SELECT 'column ' || c.relname || '.' || a.attname, c.relname::text, format('%s notnull %s identity %s generated %s default %s',
    format_type(a.atttypid, a.atttypmod), a.attnotnull, a.attidentity, a.attgenerated, pg_get_expr(d.adbin, d.adrelid))
  FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
  WHERE c.relnamespace = 'ctrlz'::regnamespace AND c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped`

// schemaRule is one thing the database enforces: the table it is on and its definition.
type schemaRule struct{ table, def string }

// readSchemaRules reads skewRules over a connection of readSchemaSide, whose search_path makes both sides spell names alike.
func readSchemaRules(ctx context.Context, t *testing.T, conn *pgx.Conn) map[string]schemaRule {
	t.Helper()
	rows, err := conn.Query(ctx, skewRules)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]schemaRule{}
	for rows.Next() {
		var key string
		var r schemaRule
		if err := rows.Scan(&key, &r.table, &r.def); err != nil {
			t.Fatal(err)
		}
		out[key] = r
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// ruleFindings compares the rules of release N-1 with the ones of this schema. A rule that is new matters only on a table release N-1 had,
// and a rule that went with its whole table is not one: the statements on that table are refused by the statement check. A column counts only
// when it changed: the statement check judges one that went, and a new one matters only when an INSERT has to name it (schema_test.go).
func ruleFindings(old, now map[string]schemaRule, oldObjects, nowObjects map[string]bool) map[string]string {
	found := map[string]string{}
	for key, was := range old {
		is, ok := now[key]
		switch {
		case !ok && nowObjects[was.table] && !strings.HasPrefix(key, "column "):
			found[key] = "release N-1 ran under it and this schema does not have it: " + was.def
		case ok && is.def != was.def:
			found[key] = "changed since release N-1, from [" + was.def + "] to [" + is.def + "]"
		}
	}
	for key, is := range now {
		if _, ok := old[key]; !ok && oldObjects[is.table] && !strings.HasPrefix(key, "column ") {
			found[key] = "new on a table release N-1 uses: " + is.def
		}
	}
	return found
}

// Catches: a comparison that misses a rule that changed, went or came, that reports the rules of a table only one release has, or a column
// that only came or went.
func TestRuleFindings(t *testing.T) {
	old := map[string]schemaRule{
		"policy a.p":     {"a", "using (x)"},
		"constraint a.c": {"a", "CHECK (k IN (1, 2))"},
		"rls a":          {"a", "enabled t forced t"},
		"rls gone":       {"gone", "enabled t forced t"},
		"column a.n":     {"a", "bigint notnull f"},
		"column a.went":  {"a", "text notnull f"},
	}
	now := map[string]schemaRule{
		"policy a.p":    {"a", "using (true)"},
		"rls a":         {"a", "enabled t forced t"},
		"policy a.wide": {"a", "using (true)"},
		"rls fresh":     {"fresh", "enabled t forced t"},
		"column a.n":    {"a", "integer notnull f"},
		"column a.came": {"a", "text notnull f"},
	}
	found := ruleFindings(old, now, map[string]bool{"a": true, "gone": true}, map[string]bool{"a": true, "fresh": true})
	for _, key := range []string{"policy a.p", "constraint a.c", "policy a.wide", "column a.n"} {
		if _, ok := found[key]; !ok {
			t.Errorf("%s is not reported", key)
		}
	}
	if len(found) != 4 {
		t.Errorf("found %v, want the four changes of table a", found)
	}
}

// Catches: a query of skewRules that does not see one of the kinds it is there for, which would let the comparison pass on anything. It
// changes one rule of each kind in a throw-away database and asks for exactly those.
func TestSchemaRulesSeeAChange(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	side := readSchemaSide(ctx, t, c.NewDB(ctx, t))
	before := readSchemaRules(ctx, t, side.conn)

	kinds := map[string]int{}
	trigger := ""
	for key := range before {
		kind, name, _ := strings.Cut(key, " ")
		kinds[kind]++
		// The first by name, so a failure names the same trigger on every run.
		if kind == "trigger" && (trigger == "" || name < trigger) {
			trigger = name
		}
	}
	if kinds["policy"] < 50 || kinds["rls"] < 50 || kinds["constraint"] < 200 || kinds["trigger"] < 10 || kinds["index"] < 1 || kinds["column"] < 300 {
		t.Fatalf("too few rules were read for the queries to be right: %v", kinds)
	}
	table, name, _ := strings.Cut(trigger, ".")
	for _, stmt := range []string{
		"DROP POLICY tenant_isolation ON ctrlz.users",
		"ALTER TABLE ctrlz.users NO FORCE ROW LEVEL SECURITY",
		"ALTER TABLE ctrlz.users ADD CONSTRAINT skew_probe CHECK (true)",
		"CREATE UNIQUE INDEX skew_probe_once ON ctrlz.users (tenant_id, id)",
		// What a statement plan does not show: N-1 may write NULL into this column itself.
		"ALTER TABLE ctrlz.users ALTER COLUMN phone_verified_at SET DEFAULT now(), ALTER COLUMN phone_verified_at SET NOT NULL",
		"ALTER TABLE ctrlz.users ALTER COLUMN totp_last_step TYPE integer",
		// A new nullable column is the ordinary expand step and is no finding.
		"ALTER TABLE ctrlz.users ADD COLUMN skew_probe_new integer",
		"ALTER TABLE " + pgx.Identifier{"ctrlz", table}.Sanitize() + " DISABLE TRIGGER " + pgx.Identifier{name}.Sanitize(),
	} {
		if _, err := side.conn.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	found := ruleFindings(before, readSchemaRules(ctx, t, side.conn), side.objects, side.objects)
	want := []string{"policy users.tenant_isolation", "rls users", "constraint users.skew_probe", "index users.skew_probe_once", "trigger " + trigger,
		"column users.phone_verified_at", "column users.totp_last_step"}
	for _, key := range want {
		if _, ok := found[key]; !ok {
			t.Errorf("the change behind %q is not seen", key)
		}
	}
	if len(found) != len(want) {
		t.Errorf("found %d rules changed, want %d: %v", len(found), len(want), found)
	}
}
