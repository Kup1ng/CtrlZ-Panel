package growth_test

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
)

// T-378, the schema half of the growth path (p6-ops 9.10, docs/growth-path.md "What the schema gives"): every tenant
// table's primary key starts with the tenant, so a table can be split by tenant (a partition, a shard, a database of its
// own) without a rewrite. The catalog checks 02 and 06 already say it from the other side (every key of a tenant table
// leads with its tenant column); this test asks the system catalog directly, per table of tables.yaml, so that a table
// the checks forgot to list, or a check that quietly matched nothing, is still seen. The ClickHouse half is
// internal/lint TestClickHouseSortingKeysStartWithTheTenant.

const qPrimaryKeys = `
SELECT c.relname::text, array_agg(a.attname::text ORDER BY k.ord)
FROM pg_catalog.pg_constraint x
JOIN pg_catalog.pg_class c ON c.oid = x.conrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'ctrlz'
CROSS JOIN LATERAL pg_catalog.unnest(x.conkey) WITH ORDINALITY AS k(attnum, ord)
JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum
WHERE x.contype = 'p' AND c.relkind IN ('r', 'p')
GROUP BY c.relname`

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// keyFindings lists every tenant table of the fixture whose primary key is missing or does not start with the tenant's
// own column (tenant_id, or id for tenants, the one table that is the tenant), and says how many tenant tables it judged.
func keyFindings(ctx context.Context, q querier, fx *catalogtest.Fixtures) (findings []string, judged int, err error) {
	rows, err := q.Query(ctx, qPrimaryKeys)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	keys := map[string][]string{}
	for rows.Next() {
		var table string
		var cols []string
		if err := rows.Scan(&table, &cols); err != nil {
			return nil, 0, err
		}
		keys[table] = cols
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	for _, table := range fx.Tables.Tenant {
		judged++
		cols, ok := keys[table]
		want := fx.KeyColumn(table)
		switch {
		case !ok:
			findings = append(findings, table+" has no primary key")
		case cols[0] != want:
			findings = append(findings, fmt.Sprintf("%s: the primary key (%s) does not start with %s", table, strings.Join(cols, ", "), want))
		}
	}
	sort.Strings(findings)
	return findings, judged, nil
}

func TestEveryTenantTableKeyStartsWithTheTenant(t *testing.T) {
	s := newSeeded(t, 3*time.Minute)
	fx, err := catalogtest.Load()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := s.db.Super(s.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())

	got, judged, err := keyFindings(s.ctx, conn, fx)
	if err != nil {
		t.Fatal(err)
	}
	// A query that matched no table would report nothing and mean nothing: the count has to be the fixture's.
	if judged != len(fx.Tables.Tenant) || judged < 40 {
		t.Fatalf("judged %d tenant tables, the fixture lists %d", judged, len(fx.Tables.Tenant))
	}
	for _, f := range got {
		t.Error(f)
	}

	// The same two checks of the catalog, run through the catalog's own list, so this test cannot drift from them.
	for _, ck := range catalogtest.Checks() {
		if ck.ID != "02" && ck.ID != "06" {
			continue
		}
		cc, err := s.db.Super(s.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cc.Exec(s.ctx, "SET search_path = pg_catalog"); err != nil {
			t.Fatal(err)
		}
		violations, err := ck.Run(s.ctx, cc, fx)
		cc.Close(context.Background())
		if err != nil {
			t.Fatalf("check %s could not run: %v", ck.ID, err)
		}
		for _, v := range violations {
			t.Errorf("catalog check %s: %s", ck.ID, v)
		}
	}

	// The guarantee fails when the key does: break one table's key two ways inside a transaction that is never committed,
	// and the finding must name it. A test that only passes on a good schema would pass on a broken one too.
	for _, m := range []struct{ what, ddl string }{
		{"a key that leaves the tenant out", "ALTER TABLE ctrlz.rules ADD PRIMARY KEY (id)"},
		{"a key that puts the tenant second", "ALTER TABLE ctrlz.rules ADD PRIMARY KEY (id, tenant_id)"},
	} {
		tx, err := conn.Begin(s.ctx)
		if err != nil {
			t.Fatal(err)
		}
		// CASCADE drops the composite foreign keys that point at the old key; the transaction is rolled back.
		if _, err := tx.Exec(s.ctx, "ALTER TABLE ctrlz.rules DROP CONSTRAINT rules_pkey CASCADE"); err != nil {
			_ = tx.Rollback(s.ctx)
			t.Fatalf("%s: drop the key: %v", m.what, err)
		}
		if _, err := tx.Exec(s.ctx, m.ddl); err != nil {
			_ = tx.Rollback(s.ctx)
			t.Fatalf("%s: %v", m.what, err)
		}
		found, _, err := keyFindings(s.ctx, tx, fx)
		_ = tx.Rollback(s.ctx)
		if err != nil {
			t.Fatalf("%s: %v", m.what, err)
		}
		if len(found) != 1 || !strings.HasPrefix(found[0], "rules:") {
			t.Errorf("%s: the findings are %v, want exactly the one for rules", m.what, found)
		}
	}
}
