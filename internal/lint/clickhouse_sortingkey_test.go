package lint_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// T-378, the ClickHouse half of the schema proof of the growth path (p6-ops 9.10, docs/growth-path.md): every table of
// the database `ctrlz`, as the server holds it after the real migrations, has tenant_id as the first element of its
// sorting key. Sharding by tenant (stage 3) and a split by tenant before it need nothing else from the schema.
//
// TestClickHouseMigrationsShape reads the same fact from the text of the migrations. This test asks the server, which is
// what a later migration that builds a table another way (a different ENGINE clause, an ALTER of the key) cannot get
// round. It runs on GitHub only (D69).
func TestClickHouseSortingKeysStartWithTheTenant(t *testing.T) {
	lab := newClickHouseLab(t)
	files := map[string][]byte{}
	pw := map[string]string{}
	for _, u := range chUserNames {
		pw[u] = "Pw" + uuid.NewString() + "-" + u
		files[u] = []byte(pw[u] + "\n")
	}
	name := lab.runWith(files, false, true)
	for _, u := range chUserNames {
		lab.wantReady(name, "ctrlz_"+u, pw[u])
	}
	addr := lab.nativeAddr(name)

	mdb := migrate.OpenAnalytics(migrate.AnalyticsConfig{Addr: addr, User: "ctrlz_migrator", Password: secret.New(pw["migrator"])})
	defer func() { _ = mdb.Close() }()
	mctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if _, err := migrate.UpAnalytics(mctx, mdb); err != nil {
		t.Fatalf("the migrations: %v", err)
	}

	mig := chConn(t, addr, "ctrlz_migrator", pw["migrator"])
	// Tables only: a materialized view's own row has an empty sorting key and stores nothing (it writes into its target,
	// which is a table of this list).
	rows, err := mig.Query(context.Background(),
		"SELECT name, sorting_key FROM system.tables WHERE database = 'ctrlz' AND engine NOT IN ('MaterializedView', 'View') ORDER BY name")
	if err != nil {
		t.Fatalf("system.tables: %v", err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var table, key string
		if err := rows.Scan(&table, &key); err != nil {
			t.Fatal(err)
		}
		n++
		first, _, _ := strings.Cut(key, ",")
		if strings.TrimSpace(first) != "tenant_id" {
			t.Errorf("ctrlz.%s: the sorting key is (%s), it must start with tenant_id", table, key)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	// The seven tables of P5 3.5: a query that matched fewer would pass for the wrong reason.
	if n < 7 {
		t.Fatalf("the server lists %d tables in ctrlz, want at least the seven of the migrations", n)
	}
}
