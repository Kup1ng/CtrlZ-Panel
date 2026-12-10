package lint_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The one reader of P5 6.1. Two rules, both read from the source:
//
//  1. Only four places import the ClickHouse driver: the reader (internal/analytics), the hub's writer (internal/hub/hubingest), the
//     janitor (internal/worker/analytics) and the migration runner (internal/migrate). A SELECT written anywhere else would
//     not carry the tenant line, the floors and the quota key that the reader's one builder writes.
//  2. The text of a ctrlz ClickHouse table after FROM is in internal/analytics/builder.go and in no other non-test file of the
//     module, so every statement of the reader goes through its `from`. (A Postgres table is also in a schema called ctrlz, so
//     the rule names the ClickHouse tables.)

var clickHouseImporters = []string{"internal/analytics", "internal/hub/hubingest", "internal/worker/analytics", "internal/migrate"}

var fromClickHouseTable = regexp.MustCompile(`FROM\s+ctrlz\.(dns_raw|counts_5m|agg_counts|agg_category|agg_reason|agg_geo|agg_domain)\b`)

func TestClickHouseIsImportedByFourPlacesOnly(t *testing.T) {
	_, files := parseRepo(t)
	n := 0
	for _, f := range files {
		if f.test {
			continue
		}
		for _, imp := range f.ast.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if path != "github.com/ClickHouse/clickhouse-go/v2" && !strings.HasPrefix(path, "github.com/ClickHouse/clickhouse-go/v2/") {
				continue
			}
			n++
			dir := filepath.ToSlash(filepath.Dir(f.path))
			ok := false
			for _, a := range clickHouseImporters {
				if dir == a || strings.HasPrefix(dir, a+"/") {
					ok = true
				}
			}
			if !ok {
				t.Errorf("%s imports the ClickHouse driver; only %v may (P5 6.1)", f.path, clickHouseImporters)
			}
		}
	}
	if n == 0 {
		t.Fatal("no file imports the driver: the scan is wrong")
	}
}

func TestClickHouseTablesAreNamedInTheBuilderOnly(t *testing.T) {
	root := repoRoot(t)
	_, files := parseRepo(t)
	found := false
	for _, f := range files {
		if f.test {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f.path)))
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		hit := fromClickHouseTable.MatchString(src) || strings.Contains(src, `"FROM ctrlz." + `)
		if f.path == "internal/analytics/builder.go" {
			found = hit
			continue
		}
		if hit && !strings.HasPrefix(f.path, "internal/lint/") {
			t.Errorf("%s names a ClickHouse table after FROM; only internal/analytics/builder.go may (P5 6.1)", f.path)
		}
	}
	if !found {
		t.Error("internal/analytics/builder.go does not name its tables the way the scan reads: the scan is wrong")
	}
}
