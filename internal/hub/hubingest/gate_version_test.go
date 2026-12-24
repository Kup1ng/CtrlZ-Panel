package hubingest

import (
	"io/fs"
	"strconv"
	"strings"
	"testing"

	chmigrations "github.com/Kup1ng/CtrlZ-Panel/migrations/clickhouse"
)

// The writer must not insert before the views that read its rows have their present form: a row is rolled up once, by the view of the
// moment it is inserted (SchemaVersionNeeded). So the gate's version is the last migration that makes or changes a view. The number is
// read from the migrations the binary carries, so a later view migration cannot be shipped with the gate left behind.
//
// Mutations: the constant left at 3 with migration 0004 in place; a later migration that changes a view without raising it.
func TestTheGateWaitsForTheLastMigrationThatChangesAView(t *testing.T) {
	names, err := fs.Glob(chmigrations.Migrations, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	var last int64
	for _, name := range names {
		raw, err := fs.ReadFile(chmigrations.Migrations, name)
		if err != nil {
			t.Fatal(err)
		}
		up, _, _ := strings.Cut(string(raw), "-- +goose Down")
		var code strings.Builder
		for _, line := range strings.Split(up, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "--") {
				code.WriteString(line + "\n")
			}
		}
		// MODIFY QUERY is counted though internal/lint refuses it on the pinned server (chStatementProblems): the gate asks which file changes a
		// view, however it is written, and the refusal ends with a server from 26.12 on.
		if s := code.String(); !strings.Contains(s, "MATERIALIZED VIEW") && !strings.Contains(s, "MODIFY QUERY") {
			continue
		}
		number, _, _ := strings.Cut(name, "_")
		v, err := strconv.ParseInt(number, 10, 64)
		if err != nil {
			t.Fatalf("%s does not begin with a number", name)
		}
		last = max(last, v)
	}
	if last == 0 {
		t.Fatal("no migration makes a view, so this test proves nothing")
	}
	if SchemaVersionNeeded != last {
		t.Fatalf("SchemaVersionNeeded is %d, the last migration that makes or changes a view is %d", SchemaVersionNeeded, last)
	}
}
