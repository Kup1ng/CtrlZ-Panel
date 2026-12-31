package catalogtest_test

import (
	"context"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// TestMigration0121TakesAPanelThatHoldsSeveralPreviousVersions is M1 review round 2 (M1-r2-1). Before 0121 `ctrlz catalog load-fixture` demoted every
// current row to previous and never retired the old previous, so a panel that ran it three times holds two previous rows (and a hand-made duplicate
// current row is possible too). The partial unique indexes of 0121 would fail on that state with 23505 and the whole migration would roll back, so the
// panel could not take the release. Every other test migrates an empty database; this one takes a database to 0119, plants that state and runs 0121.
func TestMigration0121TakesAPanelThatHoldsSeveralPreviousVersions(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	d := c.NewEmptyDB(ctx, t)
	db, err := d.MigratorDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	super, err := d.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer super.Close(context.Background())

	// 0120 is another package's number; the last file before 0121 here is 0119.
	if _, err := migrate.UpTo(ctx, db, 119); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		n     int
		state string
	}{{1, "current"}, {2, "current"}, {3, "previous"}, {4, "previous"}, {5, "previous"}, {6, "failed"}, {7, "staged"}} {
		if _, err := super.Exec(ctx, `INSERT INTO ctrlz.catalog_versions (version, key, state) VALUES ($1, decode(repeat('01', 16), 'hex'), $2)`, row.n, row.state); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := migrate.Up(ctx, db); err != nil {
		t.Fatalf("0121 on a panel with two current and three previous versions: %v", err)
	}
	type row struct {
		state   string
		retired bool
	}
	want := map[int]row{
		// The greatest current stays; the other current one was a previous before it and is retired with the old ones.
		1: {"retired", true}, 2: {"current", false},
		3: {"retired", true}, 4: {"retired", true}, 5: {"previous", false},
		6: {"failed", false}, 7: {"staged", false},
	}
	rows, err := super.Query(ctx, `SELECT version, state, retired_at IS NOT NULL FROM ctrlz.catalog_versions ORDER BY version`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var n int
		var got row
		if err := rows.Scan(&n, &got.state, &got.retired); err != nil {
			t.Fatal(err)
		}
		seen++
		if got != want[n] {
			t.Errorf("version %d after 0121: %+v, want %+v", n, got, want[n])
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if seen != len(want) {
		t.Errorf("%d versions after 0121, want %d: the migration must retire rows and never delete them", seen, len(want))
	}
}
