package catalogtest_test

import (
	"context"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// TestMigration0198QueuesOneRepairOfTheLocationFlags (T-401-isolation-1): an upgraded install with a location gets one
// locations_changed job, which repairs the flags the older recomputation left on switched-off services. Caught: the INSERT dropped;
// ON CONFLICT dropped, which fails the upgrade of an install where such a job is already waiting; the WHERE EXISTS dropped, which
// hands every new install, and every test database, a job with nothing to judge.
func TestMigration0198QueuesOneRepairOfTheLocationFlags(t *testing.T) {
	c := testpg.Need(t, cluster)
	for _, tc := range []struct {
		name   string
		before []string
		want   int
	}{
		{"no location", nil, 0},
		{"a location", []string{`INSERT INTO ctrlz.locations (wire_id, country_code, city) VALUES (1, 'DE', 'Frankfurt')`}, 1},
		{"a job already waiting", []string{`INSERT INTO ctrlz.locations (wire_id, country_code, city) VALUES (1, 'DE', 'Frankfurt')`,
			`INSERT INTO ctrlz.admin_jobs (kind) VALUES ('locations_changed')`}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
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

			if _, err := migrate.UpTo(ctx, db, 197); err != nil {
				t.Fatal(err)
			}
			for _, sql := range tc.before {
				if _, err := super.Exec(ctx, sql); err != nil {
					t.Fatalf("%s: %v", sql, err)
				}
			}
			if _, err := migrate.UpTo(ctx, db, 198); err != nil {
				t.Fatalf("0198: %v", err)
			}
			var n int
			if err := super.QueryRow(ctx, `SELECT count(*) FROM ctrlz.admin_jobs WHERE kind = 'locations_changed' AND state = 'queued'`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != tc.want {
				t.Errorf("%d queued locations_changed jobs, want %d", n, tc.want)
			}
		})
	}
}
