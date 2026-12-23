package migrate_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/schemacompat"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// plantNewerSchema makes the database look like one that a newer release migrated: a version row above this binary's code and the
// floor of schema_compat set to the given number (the table is dropped when floor < 0, a schema with no floor at all). The table is
// the one migration 0178 made; the test only moves the number, as a contract migration of a newer release would.
func plantNewerSchema(t *testing.T, ctx context.Context, d *testpg.DB, floor int64) int64 {
	t.Helper()
	newer := migrate.Code() + 5
	if err := d.Exec(ctx, fmt.Sprintf("INSERT INTO ctrlz.schema_migrations (version_id, is_applied) VALUES (%d, true)", newer)); err != nil {
		t.Fatal(err)
	}
	stmt := "DROP TABLE ctrlz.schema_compat"
	if floor >= 0 {
		stmt = fmt.Sprintf("UPDATE ctrlz.schema_compat SET min_code = %d", floor)
	}
	if err := d.Exec(ctx, stmt); err != nil {
		t.Fatal(err)
	}
	return newer
}

func TestSchemaVersionOfAnEmptyAndAMigratedDatabase(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	d := c.NewEmptyDB(ctx, t)
	db, err := d.MigratorDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if v, err := migrate.SchemaVersion(ctx, db); err != nil || v != 0 {
		t.Fatalf("a database with no version table is at 0: %d, %v", v, err)
	}
	// An empty database has no roles bootstrapped by the installer in this test, so only Up is asked of it here; the reach
	// check is the business of the next test, on a database that has them.
	if _, err := migrate.Up(ctx, db); err != nil {
		t.Fatal(err)
	}
	if v, err := migrate.SchemaVersion(ctx, db); err != nil || v != migrate.Code() {
		t.Errorf("schema version %d (%v) after Up, this binary's code is %d", v, err, migrate.Code())
	}
}

func TestApplyOnAMigratedDatabaseRunsUpAndTheReachCheck(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	db, err := d.MigratorDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	out, err := migrate.Apply(ctx, db)
	if err != nil || out.SchemaNewer || out.Applied != 0 || out.SchemaVersion != migrate.Code() {
		t.Fatalf("a database at this binary's code: %+v, %v", out, err)
	}
	// The reach check runs on this path: a privilege PUBLIC must not hold is refused. The hole is a grant on this one database:
	// ALTER ROLE without IN DATABASE is cluster-wide, outlives the dropped database and fails every later test of the package.
	if err := d.Exec(ctx, "GRANT TEMPORARY ON DATABASE "+d.Name+" TO PUBLIC"); err != nil {
		t.Fatal(err)
	}
	var re *migrate.ReachError
	if _, err := migrate.Apply(ctx, db); !errors.As(err, &re) {
		t.Errorf("Apply on a schema at its own code must run CheckReach: %v", err)
	}
}

// TestApplyOnANewerSchema is the rollback case of P7 spec 10.5: the older migrate neither applies nor judges what it does not know.
func TestApplyOnANewerSchema(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()

	t.Run("a floor this code meets: nothing runs, not even the reach check", func(t *testing.T) {
		d := c.NewDB(ctx, t)
		db, err := d.MigratorDB()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		newer := plantNewerSchema(t, ctx, d, migrate.Code())
		// A hole that CheckReach would refuse, as a newer release's own grant would look to an older list. It is per database, so
		// it dies with the test database and reaches no other test of the package.
		if err := d.Exec(ctx, "GRANT TEMPORARY ON DATABASE "+d.Name+" TO PUBLIC"); err != nil {
			t.Fatal(err)
		}
		out, err := migrate.Apply(ctx, db)
		if err != nil {
			t.Fatalf("a newer schema that allows this code must not fail the older migrate: %v", err)
		}
		if !out.SchemaNewer || out.Applied != 0 || out.SchemaVersion != newer || out.MinCode != migrate.Code() {
			t.Errorf("outcome %+v", out)
		}
		// Nothing was written to the version table.
		if v, err := migrate.SchemaVersion(ctx, db); err != nil || v != newer {
			t.Errorf("the schema is still at %d (%v), want %d", v, err, newer)
		}
	})

	t.Run("a floor above this code stops the stack and names both numbers", func(t *testing.T) {
		d := c.NewDB(ctx, t)
		db, err := d.MigratorDB()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		plantNewerSchema(t, ctx, d, migrate.Code()+1)
		_, err = migrate.Apply(ctx, db)
		var old *schemacompat.TooOldError
		if !errors.As(err, &old) || old.Code != migrate.Code() || old.MinCode != migrate.Code()+1 {
			t.Errorf("want a TooOldError naming %d and %d: %v", migrate.Code(), migrate.Code()+1, err)
		}
	})

	t.Run("no schema_compat on a newer schema is refused", func(t *testing.T) {
		d := c.NewDB(ctx, t)
		db, err := d.MigratorDB()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		plantNewerSchema(t, ctx, d, -1)
		if _, err := migrate.Apply(ctx, db); !errors.Is(err, schemacompat.ErrNoFloor) {
			t.Errorf("a newer schema with no floor cannot be told from one this code may damage: %v", err)
		}
	})

	t.Run("a reboot after a rollback works the same", func(t *testing.T) {
		d := c.NewDB(ctx, t)
		db, err := d.MigratorDB()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		plantNewerSchema(t, ctx, d, migrate.Code())
		for i := 0; i < 2; i++ {
			if out, err := migrate.Apply(ctx, db); err != nil || !out.SchemaNewer {
				t.Fatalf("run %d: %+v, %v", i+1, out, err)
			}
		}
	})
}

func TestReadMinCode(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	db, err := d.MigratorDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Migration 0178 made the table and its first value, its own number.
	if min, present, err := migrate.ReadMinCode(ctx, db); err != nil || !present || min != 178 {
		t.Fatalf("a migrated database starts at the floor of migration 0178: min=%d present=%v err=%v", min, present, err)
	}
	plantNewerSchema(t, ctx, d, 77)
	if min, present, err := migrate.ReadMinCode(ctx, db); err != nil || !present || min != 77 {
		t.Errorf("min=%d present=%v err=%v", min, present, err)
	}
	if err := d.Exec(ctx, "DELETE FROM ctrlz.schema_compat"); err != nil {
		t.Fatal(err)
	}
	if _, present, err := migrate.ReadMinCode(ctx, db); err != nil || present {
		t.Errorf("a table with no row is no floor either: present=%v err=%v", present, err)
	}
	if err := d.Exec(ctx, "DROP TABLE ctrlz.schema_compat"); err != nil {
		t.Fatal(err)
	}
	if _, present, err := migrate.ReadMinCode(ctx, db); err != nil || present {
		t.Errorf("no table is no floor: present=%v err=%v", present, err)
	}
}
