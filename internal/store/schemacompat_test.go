package store_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/schemacompat"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// The start check of p7-admin-ops 10.9 item 2, against a real database. The closure is internal/app's: migrate.CheckCode over the two
// values the store reads, so the test judges the whole path from the row to the refusal.
func codeCheckOf(ctx context.Context, minCode int64, present bool) error {
	return migrate.CheckCode(ctx, func(context.Context) (int64, bool, error) { return minCode, present, nil })
}

func checkedConfig(d *testpg.DB, role store.Role) store.Config {
	cfg := d.StoreConfig(role)
	cfg.CodeCheck = codeCheckOf
	return cfg
}

func newCompatDB(t *testing.T) (context.Context, *testpg.DB) {
	t.Helper()
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	return ctx, c.NewDB(ctx, t)
}

// Mutation: drop the call of checkCode in AfterConnect (or make sanitize swallow the refusal) and Open succeeds, or fails with a bare
// "cannot reach the database", and this test fails.
func TestStartCheckRefusesCodeBelowMinCode(t *testing.T) {
	ctx, d := newCompatDB(t)
	// The migrated database starts at the number of migration 0178, which this code meets.
	s, err := store.Open(ctx, checkedConfig(d, store.RoleWorker))
	if err != nil {
		t.Fatalf("a database at its own floor must open: %v", err)
	}
	s.Close()

	if err := d.Exec(ctx, fmt.Sprintf("UPDATE ctrlz.schema_compat SET min_code = %d", migrate.Code()+1)); err != nil {
		t.Fatal(err)
	}
	for _, role := range []store.Role{store.RoleWorker, store.RoleHub, store.RoleCompiler, store.RoleAdmin, store.RoleTenant, store.RoleKeytool, store.RoleDomainApply} {
		_, err = store.Open(ctx, checkedConfig(d, role))
		var refusal *store.CodeRefusal
		if !errors.As(err, &refusal) {
			t.Fatalf("role %s: a floor above the code must be a *CodeRefusal, got %v", role, err)
		}
		var old *schemacompat.TooOldError
		if !errors.As(err, &old) || old.Code != migrate.Code() || old.MinCode != migrate.Code()+1 {
			t.Errorf("role %s: the refusal must carry both numbers: %v", role, err)
		}
		if !strings.Contains(err.Error(), fmt.Sprint(migrate.Code())) || !strings.Contains(err.Error(), fmt.Sprint(migrate.Code()+1)) {
			t.Errorf("role %s: the text must name both numbers: %v", role, err)
		}
	}
}

// Mutation: run the check in open() only, after Ping, and a pool that was lazy serves on a database it must not.
func TestStartCheckLazyPoolRefusesFirstConnection(t *testing.T) {
	ctx, d := newCompatDB(t)
	if err := d.Exec(ctx, fmt.Sprintf("UPDATE ctrlz.schema_compat SET min_code = %d", migrate.Code()+1)); err != nil {
		t.Fatal(err)
	}
	s, err := store.OpenLazy(ctx, checkedConfig(d, store.RoleAdmin))
	if err != nil {
		t.Fatalf("OpenLazy makes no connection: %v", err)
	}
	defer s.Close()
	for i := 0; i < 2; i++ {
		var refusal *store.CodeRefusal
		if err := s.Ping(ctx); !errors.As(err, &refusal) {
			t.Fatalf("ping %d: the first connection of a lazy pool must be refused with the floor: %v", i+1, err)
		}
	}
	// The floor goes back (a contract migration that was undone by hand, or the right release installed): the same pool serves again.
	if err := d.Exec(ctx, "UPDATE ctrlz.schema_compat SET min_code = 1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("a pool whose floor is met must connect again: %v", err)
	}
}

// The skew a CI can run (13.5): the schema is newer than the code and its floor is met. Mutation: compare the schema version with the
// code instead of min_code, and this Open is refused.
func TestStartCheckOnNewerSchemaWithFloorMet(t *testing.T) {
	ctx, d := newCompatDB(t)
	if err := d.Exec(ctx, fmt.Sprintf("INSERT INTO ctrlz.schema_migrations (version_id, is_applied) VALUES (%d, true)", migrate.Code()+5)); err != nil {
		t.Fatal(err)
	}
	if err := d.Exec(ctx, fmt.Sprintf("UPDATE ctrlz.schema_compat SET min_code = %d", migrate.Code())); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(ctx, checkedConfig(d, store.RoleWorker))
	if err != nil {
		t.Fatalf("a newer schema whose floor this code meets must open: %v", err)
	}
	s.Close()
}

// Mutation: treat 42P01 as a pass (present=false mapped to nil) and a build that carries 0178 starts on a database that lost the table.
func TestStartCheckNoTableIsNoFloorError(t *testing.T) {
	ctx, d := newCompatDB(t)
	if err := d.Exec(ctx, "DROP TABLE ctrlz.schema_compat"); err != nil {
		t.Fatal(err)
	}
	_, err := store.Open(ctx, checkedConfig(d, store.RoleWorker))
	var refusal *store.CodeRefusal
	if !errors.As(err, &refusal) || !errors.Is(err, schemacompat.ErrNoFloor) {
		t.Fatalf("a missing table must be a refusal that is ErrNoFloor: %v", err)
	}
	// A table with no row is the same.
	d2Ctx, d2 := newCompatDB(t)
	if err := d2.Exec(d2Ctx, "DELETE FROM ctrlz.schema_compat"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Open(d2Ctx, checkedConfig(d2, store.RoleWorker)); !errors.Is(err, schemacompat.ErrNoFloor) {
		t.Fatalf("a table with no row is no floor either: %v", err)
	}
}

// No role can write the floor: only a migration (as the owner) does. Mutation: grant UPDATE on schema_compat to a login role in 0178.
func TestNoLoginRoleWritesTheFloor(t *testing.T) {
	ctx, d := newCompatDB(t)
	for _, role := range []string{"ctrlz_worker", "ctrlz_admin", "ctrlz_hub", "ctrlz_compiler", "ctrlz_tenant", "ctrlz_keytool", "ctrlz_domain_apply"} {
		c, err := d.Conn(ctx, role)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Exec(ctx, "UPDATE ctrlz.schema_compat SET min_code = 1"); err == nil {
			t.Errorf("%s changed the floor", role)
		}
		var n int
		if err := c.QueryRow(ctx, "SELECT min_code FROM ctrlz.schema_compat").Scan(&n); err != nil || n != 178 {
			t.Errorf("%s reads the floor: %d, %v", role, n, err)
		}
		c.Close(ctx)
	}
}
