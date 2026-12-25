package adoptschema

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// The dumps of the other tests are written by hand. This one asks a real PostgreSQL with the real migrations: what pg_dump and
// pg_dumpall really write must be read whole, every GRANT of it cut into rights, and each planted change seen. It starts a container
// of its own, so that the other tests of the package need none.
func TestRealDumpsShowEveryPlantedChange(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	c, err := testpg.Start(ctx)
	if err != nil {
		t.Fatalf("testpg: %v", err)
	}
	defer func() { _ = c.Terminate(context.WithoutCancel(ctx)) }()
	db := c.NewDB(ctx, t)

	dump := func() Dump {
		t.Helper()
		run := func(cmd ...string) string {
			out, code, err := c.Exec(ctx, "postgres", nil, cmd...)
			if err != nil || code != 0 {
				t.Fatalf("%v: exit %d, %v: %s", cmd[0], code, err, out)
			}
			return out
		}
		return Dump{
			Schema: run("pg_dump", "--schema-only", "--create", "-d", db.Name),
			Roles:  run("pg_dumpall", "--roles-only", "--no-role-passwords"),
		}
	}
	exec := func(sql string) {
		t.Helper()
		if err := db.Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	clean := dump()
	// The two marks by which `prepare` tells a dump from an empty answer (hostops adoptSchemaRead).
	if !strings.Contains(clean.Schema, "CREATE TABLE ctrlz.tenants ") || !strings.Contains(clean.Roles, "CREATE ROLE ctrlz_tenant;") {
		t.Fatal("the dumps do not hold what `prepare` looks for")
	}
	// A GRANT on an object that is not cut into rights would be compared whole, and a hold on it could never be accepted.
	grants := 0
	for _, st := range statements(clean.Schema) {
		if strings.HasPrefix(st, "GRANT ") && topIndex(st, " ON ") >= 0 {
			if _, ok := splitGrant(st); !ok {
				t.Errorf("not cut into rights: %s", head(st))
			}
			grants++
		}
	}
	if grants < 100 {
		t.Fatalf("only %d grants in the dump", grants)
	}
	same := func(what string) {
		t.Helper()
		now := dump()
		if d := Compare(now, clean); len(d.Refused) != 0 || len(d.Lacking) != 0 || Hash(now) != Hash(clean) {
			t.Errorf("%s: two dumps of one schema differ: refused %q, lacking %q", what, d.Refused, d.Lacking)
		}
	}
	same("dumped twice")

	for _, p := range []struct{ name, plant, undo string }{
		{"a planted policy", "CREATE POLICY adopt_plant ON ctrlz.users USING (true)", "DROP POLICY adopt_plant ON ctrlz.users"},
		{"a planted function", "CREATE FUNCTION ctrlz.adopt_plant() RETURNS integer LANGUAGE sql AS 'SELECT 1'", "DROP FUNCTION ctrlz.adopt_plant()"},
		{"a membership", "GRANT ctrlz_admin TO ctrlz_tenant", "REVOKE ctrlz_admin FROM ctrlz_tenant"},
		{"an extra grant", "GRANT TRUNCATE ON ctrlz.tenants TO ctrlz_admin", "REVOKE TRUNCATE ON ctrlz.tenants FROM ctrlz_admin"},
		{"a grant to PUBLIC", "GRANT SELECT ON ctrlz.tenants TO PUBLIC", "REVOKE SELECT ON ctrlz.tenants FROM PUBLIC"},
	} {
		exec(p.plant)
		if d := Compare(dump(), clean); len(d.Refused) == 0 {
			t.Errorf("%s is not refused; lacking %q", p.name, d.Lacking)
		}
		exec(p.undo)
		same("after " + p.name)
	}

	// The hold of D109, as it stands on the live panel: only lacking rights, all of ctrlz_admin, on the three tables.
	exec("REVOKE INSERT ON ctrlz.bundle_requests, ctrlz.bundle_uploads FROM ctrlz_admin")
	exec("REVOKE UPDATE ON ctrlz.update_status FROM ctrlz_admin")
	d := Compare(dump(), clean)
	if len(d.Refused) != 0 {
		t.Errorf("the hold is refused: %q", d.Refused)
	}
	var tables []string
	for _, line := range d.Lacking {
		f := strings.Split(line, " | ")
		if len(f) != 4 || f[0] != "ctrlz_admin" || (f[3] != "INSERT" && f[3] != "UPDATE") {
			t.Errorf("not a right of the hold: %q", line)
			continue
		}
		if !slices.Contains(tables, f[1]) {
			tables = append(tables, f[1])
		}
	}
	slices.Sort(tables)
	if want := []string{"TABLE ctrlz.bundle_requests", "TABLE ctrlz.bundle_uploads", "TABLE ctrlz.update_status"}; !slices.Equal(tables, want) {
		t.Errorf("tables of the hold: %q", tables)
	}
}
