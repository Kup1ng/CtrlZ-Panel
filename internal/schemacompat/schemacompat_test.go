package schemacompat_test

import (
	"errors"
	"os"
	"regexp"
	"strconv"
	"testing"
	"testing/fstest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/schemacompat"
	pgmigrations "github.com/Kup1ng/CtrlZ-Panel/migrations/postgres"
)

func TestDecide(t *testing.T) {
	cases := []struct {
		name                string
		code, schema, floor int64
		present             bool
		want                schemacompat.Action
		wantErr             string // "" none, "old" TooOldError, "nofloor" ErrNoFloor
	}{
		{"fresh database", 150, 0, 0, false, schemacompat.Migrate, ""},
		{"an older schema is migrated", 150, 140, 0, false, schemacompat.Migrate, ""},
		{"the same schema is migrated, which is Up with nothing to do", 150, 150, 0, false, schemacompat.Migrate, ""},
		{"a newer schema the code may run on is left alone", 150, 160, 150, true, schemacompat.Leave, ""},
		{"a floor below the code is no obstacle", 150, 160, 120, true, schemacompat.Leave, ""},
		{"a newer schema above the code's floor stops the stack", 150, 160, 151, true, schemacompat.Leave, "old"},
		{"a newer schema with no floor is refused", 150, 160, 0, false, schemacompat.Leave, "nofloor"},
		// The floor is read only for a newer schema, so a stale floor never blocks a normal upgrade.
		{"a floor above the code is ignored while the schema is not newer", 150, 150, 200, true, schemacompat.Migrate, ""},
	}
	for _, c := range cases {
		got, err := schemacompat.Decide(c.code, c.schema, c.floor, c.present)
		var old *schemacompat.TooOldError
		switch {
		case c.wantErr == "" && err != nil, c.wantErr == "old" && !errors.As(err, &old),
			c.wantErr == "nofloor" && !errors.Is(err, schemacompat.ErrNoFloor):
			t.Errorf("%s: err = %v, want kind %q", c.name, err, c.wantErr)
		case got != c.want:
			t.Errorf("%s: action %v, want %v", c.name, got, c.want)
		}
		if old != nil && (old.Code != c.code || old.MinCode != c.floor) {
			t.Errorf("%s: the error names %d and %d", c.name, old.Code, old.MinCode)
		}
	}
}

func TestService(t *testing.T) {
	var old *schemacompat.TooOldError
	if err := schemacompat.Service(150, 0, 151, true); !errors.As(err, &old) {
		t.Errorf("code 150 on a floor of 151 must stop: %v", err)
	}
	if err := schemacompat.Service(150, 0, 150, true); err != nil {
		t.Errorf("code 150 on a floor of 150 may run: %v", err)
	}
	// A build older than the migration that makes the table has no floor to be below.
	if err := schemacompat.Service(120, 0, 0, false); err != nil {
		t.Errorf("a build with no schema_compat migration passes without the table: %v", err)
	}
	if err := schemacompat.Service(120, 130, 0, false); err != nil {
		t.Errorf("a code below the migration that makes the table passes without it: %v", err)
	}
	// A build that carries the migration must find the table: its absence is a database that lost it.
	if err := schemacompat.Service(130, 130, 0, false); !errors.Is(err, schemacompat.ErrNoFloor) {
		t.Errorf("a build with the migration and no table must refuse: %v", err)
	}
}

func TestCodeOfAndSince(t *testing.T) {
	fsys := fstest.MapFS{
		"0001_a.sql":        {Data: []byte("CREATE TABLE a (x int);")},
		"0010_b.sql":        {Data: []byte("CREATE TABLE b (x int);")},
		"0007_c.sql":        {Data: []byte("CREATE TABLE ctrlz.schema_compat (min_code int);")},
		"README.md":         {Data: []byte("0099_not_a_migration")},
		"bootstrap/9_x.sql": {Data: []byte("x")},
	}
	if n, err := schemacompat.CodeOf(fsys); err != nil || n != 10 {
		t.Errorf("code = %d, %v; the highest migration at the root is 10", n, err)
	}
	if n, err := schemacompat.Since(fsys); err != nil || n != 7 {
		t.Errorf("since = %d, %v; 0007 creates the table", n, err)
	}
	delete(fsys, "0007_c.sql")
	if n, err := schemacompat.Since(fsys); err != nil || n != 0 {
		t.Errorf("since = %d, %v; nothing creates it", n, err)
	}
}

// TestCodeIsTheNewestListedMigration ties the number a binary reports to the manifest that lists every migration it embeds:
// a Code that read the wrong directory, or ignored a file, would put every rollback decision off.
func TestCodeIsTheNewestListedMigration(t *testing.T) {
	b, err := os.ReadFile("../../migrations/postgres/applied.sum")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^# newest: (\d+)_`).FindSubmatch(b)
	if m == nil {
		t.Fatal("applied.sum has no newest line")
	}
	want, _ := strconv.ParseInt(string(m[1]), 10, 64)
	got, err := schemacompat.CodeOf(pgmigrations.Migrations)
	if err != nil || got != want {
		t.Errorf("code of the embedded migrations = %d (%v), the manifest's newest is %d", got, err, want)
	}
	if n, err := schemacompat.Since(pgmigrations.Migrations); err != nil || n != 0 {
		// When the migration of spec 3 item 14 lands this number is its own; the test then pins it to the file name.
		t.Logf("schema_compat is created by migration %d (%v)", n, err)
	}
}
