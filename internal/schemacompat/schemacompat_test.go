package schemacompat_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"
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

// P7A6-r3-3: the embed is 0*.sql, so a name the embed would skip must not become the code of a release.
func TestCodeOfRefusesANumberTheEmbedWouldSkip(t *testing.T) {
	fsys := fstest.MapFS{
		"0001_a.sql": {Data: []byte("CREATE TABLE a (x int);")},
		"1000_b.sql": {Data: []byte("CREATE TABLE b (x int);")},
	}
	if n, err := schemacompat.CodeOf(fsys); err == nil {
		t.Errorf("code = %d with 1000_b.sql present, want an error", n)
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

// P7A6-r1-10: a migration set the scan cannot read is an error, never "no floor to be below".
func TestCheckRefusesWhenTheEmbeddedMigrationsCannotBeRead(t *testing.T) {
	broken := fstest.MapFS{
		"0001_a.sql": {Data: []byte("CREATE TABLE ctrlz.schema_compat (min_code int); SELECT 'never closed;")},
	}
	if err := schemacompat.Check(broken, 0, false); err == nil {
		t.Error("a migration that mentions schema_compat and cannot be tokenised must stop the service, not pass as since = 0")
	}
	good := fstest.MapFS{"0007_c.sql": {Data: []byte("CREATE TABLE ctrlz.schema_compat (min_code int);")}}
	if err := schemacompat.Check(good, 0, false); !errors.Is(err, schemacompat.ErrNoFloor) {
		t.Errorf("a build that carries the table and finds none must refuse: %v", err)
	}
	if err := schemacompat.Check(good, 7, true); err != nil {
		t.Errorf("code 7 on a floor of 7: %v", err)
	}
	var old *schemacompat.TooOldError
	if err := schemacompat.Check(good, 8, true); !errors.As(err, &old) {
		t.Errorf("code 7 on a floor of 8: %v", err)
	}
}

// P7A6-r1-6: from the build that carries schema_compat on, every service runs migrate.CheckCode at start (spec 10.5). The
// call is wired by the migration of spec 3 item 14 (package C3), so until that file exists nothing is asked; the day it
// exists the test fails until app.Run makes the call. The rule is a function over the migration number and the files of
// internal/app, so both of its sides run in every build: a test that skipped before C3 would be a skip that CI refuses, and
// would also leave the scan itself unproven.
func checkCodeWired(since int64, appFS fs.FS) error {
	if since == 0 {
		return nil
	}
	entries, err := fs.ReadDir(appFS, ".")
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		b, err := fs.ReadFile(appFS, e.Name())
		if err != nil {
			return err
		}
		if strings.Contains(string(b), "migrate.CheckCode(") {
			return nil
		}
	}
	return fmt.Errorf("migration %d creates schema_compat, and no file of internal/app calls migrate.CheckCode: a service started by hand after ctrlz rollback would run below the floor", since)
}

func TestAServiceAsksTheFloorOnceSchemaCompatExists(t *testing.T) {
	since, err := schemacompat.Since(pgmigrations.Migrations)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkCodeWired(since, os.DirFS("../app")); err != nil {
		t.Error(err)
	}
}

func TestTheCheckCodeGuardSeesTheCallAndItsAbsence(t *testing.T) {
	wired := fstest.MapFS{"run.go": {Data: []byte("package app\nfunc f() { _ = migrate.CheckCode(ctx, read) }\n")}}
	bare := fstest.MapFS{
		"run.go":      {Data: []byte("package app\n")},
		"run_test.go": {Data: []byte("migrate.CheckCode(")}, // a test file does not count as the service's call
	}
	if err := checkCodeWired(0, bare); err != nil {
		t.Errorf("no schema_compat yet, nothing to ask: %v", err)
	}
	if err := checkCodeWired(150, wired); err != nil {
		t.Errorf("a call exists: %v", err)
	}
	if err := checkCodeWired(150, bare); err == nil || !strings.Contains(err.Error(), "migration 150") {
		t.Errorf("schema_compat exists and no service asks: %v", err)
	}
}
