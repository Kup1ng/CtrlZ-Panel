package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Kup1ng/CtrlZ-Panel/internal/schemacompat"
	pgmigrations "github.com/Kup1ng/CtrlZ-Panel/migrations/postgres"
)

// Schema and code (P7 spec 10.5).
//
// `ctrlz rollback` puts the previous release's images on the schema of the newer one. Nothing is undone, and the older
// `migrate` must neither fail on a schema it does not know nor "repair" it: its lists of roles and grants (CheckReach) are older
// than the schema, so judging the live database by them would call a new role a hole. The rule is therefore decided by the
// schema alone, with no setting to forget:
//
//   - the schema is at or below the highest migration this binary embeds (its code): run Up and CheckReach as always;
//   - the schema is above it: run neither, and only ask schema_compat.min_code whether this code may run on it.
//
// min_code is written by contract migrations only (the lint of internal/migratelint holds that), and it is the number of the
// oldest code that can still live on the schema. schema_compat is created by the migration of spec 3 item 14.

// Code is the number of this binary: the highest migration it embeds.
func Code() int64 {
	n, err := schemacompat.CodeOf(pgmigrations.Migrations)
	if err != nil {
		return 0
	}
	return n
}

// MinCodeReader reads the floor as the caller's own database role. present is false when there is no schema_compat table.
type MinCodeReader func(ctx context.Context) (minCode int64, present bool, err error)

// embedded holds the two numbers the embedded migrations give. The set is an embedded file system and never changes during a run (a memo of a constant, not state), while
// the check below runs on every new database connection (the hub opens eight pools and one for unauthenticated enrolment, and a reconnect
// storm would read about 178 files again each time): they are read once (C3-R3-6).
var embeddedNumbers = sync.OnceValues(func() (numbers embeddedPair, err error) {
	if numbers.code, err = schemacompat.CodeOf(pgmigrations.Migrations); err != nil {
		return numbers, err
	}
	numbers.since, err = schemacompat.Since(pgmigrations.Migrations)
	return numbers, err
})

// embeddedPair is a struct and not [2]int64 because the lint of by-value arrays takes a result array for a risk (a crash that is a
// throw prints the words of every argument); these are two public numbers, and the struct names them as well.
type embeddedPair struct{ code, since int64 }

// CheckCode is what every service runs at start, before it serves anything (spec 10.5: "refuses to run below it"). internal/app puts it
// in store.Config.CodeCheck of every role, so the first and every later connection of a pool asks the floor (10.9 as-built 1).
func CheckCode(ctx context.Context, read MinCodeReader) error {
	min, present, err := read(ctx)
	if err != nil {
		return fmt.Errorf("migrate: reading schema_compat: %w", err)
	}
	// The scan fails on a file it cannot read: a service must not start because the scan that says where schema_compat begins came back
	// as "no such migration". The error is cached with the numbers and is never turned into a zero.
	n, err := embeddedNumbers()
	if err != nil {
		return fmt.Errorf("schemacompat: reading the embedded migrations: %w", err)
	}
	return schemacompat.Service(n.code, n.since, min, present)
}

// SchemaVersion is the highest migration the database has applied, 0 for a database that has none (no version table yet).
func SchemaVersion(ctx context.Context, db *sql.DB) (int64, error) {
	var v sql.NullInt64
	err := db.QueryRowContext(ctx, "SELECT max(version_id) FROM "+VersionTable+" WHERE is_applied").Scan(&v)
	if err != nil {
		if missingRelation(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("migrate: schema version: %s", errClass(err))
	}
	return v.Int64, nil
}

// ReadMinCode reads schema_compat as the migrator, which owns it. present is false when the table does not exist.
func ReadMinCode(ctx context.Context, db *sql.DB) (minCode int64, present bool, err error) {
	err = db.QueryRowContext(ctx, "SELECT min_code FROM ctrlz.schema_compat").Scan(&minCode)
	switch {
	case err == nil:
		return minCode, true, nil
	case missingRelation(err), errors.Is(err, sql.ErrNoRows):
		// No row is no floor: the migration inserts the first value with the table, so a table with no row was emptied.
		return 0, false, nil
	}
	return 0, false, fmt.Errorf("migrate: read schema_compat: %s", errClass(err))
}

// missingRelation is 42P01 (no table) and 3F000 (no schema): a database that has never been migrated.
func missingRelation(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && (pg.Code == "42P01" || pg.Code == "3F000")
}

// Outcome is what Apply did.
type Outcome struct {
	Applied       int   // migrations run
	SchemaNewer   bool  // the schema is above this binary's code: nothing was run
	SchemaVersion int64 // the highest applied migration seen before the run
	MinCode       int64 // the floor that allowed this code, when SchemaNewer
}

// Apply is `ctrlz migrate`: Up and CheckReach on a schema at or below this binary's code, and on a newer one only the check of
// min_code. Both reads happen before Up, so a rollback never writes to a schema it did not make.
func Apply(ctx context.Context, db *sql.DB) (Outcome, error) {
	schema, err := SchemaVersion(ctx, db)
	if err != nil {
		return Outcome{}, err
	}
	out := Outcome{SchemaVersion: schema}
	var min int64
	var present bool
	if schema > Code() {
		if min, present, err = ReadMinCode(ctx, db); err != nil {
			return out, err
		}
	}
	act, err := schemacompat.Decide(Code(), schema, min, present)
	if err != nil {
		return out, err
	}
	if act == schemacompat.Leave {
		out.SchemaNewer, out.MinCode = true, min
		return out, nil
	}
	if out.Applied, err = Up(ctx, db); err != nil {
		return out, err
	}
	return out, CheckReach(ctx, db)
}
