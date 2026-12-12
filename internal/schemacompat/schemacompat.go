// Package schemacompat holds the rule that ties a binary to the database schema it may run on (P7 spec 10.5), on numbers and
// files only, with no connection, so that every case of the rule is a unit test that needs no container.
//
// `ctrlz rollback` puts the previous release's code on the schema of the newer one, and nothing is undone. The schema carries
// one number for it, schema_compat.min_code: the oldest code that can still live on it, raised by contract migrations only
// (internal/migrategen holds that). The code of a binary is the highest migration it embeds.
package schemacompat

import (
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migrategen"
)

// CodeOf is the highest migration number among the NNNN_name.sql files at the root of fsys: the code of a binary that embeds
// them. A schema whose newest migration is above it was made by a newer release.
func CodeOf(fsys fs.FS) (int64, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return 0, err
	}
	var top int64
	for _, e := range entries {
		name := e.Name()
		i := strings.IndexByte(name, '_')
		if e.IsDir() || i < 1 || !strings.HasSuffix(name, ".sql") {
			continue
		}
		if n, err := strconv.ParseInt(name[:i], 10, 64); err == nil && n > top {
			top = n
		}
	}
	return top, nil
}

// Since is the number of the migration of fsys that creates schema_compat, 0 when there is none. A service of a build without
// it cannot be below a floor that does not exist; from the build that carries it on, a missing table is an error. The scan
// reads the text the migrator will apply, so there is no constant to forget when the migration lands.
func Since(fsys fs.FS) (int64, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return 0, err
	}
	var files []migrategen.SQLFile
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		b, err := fs.ReadFile(fsys, e.Name())
		if err != nil {
			return 0, err
		}
		files = append(files, migrategen.SQLFile{Name: e.Name(), Text: string(b)})
	}
	_, n, found, err := migrategen.CompatMigration(files)
	if err != nil || !found {
		return 0, err
	}
	return n, nil
}

// TooOldError says that the schema needs newer code than this binary. It names two numbers and nothing else.
type TooOldError struct {
	Code    int64 // this binary's code
	MinCode int64 // the oldest code the schema allows
}

func (e *TooOldError) Error() string {
	return fmt.Sprintf("migrate: this release's code is %d and the schema allows code %d or newer: install a release whose release.json code is at least %d (ctrlz upgrade), or restore with ctrlz restore full --release N", e.Code, e.MinCode, e.MinCode)
}

// ErrNoFloor is a schema above this binary's code that records no floor. It cannot be told apart from a schema this code may
// damage, so it is refused.
var ErrNoFloor = errors.New("migrate: the schema is newer than this release's code and records no schema_compat floor: refusing to start")

// Action is what `ctrlz migrate` does with a database.
type Action int

const (
	// Migrate: the schema is this binary's or older. Run Up, then the reach check.
	Migrate Action = iota
	// Leave: the schema is newer and allows this code. Run neither, since the lists of roles and grants of an older binary do
	// not know the newer ones and would call them holes.
	Leave
)

// Decide is the whole rule of `ctrlz migrate`, decided by the schema and by no setting: so a reboot after a rollback works, and
// nothing stays switched on for the next upgrade. minCode and present are read only when the schema is above code.
func Decide(code, schema, minCode int64, present bool) (Action, error) {
	if schema <= code {
		return Migrate, nil
	}
	if !present {
		return Leave, ErrNoFloor
	}
	if code < minCode {
		return Leave, &TooOldError{Code: code, MinCode: minCode}
	}
	return Leave, nil
}

// Service is the check of a service at start. since is Since of its own migrations. Below the floor it refuses; a missing floor
// is an error only for a build that carries the migration that creates it.
func Service(code, since, minCode int64, present bool) error {
	if !present {
		if since > 0 && code >= since {
			return ErrNoFloor
		}
		return nil
	}
	if code < minCode {
		return &TooOldError{Code: code, MinCode: minCode}
	}
	return nil
}
