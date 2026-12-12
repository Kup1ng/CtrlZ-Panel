package migrategen

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migratelint"
)

// The lint itself is internal/migratelint, which reads text only. These are the parts that read a directory, so the file
// capability stays with the generator and out of the packages that every service links.

// ClickHouseLintFloor is migratelint.ClickHouseLintFloor, kept here for the callers of the generator.
const ClickHouseLintFloor = migratelint.ClickHouseLintFloor

// LintDir reads the migration files of dir and lints them.
func LintDir(dir string) (migratelint.Result, error) {
	files, err := readSQL(dir)
	if err != nil {
		return migratelint.Result{}, err
	}
	return migratelint.LintFiles(files), nil
}

// readSQL reads every NNNN_name.sql file of dir. The selection is by number, not by a leading "0": from migration 1000 on a
// name starts with another digit, and a file the lint does not read is a file it never judges.
func readSQL(dir string) ([]migratelint.SQLFile, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []migratelint.SQLFile
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") || migratelint.FileNumber(e.Name()) < 0 {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		files = append(files, migratelint.SQLFile{Name: e.Name(), Text: string(b)})
	}
	return files, nil
}

// LintClickHouseDir reads dir and applies migratelint.LintClickHouseFiles. A missing directory is no finding.
func LintClickHouseDir(dir string, floor int64) ([]migratelint.Problem, error) {
	files, err := readSQL(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return migratelint.LintClickHouseFiles(files, floor), nil
}
