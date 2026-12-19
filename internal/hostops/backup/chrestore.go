package backup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

// CHRestorer is the ClickHouse side of `restore full --clickhouse` (p7-admin-ops 9.6 step 9): one RESTORE from the disk `backups`, as
// ctrlz_migrator. The real one is ScriptCH, which uses the same host-backup.sh verb as the BACKUP with the other user.
type CHRestorer interface {
	// Restore runs the RESTORE of CHBackupTables and ctrlz_meta from the file `name` (a zip) below the disk, and returns when it has finished.
	Restore(ctx context.Context, name string) error
}

// chRestoreRe is a plain copy that a restore puts on the disk, which removeOldCHCopies already treats as this tool's own ("restore-").
var chRestoreRe = regexp.MustCompile(`^restore-[0-9]{8}T[0-9]{6}Z[.]zip$`)

func chRestoreName(t time.Time) string {
	return "restore-" + t.UTC().Format("20060102T150405Z") + ".zip"
}

// CHRestoreSQL is the statement of the restore. The name is the tool's own, checked, because it becomes part of a SQL string.
func CHRestoreSQL(name string) (string, error) {
	if !chRestoreRe.MatchString(name) {
		return "", errors.New("backup: not a name of a ClickHouse restore copy")
	}
	var parts []string
	for _, t := range CHBackupTables() {
		parts = append(parts, "TABLE ctrlz."+t)
	}
	parts = append(parts, "DATABASE ctrlz_meta")
	// No SETTINGS: ClickHouse refuses a table that is not empty, which is the right answer for a restore that must not mix two histories.
	return "RESTORE " + strings.Join(parts, ", ") + " FROM Disk('backups', '" + name + "');\n", nil
}

// Restore implements CHRestorer. ClickHouse answers `<id>\tRESTORED`; anything else is a failure, whatever the exit code said. The text of
// the error holds the exit code only: what the client prints can hold a row.
func (s ScriptCH) Restore(ctx context.Context, name string) error {
	sql, err := CHRestoreSQL(name)
	if err != nil {
		return err
	}
	out, err := s.Run.RunStdin(ctx, strings.NewReader(sql), "sh", s.script(), "chclient", "migrator")
	if err != nil {
		return fmt.Errorf("backup: the ClickHouse RESTORE failed (%d)", hostops.ExitCode(err))
	}
	if !strings.Contains(string(out), "RESTORED") {
		return errors.New("backup: ClickHouse did not report the restore as done")
	}
	return nil
}

// ChooseCHSet is the newest ClickHouse set of the catalog written at or before the target (zero is the newest of all).
func ChooseCHSet(lines []catalog.Line, to time.Time) (catalog.Line, error) {
	var best catalog.Line
	for _, l := range lines {
		if l.Kind != catalog.KindClickHouse {
			continue
		}
		if !to.IsZero() {
			t, err := time.Parse(catalog.TimeLayout, l.Time)
			if err != nil || t.After(to) {
				continue
			}
		}
		if l.N > best.N {
			best = l
		}
	}
	if best.N == 0 {
		return best, errors.New("backup: the catalog has no ClickHouse set at or before the target time")
	}
	return best, nil
}

// CHRestore brings the chosen ClickHouse set back (9.6 step 9, `--clickhouse`). The object is opened with the identities, held to the hash its
// signed line carries, and written as a plain zip into the volume that the clickhouse container reads as the disk `backups`, as a file
// created without following a link (that directory belongs to the container, the same hostile place putCHCopy reads from), given to the
// owner of the directory so the container can read it, and removed on every way out. The set is the one the catalog says: ClickHouse is
// not a source of truth (no tenant data is here that PostgreSQL does not have), so a missing set is an error that names the flag, never a
// silent skip.
func (e *Env) CHRestore(ctx context.Context, ids []age.Identity, lines []catalog.Line, to time.Time) error {
	rs, ok := e.CH.(CHRestorer)
	if !ok || e.CH == nil {
		return errors.New("backup: no ClickHouse restore is wired")
	}
	if e.Paths.CHBackups == "" {
		return errors.New("backup: the ClickHouse volume is not known")
	}
	line, err := ChooseCHSet(lines, to)
	if err != nil {
		return err
	}
	obj, err := os.Open(e.Paths.Repo + "/" + catalog.ObjectPath(line))
	if err != nil {
		return fmt.Errorf("backup: the ClickHouse object of line %d is not in the repository: %w", line.N, err)
	}
	defer obj.Close()
	root, err := os.OpenRoot(e.Paths.CHBackups)
	if err != nil {
		return err
	}
	defer root.Close()
	// A plain copy that a killed run left goes first (13.2 X6); the host lock is held, so no BACKUP is writing one.
	if err := removeOldCHCopies(e.Paths.CHBackups, ""); err != nil {
		return err
	}
	name := chRestoreName(e.Now())
	_ = root.Remove(name) // a killed run's copy of the same second
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|untrustedOpenFlags, 0o600)
	if err != nil {
		return fmt.Errorf("backup: the plain copy cannot be made on the ClickHouse volume: %w", err)
	}
	defer func() { _ = root.Remove(name) }()
	res, err := seal.Open(f, obj, ids, 1<<42)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("backup: the ClickHouse object of line %d does not open: %w", line.N, err)
	}
	if res.CipherSHA256 != line.SHA256 {
		return fmt.Errorf("backup: the ClickHouse object of line %d does not match its line", line.N)
	}
	if dirInfo, serr := os.Stat(e.Paths.CHBackups); serr == nil {
		if uid, gid, ok := ownerOf(dirInfo); ok {
			if err := root.Chown(name, uid, gid); err != nil {
				return fmt.Errorf("backup: the plain copy cannot be given to the ClickHouse volume's owner: %w", err)
			}
		}
	}
	return rs.Restore(ctx, name)
}
