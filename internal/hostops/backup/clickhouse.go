package backup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// CHBackupTables are the tables of the `clickhouse` set (9.2): the five-minute counters and the five aggregates, and the database
// ctrlz_meta. Not dns_raw: open question 4 keeps query logs out of the backups. The list is the BACKUP grants of ctrlz_backup in
// deploy/compose/clickhouse/users.xml, and TestCHBackupTablesAreTheGrants holds the two equal, so a table a migration adds is backed up
// in the same change that grants it, or the test fails.
func CHBackupTables() []string {
	return []string{"counts_5m", "agg_category", "agg_counts", "agg_reason", "agg_geo", "agg_domain"}
}

// CH is the ClickHouse side of a backup: one full BACKUP to the disk `backups`, as ctrlz_backup (9.2). The real one runs the client of
// deploy/compose/clickhouse/client.sh through scripts/host-backup.sh, so the password is on no command line and in no environment.
type CH interface {
	// Backup runs the BACKUP of CHBackupTables and ctrlz_meta to the file `name` (a zip) below the disk, and returns when it has finished.
	Backup(ctx context.Context, name string) error
}

var chFileRe = regexp.MustCompile(`^ch-[0-9]{8}T[0-9]{6}Z(-[0-9]{1,3})?\.zip$`)

// CHFileOK reports whether name is a plain copy this tool makes on the disk `backups`.
func CHFileOK(name string) bool { return chFileRe.MatchString(name) }

// ErrNoSpace is returned by the guards of 9.2 and 9.5: the run stops before it fills a disk. The text holds numbers (megabytes) only.
var ErrNoSpace = errors.New("backup: not enough free space")

// CHReport is what a ClickHouse run made.
type CHReport struct {
	Object string
	Size   int64
	Plain  int64
}

// CHRun takes the ClickHouse set (9.2): BACKUP to the disk, then zstd and age into the repository, then its line, then the plain copy
// goes, on every way out. The caller holds the host lock (a ClickHouse run is one of the commands that take it, 9.1). No increments: they
// need a plain base on the disk all week.
func (e *Env) CHRun(ctx context.Context) (CHReport, error) {
	var rep CHReport
	if e.CH == nil {
		return rep, errors.New("backup: no ClickHouse client is wired")
	}
	w, err := e.writer()
	if err != nil {
		return rep, err
	}
	rc, err := e.loadRecipients()
	if err != nil {
		return rep, err
	}
	if err := errors.Join(CleanTemp(e.Paths.Repo, e.Now(), 0, "base", "clickhouse"), CleanTemp(e.Paths.Repo, e.Now(), TempMinAge, "secrets", "wal")); err != nil {
		return rep, err
	}
	// A plain copy that a killed run left is removed at the start of the next one (9.2), and the orphan object of the same kind with it.
	if err := removeOldCHCopies(e.Paths.CHBackups, ""); err != nil {
		return rep, err
	}
	if err := w.Update(ctx, func(tx *catalog.Tx) error { return removeOrphanSets(tx, e.Paths.Repo, e.Now()) }); err != nil {
		return rep, err
	}
	if err := e.guardRepo(e.newestObjectSize("clickhouse")); err != nil {
		return rep, err
	}
	start := e.Now().UTC()
	name := "ch-" + start.Format("20060102T150405Z") + ".zip"
	defer removeOldCHCopies(e.Paths.CHBackups, "")
	if err := e.CH.Backup(ctx, name); err != nil {
		return rep, err
	}
	plain := filepath.Join(e.Paths.CHBackups, name)
	st, err := os.Lstat(plain)
	if err != nil {
		return rep, fmt.Errorf("backup: the BACKUP left no copy on the disk: %w", err)
	}
	if !st.Mode().IsRegular() || st.Size() == 0 {
		return rep, errors.New("backup: the copy on the disk is not a plain file or is empty")
	}
	rep.Plain = st.Size()
	n := 1
	obj := setName(catalog.KindClickHouse, start, n)
	for {
		if _, err := os.Lstat(filepath.Join(e.Paths.Repo, "clickhouse", obj)); errors.Is(err, os.ErrNotExist) {
			break
		}
		n++
		obj = setName(catalog.KindClickHouse, start, n)
	}
	f, err := os.Open(plain)
	if err != nil {
		return rep, err
	}
	res, err := e.putObject("clickhouse/"+obj, f, rc)
	_ = f.Close()
	if err != nil {
		return rep, err
	}
	if res.PlainSize != st.Size() {
		_ = os.Remove(filepath.Join(e.Paths.Repo, "clickhouse", obj))
		return rep, errors.New("backup: the copy on the disk changed while it was read")
	}
	err = w.Update(ctx, func(tx *catalog.Tx) error {
		sys, err := e.sysID(ctx, tx)
		if err != nil {
			return err
		}
		_, err = tx.Append(catalog.Line{Kind: catalog.KindClickHouse, Name: obj, Size: res.CipherSize, SHA256: res.CipherSHA256, SysID: sys, Rcpt: rc.Hash})
		return err
	})
	if err != nil {
		_ = os.Remove(filepath.Join(e.Paths.Repo, "clickhouse", obj)) // no line: not an object
		return rep, err
	}
	rep.Object, rep.Size = obj, res.CipherSize
	return rep, nil
}

// removeOldCHCopies deletes the plain copies this tool made on the disk, except keep. Only names that the tool itself makes are touched.
func removeOldCHCopies(dir, keep string) error {
	if dir == "" {
		return nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, ent := range ents {
		if ent.Name() != keep && (CHFileOK(ent.Name()) || strings.HasPrefix(ent.Name(), "restore-")) {
			if err := os.RemoveAll(filepath.Join(dir, ent.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// ScriptCH is the real CH: a verb of host-backup.sh that runs the client in the clickhouse container, the SQL on standard input.
type ScriptCH struct {
	Run    hostops.Runner
	Script string
}

func (s ScriptCH) script() string {
	if s.Script != "" {
		return s.Script
	}
	return DefaultBackupScript
}

// CHBackupSQL is the statement of a ClickHouse run. The name is checked, because it becomes part of a SQL string.
func CHBackupSQL(name string) (string, error) {
	if !CHFileOK(name) {
		return "", errors.New("backup: not a name of a ClickHouse copy")
	}
	var parts []string
	for _, t := range CHBackupTables() {
		parts = append(parts, "TABLE ctrlz."+t)
	}
	parts = append(parts, "DATABASE ctrlz_meta")
	return "BACKUP " + strings.Join(parts, ", ") + " TO Disk('backups', '" + name + "');\n", nil
}

// Backup implements CH. ClickHouse answers `<id>\tBACKUP_CREATED`; anything else is a failure, whatever the exit code said.
func (s ScriptCH) Backup(ctx context.Context, name string) error {
	sql, err := CHBackupSQL(name)
	if err != nil {
		return err
	}
	out, err := s.Run.RunStdin(ctx, strings.NewReader(sql), "sh", s.script(), "chclient", "backup")
	if err != nil {
		return fmt.Errorf("backup: the ClickHouse BACKUP failed (%d)", hostops.ExitCode(err))
	}
	if !strings.Contains(string(out), "BACKUP_CREATED") {
		return errors.New("backup: ClickHouse did not report the backup as created")
	}
	return nil
}
