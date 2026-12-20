package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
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
	// RecordErr is the failure to send the ops_runs row of the run (CHRecorded); the row is kept for the next send.
	RecordErr error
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
	// Two disks are written: the repository gets the encrypted object, and the volume `backups` (under /var/lib/docker, the disk of the
	// data directories) gets the whole plain zip first. The zip is about as big as the last object, which zstd barely shrinks, so the
	// last object's size, with the same margin, is the best guess for both.
	need := e.newestObjectSize("clickhouse")
	if err := e.guardRepo(need); err != nil {
		return rep, err
	}
	if err := e.guardDisk(e.Paths.CHBackups, need, "the volume of the ClickHouse copy"); err != nil {
		return rep, err
	}
	start := e.Now().UTC()
	name := "ch-" + start.Format("20060102T150405Z") + ".zip"
	defer removeOldCHCopies(e.Paths.CHBackups, "")
	if err := e.CH.Backup(ctx, name); err != nil {
		return rep, err
	}
	n := 1
	obj := setName(catalog.KindClickHouse, start, n)
	for {
		if _, err := os.Lstat(filepath.Join(e.Paths.Repo, "clickhouse", obj)); errors.Is(err, os.ErrNotExist) {
			break
		}
		n++
		obj = setName(catalog.KindClickHouse, start, n)
	}
	size, res, err := e.putCHCopy(name, "clickhouse/"+obj, rc)
	if err != nil {
		return rep, err
	}
	rep.Plain = size
	reached := false // see BaseRun
	err = w.Update(ctx, func(tx *catalog.Tx) error {
		sys, err := e.sysID(ctx, tx)
		if err != nil {
			return err
		}
		reached = true
		return appendOrDrop(tx, catalog.Line{Kind: catalog.KindClickHouse, Name: obj, Size: res.CipherSize, SHA256: res.CipherSHA256, SysID: sys, Rcpt: rc.Hash})
	})
	if err != nil {
		if !reached { // see BaseRun and appendOrDrop
			_ = os.Remove(filepath.Join(e.Paths.Repo, "clickhouse", obj)) // no line: not an object
		}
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
	// Client is the verb and its arguments that run the client of the migrator in a ClickHouse: nil is `chclient migrator` of host-backup.sh, the ClickHouse of the live
	// stack. A rehearsal on a machine with no panel gives `ch-client` of host-rehearsal.sh, whose Script is that file, for the ClickHouse of the rig (J4).
	Client []string
}

func (s ScriptCH) script() string {
	if s.Script != "" {
		return s.Script
	}
	return DefaultBackupScript
}

// CHBackupSettings is the SETTINGS clause of every BACKUP of the set. ClickHouse deduplicates files of equal size and checksum inside one backup and writes the
// bytes once, so the small count.txt of a part ("1" in many parts and tables) is stored for the first part only and the others are references in .backup. The
// sum of the count.txt files in the zip (ZipCounts, ZipParts, check 7 of the rehearsal) would then fall below the rows of the table in every table after the
// first (lab run 50607296097: counts_5m 0 of 7 rows, agg_counts 1 of 7). The files of the set are small, so writing each one costs nothing.
const CHBackupSettings = " SETTINGS deduplicate_files = 0"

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
	return "BACKUP " + strings.Join(parts, ", ") + " TO Disk('backups', '" + name + "')" + CHBackupSettings + ";\n", nil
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

// putCHCopy encrypts the plain copy `name` of the disk `backups` into the repository at rel. That directory belongs to the clickhouse
// container, which the SQL users of the panel can reach, so the copy is treated as hostile input the way the pull's ack file is: it is
// opened through a root on its directory (a link that leaves the directory is refused), opened without waiting (a FIFO does not hang the
// run under the host lock), looked at on the descriptor (a regular file), read for exactly the size it had, and looked at again after
// (a file that kept growing is refused). Without this, a swapped name could put kek_root or /etc/shadow into an object that is pulled off
// site.
func (e *Env) putCHCopy(name, rel string, rc *seal.Recipients) (int64, seal.Result, error) {
	root, err := os.OpenRoot(e.Paths.CHBackups)
	if err != nil {
		return 0, seal.Result{}, fmt.Errorf("backup: the BACKUP left no copy on the disk: %w", err)
	}
	defer root.Close()
	f, err := root.OpenFile(name, os.O_RDONLY|untrustedOpenFlags, 0)
	if err != nil {
		return 0, seal.Result{}, fmt.Errorf("backup: the BACKUP left no copy on the disk: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, seal.Result{}, err
	}
	if !st.Mode().IsRegular() || st.Size() == 0 {
		return 0, seal.Result{}, errors.New("backup: the copy on the disk is not a plain file or is empty")
	}
	named, err := root.Lstat(name)
	if err != nil {
		return 0, seal.Result{}, err
	}
	if !named.Mode().IsRegular() || !os.SameFile(st, named) {
		return 0, seal.Result{}, errors.New("backup: the copy on the disk is not the regular file at its name")
	}
	res, err := e.putObject(rel, io.LimitReader(f, st.Size()), rc)
	if err != nil {
		return 0, seal.Result{}, err
	}
	after, aerr := f.Stat()
	if aerr != nil || res.PlainSize != st.Size() || after.Size() != st.Size() || !after.ModTime().Equal(st.ModTime()) {
		_ = os.Remove(filepath.Join(e.Paths.Repo, filepath.FromSlash(rel)))
		return 0, seal.Result{}, errors.New("backup: the copy on the disk changed while it was read")
	}
	return st.Size(), res, nil
}
