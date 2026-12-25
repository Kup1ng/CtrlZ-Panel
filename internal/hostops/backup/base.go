package backup

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// baseFiles are the three files `pg_basebackup -F t -X stream` writes: the cluster, the WAL it streamed, and the manifest that
// pg_verifybackup checks. The object holds exactly these, in one tar, so a restore reads one object (9.2).
func baseFiles() []string { return []string{"base.tar", "pg_wal.tar", "backup_manifest"} }

var versionTokenRe = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3})?`)

// BaseReport is what a base run made.
type BaseReport struct {
	Object   string
	Size     int64
	Timeline int
	StartLSN string
	EndLSN   string
	Duration time.Duration
	// RecordErr is the failure to send the ops_runs row of the run (BaseRecorded); the row is kept for the next send.
	RecordErr error
}

// BaseRun takes a base backup (9.2): pg_basebackup into the staging volume, pg_verifybackup, one tar of the three files, zstd, age,
// then the line, then the staging copy goes, whatever the result. The caller holds the host lock (a base run is one of the commands
// that take it, 9.1).
func (e *Env) BaseRun(ctx context.Context) (BaseReport, error) {
	var rep BaseReport
	w, err := e.writer()
	if err != nil {
		return rep, err
	}
	rc, err := e.loadRecipients()
	if err != nil {
		return rep, err
	}
	// Before anything that can fail: a `wal` run that owes a base asks again only baseSpacing after this attempt (baseOwed). A stamp that
	// cannot be written costs that spacing, not the base.
	_ = os.MkdirAll(e.Paths.Ops, 0o700)
	_ = writeFileAtomic(e.baseTried(), []byte(e.Now().UTC().Format(catalog.TimeLayout)+"\n"), 0o600)
	// The host lock is held, so nothing else writes base/ or clickhouse/ and every temporary file there is a killed run's. A `wal` run
	// writes secrets/ and wal/ without the lock, so those are cleaned by age only (P7A5-r2-1).
	if err := errors.Join(CleanTemp(e.Paths.Repo, e.Now(), 0, "base", "clickhouse"), CleanTemp(e.Paths.Repo, e.Now(), TempMinAge, "secrets", "wal")); err != nil {
		return rep, err
	}
	meta, err := e.baseMeta(ctx)
	if err != nil {
		return rep, err
	}
	// A database of another system must not leave an object beside the old ones, so this is judged before anything is written (9.4).
	if err := w.Update(ctx, func(tx *catalog.Tx) error {
		if last, _, ok := tx.Last(); ok && last.SysID != meta.sysID {
			return catalog.ErrOtherSystem
		}
		return removeOrphanSets(tx, e.Paths.Repo, e.Now())
	}); err != nil {
		return rep, err
	}
	start := e.Now().UTC()
	name := "stage-" + start.Format("20060102T150405Z")
	stage := filepath.Join(e.Paths.Staging, name)
	// The staging copy is deleted at the end of the run whatever its result, and at the start of the next (9.2).
	defer os.RemoveAll(stage)
	if err := removeOldStages(e.Paths.Staging, name); err != nil {
		return rep, err
	}
	if err := e.guardBase(ctx); err != nil {
		return rep, err
	}
	if err := e.PG.BaseBackup(ctx, name); err != nil {
		return rep, err
	}
	man, err := readManifest(e.Paths.Staging, name)
	if err != nil {
		return rep, err
	}
	if man.sysID != meta.sysID {
		return rep, errors.New("backup: the backup manifest names another system than the database")
	}
	end := e.Now().UTC()
	n := 1
	obj := setName(catalog.KindBase, start, n)
	for {
		if _, err := os.Lstat(filepath.Join(e.Paths.Repo, "base", obj)); errors.Is(err, os.ErrNotExist) {
			break
		}
		n++
		obj = setName(catalog.KindBase, start, n)
	}
	res, err := e.stageStream("base/"+obj, rc, func(w io.Writer) error { return writeBaseTar(w, e.Paths.Staging, name) })
	if err != nil {
		return rep, err
	}
	// Before the Append (the lock, the catalog read, sysID) no line can exist and the object has no name yet, so it goes. From the
	// Append on, appendOrDrop decides about it (P7B64-r1-2).
	defer res.discard()
	err = w.Update(ctx, func(tx *catalog.Tx) error {
		sys, err := e.sysID(ctx, tx)
		if err != nil {
			return err
		}
		if err := res.publish(); err != nil {
			return err
		}
		return appendOrDrop(tx, catalog.Line{
			Kind: catalog.KindBase, Name: obj, Size: res.CipherSize, SHA256: res.CipherSHA256, SysID: sys, Rcpt: rc.Hash,
			Timeline: man.timeline, StartLSN: man.startLSN, EndLSN: man.endLSN,
			StartTime: start.Format(catalog.TimeLayout), EndTime: end.Format(catalog.TimeLayout),
			PGVersion: meta.version, Migration: meta.migration, Release: meta.release, Counts: &meta.counts,
		})
	})
	if err != nil {
		return rep, err
	}
	return BaseReport{Object: obj, Size: res.CipherSize, Timeline: man.timeline, StartLSN: man.startLSN, EndLSN: man.endLSN, Duration: end.Sub(start)}, nil
}

// appendOrDrop appends l and, when the Append fails, removes the line's object only if the catalog does not name it. A failed Append may
// still have left its line on the disk (the write precedes the fsync and the close), and an object that a durable line names must stay:
// without it the off-site pull fails on the missing path and a restore finds a line and no object (P7B6-r4-1). Before the write nothing
// is on the disk (Sign, Validate, OpenFile, ErrOtherSystem), and then the object is unnamed and goes at once (P7B64-r1-2). When the
// catalog cannot be read the object stays, and removeOrphanSets sweeps it later (a secrets object after TempMinAge).
func appendOrDrop(tx *catalog.Tx, l catalog.Line) error {
	_, err := tx.Append(l)
	if err == nil {
		return nil
	}
	lines, lerr := tx.Lines()
	if lerr != nil {
		return err
	}
	path := catalog.ObjectPath(l)
	for _, x := range lines {
		if x.Kind.HasObject() && catalog.ObjectPath(x) == path {
			return err
		}
	}
	_ = tx.Root().Remove(path) // no line: not an object
	return err
}

// removeOrphanSets deletes a base, ClickHouse or secrets object that has no line. The object is renamed into place just before its line
// is written, so a run killed between the two (an upgrade, a reboot) leaves an object nobody names.
// Nothing replaces it, since a set's name is unique to its start second, and verify would report it every night and retention would
// stop for good (P7A5-r1-9). The host lock is held, so no other base or ClickHouse run has an object in flight; a WAL object is not
// judged here, because the queue brings its segment back and the WAL run replaces it. A `secrets` set is written by the `wal` run,
// which holds no host lock: that kind is swept only when the object is older than TempMinAge (P7A5-r2-2). Every writer renames inside
// the catalog transaction that this sweep also runs in (stagedObject), so the age is a second guard and not the only one.
func removeOrphanSets(tx *catalog.Tx, repo string, now time.Time) error {
	lines, err := tx.Lines()
	if err != nil {
		return err
	}
	named := map[string]bool{}
	for _, l := range lines {
		if l.Kind.HasObject() {
			named[catalog.ObjectPath(l)] = true
		}
	}
	for _, k := range []catalog.Kind{catalog.KindBase, catalog.KindClickHouse, catalog.KindSecrets} {
		dir := catalog.ObjectDir(catalog.Line{Kind: k})
		ents, err := os.ReadDir(filepath.Join(repo, dir))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		for _, ent := range ents {
			if !ent.Type().IsRegular() || !catalog.ObjectNameOK(k, ent.Name()) || named[dir+"/"+ent.Name()] {
				continue
			}
			if k == catalog.KindSecrets {
				if fi, err := ent.Info(); err != nil || now.Sub(fi.ModTime()) < TempMinAge {
					continue
				}
			}
			if err := tx.Root().Remove(dir + "/" + ent.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

type metaRow struct {
	sysID     string
	version   string
	migration int
	release   string
	counts    catalog.Counts
}

// baseMeta reads what a base line records: the version, the migration number and the row counts the rehearsal compares (9.10).
func (e *Env) baseMeta(ctx context.Context) (metaRow, error) {
	var m metaRow
	// The statements are constants at the call, which is how the repository keeps a dynamic statement out of the code (TestNoDynamicSQL);
	// one shape check (shaped) serves them all.
	shaped := func(rows [][]string, err error, want int) ([]string, error) {
		if err != nil {
			return nil, err
		}
		if len(rows) != 1 || len(rows[0]) != want {
			return nil, errors.New("backup: a query for the base line answered an unexpected shape")
		}
		return rows[0], nil
	}
	rows, err := e.PG.Query(ctx, "SELECT system_identifier FROM pg_control_system()")
	r, err := shaped(rows, err, 1)
	if err != nil {
		return m, err
	}
	m.sysID = r[0]
	rows, err = e.PG.Query(ctx, "SELECT current_setting('server_version')")
	r, err = shaped(rows, err, 1)
	if err != nil {
		return m, err
	}
	m.version = versionTokenRe.FindString(strings.TrimSpace(r[0]))
	if m.version == "" {
		return m, errors.New("backup: the server version is not a version")
	}
	rows, err = e.PG.Query(ctx, "SELECT coalesce(max(version_id), 0) FROM ctrlz.schema_migrations")
	r, err = shaped(rows, err, 1)
	if err != nil {
		return m, err
	}
	if m.migration, err = strconv.Atoi(r[0]); err != nil || m.migration < 1 {
		return m, errors.New("backup: no migration is recorded")
	}
	rows, err = e.PG.Query(ctx, "SELECT (SELECT count(*) FROM ctrlz.admin_users), (SELECT count(*) FROM ctrlz.plans), (SELECT count(*) FROM ctrlz.tenants), (SELECT count(*) FROM ctrlz.users), (SELECT count(*) FROM ctrlz.audit_log)")
	r, err = shaped(rows, err, 5)
	if err != nil {
		return m, err
	}
	var c [5]int64
	for i := range c {
		if c[i], err = strconv.ParseInt(r[i], 10, 64); err != nil || c[i] < 0 {
			return m, errors.New("backup: a row count is not a number")
		}
	}
	m.counts = catalog.Counts{AdminUsers: c[0], Plans: c[1], Tenants: c[2], Users: c[3], AuditLog: c[4]}
	m.release = "unknown"
	if e.Release != nil {
		if rel := e.Release(); versionRe.MatchString(rel) {
			m.release = rel
		}
	}
	return m, nil
}

var versionRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)

type manifest struct {
	sysID    string
	timeline int
	startLSN string
	endLSN   string
}

// openStage opens the staged base `name` below the staging volume. The volume belongs to the postgres container (uid 999) and this runs as root,
// so the directory has to be a directory at its name, not a link put in its place; what is read is then read below this handle.
func openStage(staging, name string) (*os.Root, error) {
	vol, err := os.OpenRoot(staging)
	if err != nil {
		return nil, err
	}
	defer vol.Close()
	named, err := vol.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !named.IsDir() {
		return nil, errors.New("backup: the staging directory of the base is not a directory")
	}
	dir, err := vol.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	opened, err := dir.Stat(".")
	if err != nil || !os.SameFile(named, opened) {
		_ = dir.Close()
		return nil, errors.New("backup: the staging directory of the base changed while it was opened")
	}
	return dir, nil
}

// openPlain opens a file that a container can write, for reading as root: below root, without waiting on a FIFO, and only when the descriptor is
// the regular file at that name. os.Root follows a link that stays inside it even under O_NOFOLLOW, so the name is looked at again after the open.
func openPlain(root *os.Root, name string) (*os.File, os.FileInfo, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|untrustedOpenFlags, 0)
	if err != nil {
		return nil, nil, err
	}
	opened, err := f.Stat()
	if err == nil {
		var named os.FileInfo
		if named, err = root.Lstat(name); err == nil && (!opened.Mode().IsRegular() || !named.Mode().IsRegular() || !os.SameFile(opened, named)) {
			err = errors.New("not a regular file at its name")
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, opened, nil
}

// maxManifest bounds backup_manifest, which is read into memory.
const maxManifest = 512 << 20

// readManifest reads the WAL range of backup_manifest. A plain base has one range.
func readManifest(staging, name string) (manifest, error) {
	dir, err := openStage(staging, name)
	if err != nil {
		return manifest{}, err
	}
	defer dir.Close()
	f, _, err := openPlain(dir, "backup_manifest")
	if err != nil {
		return manifest{}, fmt.Errorf("backup: backup_manifest: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxManifest+1))
	if err != nil {
		return manifest{}, err
	}
	if len(b) > maxManifest {
		return manifest{}, errors.New("backup: backup_manifest is over its limit")
	}
	var doc struct {
		SystemIdentifier json.Number `json:"System-Identifier"`
		WALRanges        []struct {
			Timeline int    `json:"Timeline"`
			StartLSN string `json:"Start-LSN"`
			EndLSN   string `json:"End-LSN"`
		} `json:"WAL-Ranges"`
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return manifest{}, errors.New("backup: backup_manifest does not decode")
	}
	if len(doc.WALRanges) != 1 {
		return manifest{}, errors.New("backup: backup_manifest does not hold one WAL range")
	}
	r := doc.WALRanges[0]
	return manifest{sysID: doc.SystemIdentifier.String(), timeline: r.Timeline, startLSN: r.StartLSN, endLSN: r.EndLSN}, nil
}

// writeBaseTar writes the three files of a staged base into one tar. Anything else in the directory, or a file that is not
// regular, is refused: the object holds what pg_basebackup wrote and nothing a stranger left in the volume. The size of each entry
// is that of the handle that is read (openPlain), so a name swapped after the look cannot send a root-only file of the host into the object.
func writeBaseTar(w io.Writer, staging, name string) error {
	dir, err := openStage(staging, name)
	if err != nil {
		return err
	}
	defer dir.Close()
	// Read through the root's fs.FS and not through a file opened from the root: the lint of the sealed columns takes every `x.Open` for a key ring until it knows
	// the type of x, and it does not follow a type out of a function that returns an *os.Root.
	ents, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return err
	}
	got := make([]string, len(ents))
	for i, ent := range ents {
		got[i] = ent.Name()
	}
	sort.Strings(got)
	want := baseFiles()
	sort.Strings(want)
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		return errors.New("backup: the staging directory does not hold exactly the three files of a base")
	}
	tw := tar.NewWriter(w)
	for _, n := range baseFiles() {
		f, st, err := openPlain(dir, n)
		if err != nil {
			return fmt.Errorf("backup: %s in the staging directory: %w", n, err)
		}
		err = tw.WriteHeader(&tar.Header{Name: n, Mode: 0o600, Size: st.Size(), Typeflag: tar.TypeReg})
		if err == nil {
			_, err = io.CopyN(tw, f, st.Size())
		}
		_ = f.Close()
		if err != nil {
			return err
		}
	}
	return tw.Close()
}

func removeOldStages(staging, keep string) error {
	ents, err := os.ReadDir(staging)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, ent := range ents {
		if ent.Name() != keep && strings.HasPrefix(ent.Name(), "stage-") {
			if err := os.RemoveAll(filepath.Join(staging, ent.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// SegmentName is the WAL file name of the segment that holds an LSN on a timeline (16 MiB segments, the default of the image).
func SegmentName(timeline int, lsn string) (string, bool) {
	hi, lo, ok := strings.Cut(lsn, "/")
	if !ok {
		return "", false
	}
	h, err1 := strconv.ParseUint(hi, 16, 32)
	l, err2 := strconv.ParseUint(lo, 16, 32)
	if err1 != nil || err2 != nil || timeline < 1 {
		return "", false
	}
	return fmt.Sprintf("%08X%08X%08X", timeline, h, l>>24), true
}
