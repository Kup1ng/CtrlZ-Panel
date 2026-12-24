package restore

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// The old data volume of a restore (p7-admin-ops 9.6 step 3): the data directory that step 3 moved aside stays under another name, so that a
// restore that turns out to be a mistake can still be looked at. `ctrlz restore cleanup` removes it at once, and the nightly run removes it
// when 7 days have passed since the services were stopped (D31, D148).

// OldVolumeKeep is how long the old data volume stays. internal/hostops/backup reads the same number for the alert `old_data_volume`.
const OldVolumeKeep = 7 * 24 * time.Hour

// archivedGlob matches the records of restores that came before the newest one. A restore that starts over a finished one keeps the older
// record under this name, because restore.json holds the name of the old data volume and the next restore would otherwise be the end of its
// only record (the old volume would stay on the disk with nobody to remove it).
const archivedGlob = "restore.*.done.json"

// archiveFinished moves a finished restore.json aside. A state that is not finished stays: it is the open restore, and Start refuses.
func archiveFinished(ops string, st State) error {
	t, err := time.Parse(time.RFC3339, st.FinishedAt)
	if err != nil {
		return errors.New("restore: restore.json is not finished (its finished_at is not a time): run `restore full --resume` or `restore abort`")
	}
	name := "restore." + t.UTC().Format("20060102T150405Z") + ".done.json"
	to := filepath.Join(ops, name)
	// A second record with the same finish second cannot be told from a copy of the first: keep a counter instead of overwriting one.
	for i := 2; ; i++ {
		if _, err := os.Lstat(to); errors.Is(err, fs.ErrNotExist) {
			break
		} else if err != nil {
			return err
		}
		to = filepath.Join(ops, fmt.Sprintf("restore.%s-%d.done.json", t.UTC().Format("20060102T150405Z"), i))
	}
	if err := os.Rename(Path(ops), to); err != nil {
		return err
	}
	// The key ledger of that run has done its work once the run is archived (best effort: a ledger left behind names domains and numbers only).
	if st.RunID != "" && !strings.ContainsAny(st.RunID, `/.`) {
		_ = os.Remove(filepath.Join(ops, KeyLedgerPrefix+st.RunID))
	}
	return nil
}

// ErrRestoreOpen is what the old-volume functions answer while a restore is open: its old volume is the one thing that must not be removed.
var ErrRestoreOpen = errors.New("restore: a restore is open; finish it with `restore full --resume` or `restore abort` before its old data volume is looked at")

// record is one restore record on disk.
type record struct {
	path string
	st   State
}

// records reads restore.json and the archived ones. A file that does not read is an error: a record that cannot be read must not be skipped,
// since skipping it would leave its old volume with no one to remove it and no alert to say so.
func records(ops string) ([]record, error) {
	var out []record
	paths, err := filepath.Glob(filepath.Join(ops, archivedGlob))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	paths = append(paths, Path(ops))
	for _, p := range paths {
		st, err := Load(p)
		if errors.Is(err, ErrNoRestore) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(p), err)
		}
		out = append(out, record{p, st})
	}
	return out, nil
}

// OldVolume is one data directory that a finished restore moved aside.
type OldVolume struct {
	Path string
	// EndsAt is when the nightly run removes it: seven days after the services were stopped.
	EndsAt time.Time
	// Gone is true when the directory is not there any more (removed by hand, or by an earlier run).
	Gone bool
	// record is the file that names it.
	record record
}

// CleanupReport is what a cleanup did.
type CleanupReport struct {
	Removed []string
	// Kept are the volumes that are not yet due (a nightly run) with when they are.
	Kept []OldVolume
}

// checkOldName refuses a name that is not one this tool made: restore.json is a file the services cannot write, but the name goes to
// os.RemoveAll as root, so it is checked as MoveAsideData checks it before it moves anything.
func checkOldName(dataDir, name string) error {
	if filepath.Clean(name) != name || filepath.Dir(name) != filepath.Dir(dataDir) ||
		!strings.HasPrefix(filepath.Base(name), filepath.Base(dataDir)+".pre-restore-") {
		return errors.New("restore: the name of the old data volume in the restore record is not beside the data directory")
	}
	return nil
}

// OldVolumes lists the old data volumes of the finished restores. A restore that is still open has one that must not be touched, so an open
// restore is an error here: `restore cleanup` and the nightly run are no tool for it.
func (c Config) OldVolumes() ([]OldVolume, error) {
	recs, err := records(c.Ops)
	if err != nil {
		return nil, err
	}
	var out []OldVolume
	for _, r := range recs {
		if r.st.FinishedAt == "" {
			return nil, ErrRestoreOpen
		}
		if _, err := time.Parse(time.RFC3339, r.st.FinishedAt); err != nil {
			return nil, errors.New("restore: restore.json holds a finished_at that is not a time, which keeps the restore open")
		}
		if r.st.PreRestore == "" {
			continue
		}
		if err := checkOldName(c.Host.DataDir(), r.st.PreRestore); err != nil {
			return nil, err
		}
		v := OldVolume{Path: r.st.PreRestore, record: r}
		if t, err := time.Parse(time.RFC3339, r.st.StoppedAt); err == nil {
			v.EndsAt = t.Add(OldVolumeKeep)
		}
		fi, err := os.Lstat(r.st.PreRestore)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			v.Gone = true
		case err != nil:
			return nil, err
		case !fi.IsDir():
			// A link or a file under that name is not the data directory this tool moved: RemoveAll would follow nothing, but it is not ours to remove.
			return nil, fmt.Errorf("restore: %s is not a directory", filepath.Base(r.st.PreRestore))
		}
		out = append(out, v)
	}
	return out, nil
}

// CleanupOldVolumes removes the old data volumes of finished restores. With now true (the command `restore cleanup`) it removes every one that
// is there; with now false (the nightly run) only those past their seven days. A volume with no stop time is never due to the nightly run: a
// record that does not say when the services stopped has no clock to be old by, and waiting is the safe side. Removal is `os.RemoveAll`, so a
// run that was killed halfway is finished by the next one, and the record is then marked so that the page stops warning (it asks the disk).
func (c Config) CleanupOldVolumes(ctx context.Context, now bool) (CleanupReport, error) {
	var rep CleanupReport
	vols, err := c.OldVolumes()
	if err != nil {
		return rep, err
	}
	at := c.Now()
	seen := map[string]bool{} // two records that name one directory remove it once
	for _, v := range vols {
		if v.Gone {
			continue
		}
		if !now && (v.EndsAt.IsZero() || at.Before(v.EndsAt)) {
			rep.Kept = append(rep.Kept, v)
			continue
		}
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		if err := os.RemoveAll(v.Path); err != nil {
			return rep, fmt.Errorf("restore: removing the old data volume %s: %w", filepath.Base(v.Path), err)
		}
		if !seen[v.Path] {
			rep.Removed = append(rep.Removed, v.Path)
			seen[v.Path] = true
		}
		st := v.record.st
		st.PreRestoreRemovedAt = stamp(at)
		if err := Save(v.record.path, st); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

// StageMaxAge is how long a tenant-stage file may stand. A restore tenant run loads and removes its file within minutes; one that is a day old
// is what a killed run left, and it holds a tenant's rows in plain text.
const StageMaxAge = 24 * time.Hour

// SweepStageFiles removes files that are at least minAge old: the nightly run passes StageMaxAge, and the start of a run that holds the host lock passes 0, since nothing else can be writing one then. It removes the plain staging dumps of `restore tenant` that a killed run left in the ops directory (13.4 item 4), and the
// plain restore copies that were left in the ClickHouse backup volume (the dir may be "" when there is none). Only names this tool makes, as
// regular files, only when older than StageMaxAge; the caller holds the host lock, so no run is writing one.
func SweepStageFiles(ops, chBackups string, now time.Time, minAge time.Duration) (removed int, err error) {
	var errs []error
	for _, g := range []struct{ dir, glob string }{{ops, "tenant-stage-*.sql"}, {chBackups, "restore-*.zip"}} {
		if g.dir == "" {
			continue
		}
		paths, gerr := filepath.Glob(filepath.Join(g.dir, g.glob))
		if gerr != nil {
			errs = append(errs, gerr)
			continue
		}
		for _, p := range paths {
			fi, serr := os.Lstat(p)
			if serr != nil || !fi.Mode().IsRegular() || (minAge > 0 && now.Sub(fi.ModTime()) < minAge) {
				continue
			}
			if rerr := os.Remove(p); rerr != nil {
				errs = append(errs, rerr)
				continue
			}
			removed++
		}
	}
	return removed, errors.Join(errs...)
}

// SweepBaseTars removes the plain tar that step 3 of a restore (or the recovery of a scratch) opens beside the data directory and that a killed
// run left: `.base-*.tar` in the parent of dataDir. It holds a whole database in plain text, so the next start removes it (13.2 X6). The
// caller holds the host lock, so no run is writing one.
func SweepBaseTars(dataDir string) (removed int, err error) {
	paths, err := filepath.Glob(filepath.Join(filepath.Dir(dataDir), ".base-*.tar"))
	if err != nil {
		return 0, err
	}
	var errs []error
	for _, p := range paths {
		if fi, serr := os.Lstat(p); serr != nil || !fi.Mode().IsRegular() {
			continue
		}
		if rerr := os.Remove(p); rerr != nil {
			errs = append(errs, rerr)
			continue
		}
		removed++
	}
	return removed, errors.Join(errs...)
}

// scratchSweeper is a Host that can remove the scratch databases and the staging schema of a killed run (RealHost.SweepScratch).
type scratchSweeper interface {
	SweepScratch(ctx context.Context) error
}

// SweepScratch is the nightly part of C1-r1-8: the plain copies of the whole database that a killed `restore tenant` or rehearsal left. An open
// restore owns the recovery container and the feed, so it is left alone and ErrRestoreOpen is answered; a Host that has no scratch (a test's) does
// nothing. The host lock is held by the caller.
func SweepScratch(ctx context.Context, ops string, h Host) error {
	sw, ok := h.(scratchSweeper)
	if !ok {
		return nil
	}
	st, err := Load(Path(ops))
	switch {
	case errors.Is(err, ErrNoRestore):
	case err != nil:
		return err
	case st.FinishedAt == "":
		return ErrRestoreOpen
	}
	return sw.SweepScratch(ctx)
}
