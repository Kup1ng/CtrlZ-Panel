package backup

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// The free-space guards (p7-admin-ops 9.2, 9.5; P7B0-r1-3). A backup that fills the disk it writes to stops the database it protects (the
// staging volume and the repository share a disk with the data directory on a one-disk host), and the alert of 9.5 comes too late. So a run
// that needs room checks it first and ends with ErrNoSpace, which the page shows as a failed run and `backup_disk` as a warning. Nothing
// inside the retention is deleted to make room (9.5).
const (
	// MinFreeBytes is the room that always stays: the catalog, the state files and the next segments.
	MinFreeBytes = 256 << 20
	// QueueFreeFloor is the share of the queue's disk under which the WAL run stops the queue (percent).
	QueueFreeFloor = 5
)

func (e *Env) free(path string) (free, total uint64, ok bool, err error) {
	if e.Disk == nil {
		return 0, 0, false, nil
	}
	free, total, err = e.Disk(path)
	return free, total, err == nil, err
}

func megabytes(b uint64) string { return strconv.FormatUint(b>>20, 10) + " MB" }

// guardRepo refuses a run that would leave the repository's disk with less than need plus MinFreeBytes.
func (e *Env) guardRepo(need uint64) error {
	free, _, ok, err := e.free(e.Paths.Repo)
	if err != nil {
		return fmt.Errorf("backup: the free space of the repository cannot be read: %w", err)
	}
	if ok && free < need+MinFreeBytes {
		return fmt.Errorf("%w: the repository has %s free, the run needs %s", ErrNoSpace, megabytes(free), megabytes(need+MinFreeBytes))
	}
	return nil
}

// newestObjectSize is the size of the newest object of a directory of the repository, times 1.2: the best guess of the next one.
func (e *Env) newestObjectSize(dir string) uint64 {
	ents, err := os.ReadDir(filepath.Join(e.Paths.Repo, dir))
	if err != nil {
		return 0
	}
	var names []string
	for _, ent := range ents {
		if ent.Type().IsRegular() && !isTemp(ent.Name()) {
			names = append(names, ent.Name())
		}
	}
	if len(names) == 0 {
		return 0
	}
	sort.Strings(names)
	st, err := os.Stat(filepath.Join(e.Paths.Repo, dir, names[len(names)-1]))
	if err != nil || st.Size() < 0 {
		return 0
	}
	return uint64(st.Size()) / 5 * 6
}

// guardBase is the check before pg_basebackup: the staging volume must hold the whole cluster (plus a tenth for the WAL it streams), and the
// repository must hold an object as big as the last one.
func (e *Env) guardBase(ctx context.Context) error {
	if e.Disk == nil {
		return nil
	}
	rows, err := e.PG.Query(ctx, "SELECT coalesce(sum(pg_database_size(oid)), 0) FROM pg_catalog.pg_database")
	if err != nil || len(rows) != 1 || len(rows[0]) != 1 {
		return fmt.Errorf("backup: the size of the cluster cannot be read")
	}
	size, perr := strconv.ParseUint(strings.TrimSpace(rows[0][0]), 10, 64)
	if perr != nil {
		return fmt.Errorf("backup: the size of the cluster is not a number")
	}
	need := size + size/10
	free, _, ok, err := e.free(e.Paths.Staging)
	if err != nil {
		return fmt.Errorf("backup: the free space of the staging volume cannot be read: %w", err)
	}
	if ok && free < need+MinFreeBytes {
		return fmt.Errorf("%w: the staging volume has %s free, the base needs %s", ErrNoSpace, megabytes(free), megabytes(need+MinFreeBytes))
	}
	return e.guardRepo(e.newestObjectSize("base"))
}

// queueFull says whether the disk of the WAL queue is under its floor. The WAL run then asks archive.sh to stop keeping segments (the
// `.gap` file), which closes the recovery window with a gap line and a new base, instead of letting the queue fill the disk and stop
// PostgreSQL's own writes (P7B0-r1-3). A disk that cannot be read is not full: the guard is a brake, not a gate.
func (e *Env) queueFull() bool {
	free, total, ok, err := e.free(e.Paths.WALArchive)
	if err != nil || !ok || total == 0 {
		return false
	}
	return free < MinFreeBytes || free*100 < total*QueueFreeFloor
}

// guardDisk is guardRepo for any other disk a run writes to: the plain copy of a ClickHouse BACKUP lands on the Docker disk, which holds
// the databases themselves, so a full one stops PostgreSQL and ClickHouse and not only the backup.
func (e *Env) guardDisk(path string, need uint64, what string) error {
	free, _, ok, err := e.free(path)
	if err != nil {
		return fmt.Errorf("backup: the free space of %s cannot be read: %w", what, err)
	}
	if ok && free < need+MinFreeBytes {
		return fmt.Errorf("%w: %s has %s free, the run needs %s", ErrNoSpace, what, megabytes(free), megabytes(need+MinFreeBytes))
	}
	return nil
}
