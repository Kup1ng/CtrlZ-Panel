package hostcli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// The preflight of `restore full` (p7-admin-ops 9.6, "Preflight" and step 1): disk for the base, memory for the tmpfs, a clock that is not before the catalog,
// and the time the operator types, which 9.7 judges the newest recoverable state by. All of it runs before restore.json is written and before anything stops, so
// a refusal costs nothing. The measuring is behind seams because it reads the machine.

const (
	// staleLimit is D31: the newest state that a run can recover may be this much older than the time typed before `--stale-facts` is needed.
	staleLimit = 30 * time.Minute
	// preflightMemory is the tmpfs of the WAL feed (9.6 step 5).
	preflightMemory = restore.FeedMemory
	// diskGrowth is what the recovered cluster grows by while it replays, on top of the extracted base.
	diskGrowth = 1 << 30
	// plainRatio is how much larger the extracted base is than its object (zstd, then age): a measured PostgreSQL cluster is three to eight times; five is a
	// number that refuses a disk that is plainly too small and is not a promise about the one that is near the line.
	plainRatio = 5
	// plainCopies is how many plain copies of the base step 4 holds at once on the one file system: the tar that extract writes beside the data directory and the
	// tree extracted from it. The tar is removed only after the extraction (run.go extract), so the peak is two, and a disk with one and a half copies free
	// would pass a count of one and fill in step 4, after step 3 moved the old data and `restore abort` is refused (R6-2).
	plainCopies = 2
	// memoryMargin is what the machine needs on top of the feed's tmpfs for the postgres container, the host tool and the system itself: a machine whose total
	// memory is not feed plus margin cannot run a restore however much of it is free, and the preflight can say so before anything stops (C1R-R2-4).
	memoryMargin = 1 << 30
)

// diskNeed is what one file system must have free for a base whose object is size bytes when it holds both plain copies, the tar of the work
// directory and the tree extracted from it: a restore of everything on one disk, and every scratch recovery, whose tree is in the work directory too.
func diskNeed(size int64) uint64 { return uint64(size)*plainRatio*plainCopies + diskGrowth }

// plainSize is the estimate of one plain copy of that base.
func plainSize(size int64) uint64 { return uint64(size) * plainRatio }

// scratchSpace is the check of a scratch recovery (`restore tenant`, the rehearsal) before it extracts: its tar and its data directory are both on
// the disk of the work directory, which is not always the one of the database, and filling the root disk of a running panel would stop it.
func scratchSpace(d PreflightDeps) func(string, catalog.Line) error {
	d = d.withDefaults()
	return func(work string, base catalog.Line) error {
		need := diskNeed(base.Size)
		free, err := d.FreeBytes(existingAncestor(work))
		if err != nil {
			return errors.New("the free disk space of the work directory could not be measured")
		}
		if free < need {
			return fmt.Errorf("disk: %d MiB free below %s where a scratch recovery of this base needs about %d MiB", free>>20, work, need>>20)
		}
		return nil
	}
}

// memoryNote is a warning and not a refusal: the preflight runs while the whole stack holds its memory, and the tmpfs of the WAL feed is mounted only after
// step 2 has stopped it. The hard check of what is free is made at step 5, where the tmpfs is made (restore.RealHost.checkFeedMemory; C1R-SEC-r1-5), and it can
// still refuse there after the data has moved; what the preflight does refuse is a machine whose total memory cannot hold the tmpfs (preflightProblems). "" says nothing.
func memoryNote(d PreflightDeps) string {
	d = d.withDefaults()
	mem, err := d.MemAvailable()
	switch {
	case err != nil:
		return "the available memory could not be measured; it is checked again before the WAL feed is made"
	case mem < preflightMemory:
		return fmt.Sprintf("warning: %d MiB of memory is available while the services run; the tmpfs of the WAL feed needs %d MiB once they have stopped, and step 5 can still refuse, with the old data already moved, if it is not free then", mem>>20, preflightMemory>>20)
	}
	return ""
}

// PreflightDeps measure the machine. A nil field is the real one (restore_preflight_linux.go); off Linux the real ones answer an error, so the build
// compiles and a test passes its own.
type PreflightDeps struct {
	// FreeBytes is the space free on the file system that holds path.
	FreeBytes func(path string) (uint64, error)
	// WorkDir is the work directory of the run (restore.WorkDir), where the tar of the base is written; "" is the one of the real ops directory.
	WorkDir string
	// SameDisk says whether two paths are on one file system, where the two plain copies share the free space.
	SameDisk func(a, b string) bool
	// MemAvailable is the memory a new tmpfs may use.
	MemAvailable func() (uint64, error)
	// MemTotal is the memory the machine has, which no running service changes.
	MemTotal func() (uint64, error)
	// LiveDatabase says whether this server has a database whose state the facts are read from (9.7): the live one, when it answers with the system identifier
	// of the catalog. A fresh cluster made by `install --restore` on a new server is not that database, and its "now" is no newer state of this system
	// (R6-1 of the C1R review). Nil means none: the state is the end of the archived WAL.
	LiveDatabase func() bool
}

func (d PreflightDeps) withDefaults() PreflightDeps {
	if d.FreeBytes == nil {
		d.FreeBytes = realFreeBytes
	}
	if d.WorkDir == "" {
		d.WorkDir = restore.WorkDir(backup.DefaultPaths().Ops)
	}
	if d.SameDisk == nil {
		d.SameDisk = realSameDisk
	}
	if d.MemAvailable == nil {
		d.MemAvailable = realMemAvailable
	}
	if d.MemTotal == nil {
		d.MemTotal = realMemTotal
	}
	if d.LiveDatabase == nil {
		d.LiveDatabase = func() bool { return false }
	}
	return d
}

// preflightProblems lists what stops the run, one sentence each, with numbers and times and no value of the server.
func preflightProblems(p restore.Plan, d PreflightDeps, now, lastWorked time.Time, staleFlag bool) []string {
	d = d.withDefaults()
	var out []string
	// Step 4 writes the plain tar of the base into the work directory and extracts it into the data directory. The two can be two disks (the ops
	// directory is on the root disk, the volumes may be on their own): each then holds one copy, and one disk holds both.
	data := existingAncestor(filepath.Dir(restore.DefaultPGData))
	work := existingAncestor(d.WorkDir)
	need := diskNeed(p.Base.Size)
	apart := !d.SameDisk(data, work)
	if apart {
		need = plainSize(p.Base.Size) + diskGrowth
	}
	if free, err := d.FreeBytes(data); err != nil {
		out = append(out, "the free disk space could not be measured")
	} else if free < need {
		out = append(out, fmt.Sprintf("disk: %d MiB free where the base (line %d) needs about %d MiB for its extraction and the replay; the old data volume is moved aside, not copied", free>>20, p.Base.N, need>>20))
	}
	if apart {
		if free, err := d.FreeBytes(work); err != nil {
			out = append(out, "the free disk space of the work directory could not be measured")
		} else if tar := plainSize(p.Base.Size); free < tar {
			out = append(out, fmt.Sprintf("disk: %d MiB free below %s where the plain tar of the base (line %d) needs about %d MiB", free>>20, d.WorkDir, p.Base.N, tar>>20))
		}
	}
	// A total that cannot be measured is no refusal (the note says so); a total that is measured and too small is one, before anything has stopped.
	if total, err := d.MemTotal(); err == nil && total < preflightMemory+memoryMargin {
		out = append(out, fmt.Sprintf("memory: this machine has %d MiB in all, and the tmpfs of the WAL feed needs %d MiB beside the database and the system (at least %d MiB); a restore needs a bigger machine", total>>20, preflightMemory>>20, (preflightMemory+memoryMargin)>>20))
	}
	switch {
	case lastWorked.IsZero():
		out = append(out, fmt.Sprintf("type when the server last worked: add --last-worked TIME (UTC, such as %s). The newest catalog line is %s", p.Newest.UTC().Format(catalog.TimeLayout), p.Newest.UTC().Format(catalog.TimeLayout)))
	case lastWorked.After(now.Add(time.Minute)):
		out = append(out, "--last-worked is in the future")
	default:
		// The newest state a run can recover: the live database when there is one (its facts are as of now), else the end of the archived WAL (a scratch
		// recovery to it, or the restore itself, which is that state). With --to the same holds, since the facts come from the newest state and not from the target.
		state := p.To
		live := d.LiveDatabase()
		if live {
			state = now
		}
		switch behind := lastWorked.Sub(state); {
		// An archive whose newest segment is dated later than now was written by a clock that ran ahead: its date says nothing about how old
		// its facts are, and reading it as fresh would bring back claims released since without the operator saying so.
		case !live && state.After(now.Add(time.Minute)):
			if !staleFlag {
				out = append(out, fmt.Sprintf("the newest state this run can recover is dated %s, later than the clock of this server: the times of this archive cannot be trusted, so how old its facts are is not known. Say why you go on with --stale-facts REASON (mistake, compromise or a reason of 3 item 4), or check the clock of this server",
					state.UTC().Format(catalog.TimeLayout)))
			}
		case behind > staleLimit && !staleFlag:
			out = append(out, fmt.Sprintf("the newest state this run can recover is %s, %d minutes older than the time you typed (%s): the facts of that state are stale. Say why with --stale-facts REASON (mistake, compromise or a reason of 3 item 4), or check the time",
				state.UTC().Format(catalog.TimeLayout), int(behind/time.Minute), lastWorked.UTC().Format(catalog.TimeLayout)))
		}
	}
	return out
}

// hasFlagPrefix says whether restore.json's flags (or the command line's) hold a flag by its name.
func hasFlagPrefix(flags []string, name string) bool {
	for _, f := range flags {
		if f == name || strings.HasPrefix(f, name+":") {
			return true
		}
	}
	return false
}

// existingAncestor is path, or the nearest directory above it that exists. On a new server the data directory is not there yet (the pgdata volume is made by
// Compose on its first `up`, and `install --restore` skips that), and statfs of a missing path fails: the disk of the file system that will hold it is the one of
// the first ancestor that exists (F3 of the C1R review).
func existingAncestor(path string) string {
	for p := filepath.Clean(path); ; {
		if _, err := os.Stat(p); err == nil {
			return p
		}
		parent := filepath.Dir(p)
		if parent == p {
			return p
		}
		p = parent
	}
}
