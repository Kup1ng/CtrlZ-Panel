package hostcli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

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
	preflightMemory = 2 << 30
	// diskGrowth is what the recovered cluster grows by while it replays, on top of the extracted base.
	diskGrowth = 1 << 30
	// plainRatio is how much larger the extracted base is than its object (zstd, then age): a measured PostgreSQL cluster is three to eight times; five is a
	// number that refuses a disk that is plainly too small and is not a promise about the one that is near the line.
	plainRatio = 5
)

// PreflightDeps measure the machine. A nil field is the real one (restore_preflight_linux.go); off Linux the real ones answer an error, so the build
// compiles and a test passes its own.
type PreflightDeps struct {
	// FreeBytes is the space free on the file system that holds path.
	FreeBytes func(path string) (uint64, error)
	// MemAvailable is the memory a new tmpfs may use.
	MemAvailable func() (uint64, error)
	// LiveDatabase says whether this server has a database whose state the facts are read from (9.7): the live one after step 2.
	LiveDatabase func() bool
}

func (d PreflightDeps) withDefaults() PreflightDeps {
	if d.FreeBytes == nil {
		d.FreeBytes = realFreeBytes
	}
	if d.MemAvailable == nil {
		d.MemAvailable = realMemAvailable
	}
	if d.LiveDatabase == nil {
		d.LiveDatabase = func() bool {
			_, err := os.Stat(filepath.Join(restore.DefaultPGData, "PG_VERSION"))
			return err == nil
		}
	}
	return d
}

// preflightProblems lists what stops the run, one sentence each, with numbers and times and no value of the server.
func preflightProblems(p restore.Plan, d PreflightDeps, now, lastWorked time.Time, staleFlag bool) []string {
	d = d.withDefaults()
	var out []string
	if !p.Newest.IsZero() && now.Before(p.Newest) {
		out = append(out, fmt.Sprintf("the clock of this server (%s) is before the newest catalog line (%s): a restore line written now would be dated before its own chain; set the clock first",
			now.UTC().Format(catalog.TimeLayout), p.Newest.UTC().Format(catalog.TimeLayout)))
	}
	need := uint64(p.Base.Size)*plainRatio + diskGrowth
	if free, err := d.FreeBytes(filepath.Dir(restore.DefaultPGData)); err != nil {
		out = append(out, "the free disk space could not be measured")
	} else if free < need {
		out = append(out, fmt.Sprintf("disk: %d MiB free where the base (line %d) needs about %d MiB for its extraction and the replay; the old data volume is moved aside, not copied", free>>20, p.Base.N, need>>20))
	}
	if mem, err := d.MemAvailable(); err != nil {
		out = append(out, "the available memory could not be measured")
	} else if mem < preflightMemory {
		out = append(out, fmt.Sprintf("memory: %d MiB available where the tmpfs of the WAL feed needs 2048 MiB", mem>>20))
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
		if d.LiveDatabase() {
			state = now
		}
		if behind := lastWorked.Sub(state); behind > staleLimit && !staleFlag {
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
