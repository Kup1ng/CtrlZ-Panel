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
)

// `restore abort --put-data-back` is the way out of a restore that cannot be finished (p7-admin-ops 9.6). From step 3 on `abort` is
// refused and `--resume` does the same work on the same input, so a step that keeps failing would leave the panel down for good. The data
// directory that step 3 moved aside is the newest state the system had: putting it back loses nothing that was written, and leaves out no
// fact, since no fact has to be applied to the data the facts were read from. It is offered until step 8 has finished. What a restore may
// have changed outside the data directory by then is the key lines of step 8, and the undo takes them out again.
//
// The restore stays recorded as open until everything the undo removes is gone, so that a kill leaves no copy of the database that nothing
// knows about (the 45 days of deleted data, and the 7 days of an old volume, D31). Only the start of the services comes after the record
// is closed, and running the command again finishes that.

// discardedMark ends the name of the data directory that a restore built and that is taken out again.
const discardedMark = ".discarded-restore-"

// abortedGlob matches the records of restores that were undone.
const abortedGlob = "restore.*.aborted.json"

// DataReturner is implemented by a Host that can put the data directory of before a restore back.
type DataReturner interface {
	// StopForReturn stops the services, the recovery container of step 6 and postgres: nothing may hold the data directory while it is renamed.
	StopForReturn(ctx context.Context) error
	// ReturnData makes old the data directory again; what is in its place is renamed to discarded first. Called again after a kill it goes on.
	ReturnData(ctx context.Context, old, discarded string) error
	// DropRestoredKeyLines takes out of the live key files the lines that step 8 of the run put back.
	DropRestoredKeyLines(runID string) error
	// RemoveUndone deletes what ReturnData took out, the pinned facts and the feed: the plain copies this restore made.
	RemoveUndone(ctx context.Context, discarded string) error
}

// undoneSweeper is a Host that can remove what an undone restore left on the disk (RealHost).
type undoneSweeper interface {
	SweepUndone() (removed []string, err error)
}

// PutBackRefusal says why the data of an open restore cannot be put back, "" when it can.
func PutBackRefusal(st State) string {
	switch {
	case st.FinishedAt != "":
		return "this restore is finished"
	case st.Step >= 8:
		// The replay went through, and step 9 may have emptied the analytics tables for their set.
		return "the facts are replayed already (step 8): finish with `restore full --resume`"
	case st.PreRestore == "" && st.Step < 3:
		return "no data was moved yet: run `restore abort`"
	case st.PreRestore == "":
		return "this restore moved no data aside, so there is none to put back"
	case st.PreRestoreRemovedAt != "":
		return "the data from before the restore is removed"
	case st.Step >= 3 && (st.Secrets || hasFlag(st.Flags, "secrets")):
		return "step 4 puts the secret files of the backup in place of this server's, and the data from before the restore may not open with them"
	case st.Step >= 3 && st.Release != "":
		return "step 4 moves this server to release " + st.Release + ", and the data from before the restore belongs to the release that ran then"
	}
	return ""
}

func checkDiscardedName(dataDir, name string) error {
	if filepath.Clean(name) != name || filepath.Dir(name) != filepath.Dir(dataDir) || !strings.HasPrefix(filepath.Base(name), filepath.Base(dataDir)+discardedMark) {
		return errors.New("restore: the name of the discarded data in the restore record is not beside the data directory")
	}
	return nil
}

// PutDataBack undoes an open restore: the data of before it goes back, what the restore made is removed, the restore is closed and the
// services start. Its record is kept under another name, for whoever looks into why the restore could not finish.
func (c Config) PutDataBack(ctx context.Context) error {
	st, err := Load(Path(c.Ops))
	if errors.Is(err, ErrNoRestore) {
		// An undo that closed its record and was stopped before the services were up is finished here.
		return c.finishUndo(ctx)
	}
	if err != nil {
		return err
	}
	if why := PutBackRefusal(st); why != "" {
		return errors.New("restore: the data cannot be put back: " + why)
	}
	r, ok := c.Host.(DataReturner)
	if !ok {
		return fmt.Errorf("restore: the data cannot be put back: %w", ErrNotBuilt)
	}
	dir := c.Host.DataDir()
	if err := checkOldName(dir, st.PreRestore); err != nil {
		return err
	}
	if st.PutBack != "" {
		if err := checkDiscardedName(dir, st.PutBack); err != nil {
			return err
		}
	} else if _, err := os.Lstat(st.PreRestore); err != nil && (!errors.Is(err, fs.ErrNotExist) || st.Step >= 3) {
		// Looked for before anything stops. Before step 3 has finished a missing directory means that the move never happened.
		return fmt.Errorf("restore: the data from before the restore is not at %s, so nothing is changed: %w", st.PreRestore, err)
	}
	if err := r.StopForReturn(ctx); err != nil {
		return err
	}
	// Saved before the first rename, and from here on `--resume` is refused: the data directory no longer is what the steps left.
	if st.PutBack == "" {
		st.PutBack = dir + discardedMark + c.Now().UTC().Format("20060102T150405Z")
		if err := Save(Path(c.Ops), st); err != nil {
			return err
		}
	}
	if err := r.ReturnData(ctx, st.PreRestore, st.PutBack); err != nil {
		return err
	}
	// Step 8 writes into the live key files before it is recorded as finished, so a step 8 that failed may have left retired keys there.
	// A line that cannot be taken out does not keep the panel down: the data is back, and the operator is told which line it is.
	if err := r.DropRestoredKeyLines(st.RunID); err != nil {
		c.say("restore: a key line that this restore had put back is still in its key file (%v). Take it out by hand (AUTH 8.4): the data from before the restore does not need it", err)
	}
	c.removeUndone(ctx, r, st.PutBack)
	// Closed before the services start, as an abort is: from here on this is an ordinary system with its own data.
	record := filepath.Join(c.Ops, "restore."+c.Now().UTC().Format("20060102T150405Z")+".aborted.json")
	if err := os.Rename(Path(c.Ops), record); err != nil {
		return err
	}
	return c.startUndone(ctx, record, st)
}

// finishUndo starts the services of the newest undo whose record says they never came up. Without one there is no restore to speak of.
func (c Config) finishUndo(ctx context.Context) error {
	records, err := filepath.Glob(filepath.Join(c.Ops, abortedGlob))
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return ErrNoRestore
	}
	sort.Strings(records) // the names hold the time, so the last one is the newest
	record := records[len(records)-1]
	st, err := Load(record)
	if err != nil {
		return err
	}
	if st.PutBack == "" || st.UndoneAt != "" {
		return ErrNoRestore
	}
	r, ok := c.Host.(DataReturner)
	if !ok {
		return fmt.Errorf("restore: the data cannot be put back: %w", ErrNotBuilt)
	}
	if err := checkDiscardedName(c.Host.DataDir(), st.PutBack); err != nil {
		return err
	}
	c.removeUndone(ctx, r, st.PutBack)
	return c.startUndone(ctx, record, st)
}

// removeUndone removes the plain copies of the undone restore. A failure is told and does not stop the start of the services: the nightly
// run and `restore cleanup` try again (SweepUndone).
func (c Config) removeUndone(ctx context.Context, r DataReturner, discarded string) {
	if err := r.RemoveUndone(ctx, discarded); err != nil {
		c.say("restore: what the restore made was not all removed (%v); `restore cleanup` and the nightly run try again", err)
	}
}

// startUndone starts the services of an undone restore and marks its record. Until the mark is there, `--put-data-back` starts them again.
func (c Config) startUndone(ctx context.Context, record string, st State) error {
	if err := c.Host.StartServices(ctx); err != nil {
		return fmt.Errorf("the data is back and the restore is undone, but %w: run `restore abort --put-data-back` again to start them", err)
	}
	st.UndoneAt = stamp(c.Now())
	if err := Save(record, st); err != nil {
		c.say("restore: the services are up, but the record of the undo could not be marked (%v)", err)
	}
	return nil
}

func (c Config) say(format string, a ...any) {
	if c.Out != nil {
		fmt.Fprintf(c.Out, format+"\n", a...)
	}
}

// SweepUndone removes what an undo could not: the data directory a restore built and the pinned facts, both copies of the database in plain
// text. It also takes the facts that a plain `abort` leaves when the services do not start. An open restore still needs both, so it answers
// ErrRestoreOpen. A Host that keeps nothing on disk (a test's) does nothing. The
// caller holds the host lock.
func SweepUndone(ops string, h Host) (removed []string, err error) {
	sw, ok := h.(undoneSweeper)
	if !ok {
		return nil, nil
	}
	st, err := Load(Path(ops))
	switch {
	case errors.Is(err, ErrNoRestore):
	case err != nil:
		return nil, err
	case st.FinishedAt == "":
		return nil, ErrRestoreOpen
	}
	return sw.SweepUndone()
}

// StopForReturn implements DataReturner.
func (h *RealHost) StopForReturn(ctx context.Context) error {
	for _, v := range []string{"svc-stop", "recover-stop", "pg-stop"} {
		if _, err := h.verb(ctx, v); err != nil {
			return err
		}
	}
	return nil
}

// ReturnData implements DataReturner. It looks before every rename, so a run killed between the two is finished by the next one.
func (h *RealHost) ReturnData(_ context.Context, old, discarded string) error {
	if err := checkOldName(h.PGData, old); err != nil {
		return err
	}
	if err := checkDiscardedName(h.PGData, discarded); err != nil {
		return err
	}
	// As in PlanMoveAside: the level above the data directory is inside a volume that a container writes, and a link it left there would
	// make the renames work on a directory of the host.
	if err := requireDir(filepath.Dir(h.PGData)); err != nil {
		return err
	}
	there := func(p string) (bool, error) {
		if err := requireDir(p); errors.Is(err, fs.ErrNotExist) {
			return false, nil
		} else if err != nil {
			return false, err
		}
		return true, nil
	}
	oldThere, err := there(old)
	if err != nil {
		return err
	}
	dataThere, err := there(h.PGData)
	if err != nil {
		return err
	}
	if !oldThere {
		if dataThere {
			return nil // returned already
		}
		return fmt.Errorf("neither the data directory %s nor %s exists", h.PGData, old)
	}
	if dataThere {
		if discThere, err := there(discarded); err != nil {
			return err
		} else if discThere {
			// A service was started between the two renames and made a data directory. Which one to keep is not guessed.
			return fmt.Errorf("a data directory is in place at %s and %s exists too: move %s away by hand, then run this again", h.PGData, discarded, h.PGData)
		}
		if err := os.Rename(h.PGData, discarded); err != nil {
			return err
		}
	}
	if err := os.Rename(old, h.PGData); err != nil {
		return err
	}
	return syncDir(filepath.Dir(h.PGData))
}

// RemoveUndone implements DataReturner. Each part is tried whatever the others say.
func (h *RealHost) RemoveUndone(ctx context.Context, discarded string) error {
	var dirErr error
	if dirErr = checkDiscardedName(h.PGData, discarded); dirErr == nil {
		dirErr = os.RemoveAll(discarded)
	}
	_, feedErr := h.verb(ctx, "feed-remove")
	// The plain tar of the base that a step 4 killed in the middle left: no resume comes after an undo, so nothing else would remove it soon.
	_, tarErr := SweepBaseTars(h.WorkDir())
	return errors.Join(dirErr, h.removeFacts(""), feedErr, tarErr)
}

// SweepUndone implements undoneSweeper. Only directories under the name this tool gives are removed, and only beside the data directory.
func (h *RealHost) SweepUndone() (removed []string, err error) {
	parent := filepath.Dir(h.PGData)
	var errs []error
	switch derr := requireDir(parent); {
	case errors.Is(derr, fs.ErrNotExist): // a server whose database never ran
	case derr != nil:
		errs = append(errs, derr)
	default:
		ents, rerr := os.ReadDir(parent)
		errs = append(errs, rerr)
		for _, e := range ents {
			p := filepath.Join(parent, e.Name())
			// A link or a file under such a name is not what this tool made.
			if !e.IsDir() || checkDiscardedName(h.PGData, p) != nil {
				continue
			}
			if rerr := os.RemoveAll(p); rerr != nil {
				errs = append(errs, rerr)
				continue
			}
			removed = append(removed, p)
		}
	}
	// With no restore open a pinned facts file is what a restore left; it is as secret as a base.
	if err := h.removeFacts(""); err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	if _, err := SweepBaseTars(h.WorkDir()); err != nil {
		errs = append(errs, err)
	}
	return removed, errors.Join(errs...)
}

var (
	_ DataReturner  = (*RealHost)(nil)
	_ undoneSweeper = (*RealHost)(nil)
)
