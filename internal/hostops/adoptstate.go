package hostops

// The state file of `ctrlz adopt` (P7 panel conversion 6.4): /var/lib/ctrlz-ops/adopt.json, root only. AdoptStore is its one writer and
// DecideAdopt is the decision table. Every command of the run reads the same verdict, so that the job, the way back, `status` and the
// refusal of other commands cannot come to different answers about one file.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
)

// AdoptState is adopt.json. It is the record of the conversion and is never deleted. It holds words, counts, hashes and the addresses of
// the nodes: no secret, and no address of a user. Code is a closed word and not an error text, because an error text is where a
// connection string or a client's address would slip in.
type AdoptState struct {
	Run           string `json:"run"`
	Release       string `json:"release"`
	ArchiveSHA256 string `json:"archive_sha256"`
	OldCommit     string `json:"old_commit"`
	StartedAt     string `json:"started_at"`
	// StoppedAt is written before the first stop of the old stack (6.3 step 4). While it is empty the old stack was never touched.
	StoppedAt string `json:"stopped_at"`
	// Step is the step of 6.3 the run is in. It is for `status`; what was moved is asked of the disk and not of this file.
	Step int `json:"step"`
	// Peers are the addresses the nodes dial from (7).
	Peers        []string         `json:"peers"`
	Counts       map[string]int64 `json:"counts"`
	HubPin       string           `json:"hub_pin"`
	AuditHead    string           `json:"audit_head"`
	SchemaSHA256 string           `json:"schema_sha256"`
	Drift        []string         `json:"drift"`
	// Result is empty while the run goes on, then hostlock.AdoptAdopted (the commit) or hostlock.AdoptReverted. It never changes again.
	Result      string `json:"result"`
	Code        string `json:"code"`
	FinishedAt  string `json:"finished_at"`
	RemoveAfter string `json:"remove_after"`
	RemovedAt   string `json:"removed_at"`
	NotePending bool   `json:"note_pending"`
	BelowFloor  bool   `json:"below_floor"`
}

// DefaultAdoptDir holds adopt.json, beside restore.json.
const DefaultAdoptDir = "/var/lib/ctrlz-ops"

const (
	// adoptLockFile serialises the writer's read and write. The job and the way back also hold the host lock; this one is there so
	// that "the result never changes" does not depend on every caller remembering it.
	adoptLockFile = "adopt.lock"
	adoptLockWait = 30 * time.Second
	// adoptReserveFile is room put by on the disk for the writes that end a run. With the old stack untouched the way back moves nothing
	// (10 step 2) and so frees nothing, and the gate opens only on the written result: without the room, a disk that filled after the gate
	// closed would keep a healthy panel shut until a person freed it. A disk that fills after the commit would likewise keep the run open
	// for want of finished_at. Begin makes it, such a write takes it when it fails without, and the finish removes it.
	adoptReserveFile  = "adopt.reserve"
	adoptReserveBytes = 64 << 10
	// adoptStamp names the copy of an earlier run: no colon, so the name is plain on every file system.
	adoptStamp = "20060102T150405Z"
)

var (
	// ErrAlreadyAdopted is Begin's refusal after a run that succeeded: the conversion is not repeated (6.4).
	ErrAlreadyAdopted = errors.New("hostops: the panel is adopted already")
	// ErrAdoptDecided is a write that would change a run which has its result: one of the two ends, never the other after it.
	ErrAdoptDecided = errors.New("hostops: the adopt run has its result and this write would change it")
	// ErrAdoptNoState is an Update with no file to update.
	ErrAdoptNoState = errors.New("hostops: there is no adopt.json")
	// ErrAdoptDamaged is a file the writer will not touch.
	ErrAdoptDamaged = errors.New("hostops: adopt.json can not be read or holds an unknown state")
	// ErrAdoptCopyLost comes from Salvage after the record is written: only the copy of the damaged file could not be kept. The caller
	// says so in the journal and goes on.
	ErrAdoptCopyLost = errors.New("hostops: the record is written, but no copy of the damaged adopt.json could be kept")
)

var (
	adoptCodeRe = regexp.MustCompile(`^[a-z0-9_]{0,64}$`)
	adoptKeyRe  = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	adoptHashRe = regexp.MustCompile(`^([0-9a-f]{64})?$`)
)

// AdoptStore reads and writes adopt.json under Dir.
type AdoptStore struct {
	Dir string

	// The test seams: another lock where flock is not there, and a failure between the flush of the new bytes and the rename, which
	// is where a crash of a write leaves the old file. beforeRename is that of adopt.json, beforeCopy that of a kept copy.
	lock         func(context.Context) (func(), error)
	beforeRename func(tmp string) error
	beforeCopy   func(tmp string) error
}

// Path is the state file.
func (s AdoptStore) Path() string { return filepath.Join(s.Dir, hostlock.AdoptFileName) }

// AdoptFound is what stands at the state file's place.
type AdoptFound struct {
	Path string
	// Exists says something is at the name, readable or not.
	Exists bool
	// Finished is the open rule of 6.4, turned round: the file says the run has reached one of its ends and is done.
	Finished bool
	// State is what the file holds. It is zero when Problem is set.
	State AdoptState
	// Problem says why the file does not read, in fixed words: the bytes of a damaged file are not quoted.
	Problem error
}

// Load reads the file. It never fails: a file that can not be read is a finding of its own, and it counts as open.
func (s AdoptStore) Load() AdoptFound {
	f, _ := s.load()
	return f
}

func (s AdoptStore) load() (AdoptFound, []byte) {
	f := AdoptFound{Path: s.Path()}
	b, err := hostlock.ReadAdoptFile(f.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	}
	f.Exists = true
	if err != nil {
		f.Problem = errors.New("it can not be read")
		return f, nil
	}
	_, finished, known := hostlock.AdoptStanding(b)
	f.Finished = finished
	var st AdoptState
	switch {
	case json.Unmarshal(b, &st) != nil:
		f.Problem = errors.New("it is not the JSON of an adopt run")
	case !known:
		f.Problem = errors.New("it holds an unknown state")
	case !finished && (st.Run == "" || st.StartedAt == ""):
		// "{}" or "null" parses. No run of this tool wrote it.
		f.Problem = errors.New("it names no run")
	default:
		f.State = st
	}
	return f, b
}

// AdoptAction is what is to be done about the file.
type AdoptAction string

const (
	// AdoptNothing: no run is open. The back unit disables itself and ends with 0.
	AdoptNothing AdoptAction = "nothing"
	// AdoptFinish: the run has its result and its finish was cut. That end is finished, never the other one (9, 10 step 9).
	AdoptFinish AdoptAction = "finish"
	// AdoptRevert: the way back of 10.
	AdoptRevert AdoptAction = "revert"
	// AdoptAskPerson: move nothing.
	AdoptAskPerson AdoptAction = "ask"
)

// AdoptVerdict is the answer of the decision table.
type AdoptVerdict struct {
	// Open is the rule of the file alone, the one hostlock.RestoreOpen holds: it is there and not finished. A caller that is about to
	// begin a run asks for AdoptNothing instead, which also sees a boot rule whose file is gone.
	Open   bool
	Action AdoptAction
	// Result is the end to finish, with AdoptFinish.
	Result string
	// OldUntouched says the way back has nothing to move: a file that reads has no stopped_at, so it goes to step 9 (10 step 2).
	OldUntouched bool
	// Say is one plain sentence for the journal and `status`, and Command the command a person runs, when there is one.
	Say     string
	Command string
}

// DecideAdopt is the decision table of 6.4 over what was found at the file's place and whether the boot rule
// (docker.service.d/ctrlz-adopt.conf) is there. It reads and changes nothing.
func DecideAdopt(f AdoptFound, bootRule bool) AdoptVerdict {
	v := AdoptVerdict{Open: f.Exists && !f.Finished}
	switch {
	case !f.Exists && !bootRule:
		v.Action = AdoptNothing
		v.Say = "no adopt run is recorded"
	case f.Finished:
		v.Action = AdoptNothing
		v.Say = "the adopt run is finished"
		if f.State.Result != "" {
			v.Say += " (" + f.State.Result + ")"
		}
	case f.Exists && f.Problem == nil && f.State.Result != "":
		v.Action, v.Result, v.Command = AdoptFinish, f.State.Result, hostlock.AdoptStatusCommand
		v.Say = fmt.Sprintf("the run ended as %s and its finish was cut: the back unit finishes that end and never the other one", f.State.Result)
	case f.Exists && f.Problem == nil:
		v.Action, v.Command = AdoptRevert, hostlock.AdoptBackCommand
		v.OldUntouched = f.State.StoppedAt == ""
		v.Say = "an adopt run is open and has no result: the way back brings the old panel"
	case bootRule:
		// While the boot rule is there nobody has been let in, so going back is safe.
		v.Action, v.Command = AdoptRevert, hostlock.AdoptBackCommand
		why := "is gone"
		if f.Exists {
			why = "is damaged (" + f.Problem.Error() + ")"
		}
		v.Say = fmt.Sprintf("%s %s and the boot rule is still there, so nobody has been let in: the way back brings the old panel", f.Path, why)
	default:
		// This file may be read months later, when `adopt cleanup` has removed the copy of the tool, so the installed tool is named.
		v.Action, v.Command = AdoptAskPerson, hostlock.AdoptInstalledStatusCommand
		v.Say = fmt.Sprintf("%s is damaged (%s), so it counts as open, and there is no boot rule: nothing is moved. A person looks which "+
			"panel runs and then moves the file aside (mv -n %s %s.damaged)", f.Path, f.Problem, f.Path, f.Path)
	}
	return v
}

// Begin writes the file of a new run, which opens it (6.3 step 2). The file of an earlier, finished run is kept beside it as
// adopt-<started_at>.json. It refuses after a run that adopted the panel, and unless the decision table says there is nothing to do:
// while the file counts as open, and while bootRule is there with no file. A file lost in the middle of a run leaves a half converted
// host behind that rule, and a new run written over it would have no stopped_at: its way back would move nothing and open the gate.
func (s AdoptStore) Begin(ctx context.Context, st AdoptState, bootRule bool) error {
	if st.Result != "" || st.FinishedAt != "" || st.StoppedAt != "" || st.RemoveAfter != "" || st.RemovedAt != "" {
		return errors.New("hostops: a new adopt run has no result, no stop and no end")
	}
	return s.locked(ctx, func() error {
		f, old := s.load()
		if v := DecideAdopt(f, bootRule); v.Action != AdoptNothing {
			if f.Exists {
				return &hostlock.AdoptOpenError{Path: f.Path, Unknown: f.Problem != nil}
			}
			return fmt.Errorf("%w: %s", ErrAdoptRunOpen, v.Say)
		}
		if f.Exists {
			result, _, _ := hostlock.AdoptStanding(old)
			if result == hostlock.AdoptAdopted {
				return ErrAlreadyAdopted
			}
			// A copy and not a rename: adopt.json is then never missing, only replaced in one step.
			name := "adopt-unknown"
			if t, err := time.Parse(time.RFC3339, f.State.StartedAt); err == nil {
				name = "adopt-" + t.UTC().Format(adoptStamp)
			}
			if err := s.keepAside(name, old); err != nil {
				return err
			}
		}
		// Before the write that opens the run: a disk with no room for this opens none.
		if err := s.writeReserve(); err != nil {
			return err
		}
		return s.write(st)
	})
}

// Update changes the file of the run. change gets a copy of what the file holds. The writer keeps what the table rests on: the run and
// its start never change, stopped_at is written once, the result is written once (so the deadline and the commit can not both win), and
// after it only the fields of the finish and of cleanup move. An error after the rename leaves the new file in place, so a caller reads
// again before it concludes that nothing was written.
func (s AdoptStore) Update(ctx context.Context, change func(*AdoptState)) (AdoptState, error) {
	var next AdoptState
	err := s.locked(ctx, func() error {
		f, b := s.load()
		switch {
		case !f.Exists:
			return ErrAdoptNoState
		case f.Problem != nil:
			return fmt.Errorf("%w: %v", ErrAdoptDamaged, f.Problem)
		}
		old := f.State
		// A second decode and not a copy of the struct: change must not reach the maps and slices of what it is compared with.
		if err := json.Unmarshal(b, &next); err != nil {
			return ErrAdoptDamaged
		}
		change(&next)
		if next.Run != old.Run || next.StartedAt != old.StartedAt {
			return errors.New("hostops: the run and its start never change")
		}
		if old.StoppedAt != "" && next.StoppedAt != old.StoppedAt {
			return errors.New("hostops: stopped_at is written once")
		}
		if old.Result != "" && !sameDecided(old, next) {
			return ErrAdoptDecided
		}
		if f.Finished && next.FinishedAt != old.FinishedAt {
			return ErrAdoptDecided
		}
		if err := s.write(next); err != nil {
			return err
		}
		if next.FinishedAt != "" {
			// The run is over and nothing needs the room any more. A file that stays is no reason to call a write that happened failed.
			s.dropReserve()
		}
		return nil
	})
	if err != nil {
		return AdoptState{}, err
	}
	return next, nil
}

// Salvage is the last write of a way back whose file is damaged or gone (10 step 9 with 6.4): the way back found what to do by the names
// on the disk, and records that it went back. It refuses without the boot rule, where nothing is moved, and over a file that reads, which
// Update owns. A damaged file whose bytes can be read is kept beside as adopt-damaged.json, on a full disk with the room put by. The copy
// is for whoever looks into the damage, and the gate opens on the record: a copy that fails does not stop the write (ErrAdoptCopyLost).
func (s AdoptStore) Salvage(ctx context.Context, st AdoptState, bootRule bool) error {
	if st.Result != hostlock.AdoptReverted || st.FinishedAt != "" {
		return errors.New("hostops: only the way back writes over a lost adopt.json, and its finish follows")
	}
	return s.locked(ctx, func() error {
		f, old := s.load()
		if v := DecideAdopt(f, bootRule); v.Action != AdoptRevert || (f.Exists && f.Problem == nil) {
			return errors.New("hostops: adopt.json is not to be written over")
		}
		var lost error
		if old != nil {
			err := s.keepAside("adopt-damaged", old)
			if err != nil && s.dropReserve() {
				err = s.keepAside("adopt-damaged", old)
			}
			if err != nil {
				lost = fmt.Errorf("%w: %w", ErrAdoptCopyLost, err)
			}
		}
		if err := s.write(st); err != nil {
			return err
		}
		return lost
	})
}

// sameDecided says next differs from a decided run only in what the finish (9, 10 step 9) and cleanup still write.
func sameDecided(old, next AdoptState) bool {
	frozen := func(s AdoptState) string {
		s.Step, s.FinishedAt, s.RemoveAfter, s.RemovedAt, s.NotePending = 0, "", "", "", false
		b, err := json.Marshal(s)
		if err != nil {
			return ""
		}
		return string(b)
	}
	a := frozen(old)
	return a != "" && a == frozen(next)
}

func (st AdoptState) check() error {
	if st.Run == "" {
		return errors.New("run is empty")
	}
	if _, err := time.Parse(time.RFC3339, st.StartedAt); err != nil {
		return errors.New("started_at is not a time")
	}
	for _, t := range []string{st.StoppedAt, st.FinishedAt, st.RemoveAfter, st.RemovedAt} {
		if _, err := time.Parse(time.RFC3339, t); t != "" && err != nil {
			return errors.New("a time field is not a time")
		}
	}
	if st.Result != "" && st.Result != hostlock.AdoptAdopted && st.Result != hostlock.AdoptReverted {
		return errors.New("result is not one of the two ends")
	}
	if st.FinishedAt != "" && st.Result == "" {
		return errors.New("a finished run names its result")
	}
	if !adoptCodeRe.MatchString(st.Code) {
		return errors.New("code is not a word")
	}
	if !adoptHashRe.MatchString(st.ArchiveSHA256) || !adoptHashRe.MatchString(st.SchemaSHA256) {
		return errors.New("a hash field is not a SHA-256")
	}
	for _, p := range st.Peers {
		if a, err := netip.ParseAddr(p); err != nil || a.Zone() != "" {
			return errors.New("a peer is not a plain address")
		}
	}
	for k, n := range st.Counts {
		if !adoptKeyRe.MatchString(k) || n < 0 {
			return errors.New("a count is not a name and a number")
		}
	}
	for _, text := range append([]string{st.Run, st.Release, st.OldCommit, st.HubPin, st.AuditHead}, st.Drift...) {
		if len(text) > 512 || strings.ContainsFunc(text, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return errors.New("a text field is long or holds a control character")
		}
	}
	return nil
}

// write replaces the file: a new file, flushed, renamed over the old one, and the directory flushed. The last flush is checked here,
// unlike WriteAtomic's own: the commit of the conversion is this write, and the gate opens on it.
func (s AdoptStore) write(st AdoptState) error {
	if err := st.check(); err != nil {
		return fmt.Errorf("hostops: adopt.json is not written: %w", err)
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if len(b) > hostlock.MaxAdoptBytes {
		return errors.New("hostops: adopt.json is not written: over its limit")
	}
	err = WriteAtomic(s.Dir, hostlock.AdoptFileName, b, 0o600, s.beforeRename)
	// The record of a way back and the write of finished_at get the room that Begin put by. No other write does: a forward write or the
	// commit that fails on a full disk starts the way back, which must find the room still there. The error is not asked whether it is
	// ENOSPC: whatever failed, one more try costs nothing.
	if err != nil && (st.Result == hostlock.AdoptReverted || st.FinishedAt != "") && s.dropReserve() {
		err = WriteAtomic(s.Dir, hostlock.AdoptFileName, b, 0o600, s.beforeRename)
	}
	if err != nil {
		return fmt.Errorf("writing adopt.json: %w", err)
	}
	if err := flushDir(s.Dir); err != nil {
		return fmt.Errorf("flushing the directory of adopt.json: %w", err)
	}
	return nil
}

// writeReserve makes adoptReserveFile. It is written out in full, so that its blocks are really taken, and says what it is to whoever
// finds it.
func (s AdoptStore) writeReserve() error {
	line := []byte("Room for the record of `ctrlz adopt` on a full disk. It goes away with the run.\n")
	data := bytes.Repeat(line, adoptReserveBytes/len(line)+1)[:adoptReserveBytes]
	if err := WriteAtomic(s.Dir, adoptReserveFile, data, 0o600, nil); err != nil {
		return fmt.Errorf("putting room by for adopt.json: %w", err)
	}
	return nil
}

// dropReserve gives the room back and says whether there was any.
func (s AdoptStore) dropReserve() bool {
	if os.Remove(filepath.Join(s.Dir, adoptReserveFile)) != nil {
		return false
	}
	_ = flushDir(s.Dir)
	return true
}

// keepAside writes b under the first free name of name.json, name-2.json and so on. The same bytes are not kept twice: a Begin that was
// cut after the copy repeats it.
func (s AdoptStore) keepAside(name string, b []byte) error {
	for i := 1; i < 100; i++ {
		file := name + ".json"
		if i > 1 {
			file = fmt.Sprintf("%s-%d.json", name, i)
		}
		old, err := os.ReadFile(filepath.Join(s.Dir, file))
		if err == nil {
			if string(old) == string(b) {
				return nil
			}
			continue
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("keeping the earlier adopt.json: %w", err)
		}
		if err := WriteAtomic(s.Dir, file, b, 0o600, s.beforeCopy); err != nil {
			return fmt.Errorf("keeping the earlier adopt.json: %w", err)
		}
		return nil
	}
	return errors.New("hostops: too many kept copies of adopt.json")
}

// locked makes the directory, which the old layout does not have, and runs fn under the writer's lock.
func (s AdoptStore) locked(ctx context.Context, fn func() error) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	// A directory made just now is an entry of its parent, and is as lost as the file without this.
	if err := flushDir(filepath.Dir(s.Dir)); err != nil {
		return err
	}
	if s.lock != nil {
		release, err := s.lock(ctx)
		if err != nil {
			return err
		}
		defer release()
		return fn()
	}
	l, err := hostlock.Acquire(ctx, filepath.Join(s.Dir, adoptLockFile), "ctrlz adopt state", adoptLockWait)
	if err != nil {
		return fmt.Errorf("locking adopt.json: %w", err)
	}
	defer func() { _ = l.Release() }()
	return fn()
}
