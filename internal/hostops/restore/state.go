package restore

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// State is restore.json (9.6). While it has no finished_at a restore is open, and hostlock.RestoreOpen makes every typed command refuse
// to start services (p6-ops 9.7). It is rewritten whole, through a temporary name and a rename, after every step, so a killed run
// leaves the last whole state and `restore full` goes on from it.
type State struct {
	Version   int    `json:"version"`
	StartedAt string `json:"started_at"`
	// Step is the number of the last step that finished (1 to 10).
	Step  int      `json:"step"`
	To    string   `json:"to,omitempty"`
	Flags []string `json:"flags,omitempty"`
	// Timeline is the timeline chosen to restore from (step 1) and Parent is its own parent. NewTimeline is the one the promotion made
	// (step 6): the restore line names it, with Timeline as its parent.
	Timeline    int `json:"timeline"`
	Parent      int `json:"parent"`
	NewTimeline int `json:"new_timeline,omitempty"`
	// BaseName is the object of the chosen base, so a resumed run extracts the same one even if retention ran in between.
	BaseName string `json:"base_name"`
	BaseLine int64  `json:"base_line"`
	// Point says step 1 planned the point restore of that base (Plan.Point). A resume plans the same, whatever WAL the drain of step 3
	// archived since.
	Point bool `json:"point,omitempty"`
	// WALEnd is the last WAL segment step 1 proved and listed. The drain of step 3 adds lines after it, and a hole among those ends a
	// recovery to the end of the WAL but must not refuse the resume of a restore whose data has moved. An older restore.json has none.
	WALEnd string `json:"wal_end,omitempty"`
	// Repo is the `--repo DIR` of the run when that is not the server's own repository, or "". A resume without it would feed recovery
	// from the server's repository, which is what the operator said not to read.
	Repo string `json:"repo,omitempty"`
	// PreRestore is where the data directory of the stopped system was moved to (step 3), or "" when there was none.
	PreRestore string `json:"pre_restore,omitempty"`
	// PreRestoreRemovedAt is when `restore cleanup` or the nightly run removed that directory (9.6 step 3).
	PreRestoreRemovedAt string `json:"pre_restore_removed_at,omitempty"`
	StoppedAt           string `json:"stopped_at,omitempty"`
	PromotedAt          string `json:"promoted_at,omitempty"`
	ForkLSN             string `json:"fork_lsn,omitempty"`
	// LastCommit is the time of the newest commit that a recovery to a time replayed (step 6), "" when not known.
	LastCommit string `json:"last_commit,omitempty"`
	// HeadID, CutHeadID and CutHeadHash are what step 8 learned from the audit chain, for the restore line of step 10.
	HeadID      int64  `json:"head_id,omitempty"`
	CutHeadID   int64  `json:"cut_head_id,omitempty"`
	CutHeadHash string `json:"cut_head_hash,omitempty"`
	// FactsFile and FactsSHA256 name the pinned facts of 9.7 (root, 0600, as secret as a base) and their hash: step 2 sets them, step 8 reads
	// the file back and refuses one whose hash differs.
	FactsFile   string `json:"facts_file,omitempty"`
	FactsSHA256 string `json:"facts_sha256,omitempty"`
	// FactsNone says step 2 found no live state of this system to take facts from (a new server), and DBStopped says step 3 has begun, so postgres
	// was told to stop and a repeated step 2 cannot ask it anything: it keeps what the first one decided (C1-r1-1).
	FactsNone bool `json:"facts_none,omitempty"`
	DBStopped bool `json:"db_stopped,omitempty"`
	// Rotate lists the Endpoints ("TENANT ID") that the replay gave a random identity and that step 10 has still to rotate (9.7, 9.9); an entry
	// leaves the list when its rotation went through, so a killed run repeats only what is left. AuditNoted says the `system.restore` row is written.
	Rotate     []string `json:"rotate,omitempty"`
	AuditNoted bool     `json:"audit_noted,omitempty"`
	// RunID names this restore for the ops_runs row of kind restore (9.13 item 17): made by Start, so a repeated finish upserts the same row.
	RunID string `json:"run_id,omitempty"`
	// Secrets says files of a `secrets` object were put in place (step 4) and SecretsLine is the catalog line of that object. KeyLines is the
	// number of kek_<domain> lines that step 8 put back. CHLine is the catalog line of the ClickHouse set that step 9 restores, pinned before
	// anything is truncated, so a resume restores the same set even when a newer one was written meanwhile.
	Secrets     bool  `json:"secrets,omitempty"`
	SecretsLine int64 `json:"secrets_line,omitempty"`
	KeyLines    int   `json:"key_lines,omitempty"`
	CHLine      int64 `json:"ch_line,omitempty"`
	// CHSwapBegun is written before the first TRUNCATE of step 9 (WithSwapMark): from then on the live analytics tables may be part restored, and a
	// skip of the step keeps the set of CHLine in the purge cutoff instead of dropping it (R3-7).
	CHSwapBegun bool `json:"ch_swap_begun,omitempty"`
	// Last is the `--last LINE:HASH` anchor the run was started with, or "". It lives here and not only on the command line because a resume must
	// read the same chain: a resume typed without the flag would verify the whole chain again, and a `secrets` line that a thief signed with the
	// stolen sign.key after the anchor would become the newest set (13.4 item 2). The hash is public, so holding it puts no secret in the file.
	Last string `json:"last,omitempty"`
	// Release is the kept release `--release N` moves to (set by Start from Config.Release; step 4 switches to it before anything is placed).
	Release string `json:"release,omitempty"`
	// EndTestFailed names the checks of the end test of step 10 that did not pass at the last try (closed words of hostops.HealthFailure). It is what
	// `--skip-end-test` is judged by, and is cleared when the test passes (JOIN-R2-2).
	EndTestFailed []string `json:"end_test_failed,omitempty"`
	// SwitchRow says the version switch of step 4 writes (or wrote) its own ops_runs row, so step 10 writes none. A restore that moved no release, or
	// whose link was on N already, has no such row, and the class row of T-360 would name an older release than the one in use (J2).
	SwitchRow bool `json:"switch_row,omitempty"`
	// Until is the time the database is restored to: the target, or the end of the WAL window when there is none. Step 9 judges the age of the ClickHouse set
	// against it (CHSetFreshEnough); an older restore.json has none and the base start stands in.
	Until string `json:"until,omitempty"`
	// PutBack is set by `restore abort --put-data-back` before it renames anything: the name under which the data directory that this restore
	// built is taken out. While it is set the restore is only undone, never resumed.
	PutBack string `json:"put_back,omitempty"`
	// UndoneAt is written into the record of an undone restore once its services are up again.
	UndoneAt string `json:"undone_at,omitempty"`
	// FinishedAt is an RFC 3339 UTC time once the restore is complete: hostlock.RestoreOpen accepts nothing else as closed.
	FinishedAt string `json:"finished_at,omitempty"`
}

// Recorded is what step 1 of a resume is held to (Inputs.Resume), or nil when no base is recorded.
func (s State) Recorded() *Recorded {
	if s.BaseLine <= 0 {
		return nil
	}
	// Moved by the rule that refuses `restore abort`.
	return &Recorded{Line: s.BaseLine, Name: s.BaseName, Timeline: s.Timeline, WALEnd: s.WALEnd, Until: s.Until, Moved: s.Step >= 3 || s.PreRestore != ""}
}

// ErrNoRestore is returned by Load when there is no restore.json.
var ErrNoRestore = errors.New("restore: no restore is recorded")

// Load reads restore.json.
func Load(path string) (State, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return State{}, ErrNoRestore
	}
	if err != nil {
		return State{}, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return State{}, errors.New("restore: restore.json does not read; it is kept as it is and the restore stays open")
	}
	return s, nil
}

// Save writes restore.json whole.
func Save(path string, s State) error {
	s.Version = 1
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	var r [6]byte
	if _, err := rand.Read(r[:]); err != nil {
		return err
	}
	tmp := path + "." + hex.EncodeToString(r[:]) + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); cerr != nil && err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	// The rename lives in the directory, not in the file: without a sync of the directory a power cut can bring back the older
	// restore.json after the data directory was moved on another filesystem, and the name saved before the move (P7A5-r4-2) would be
	// lost (P7A5-r5-3). The step that moves the data relies on this return.
	return syncDir(filepath.Dir(path))
}

// syncDir flushes the entries of a directory. The host runs on Linux only; Windows cannot sync a directory handle, so a failure there
// (development machines and the unit tests) is not an error.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err == nil {
		err = d.Sync()
		if cerr := d.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	return err
}

// Path of restore.json below the ops directory.
func Path(ops string) string { return filepath.Join(ops, "restore.json") }

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }
