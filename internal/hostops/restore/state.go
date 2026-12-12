package restore

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// State is restore.json (9.6). While it has no finished_at a restore is open, and hostlock.RestoreOpen makes every typed command refuse
// to start services (p6-ops 9.7). It is rewritten whole, through a temporary name and a rename, after every step, so a killed run
// leaves the last whole state and `restore full` goes on from it.
type State struct {
	Version   int    `json:"version"`
	StartedAt string `json:"started_at"`
	// Step is the number of the last step that finished (1 to 10).
	Step     int      `json:"step"`
	To       string   `json:"to,omitempty"`
	Flags    []string `json:"flags,omitempty"`
	Timeline int      `json:"timeline"`
	Parent   int      `json:"parent"`
	// BaseName is the object of the chosen base, so a resumed run extracts the same one even if retention ran in between.
	BaseName string `json:"base_name"`
	BaseLine int64  `json:"base_line"`
	// PreRestore is where the data directory of the stopped system was moved to (step 3), or "" when there was none.
	PreRestore string `json:"pre_restore,omitempty"`
	StoppedAt  string `json:"stopped_at,omitempty"`
	PromotedAt string `json:"promoted_at,omitempty"`
	ForkLSN    string `json:"fork_lsn,omitempty"`
	// HeadID, CutHeadID and CutHeadHash are what step 8 learned from the audit chain, for the restore line of step 10.
	HeadID      int64  `json:"head_id,omitempty"`
	CutHeadID   int64  `json:"cut_head_id,omitempty"`
	CutHeadHash string `json:"cut_head_hash,omitempty"`
	// FinishedAt is an RFC 3339 UTC time once the restore is complete: hostlock.RestoreOpen accepts nothing else as closed.
	FinishedAt string `json:"finished_at,omitempty"`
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
	return os.Rename(tmp, path)
}

// Path of restore.json below the ops directory.
func Path(ops string) string { return filepath.Join(ops, "restore.json") }

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }
