package hostlock

// The open rule of /var/lib/ctrlz-ops/adopt.json, the state file of `ctrlz adopt` (P7 panel conversion 6.4). It lives in this package,
// below the command, so that the callers of RestoreOpen and the decision table of hostops judge a file by the same code. The state itself
// and its one writer are in internal/hostops.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	// AdoptFileName is the state file of `ctrlz adopt`. It lies beside restore.json, so whoever knows where one is knows the other.
	AdoptFileName = "adopt.json"
	// AdoptToolPath is the copy of the tool that a run works with. The installed tool is replaced in the middle of the run, and the old
	// layout has none, so a message about a run names this copy.
	AdoptToolPath = "/var/lib/ctrlz-host/adopt/ctrlz"
	// AdoptStatusCommand and AdoptBackCommand are the two commands a person runs, and the two that an open run does not refuse.
	AdoptStatusCommand = AdoptToolPath + " adopt status"
	AdoptBackCommand   = AdoptToolPath + " adopt back"
	// AdoptInstalledStatusCommand is the status through the installed tool. adopt.json is never deleted and may be damaged months after
	// its run, when `adopt cleanup` has removed the copy, so a message about an unreadable file names this one first.
	AdoptInstalledStatusCommand = "ctrlz adopt status"

	// AdoptAdopted and AdoptReverted are the two ends of a run, the only values of "result" besides the empty one of a run that goes on.
	AdoptAdopted  = "adopted"
	AdoptReverted = "reverted"

	// MaxAdoptBytes is the size a reader accepts. A writer must not pass it: the file would count as open for ever.
	MaxAdoptBytes = maxStateFile
)

// ErrAdoptOpen is the code a command ends with while an adopt run is open.
var ErrAdoptOpen = errors.New("adopt_open")

// AdoptOpenError is the refusal of an open run. It is ErrAdoptOpen, and ErrRestoreOpen too: a caller that stops for an open restore must
// stop for this one without knowing that there are two files.
type AdoptOpenError struct {
	Path string
	// Unknown says the file can not be read or holds a state this tool does not know, so no run may be going on at all. A person has to
	// look then, and the message says so.
	Unknown bool
}

func (e *AdoptOpenError) Error() string {
	if e.Unknown {
		// The remedy is in the message itself: an operator who can run no host command must not depend on a second one to learn it.
		return fmt.Sprintf("adopt_open: %s can not be read or holds an unknown state, so it counts as open; `%s` says what to do (or `%s` while "+
			"that copy is there). With no docker.service.d/ctrlz-adopt.conf nothing is moved by itself: look which panel runs, then "+
			"`mv -n %s %s.damaged`", e.Path, AdoptInstalledStatusCommand, AdoptStatusCommand, e.Path, e.Path)
	}
	return fmt.Sprintf("adopt_open: an adopt run is open (%s); see `%s`", e.Path, AdoptStatusCommand)
}

// Is makes errors.Is answer for both codes.
func (e *AdoptOpenError) Is(target error) bool {
	return target == ErrAdoptOpen || target == ErrRestoreOpen
}

// AdoptPath is adopt.json beside the restore.json a caller already knows.
func AdoptPath(restorePath string) string {
	return filepath.Join(filepath.Dir(restorePath), AdoptFileName)
}

// ReadAdoptFile reads the state file the one way every reader does: a plain file of at most MaxAdoptBytes. A link or a FIFO at the name
// is not followed or opened; the writer makes neither, and a FIFO would hang a boot condition.
func ReadAdoptFile(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("hostlock: adopt.json is not a plain file")
	}
	return readFileCapped(path)
}

// AdoptStanding judges the bytes of adopt.json. result is the end the file names (empty while the run has none). finished is the only
// thing that closes a run: a result that is one of the two ends and a finished_at that is a time. known is false for bytes that no run of
// this tool can have written: not an object, another result, or a finished time with no end.
func AdoptStanding(b []byte) (result string, finished, known bool) {
	var doc struct {
		Result     any `json:"result"`
		FinishedAt any `json:"finished_at"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return "", false, false
	}
	switch v := doc.Result.(type) {
	case nil:
	case string:
		result = v
	default:
		return "", false, false
	}
	switch result {
	case "":
		// An end is written before the finished time, in both directions, so a time with no end says nothing about which side runs.
		return "", false, !isTime(doc.FinishedAt)
	case AdoptAdopted, AdoptReverted:
		return result, isTime(doc.FinishedAt), true
	}
	return "", false, false
}

// AdoptOpen reports whether the file at path counts as open: it is there and does not say that a run finished. err says why the file
// could not be read, and open is true with it.
func AdoptOpen(path string) (bool, error) {
	err := CheckAdopt(path)
	if err == nil {
		return false, nil
	}
	var oe *AdoptOpenError
	if errors.As(err, &oe) {
		return true, nil
	}
	return true, err
}

// CheckAdopt returns nil when no run is open at path, and an *AdoptOpenError when one is, or when the file leaves it in doubt.
func CheckAdopt(path string) error {
	b, err := ReadAdoptFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return &AdoptOpenError{Path: path, Unknown: true}
	}
	_, finished, known := AdoptStanding(b)
	if finished {
		return nil
	}
	return &AdoptOpenError{Path: path, Unknown: !known}
}
