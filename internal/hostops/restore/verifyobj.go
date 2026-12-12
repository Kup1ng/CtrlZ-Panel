package restore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// ErrObject is returned when an object that the plan needs is missing from the repository, is not the size its line signed, or
// does not hash to it.
var ErrObject = errors.New("restore: an object does not match its line")

// VerifyObjects is the last check of step 1 (9.6): every object the plan reads is in the repository with the size and the SHA-256 its
// line carries, the base, each WAL file between it and the target, and the history file of each later timeline of the path. Choose
// judges the lines only, so a WAL line whose object retention had removed, or that a thief had damaged, passed it; the restore then
// stopped the services, moved the data aside and failed at the feeder (P7A5-r1-6). This runs before anything stops.
func VerifyObjects(repo string, lines []catalog.Line, p Plan) error {
	index := map[string]catalog.Line{}
	for _, l := range lines {
		if l.Kind == catalog.KindWAL {
			index[catalog.PlainWALName(l.Name)] = l
		}
	}
	if err := checkObject(repo, p.Base); err != nil {
		return err
	}
	for _, n := range p.Needed {
		l, ok := index[n]
		if !ok {
			return fmt.Errorf("%w (%s has no line)", ErrMissingWAL, n)
		}
		if err := checkObject(repo, l); err != nil {
			return err
		}
	}
	// recovery_target_timeline names a later timeline, and PostgreSQL then asks for its history file first.
	for _, h := range p.Path[min(1, len(p.Path)):] {
		n := fmt.Sprintf("%08X.history", h.Timeline)
		l, ok := index[n]
		if !ok {
			return fmt.Errorf("%w (%s has no line)", ErrMissingWAL, n)
		}
		if err := checkObject(repo, l); err != nil {
			return err
		}
	}
	return nil
}

func checkObject(repo string, l catalog.Line) error {
	path := filepath.Join(repo, filepath.FromSlash(catalog.ObjectPath(l)))
	st, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("%w (line %d: %v)", ErrObject, l.N, errors.Unwrap(err))
	}
	if !st.Mode().IsRegular() || st.Size() != l.Size {
		return fmt.Errorf("%w (line %d: type or size)", ErrObject, l.N)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != l.SHA256 {
		return fmt.Errorf("%w (line %d: hash)", ErrObject, l.N)
	}
	return nil
}
