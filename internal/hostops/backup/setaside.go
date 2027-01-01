package backup

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"time"
)

// When a repository or an off-site copy was set aside (`backup init --new`, `pull --accept chain`). The copy holds data that users may have erased
// since, and it has to be named for deletion 35 days after that moment. The times in its catalog lines cannot say when that is: the old server wrote
// them, and one that was broken into can date a line years ahead, which would keep the copy from ever being named (p7-admin-ops 9.13 item 24). So
// the machine that sets the copy aside writes its own clock into it.

const setAsideFile = ".set-aside"

// MarkSetAside records in dir that it is being set aside at at. It is written before the rename, so a stop between the two cannot leave a moved
// copy with no record; in a directory that was not moved after all it means nothing, and the next move writes it again.
func MarkSetAside(dir string, at time.Time) error {
	return writeFileAtomic(filepath.Join(dir, setAsideFile), []byte(at.UTC().Format(time.RFC3339)+"\n"), 0o640)
}

// SetAsideAt is that time. ok is false where the copy has no record.
func SetAsideAt(dir string) (at time.Time, ok bool, err error) {
	b, err := readSmall(filepath.Join(dir, setAsideFile), 64)
	if errors.Is(err, fs.ErrNotExist) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	at, err = time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	return at, err == nil, err
}
