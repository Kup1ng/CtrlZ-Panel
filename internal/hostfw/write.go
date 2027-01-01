package hostfw

import (
	"errors"
	"os"
	"path/filepath"
)

// The place of the node file (p6-ops 3.3, 9.5), once for the writer and the reader: the worker's container mounts Dir at the
// same path as the host's, `firewall apply` reads Dir/FileName as root, and ctrlz-firewall.path watches it.
const (
	Dir      = "/srv/ctrlz/hostfw"
	FileName = "nodes.json"
)

// fileMode keeps the node addresses from other users of the host. Root reads the file whatever its mode.
const fileMode os.FileMode = 0o640

// tempName is one fixed name, so a temporary file a killed worker left behind is removed by the next write instead of
// piling up in the directory. One process writes the directory (only the worker mounts it).
const tempName = "." + FileName + ".tmp"

// Present says the directory is there. A worker outside production runs the loop only then.
func Present(dir string) bool {
	st, err := os.Lstat(dir)
	return err == nil && st.IsDir()
}

// Intact says a regular file stands at dir/FileName. It never opens it, so a FIFO put there cannot block the caller.
func Intact(dir string) bool {
	st, err := os.Lstat(filepath.Join(dir, FileName))
	return err == nil && st.Mode().IsRegular()
}

// WriteFile replaces dir/FileName with b by a temporary file and a rename, so the reader never sees half a file, and a write
// that fails (a full disk) leaves the file that was there. The target itself is never opened: rename replaces a FIFO or a
// link standing there, and fails on a directory.
func WriteFile(dir string, b []byte) (err error) {
	tmp := filepath.Join(dir, tempName)
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// O_EXCL: the name was just removed, so anything that is there now is not ours to open.
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close() // a second Close of a closed file only returns an error
			_ = os.Remove(tmp)
		}
	}()
	// The mode asked for, whatever the umask took from it.
	if err := f.Chmod(fileMode); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		return err
	}
	if _, err := f.Write(b); err != nil {
		return err
	}
	// Synced before the rename: a full disk can show only here, and a power loss must not leave an empty file in place.
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, FileName))
}
