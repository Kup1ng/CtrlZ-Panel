package hostops

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
)

// WriteAtomic replaces dir/name with data so that neither a text that does not load nor a write a power loss cut short ever
// takes the place of the last good file (p6-ops 9.5): the bytes go to a new file under a random name made with O_EXCL (0600),
// are fsynced, pass check (when it is not nil; it is given the temporary path, which `nft -c -f` needs), the file takes its mode,
// is renamed over the target, and the directory is fsynced. On any failure the temporary file is removed and the target is as it
// was. A name is never a path.
func WriteAtomic(dir, name string, data []byte, mode os.FileMode, check func(tmp string) error) error {
	if name == "" || filepath.Base(name) != name || name == "." || name == ".." {
		return errors.New("hostops: a file name is not a path")
	}
	var tmp string
	var f *os.File
	for try := 0; ; try++ {
		var rnd [8]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return err
		}
		tmp = filepath.Join(dir, "."+name+"."+hex.EncodeToString(rnd[:])+".tmp")
		var err error
		f, err = os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			break
		}
		if try >= 5 || !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	if check != nil {
		if err := check(tmp); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	ok = true
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	// Some file systems refuse fsync on a directory; the rename is done, so that is not a failure of the write.
	_ = d.Sync()
	return nil
}
