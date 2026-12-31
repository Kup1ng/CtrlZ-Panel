//go:build !windows

package hostops

import (
	"os"
	"path/filepath"
)

// flushDir flushes the entries of a directory and says when it could not, which syncDir does not: a commit of `ctrlz adopt` that is not on
// the disk must not be taken for one that is.
func flushDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// setMode is os.Chmod that never leaves the directory of path: one place it is used on lies in a directory a container writes, where a
// name can be swapped for a link between the look and the change. os.Root refuses a link that leads out of the directory, the mode
// is set on the open file, and O_NONBLOCK keeps a FIFO planted there from hanging the open.
func setMode(path string, mode os.FileMode) error {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.OpenFile(filepath.Base(path), os.O_RDONLY|bundleImpNonBlock, 0)
	if err != nil {
		return err
	}
	err = f.Chmod(mode)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// runnable says fi is a plain file that may be executed.
func runnable(fi os.FileInfo) bool { return fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 }
