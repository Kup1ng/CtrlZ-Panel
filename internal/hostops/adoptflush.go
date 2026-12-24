//go:build !windows

package hostops

import "os"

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

// runnable says fi is a plain file that may be executed.
func runnable(fi os.FileInfo) bool { return fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 }
