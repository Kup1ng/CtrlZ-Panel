package restore

import (
	"errors"
	"io"
	"os"
)

// ReadUntrusted reads one file of a directory that a container can write (the compiler one-off's artifact directory is bound read-write into it) as root: the
// directory is opened as an os.Root so no link leaves it, the name is opened without following a link and without waiting on a FIFO, the descriptor must be a
// regular file, and the read stops one byte past max. A compromised container that plants a link to a root-only file, a FIFO that would block the host tool
// while it holds the host lock, or a file of many gigabytes, gets an error and nothing else (C1R-SEC-r3-3).
func ReadUntrusted(dir, name string, max int64) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.New("the directory cannot be opened")
	}
	defer root.Close()
	f, err := root.OpenFile(name, os.O_RDONLY|untrustedOpenFlags, 0)
	if err != nil {
		return nil, errors.New("the file cannot be opened")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("the file is not a regular file")
	}
	if fi.Size() > max {
		return nil, errors.New("the file is over its size limit")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, errors.New("the file cannot be read within its size limit")
	}
	return b, nil
}
