package hostlock

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// DpkgLock is the frontend lock that apt and dpkg hold for as long as they run.
const DpkgLock = "/var/lib/dpkg/lock-frontend"

// DpkgBusy says whether another process holds dpkg's lock at path. apt and dpkg take it with fcntl record locks, which the flock of
// this package does not see, so it is tried the same way; closing the file lets it go at once. A missing lock file is a lock nobody
// holds.
func DpkgBusy(path string) (bool, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	lk := syscall.Flock_t{Type: syscall.F_WRLCK}
	err = syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &lk)
	if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EACCES) {
		return true, nil
	}
	return false, err
}
