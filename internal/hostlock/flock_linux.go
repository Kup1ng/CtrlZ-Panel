//go:build linux

package hostlock

import (
	"errors"
	"os"
	"syscall"
)

var errBusy = errors.New("busy")

var errLink = errors.New("hostlock: the lock file is a symbolic link")

// lockMode is root alone. flock(LOCK_EX) works on a descriptor opened read-only, so whoever can open the file can hold the lock,
// and then every host command that takes it, the admin's password recovery among them, ends with "the lock is held".
const lockMode = 0o600

// openLockFile opens or creates the lock file. A link at its name is refused: /run is root's, but a lock that followed a link
// would lock (and truncate, by writeHolder) whatever the link names. The check and the open are two steps and not one
// (the escape-hatch ban keeps O_NOFOLLOW out of os.OpenFile's flags); the directory is root's, so nobody can swap the name between them.
func openLockFile(path string) (*os.File, error) {
	if st, err := os.Lstat(path); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return nil, errLink
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, lockMode)
	if err != nil {
		return nil, err
	}
	// O_CREATE gives the mode to a new file only, and a file an earlier release made is 0644 (under /run until a reboot), so
	// the mode is set on the open file before the first try. Someone who already holds the lock keeps it until that process ends.
	if err := f.Chmod(lockMode); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// tryLock takes the exclusive flock without waiting. The lock belongs to the open file description, so it is released
// when the file is closed or the process ends, and a second open of the same path in the same process conflicts, which
// the tests rely on.
func tryLock(f *os.File) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var lerr error
	if err := rc.Control(func(fd uintptr) { lerr = syscall.Flock(int(fd), syscall.LOCK_EX|syscall.LOCK_NB) }); err != nil {
		return err
	}
	if errors.Is(lerr, syscall.EWOULDBLOCK) {
		return errBusy
	}
	return lerr
}
