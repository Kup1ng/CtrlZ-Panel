//go:build linux

package hostops

import (
	"os"
	"syscall"
)

// freeDiskGiB is the space a non-root caller of the root file system could use, in whole GiB.
func freeDiskGiB(path string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize) >> 30, nil
}

// ownerOf is the owner of a file as the kernel keeps it.
func ownerOf(fi os.FileInfo) (uid, gid int, ok bool) {
	st, isStat := fi.Sys().(*syscall.Stat_t)
	if !isStat {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

// osUmask is the real umask call; InstallEnv.Umask replaces it in a test, since a test file may not import syscall.
func osUmask(mask int) int { return syscall.Umask(mask) }
