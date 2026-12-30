//go:build linux

package backup

import (
	"os"
	"syscall"
)

// ownerOf is the user and group that own a directory entry, so a file the host writes for the clickhouse container can be given to the same
// owner as the directory it lands in.
func ownerOf(fi os.FileInfo) (uid, gid int, ok bool) {
	st, isStat := fi.Sys().(*syscall.Stat_t)
	if !isStat {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}
