//go:build linux

package adminapi

import "syscall"

// diskSpace reads the free and the total bytes of the filesystem under dir, for the "free space first" rule of the inbox (p6-ops 6.2 item 3).
func diskSpace(dir string) (free, total uint64, ok bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, 0, false
	}
	bs := uint64(st.Bsize)
	return st.Bavail * bs, st.Blocks * bs, true
}
