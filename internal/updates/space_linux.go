//go:build linux

package updates

import (
	"errors"
	"syscall"
)

// statfsSpace is the free and the total bytes of the filesystem of path, for the rule of 6.2 item 3 (a file needs its own size and 10
// percent of the filesystem).
func statfsSpace(path string) (free, total uint64, err error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(path, &s); err != nil {
		return 0, 0, err
	}
	if s.Blocks == 0 {
		return 0, 0, errors.New("updates: filesystem reports no blocks")
	}
	bs := uint64(s.Bsize)
	return uint64(s.Bavail) * bs, uint64(s.Blocks) * bs, nil
}
