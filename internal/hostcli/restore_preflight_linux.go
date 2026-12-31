//go:build linux

package hostcli

import (
	"syscall"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

func realFreeBytes(path string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}

// realSameDisk compares the devices of two paths. A path that cannot be looked at counts as another disk, so each is measured by itself.
func realSameDisk(a, b string) bool {
	var x, y syscall.Stat_t
	if syscall.Stat(a, &x) != nil || syscall.Stat(b, &y) != nil {
		return false
	}
	return x.Dev == y.Dev
}

func realMemAvailable() (uint64, error) { return restore.MemAvailable() }
func realMemTotal() (uint64, error)     { return restore.MemTotal() }
