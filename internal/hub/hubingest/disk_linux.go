//go:build linux

package hubingest

import "syscall"

// freeFraction is the part of the filesystem under path that is free for the hub to use, 1 when it cannot be read: an unreadable
// statfs must not stop the intake by itself (the append that follows says the disk is bad).
func freeFraction(path string) float64 {
	var s syscall.Statfs_t
	if err := syscall.Statfs(path, &s); err != nil || s.Blocks == 0 {
		return 1
	}
	return float64(s.Bavail) / float64(s.Blocks)
}
