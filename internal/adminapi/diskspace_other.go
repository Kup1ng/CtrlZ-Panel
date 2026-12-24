//go:build !linux

package adminapi

// diskSpace has no reading outside Linux, where the service runs; a development host on another system skips the free-space check.
func diskSpace(string) (free, total uint64, ok bool) { return 0, 0, false }
