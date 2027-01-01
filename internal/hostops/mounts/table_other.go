//go:build !linux

package mounts

// Table is empty where there is no such table: only a Linux server runs the host tool.
func Table() ([]byte, error) { return nil, nil }
