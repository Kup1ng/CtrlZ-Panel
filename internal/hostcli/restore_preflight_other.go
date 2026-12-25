//go:build !linux

package hostcli

import "errors"

// Off Linux the host tool does not run; these exist so the package compiles, and a test of the preflight passes its own measures.
func realFreeBytes(string) (uint64, error) { return 0, errors.New("not measured on this system") }
func realSameDisk(string, string) bool     { return true }
func realMemAvailable() (uint64, error)    { return 0, errors.New("not measured on this system") }
func realMemTotal() (uint64, error)        { return 0, errors.New("not measured on this system") }
