//go:build linux

package restore

import "syscall"

// setUmask sets the process umask and returns the old one. It exists for the test of makeParent, which must run under root's restrictive umask 077 to show
// what the call does for the volume directories (C1R-R3-2); the lint does not let a test file import syscall, so the one call lives here, like osUmask in
// internal/hostops. Nothing in the restore itself calls it.
func setUmask(mask int) int { return syscall.Umask(mask) }
