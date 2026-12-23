//go:build linux

package restore

import "syscall"

// untrustedOpenFlags: a link at the name is refused, and a FIFO put there does not make the open wait for a writer that never comes.
const untrustedOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
