//go:build linux

package backup

import "syscall"

// untrustedOpenFlags are added to the open of a file in a directory that a container can write: a link at the name is refused, and a FIFO
// put there does not make the open wait for a writer that never comes (the file's type is looked at on the descriptor afterwards).
const untrustedOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
