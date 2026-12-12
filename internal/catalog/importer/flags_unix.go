//go:build unix

package importer

import "syscall"

// openExtra: no link as the last element of a path, and a FIFO planted in the tree cannot hang the open (p6-catalog 3.3).
const openExtra = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
