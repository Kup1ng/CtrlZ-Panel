//go:build unix

package updates

import (
	"os"
	"syscall"
)

// openExtra is what p6-ops 6.2 item 2 asks of every open in the inbox: no link as the last element, and a FIFO planted there cannot hang
// the open (O_NONBLOCK returns at once, and the regular-file check by fstat then refuses it).
const openExtra = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// flushFile makes a read-only handle's file durable. On Linux fsync needs no write access.
func flushFile(f *os.File) error { return f.Sync() }
