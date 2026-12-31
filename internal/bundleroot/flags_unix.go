//go:build unix

package bundleroot

import "syscall"

// openExtra is what p6-ops 6.2 item 8 asks of every open in a tree the worker writes: no link as the last element, and a FIFO planted
// there cannot hang the open (O_NONBLOCK returns at once, and the regular-file check then refuses it).
const openExtra = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
