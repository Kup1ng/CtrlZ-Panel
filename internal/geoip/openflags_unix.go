//go:build unix

package geoip

import "syscall"

// openExtra is what OPS 6.2 item 8 asks of every open in a tree the worker writes.
const openExtra = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
