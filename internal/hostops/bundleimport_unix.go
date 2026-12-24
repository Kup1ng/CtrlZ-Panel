//go:build unix

package hostops

import "syscall"

// bundleImpNoFollow is O_NOFOLLOW for the file made in the inbox: a link planted at the name must fail the open, not be written through.
// bundleImpNonBlock keeps a FIFO given as the bundle file from hanging the open; the regular-file check by fstat then refuses it.
const (
	bundleImpNoFollow = syscall.O_NOFOLLOW
	bundleImpNonBlock = syscall.O_NONBLOCK
)
