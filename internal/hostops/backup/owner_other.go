//go:build !linux

package backup

import "os"

// ownerOf has no answer off Linux: the host tool only runs on the server, and these builds exist so the package compiles.
func ownerOf(os.FileInfo) (uid, gid int, ok bool) { return 0, 0, false }
