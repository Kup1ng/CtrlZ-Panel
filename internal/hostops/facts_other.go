//go:build !linux

package hostops

import (
	"errors"
	"os"
)

func freeDiskGiB(string) (int64, error) {
	return 0, errors.New("hostops: the free disk space is read on Linux only")
}

// ownerOf has no answer off Linux: doctor then reports that it cannot read an owner and fails the row.
func ownerOf(os.FileInfo) (uid, gid int, ok bool) { return 0, 0, false }

// osUmask is a no-op where there is no umask; the install runs on Linux only.
func osUmask(int) int { return 0 }
