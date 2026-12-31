//go:build !linux

package bundleroot

import "io/fs"

// Without the Linux stat fields a Stamp is size and modification time only: enough for a developer's machine, where no worker writes
// the tree.
func sysStamp(fs.FileInfo) (dev, ino uint64, ctimeNs int64) { return 0, 0, 0 }
