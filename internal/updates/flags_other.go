//go:build !unix

package updates

import "os"

// openExtra is zero where there is no O_NOFOLLOW. The panel runs on Linux only; this is for a developer's machine, and os.Root already
// keeps a link from leaving the directory.
const openExtra = 0

// flushFile is a no-op where a read-only handle cannot be flushed (Windows needs write access). Durability is a property of the
// Linux host the panel runs on; this keeps the package testable on a developer's machine.
func flushFile(*os.File) error { return nil }
