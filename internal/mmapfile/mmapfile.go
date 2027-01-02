// Package mmapfile maps a file read-only, for the readers of large files that another process or goroutine wrote: the DB-IP files
// (internal/geoip) and the catalogue tables of the filter mode preview (internal/worker/preview).
//
// A mapping is not on the Go heap, so GOMEMLIMIT does not count it. Its pages are the file's page cache: the kernel charges them to
// the cgroup that first touched them, shares them with every other reader of the file, and drops them under memory pressure instead
// of ending a process for them.
//
// What the caller owes:
//   - The size it passes is one it judged on the same descriptor (fstat), so what is mapped is what was checked.
//   - The unmap function is called once, after the last read. A read of the slice after it is a fault no recover can rely on, so
//     nothing that aliases the slice may be kept longer than the mapping.
//   - A file that becomes shorter than its mapping ends the process with SIGBUS on the next read, unless the reading goroutine holds
//     PanicOnFault. Every writer of the files mapped here publishes under a temporary name and renames, and removes by unlink, so a
//     published file is never shortened; PanicOnFault is for the writer that does not keep to that.
package mmapfile

import (
	"errors"
	"runtime/debug"
)

// errSize is a size no mapping can have: nothing, or more than the address space of the build.
var errSize = errors.New("mmapfile: no mapping of this size")

// PanicOnFault makes a fault on a mapped page a panic of the calling goroutine, which a recover can catch, and returns the function
// that puts the old setting back: `defer mmapfile.PanicOnFault()()`. It holds for this goroutine alone, so every goroutine that
// reads a mapping takes it itself.
func PanicOnFault() (restore func()) {
	old := debug.SetPanicOnFault(true)
	return func() { debug.SetPanicOnFault(old) }
}
