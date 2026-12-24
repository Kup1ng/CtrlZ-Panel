package hostops

import "os"

// flushDir does nothing on Windows, which cannot flush a directory handle. The host tool runs on Linux only; this keeps the tests of the
// state file running on a development machine.
func flushDir(string) error { return nil }

// runnable says fi is a plain file. Windows has no execute bit to ask for.
func runnable(fi os.FileInfo) bool { return fi.Mode().IsRegular() }
