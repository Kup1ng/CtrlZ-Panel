package bundleroot

import "io/fs"

// Stamp identifies one state of a file without reading it: the file's identity, size and times from fstat. Two equal Stamps mean the
// bytes are the ones last read, as far as the worker that writes the tree can arrange; it cannot set the change time, which every write,
// rename or chmod moves, so putting the old size and modification time back does not hide a rewrite (O2b-r4-2). A reader that remembers
// something about a file keys it on a Stamp and then pays one open and one fstat to learn the file is unchanged.
type Stamp struct {
	Dev, Ino uint64
	Size     int64
	MtimeNs  int64
	// CtimeNs is zero where the platform gives no change time (a developer's machine; the panel runs on Linux).
	CtimeNs int64
}

// StampOf reads the Stamp of an fstat result.
func StampOf(fi fs.FileInfo) Stamp {
	s := Stamp{Size: fi.Size(), MtimeNs: fi.ModTime().UnixNano()}
	s.Dev, s.Ino, s.CtimeNs = sysStamp(fi)
	return s
}
