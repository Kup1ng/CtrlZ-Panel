// Package bundleroot reads a host directory that a service other than the reader can write (p6-ops 3.3, 6.2 item 8). The worker parses
// hostile data and writes /srv/ctrlz/bundles, and hub and admin read it, so whatever is in that directory is the worker's word and not
// the reader's: a link it plants must not lead out of the tree, and a FIFO it plants must not hang the reader forever.
//
// A Tree opens the mount point as one os.Root for each operation and reaches every file through it, so a link inside the tree cannot leave
// it. Files are opened O_NOFOLLOW|O_NONBLOCK and must be regular by fstat, and a size over the caller's limit is refused by fstat before
// a byte is read. The mount point itself is the only path a Tree joins by name; it belongs to the host, not to the worker.
//
// This is not the place for a trust anchor: root.json is never read through a Tree (it is read from /etc/ctrlz/trust, which no
// container may write, p6-ops 3.3). Reading it from a worker-writable directory would let one compromised container choose what a new
// node trusts.
package bundleroot

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
)

// ErrNotRegular is returned for a file that is a directory, a FIFO, a device or anything but a regular file.
var ErrNotRegular = errors.New("bundleroot: not a regular file")

// ErrTooLarge is returned for a file over the limit the caller gave.
var ErrTooLarge = errors.New("bundleroot: file over its limit")

// ErrTooManyEntries is returned for a directory that lists more than MaxDirEntries names.
var ErrTooManyEntries = errors.New("bundleroot: directory over its entry limit")

// MaxDirEntries is the most names ReadDir lists. The directories read through a Tree hold a few dozen release versions; a worker that
// fills one with more is not releasing anything.
const MaxDirEntries = 4096

const readBatch = 256

// Tree is a directory read through os.Root. It holds no descriptor: every call opens and closes the mount point, so a Tree made before
// the directory exists works once it does. It satisfies fs.FS and fs.ReadDirFS.
type Tree struct{ dir string }

// New returns a Tree on dir, the mount point.
func New(dir string) *Tree { return &Tree{dir: dir} }

func (t *Tree) openRoot() (*os.Root, error) { return os.OpenRoot(t.dir) }

// OpenFile opens the regular file name (a slash-separated path under the tree) for reading. The caller closes it. Never a link as the
// last element, never a block on a FIFO, never a non-regular file.
func (t *Tree) OpenFile(name string) (*os.File, os.FileInfo, error) {
	if !fs.ValidPath(name) || name == "." {
		return nil, nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	r, err := t.openRoot()
	if err != nil {
		return nil, nil, err
	}
	defer r.Close()
	f, err := r.OpenFile(name, os.O_RDONLY|openExtra, 0)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, nil, &fs.PathError{Op: "open", Path: name, Err: ErrNotRegular}
	}
	return f, st, nil
}

// ReadFile reads the whole file name, which fstat must show at most limit bytes: a file over the limit is refused before it is read, and
// the read itself stops one byte past it in case the file grows meanwhile.
func (t *Tree) ReadFile(name string, limit int64) ([]byte, error) {
	f, st, err := t.OpenFile(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadOpen(f, st, limit)
}

// ReadOpen reads the file OpenFile returned, with the same limit as ReadFile. The buffer is sized from fstat, so a file of 4 MiB is one
// 4 MiB allocation and not the doubling io.ReadAll makes (about twice that, in total, for each read of a file the worker chose the size of).
func ReadOpen(f *os.File, st os.FileInfo, limit int64) ([]byte, error) {
	if st.Size() > limit {
		return nil, ErrTooLarge
	}
	// One byte more than fstat says, to notice a file that grew since.
	b := make([]byte, st.Size()+1)
	n, err := io.ReadFull(f, b)
	switch {
	case err == nil:
		// It grew: take what is left under the limit, which costs the doubling only for a file that is changing as it is read.
		rest, err := io.ReadAll(io.LimitReader(f, limit+1-int64(n)))
		if err != nil {
			return nil, err
		}
		b = append(b[:n], rest...)
	case errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF):
		b = b[:n]
	default:
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, ErrTooLarge
	}
	return b, nil
}

// Open is fs.FS. A directory is not opened by it (ReadDir lists one), so a reader of file names gets exactly what OpenFile gives.
func (t *Tree) Open(name string) (fs.File, error) {
	f, _, err := t.OpenFile(name)
	if err != nil {
		return nil, err
	}
	return f, nil
}

// ReadDir lists the directory name ("." is the mount point), opened the same way as a file: a link or a FIFO in its place is an error.
func (t *Tree) ReadDir(name string) ([]fs.DirEntry, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrInvalid}
	}
	r, err := t.openRoot()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	f, err := r.OpenFile(path.Clean(name), os.O_RDONLY|openExtra, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Read in batches and stop at MaxDirEntries: ReadDir(-1) of a directory the worker filled with a million names would be one large
	// allocation in the hub (O2b-r2-1). A directory over the cap is an error, not a cut list, so which entries are seen never depends on
	// the order the file system happens to give them.
	var ents []fs.DirEntry
	for {
		batch, err := f.ReadDir(readBatch)
		ents = append(ents, batch...)
		if len(ents) > MaxDirEntries {
			return nil, &fs.PathError{Op: "readdir", Path: name, Err: ErrTooManyEntries}
		}
		if errors.Is(err, io.EOF) {
			return ents, nil
		}
		if err != nil {
			return nil, err
		}
	}
}
