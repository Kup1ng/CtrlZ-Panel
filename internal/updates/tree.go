package updates

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
)

// The bundle tree the worker writes (p6-ops 3.3): <kind>/<version>/ for the versions and .staging/ for what is being read. Every operation
// opens the mount point as one os.Root and reaches the files through it, so a link inside the tree, planted by a file that was meant to
// be data, cannot lead out of it. The paths here are slash-separated and relative to that root.

const stagingDir = ".staging"

// versionDir is where a version of a kind lives.
func versionDir(kind Kind, version uint64) string {
	return KindName(kind) + "/" + strconv.FormatUint(version, 10)
}

// openRoot opens a directory as a root.
func openRoot(dir string) (*os.Root, error) { return os.OpenRoot(dir) }

// newStaging makes a fresh directory under .staging and returns its path inside the root. The name is random, so two imports never share
// one and a name is never reused after a crash.
func newStaging(br *os.Root, prefix string) (string, error) {
	if err := br.MkdirAll(stagingDir, 0o755); err != nil {
		return "", err
	}
	n, err := randomName()
	if err != nil {
		return "", err
	}
	p := stagingDir + "/" + prefix + n
	if err := br.Mkdir(p, 0o755); err != nil {
		return "", err
	}
	return p, nil
}

// createIn makes a new file at rel inside dir of the root, with its parent directories. O_EXCL: a staging directory is empty when it is
// made and an archive that names a path twice is refused by the reader before it gets here, so a second create is a bug and fails.
func createIn(br *os.Root, dir, rel string) (*os.File, error) {
	full := path.Join(dir, rel)
	if parent := path.Dir(full); parent != dir {
		if err := br.MkdirAll(parent, 0o755); err != nil {
			return nil, err
		}
	}
	return br.OpenFile(full, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
}

// readSmall reads a file of the root, at most limit bytes, and fails on a larger one: the manifest of a bundle is at most 6 MiB (4.3).
func readSmall(br *os.Root, name string, limit int64) ([]byte, error) {
	f, err := br.OpenFile(name, os.O_RDONLY|openExtra, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > limit {
		return nil, errors.New("updates: file is not a regular file within its limit")
	}
	return io.ReadAll(io.LimitReader(f, limit+1))
}

// syncTree makes a staged version durable before it is renamed into place (6.2 item 4): every file, then its directories. A file that
// cannot be synced is an error. A directory that cannot is not, because some filesystems refuse fsync on a directory and the file syncs
// have already made the data durable; the rename that follows is atomic either way.
func syncTree(br *os.Root, dir string, paths []string) error {
	dirs := map[string]bool{dir: true}
	for _, p := range paths {
		full := path.Join(dir, p)
		f, err := br.OpenFile(full, os.O_RDONLY|openExtra, 0)
		if err != nil {
			return err
		}
		err = flushFile(f)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		for d := path.Dir(full); len(d) > len(dir); d = path.Dir(d) {
			dirs[d] = true
		}
	}
	for d := range dirs {
		if f, err := br.OpenFile(d, os.O_RDONLY, 0); err == nil {
			_ = f.Sync()
			_ = f.Close()
		}
	}
	return nil
}

// removeAll deletes a directory tree of the root, and says nothing of one that is not there.
func removeAll(br *os.Root, name string) {
	_ = br.RemoveAll(name)
}

// exists says the path is there, whatever it is.
func exists(br *os.Root, name string) bool {
	_, err := br.Lstat(name)
	return err == nil || !errors.Is(err, fs.ErrNotExist)
}

// openDir opens a directory of a root for reading. It is OpenFile and not Root.Open on purpose: the same flags as every other open here
// (no link as the last element, no hang on a FIFO), and the lint that keeps keyring calls apart cannot type a method named Open on a
// standard-library value it does not load.
func openDir(r *os.Root, name string) (*os.File, error) {
	return r.OpenFile(name, os.O_RDONLY|openExtra, 0)
}
