package importer

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/build"
)

// Disk is the catalogue tree of the panel host (p6-catalog 3.3): `raw/<source>/<sha256>/` holds the gzip files of a revision and
// `tables/<sha256>` the CZGT files of a build. The worker is the only writer; the hub reads the same tree through its own os.Root.
//
// Every path is built from a registry id (a closed set, with '/' turned into '~' by Source.Dir) and 64 hex digits of a hash, never from a
// row's text or a file's, and every open goes through one os.Root, so a name cannot leave the tree even if a bug lets one through.
type Disk struct {
	root *os.Root
}

const (
	rawDir    = "raw"
	tablesDir = "tables"
	// dirPerm and filePerm: the hub reads the tree as another user (3.3: owner 65532, mode 0755).
	dirPerm  = 0o755
	filePerm = 0o644
)

// OpenDisk opens the tree at dir and makes its two directories.
func OpenDisk(dir string) (*Disk, error) {
	// A fresh host starts with no directory of its own (the compose file bind-mounts /srv/ctrlz/catalog, which README makes with the right owner; a dev
	// run points at a new path): the tree is made here instead of failing the first beat.
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return nil, fmt.Errorf("catalog disk: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("catalog disk: %w", err)
	}
	for _, d := range []string{rawDir, tablesDir} {
		if err := root.MkdirAll(d, dirPerm); err != nil {
			_ = root.Close()
			return nil, fmt.Errorf("catalog disk: %w", err)
		}
	}
	return &Disk{root: root}, nil
}

// Close releases the root.
func (d *Disk) Close() error { return d.root.Close() }

func hexOf(h []byte) string { return hex.EncodeToString(h) }

// rawPath is the directory of one revision's files. dir is Source.Dir() of the source whose files these are.
func rawPath(dir string, sha []byte) string { return rawDir + "/" + dir + "/" + hexOf(sha) }

// tmpName is a name no other writer picks: 8 random bytes.
func tmpName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return ".tmp-" + hex.EncodeToString(b[:]), nil
}

// RawFile is one file of a revision to store: Name is `<n>.gz` or `licence.gz`, and Src opens its bytes.
type RawFile struct {
	Name string
	Src  func() (io.ReadCloser, error)
}

// PutRaw writes the files of a revision under raw/<dir>/<sha>/ through a temporary directory and a rename, so no reader sees half of a revision.
// A revision that is already there is left as it is (the same hash is the same content).
func (d *Disk) PutRaw(dir string, sha []byte, files []RawFile) error {
	final := rawPath(dir, sha)
	if _, err := d.root.Stat(final); err == nil {
		return nil
	}
	parent := rawDir + "/" + dir
	if err := d.root.MkdirAll(parent, dirPerm); err != nil {
		return err
	}
	tn, err := tmpName()
	if err != nil {
		return err
	}
	tmp := parent + "/" + tn
	if err := d.root.Mkdir(tmp, dirPerm); err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = d.root.RemoveAll(tmp)
		}
	}()
	for _, f := range files {
		if err := d.writeOne(tmp+"/"+f.Name, f.Src); err != nil {
			return err
		}
	}
	if err := d.root.Rename(tmp, final); err != nil {
		if _, serr := d.root.Stat(final); serr == nil {
			return nil // another run put the same revision there first
		}
		return err
	}
	ok = true
	return nil
}

func (d *Disk) writeOne(path string, src func() (io.ReadCloser, error)) error {
	in, err := src()
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := d.root.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, filePerm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// OpenRaw opens one file of a revision for reading. A missing file is fs.ErrNotExist.
func (d *Disk) OpenRaw(dir string, sha []byte, name string) (io.ReadCloser, error) {
	// openExtra is what 3.3 asks of every open of a tree another process wrote: no final link, and a FIFO cannot hang the open.
	f, err := d.root.OpenFile(rawPath(dir, sha)+"/"+name, os.O_RDONLY|openExtra, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("catalog disk: not a regular file")
	}
	return f, nil
}

// HasRaw says the revision's directory is there with all the named files.
func (d *Disk) HasRaw(dir string, sha []byte, names []string) bool {
	for _, n := range names {
		st, err := d.root.Stat(rawPath(dir, sha) + "/" + n)
		if err != nil || !st.Mode().IsRegular() {
			return false
		}
	}
	return true
}

// RemoveRaw deletes a revision's files. Missing is not an error.
func (d *Disk) RemoveRaw(dir string, sha []byte) error {
	err := d.root.RemoveAll(rawPath(dir, sha))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// RawKey names one directory of the raw tree.
type RawKey struct {
	Dir string
	SHA string // lower-case hex
}

// ListRaw lists every `<dir>/<sha>` directory of the raw tree, for the sweep of files no row names. A name that is not a 64-digit hash is not listed
// and so never deleted.
func (d *Disk) ListRaw() ([]RawKey, error) {
	fsys := d.root.FS()
	var out []RawKey
	dirs, err := fs.ReadDir(fsys, rawDir)
	if err != nil {
		return nil, err
	}
	for _, sd := range dirs {
		if !sd.IsDir() {
			continue
		}
		subs, err := fs.ReadDir(fsys, rawDir+"/"+sd.Name())
		if err != nil {
			return nil, err
		}
		for _, s := range subs {
			if s.IsDir() && isHash(s.Name()) {
				out = append(out, RawKey{Dir: sd.Name(), SHA: s.Name()})
			}
		}
	}
	return out, nil
}

func isHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && s == strings.ToLower(s)
}

// RemoveRawKey deletes a directory ListRaw named.
func (d *Disk) RemoveRawKey(k RawKey) error {
	if !isHash(k.SHA) || k.Dir == "" || k.Dir == "." || k.Dir == ".." || strings.ContainsAny(k.Dir, `/\`) {
		return errors.New("catalog disk: refused name")
	}
	err := d.root.RemoveAll(rawDir + "/" + k.Dir + "/" + k.SHA)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// ListTables lists the hashes of the table files.
func (d *Disk) ListTables() ([]string, error) {
	ents, err := fs.ReadDir(d.root.FS(), tablesDir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() && isHash(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// RemoveTable deletes the table file of a hash given as 64 hex digits.
func (d *Disk) RemoveTable(sha string) error {
	if !isHash(sha) {
		return errors.New("catalog disk: refused name")
	}
	err := d.root.Remove(tablesDir + "/" + sha)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Create implements build.TableStore: a temporary file that Commit syncs and renames to its hash.
func (d *Disk) Create() (build.TableWriter, error) {
	tn, err := tmpName()
	if err != nil {
		return nil, err
	}
	name := tablesDir + "/" + tn
	f, err := d.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, filePerm)
	if err != nil {
		return nil, err
	}
	return &tableWriter{d: d, f: f, name: name, h: sha256.New()}, nil
}

// Open implements build.TableStore.
func (d *Disk) Open(hash []byte) ([]byte, error) {
	if len(hash) != 32 {
		return nil, errors.New("a table hash is 32 bytes")
	}
	return fs.ReadFile(d.root.FS(), tablesDir+"/"+hexOf(hash))
}

// HasTable says the file of the hash is there and has the size.
func (d *Disk) HasTable(hash []byte, size int64) bool {
	if len(hash) != 32 {
		return false
	}
	st, err := d.root.Stat(tablesDir + "/" + hexOf(hash))
	return err == nil && st.Mode().IsRegular() && st.Size() == size
}

type tableWriter struct {
	d    *Disk
	f    *os.File
	name string
	h    hash.Hash
	n    int64
	done bool
}

func (w *tableWriter) Write(p []byte) (int, error) {
	n, err := w.f.Write(p)
	w.h.Write(p[:n])
	w.n += int64(n)
	return n, err
}

func (w *tableWriter) Commit() ([]byte, int64, error) {
	if w.done {
		return nil, 0, errors.New("catalog disk: the table is already committed")
	}
	w.done = true
	if err := w.f.Sync(); err != nil {
		_ = w.f.Close()
		_ = w.d.root.Remove(w.name)
		return nil, 0, err
	}
	if err := w.f.Close(); err != nil {
		_ = w.d.root.Remove(w.name)
		return nil, 0, err
	}
	sum := w.h.Sum(nil)
	final := tablesDir + "/" + hexOf(sum)
	if err := w.d.root.Rename(w.name, final); err != nil {
		_ = w.d.root.Remove(w.name)
		return nil, 0, err
	}
	return sum, w.n, nil
}

func (w *tableWriter) Abort() {
	if w.done {
		return
	}
	w.done = true
	_ = w.f.Close()
	_ = w.d.root.Remove(w.name)
}
