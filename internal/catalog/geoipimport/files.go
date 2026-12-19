package geoipimport

import (
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/geoip"
)

// The files of /srv/ctrlz/geoip (p6-catalog 3.3). Every write goes through one os.Root on the directory, to a temporary name that is
// synced and then renamed to its final name, and no file is ever rewritten or truncated in place: the readers of api and admin map
// the files, and a file that changes under a mapping is a fault in their process (10.3).

const (
	fileMode = 0o644
	// graceKeep is how long a file that no row names is kept before the sweep removes it. The files of an import are renamed into place before
	// the transaction that names them, so a sweep that ran in between must not take them; the import and the sweep share a lease and never
	// overlap, and this is the second guard behind that.
	graceKeep = time.Hour

	tmpPrefix = ".tmp-"
	pubPrefix = ".pub-"

	// The two files of the directory Publish reads (p6-ops 6.4, SC 13): the node opens exactly these two.
	pubCountry = "country.mmdb"
	pubASN     = "asn.mmdb"

	// maxGzip is the bound on one decompressed file (10.1).
	maxGzip = 256 << 20
)

var (
	errTooLarge = errors.New("geoipimport: a file is above its decompressed cap")
	errBadHash  = errors.New("geoipimport: a file does not have the hash its manifest names")

	mmdbName  = regexp.MustCompile(`^(city|country|asn)-([0-9a-f]{64})\.mmdb$`)
	namesName = regexp.MustCompile(`^asn-names-([0-9a-f]{64})\.tsv$`)
)

// fileOpener is the one method of fs.FS the reader opens with. The keyring lint reads every call named Open and wants the receiver's type
// to be one the repository declares, which it cannot resolve for io/fs (the fetcher keeps the same alias).
type fileOpener interface {
	Open(name string) (fs.File, error)
}

// randomSuffix is 16 hex digits of crypto/rand for a temporary name, so two imports never share one and a name is never reused after a crash.
func randomSuffix() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// staged is one decompressed file written under a temporary name.
type staged struct {
	tmp    string // the temporary name in the directory
	sha    []byte // SHA-256 of the decompressed bytes: the hash of the final name
	size   int64
	hexSHA string
}

// stageGzip decompresses a published .gz file into a new temporary file of dir, under the cap, and returns the hash of what it wrote.
// The hash of the compressed bytes is made on the way and compared with wantRaw (the manifest's, which the fetch function made while it
// wrote the file), so a file that changed on its way to the importer is refused whoever signed it. The file is synced before the call
// returns; it has no final name yet, so no reader can open it.
func stageGzip(root *os.Root, files fs.FS, rel, wantRaw, suffix string, limit int64) (st staged, err error) {
	var op fileOpener = files
	in, err := op.Open(rel)
	if err != nil {
		return st, err
	}
	defer in.Close()
	rawHash := sha256.New()
	src := io.TeeReader(io.LimitReader(in, limit+1), rawHash)
	zr, err := gzip.NewReader(src)
	if err != nil {
		return st, errBadGzip
	}
	name, err := randomSuffix()
	if err != nil {
		return st, err
	}
	st.tmp = tmpPrefix + name + suffix
	out, err := root.OpenFile(st.tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return staged{}, diskOr(err) // a full inode table is ENOSPC here too
	}
	defer func() {
		if cerr := out.Close(); err == nil {
			err = diskOr(cerr) // delayed write errors surface at close
		}
		if err != nil {
			_ = root.Remove(st.tmp)
			st = staged{}
		}
	}()
	h := sha256.New()
	mw := &markedWriter{w: io.MultiWriter(out, h)}
	n, err := io.Copy(mw, io.LimitReader(zr, limit+1))
	if err != nil {
		if mw.err != nil {
			return st, diskOr(mw.err)
		}
		return st, errBadGzip
	}
	if n > limit {
		return st, errTooLarge
	}
	// Whatever follows the gzip stream is read as well, so the hash is of the whole file the manifest names.
	if _, err := io.Copy(io.Discard, src); err != nil {
		return st, err
	}
	if hex.EncodeToString(rawHash.Sum(nil)) != wantRaw {
		return st, errBadHash
	}
	if err := out.Sync(); err != nil {
		return st, diskOr(err)
	}
	st.sha, st.size = h.Sum(nil), n
	st.hexSHA = hex.EncodeToString(st.sha)
	return st, nil
}

var errBadGzip = errors.New("geoipimport: a file is not gzip")

// markedWriter remembers an error of the writer it wraps, so a failed copy tells a write that met the disk from a read that met a cut or
// corrupt compressed stream (the library gives the second kind many error types, and none of them is worth listing).
type markedWriter struct {
	w   io.Writer
	err error
}

func (m *markedWriter) Write(p []byte) (int, error) {
	n, err := m.w.Write(p)
	if err != nil {
		m.err = err
	}
	return n, err
}

// diskOr keeps a full volume recognisable (the code no_space) and passes any other error on as it is.
func diskOr(err error) error {
	if errors.Is(err, syscall.ENOSPC) {
		return errDiskFull
	}
	return err
}

var errDiskFull = errors.New("geoipimport: the volume is full")

// osDiskFull is the error a write returns when the volume has no room (ENOSPC). It lives in a non-test file because the
// syscall import is allowed only there (internal/lint dockerexec), and the tests need a real ENOSPC to feed diskOr.
func osDiskFull() error { return syscall.ENOSPC }

// writeTemp writes bytes made by fill to a new temporary file, syncs it and returns its name.
func writeTemp(root *os.Root, suffix string, fill func(io.Writer) error) (name string, err error) {
	rnd, err := randomSuffix()
	if err != nil {
		return "", err
	}
	name = tmpPrefix + rnd + suffix
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return "", diskOr(err) // a full inode table is ENOSPC here, not only on a write
	}
	err = fill(f)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = root.Remove(name)
		return "", diskOr(err)
	}
	return name, nil
}

// place renames a staged file to its final name. A file that already holds that name is replaced by the rename, never written into: the
// readers that map the old one keep it until they close it (10.3).
func place(root *os.Root, tmp, final string) error {
	if err := root.Rename(tmp, final); err != nil {
		return err
	}
	syncDir(root)
	return nil
}

// syncDir makes the renames of the directory durable. A filesystem that refuses fsync on a directory is not a failure: the file syncs
// made the data durable, and a rename is atomic either way (the engine's tree does the same).
func syncDir(root *os.Root) {
	if f, err := root.OpenFile(".", os.O_RDONLY, 0); err == nil {
		_ = f.Sync()
		_ = f.Close()
	}
}

// readCapped reads a small file of a root, at most limit bytes, and fails on a larger one or a file that is not regular.
func readCapped(root *os.Root, name string, limit int64) ([]byte, error) {
	f, err := root.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, errors.New("geoipimport: not a regular file within its limit")
	}
	return io.ReadAll(io.LimitReader(f, limit+1))
}

// hashFile is the SHA-256 of one regular file of a root, streamed. Used to compare the files of a published bundle with the rows.
func hashFile(root *os.Root, name string) ([]byte, error) {
	f, err := root.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("geoipimport: not a regular file")
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxGzip+1)); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// copyInto writes a copy of a file of root to a new file of the same root, for the directory Publish reads. The copy has its own name and
// inode, so the signing of the manifest never holds a file that a sweep or a later import renames over.
func copyInto(root *os.Root, from, to string) error {
	in, err := root.OpenFile(from, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxGzip {
		return errors.New("geoipimport: not a regular file within its limit")
	}
	out, err := root.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, io.LimitReader(in, st.Size()))
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return diskOr(err)
}

// dirEntry is a file of the directory with its age.
type dirEntry struct {
	name string
	mod  time.Time
	dir  bool
}

// listDir reads the whole directory (it holds a few files: three of each of a few revisions).
func listDir(root *os.Root) ([]dirEntry, error) {
	d, err := root.OpenFile(".", os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	infos, err := d.Readdir(-1)
	if err != nil {
		return nil, err
	}
	out := make([]dirEntry, 0, len(infos))
	for _, fi := range infos {
		out = append(out, dirEntry{name: fi.Name(), mod: fi.ModTime(), dir: fi.IsDir()})
	}
	return out, nil
}

// named is the set of file names the rows of geoip_versions give the directory: city, country and asn files by their hashes, and the names
// file of each ASN file.
func named(rows []row) map[string]bool {
	m := map[string]bool{geoip.ActiveFile: true}
	for _, r := range rows {
		hexSum := hex.EncodeToString(r.sha)
		if n := geoip.FileName(r.kind, hexSum); n != "" {
			m[n] = true
		}
		if r.kind == geoip.KindASN {
			m[geoip.NamesFileName(hexSum)] = true
		}
	}
	return m
}

// sweepable says a directory entry is one the importer made and a sweep may remove once no row names it: a final file, a names file, a
// temporary file or a Publish directory. Any other name is left alone, so a file somebody put there is never deleted by a guess.
func sweepable(name string) bool {
	return mmdbName.MatchString(name) || namesName.MatchString(name) || strings.HasPrefix(name, tmpPrefix) || strings.HasPrefix(name, pubPrefix)
}

func wrapf(what string, err error) error { return fmt.Errorf("geoipimport: %s: %w", what, err) }

// CheckDir proves the worker can create and remove a file in the directory of the DB-IP files. The worker calls it at start, as the catalogue's
// OpenDisk is called, so a directory that is missing or not writable by the worker's user stops the start with a plain message. Left to the first
// import it would fail every fetch and every hourly repair with an error the engine counts as the machinery's: the class would stay due, fetch the
// files again on every beat, and starve the classes behind it. The directory is not made here: Compose mounts it and the README makes it with its
// owner, and a directory Docker made for a missing path is root's, which this check refuses. The probe has the temporary prefix, so the sweep
// takes it if the removal below fails.
func CheckDir(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return wrapf("the directory of the files", err)
	}
	defer root.Close()
	rnd, err := randomSuffix()
	if err != nil {
		return err
	}
	name := tmpPrefix + "probe-" + rnd
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return wrapf("the directory of the files is not writable", err)
	}
	_ = f.Close()
	if err := root.Remove(name); err != nil {
		return wrapf("the probe file could not be removed", err)
	}
	return nil
}
