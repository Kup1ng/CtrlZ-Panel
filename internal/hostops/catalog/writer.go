package catalog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"
)

// Locker is the catalog lock (9.1): an exclusive flock on /var/lib/ctrlz-ops/catalog.lock that every writer holds while it reads
// the last line, appends and fsyncs, or deletes a file or an object of the repository. The host tool gives one made of
// hostlock.Acquire; a test on a system without flock gives a mutex.
type Locker interface {
	Lock(ctx context.Context) (unlock func(), err error)
}

var fileRe = regexp.MustCompile(`^catalog-([0-9]{6})\.jsonl$`)

// FileName is the monthly file a time falls in.
func FileName(t time.Time) string { return "catalog-" + t.UTC().Format("200601") + ".jsonl" }

// maxFile bounds what the reader takes from one monthly file: a minute of WAL lines a day for a month is about 20 MiB.
const maxFile = 256 << 20

// ErrOtherSystem is returned by a writer that finds lines of another PostgreSQL system in the repository: the empty database of a
// new server must never write beside the objects of the old one (9.4).
var ErrOtherSystem = errors.New("catalog: the repository names another PostgreSQL system")

// ListFiles returns the names of the monthly files in dir, oldest first. Any other file name that looks like ours is an error: a
// file the chain does not know must not sit in the tree unseen.
func ListFiles(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range ents {
		if e.IsDir() || !fileRe.MatchString(e.Name()) {
			continue
		}
		if !e.Type().IsRegular() {
			return nil, fmt.Errorf("catalog: %s is not a regular file", e.Name())
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names, nil
}

// ReadFiles reads every monthly file of dir (oldest first) for Verify.
func ReadFiles(dir string) ([][]byte, error) {
	names, err := ListFiles(dir)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, 0, len(names))
	for _, n := range names {
		b, err := readCapped(filepath.Join(dir, n))
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

func readCapped(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFile {
		return nil, fmt.Errorf("catalog: %s is over %d MiB", filepath.Base(path), maxFile>>20)
	}
	return b, nil
}

// Writer appends lines to the catalog in Dir. Every call takes the catalog lock, so a wal run, a base run and a retention run that
// append at once give a chain that verifies (13.4 item 1).
type Writer struct {
	Dir    string
	Signer *Signer
	Lock   Locker
	Now    func() time.Time
	// Resolve, when set, picks the signer again inside the lock, after the catalog was read. A process that built its Writer before the
	// lock was taken may hold a key that a `key` line has since retired (a rotation ran in between): signing with it would break the chain
	// at the line after the key line. Update replaces Signer with what Resolve returns.
	Resolve func(tx *Tx) (*Signer, error)
	// Mode of a new monthly file. The directory's group (ctrlz-pull) is the group of the file, since the repository directory is
	// setgid.
	Mode os.FileMode
	// SyncFile, when set, replaces the fsync of a line that was just written. Only a test sets it: a write that succeeded and a sync that
	// failed is the case where the line may be on the disk although Append reports an error (P7B6-r4-1), and no real file system fails on
	// demand.
	SyncFile func(f *os.File) error
	// WriteFile, when set, replaces the write of a line. Only a test sets it: a full disk takes the part of a line that fits and
	// refuses the rest, and no real file system does that on demand.
	WriteFile func(f *os.File, b []byte) (int, error)
}

// Tx is the writer inside the lock. Everything a writer decides from the catalog (does this segment have a line yet, which
// objects may go) is decided in a Tx, so no other writer changes the catalog between the read and the write.
type Tx struct {
	w        *Writer
	root     *os.Root
	last     Line
	lastHash string
	have     bool
	lastFile string
	// carryPending says the newest file may hold only part of the carried restore lines: a writer was killed between two of them, or
	// after a torn first line was cut. The first Append then looks at what the file holds and writes what is missing (P7A5-r1-14).
	carryPending bool
}

// Update runs fn with the lock held.
func (w *Writer) Update(ctx context.Context, fn func(tx *Tx) error) error {
	if w.Mode == 0 {
		w.Mode = 0o640
	}
	unlock, err := w.Lock.Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	root, err := os.OpenRoot(w.Dir)
	if err != nil {
		return err
	}
	defer root.Close()
	tx := &Tx{w: w, root: root}
	if err := tx.load(); err != nil {
		return err
	}
	if w.Resolve != nil {
		s, err := w.Resolve(tx)
		if err != nil {
			return err
		}
		w.Signer = s
	}
	return fn(tx)
}

// Append is Update with one line.
func (w *Writer) Append(ctx context.Context, l Line) (out Line, err error) {
	err = w.Update(ctx, func(tx *Tx) error {
		out, err = tx.Append(l)
		return err
	})
	return out, err
}

// load finds the last line, after it has cut a last line that has no newline (a write that was killed in the line, 9.1).
func (tx *Tx) load() error {
	names, err := ListFiles(tx.w.Dir)
	if err != nil {
		return err
	}
	// The newest non-empty file holds the last line; an empty newest file is a month that has just begun.
	for i := len(names) - 1; i >= 0; i-- {
		size, err := tx.cutTorn(names[i])
		if err != nil {
			return err
		}
		if size == 0 {
			continue
		}
		b, err := tx.tail(names[i], size)
		if err != nil {
			return err
		}
		body := bytes.TrimSuffix(b, []byte("\n"))
		j := bytes.LastIndexByte(body, '\n')
		text := body[j+1:]
		ln, err := ParseLine(text)
		if err != nil {
			return fmt.Errorf("catalog: the last line of %s does not read: %w", names[i], err)
		}
		tx.last, tx.lastHash, tx.have = ln, Hash(text), true
		// The last line sits in an older file (the newest is empty), or it is itself a carried copy: the carry of a new month may have
		// been cut short. A real line after the copies means it was finished.
		tx.carryPending = i != len(names)-1 || (ln.Kind == KindRestore && ln.Restore.Of != 0)
		break
	}
	if len(names) > 0 {
		tx.lastFile = names[len(names)-1]
	}
	return nil
}

// cutTorn removes the bytes after the last newline of a file, so the next line starts on a line of its own, and returns the size
// the file has then.
func (tx *Tx) cutTorn(name string) (int64, error) {
	f, err := tx.root.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	size := st.Size()
	if size == 0 {
		return 0, nil
	}
	// Look back from the end for the last newline; a line is a few hundred bytes, so one small read nearly always finds it.
	const chunk = 8 << 10
	end := size
	var cut int64 = -1
	buf := make([]byte, chunk)
	for end > 0 && cut < 0 {
		start := end - chunk
		if start < 0 {
			start = 0
		}
		n, err := f.ReadAt(buf[:end-start], start)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		if i := bytes.LastIndexByte(buf[:n], '\n'); i >= 0 {
			cut = start + int64(i) + 1
		}
		end = start
	}
	if cut < 0 {
		cut = 0
	}
	if cut == size {
		return size, nil
	}
	if err := f.Truncate(cut); err != nil {
		return 0, err
	}
	return cut, f.Sync()
}

// tailBytes is how much of the end of a file the writer reads to find its last line. A line is under a kilobyte; the restore line
// with its flags is the longest.
const tailBytes = 64 << 10

// tail returns the last bytes of a file whose size is known, from a line start when it can.
func (tx *Tx) tail(name string, size int64) ([]byte, error) {
	f, err := tx.root.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	start := size - tailBytes
	if start < 0 {
		start = 0
	}
	buf := make([]byte, size-start)
	if _, err := f.ReadAt(buf, start); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf, nil
}

// Last is the newest line and its hash.
func (tx *Tx) Last() (Line, string, bool) { return tx.last, tx.lastHash, tx.have }

// Lines reads the whole catalog (for a decision that needs it).
func (tx *Tx) Lines() ([]Line, error) {
	_, per, err := tx.fileLines()
	if err != nil {
		return nil, err
	}
	var out []Line
	for _, ls := range per {
		out = append(out, ls...)
	}
	return out, nil
}

// fileLines reads the lines of every monthly file, oldest file first, with the file names.
func (tx *Tx) fileLines() ([]string, [][]Line, error) {
	names, err := ListFiles(tx.w.Dir)
	if err != nil {
		return nil, nil, err
	}
	files, err := ReadFiles(tx.w.Dir)
	if err != nil {
		return nil, nil, err
	}
	if len(files) != len(names) {
		return nil, nil, errors.New("catalog: a monthly file appeared while the catalog was read")
	}
	per := make([][]Line, len(files))
	for i, f := range files {
		// A piece of the newest file that has no newline yet is not a line: the next writer cuts it (load) and Verify ignores
		// it. Parsing it would leave the writer that wrote it unable to read the catalog, and so to tell that no line names its
		// object, or would count a line that is about to be cut (BACKUPFIX-S5-1).
		if i == len(files)-1 {
			f = f[:bytes.LastIndexByte(f, '\n')+1]
		}
		for _, text := range bytes.Split(f, []byte{'\n'}) {
			if len(text) == 0 {
				continue
			}
			ln, err := ParseLine(text)
			if err != nil {
				return nil, nil, err
			}
			per[i] = append(per[i], ln)
		}
	}
	return names, per, nil
}

// Append numbers, links, signs and writes l, and fsyncs. The caller fills the kind and its fields; N, Prev, Time (unless set) and
// Sig are the writer's. The first line of a new monthly file is preceded by a signed copy of every earlier `restore` value (9.4).
func (tx *Tx) Append(l Line) (Line, error) {
	now := tx.w.Now().UTC()
	if l.Time == "" {
		l.Time = now.Format(TimeLayout)
	}
	t, err := time.Parse(TimeLayout, l.Time)
	if err != nil {
		return Line{}, errors.New("catalog: the line's time is not a UTC time")
	}
	if tx.have && l.SysID != tx.last.SysID {
		return Line{}, ErrOtherSystem
	}
	name := FileName(t)
	// Time never takes the writer back to an older file: a clock that stepped back appends to the file in use.
	if tx.lastFile != "" && name < tx.lastFile {
		name = tx.lastFile
	}
	if name != tx.lastFile || tx.carryPending {
		if err := tx.carryRestores(name, l); err != nil {
			return Line{}, err
		}
		tx.carryPending = false
	}
	return tx.write(name, l)
}

// carryRestores writes the value of every earlier restore line again at the head of a new file, so a catalog file can age out while
// the audit rows that need those values stay checkable (9.4, 9.7).
func (tx *Tx) carryRestores(file string, next Line) error {
	if !tx.have {
		return nil
	}
	names, per, err := tx.fileLines()
	if err != nil {
		return err
	}
	// What the file already holds is judged by its contents and not by its name: a file that a killed writer left with some of the
	// copies is finished here, and one that holds all of them gets none twice.
	held := map[int64]bool{}
	seen := map[int64]bool{}
	var carry []Line
	for i, ls := range per {
		for _, ln := range ls {
			if ln.Kind != KindRestore {
				continue
			}
			o := ln.Restore.Origin(ln.N)
			if names[i] == file {
				held[o] = true
				continue
			}
			if seen[o] || names[i] > file {
				continue
			}
			seen[o] = true
			carry = append(carry, ln)
		}
	}
	kept := carry[:0]
	for _, ln := range carry {
		if !held[ln.Restore.Origin(ln.N)] {
			kept = append(kept, ln)
		}
	}
	carry = kept
	for _, ln := range carry {
		r := *ln.Restore
		r.Of = r.Origin(ln.N)
		c := Line{Kind: KindRestore, SysID: ln.SysID, Rcpt: next.Rcpt, Time: next.Time, Restore: &r}
		if _, err := tx.write(file, c); err != nil {
			return err
		}
	}
	return nil
}

func (tx *Tx) write(file string, l Line) (Line, error) {
	l.N, l.Prev = 1, Genesis
	if tx.have {
		l.N, l.Prev = tx.last.N+1, tx.lastHash
	}
	signed, err := tx.w.Signer.Sign(l)
	if err != nil {
		return Line{}, err
	}
	if err := signed.Validate(); err != nil {
		return Line{}, err
	}
	text, err := signed.Marshal()
	if err != nil {
		return Line{}, err
	}
	f, err := tx.root.OpenFile(file, os.O_WRONLY|os.O_APPEND|os.O_CREATE, tx.w.Mode)
	if err != nil {
		return Line{}, err
	}
	created := tx.lastFile != file
	write := (*os.File).Write
	if tx.w.WriteFile != nil {
		write = tx.w.WriteFile
	}
	if _, werr := write(f, append(append([]byte(nil), text...), '\n')); werr != nil {
		// A full disk writes what fits and refuses the rest. The writer cuts that part itself, at once: the next one may be a
		// long way off, and everything that decides about this line reads the file before then (BACKUPFIX-S5-1).
		cerr := f.Close()
		_, terr := tx.cutTorn(file)
		return Line{}, errors.Join(werr, cerr, terr)
	}
	sync := (*os.File).Sync
	if tx.w.SyncFile != nil {
		sync = tx.w.SyncFile
	}
	serr := sync(f)
	cerr := f.Close()
	if err := errors.Join(serr, cerr); err != nil {
		return Line{}, err
	}
	if created {
		syncDir(tx.w.Dir)
	}
	tx.last, tx.lastHash, tx.have, tx.lastFile = signed, Hash(text), true, file
	return signed, nil
}

// syncDir makes a new file's name durable; a file system that refuses it does not undo the write.
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// Remove deletes a catalog file whose every object has aged out (9.4: a catalog file goes when no kept object is older than its
// last line). The caller decides; this only refuses anything but a monthly file name and the newest file.
func (tx *Tx) Remove(name string) error {
	if !fileRe.MatchString(name) || name == tx.lastFile {
		return errors.New("catalog: only an older monthly file may be removed")
	}
	if err := tx.root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Root exposes the writer's directory root to the retention that deletes objects under the same lock, so a file and an object are
// removed in one critical section (9.1).
func (tx *Tx) Root() *os.Root { return tx.root }
