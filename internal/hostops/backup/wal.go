package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

// WALReport is what one `wal` run did and found. The command turns the flags into ops_status, which the worker's watch turns into
// the alerts of 9.5; this package raises nothing itself.
type WALReport struct {
	Archived          int      // files that were encrypted into the repository and given a line
	Duplicates        int      // files whose line and plain hash were already there; the plain copy was deleted
	Waiting           int      // files left in the queue
	Conflicts         []string // queued names whose content differs from their line: backup_verify_failed (9.4)
	Junk              []string // queue entries that are no WAL name; left alone
	Oversize          []string // queued names larger than a segment, which PostgreSQL never writes: left alone, backup_verify_failed
	OnCreated         bool     // `.on` was absent and was made
	GapWritten        bool     // a gap line was written (new volume, first recipients, queue overflow)
	NeedBase          bool     // the caller starts a base run (baseOwed)
	NoRecipient       bool     // no valid recipient: nothing was written
	RecipientsChanged bool
	QueueGuard        bool   // the disk of the queue was under its floor after the drain, and `.gap` was made (guard.go)
	OldestWaitingAt   string // the modification time of the oldest file left in the queue, a TimeLayout string; empty when it is empty
	Busy              bool   // another `wal` run holds the lock and this one was not to wait for it (SkipIfBusy): it did nothing
}

// walLockName is the lock of one whole `wal` run, a file of its own in the ops directory. The catalog lock covers one append at a time, which is
// not enough: two runs that both hashed a queued file before either had written its line would each write the object (age output is random, so the
// bytes differ) and each append a line. The first line then no longer matches its object, verify says so and the off-site pull stops for good.
const walLockName = "wal.lock"

// walLockWait is how long a typed run and the drain of a restore wait for a run that is going. It is longer than the start timeout of
// ctrlz-backup-wal.service (30 minutes), so a timer run that hangs is ended by systemd before the one that waits gives up.
const walLockWait = 35 * time.Minute

// lockWAL takes the lock of the whole run. busy is true when another run holds it and this one is not to wait.
func (e *Env) lockWAL(ctx context.Context) (release func(), busy bool, err error) {
	if err := os.MkdirAll(e.Paths.Ops, 0o700); err != nil {
		return nil, false, err
	}
	wait := walLockWait
	if e.SkipIfBusy {
		wait = 0 // one try
	}
	l, err := hostlock.Acquire(ctx, filepath.Join(e.Paths.Ops, walLockName), "ctrlz wal", wait)
	var held *hostlock.HeldError
	switch {
	case errors.Is(err, hostlock.ErrUnsupported):
		return func() {}, false, nil // only Linux has the lock, and only a Linux server runs the host tool
	case errors.As(err, &held) && e.SkipIfBusy:
		return nil, true, nil
	case err != nil:
		return nil, false, fmt.Errorf("backup: the lock of the wal run: %w", err)
	}
	return func() { _ = l.Release() }, false, nil
}

// maxQueued is the size of a WAL segment of this deployment (initdb's default, which the segment arithmetic of a restore assumes too), and
// so of the largest file archive_command hands over. The queue belongs to the postgres container, where a sparse file of any size costs
// nothing: hashing one would hold the lock of the run for hours and keep every file behind it queued.
const maxQueued = 16 << 20

var queueNameRe = regexp.MustCompile(`^([0-9A-F]{24}(\.partial|\.[0-9A-F]{8}\.backup)?|[0-9A-F]{8}\.history)$`)

// WALRun drains the queue of `walarchive` into the repository (9.2, 9.4). It holds no host lock (a base run may be going); each
// catalog write holds the catalog lock, and the whole run holds a lock of its own (lockWAL), since the minute timer, a typed run and the drain of
// a restore can meet. It is safe to run again after a kill at any point: an object without a line is replaced, a
// line without a plain copy removed is a duplicate that is deleted, and a name that has a line with other content stays queued.
func (e *Env) WALRun(ctx context.Context) (WALReport, error) {
	var rep WALReport
	w, err := e.writer()
	if errors.Is(err, ErrReinitOpen) {
		// Nothing is archived until `backup init --new` is finished, so the queue must still not fill the database's disk.
		gapPath := filepath.Join(e.Paths.WALArchive, ".gap")
		_, gapErr := os.Stat(gapPath)
		e.guardQueue(&rep, gapPath, gapErr == nil)
	}
	if err != nil {
		return rep, err
	}
	release, busy, err := e.lockWAL(ctx)
	if err != nil {
		return rep, err
	}
	if busy {
		rep.Busy = true
		return rep, nil
	}
	defer release()
	// While a restore is open the repository must already hold a catalog: the restore seeds it from the verified chain before its own drain (restore
	// seedServerCatalog). A run that found none would sign line 1 of a chain with no history in a directory the operator had just emptied, and the restore
	// would then take that for the server's own chain (C1R-SEC-r3-1). The queue waits; the restore's drain empties it once the catalog is there. Outside a
	// restore the first line of a new repository is still the first run's (`backup init` writes none).
	if e.restoreOpen() {
		if names, lerr := catalog.ListFiles(e.Paths.Repo); (lerr == nil && len(names) == 0) || errors.Is(lerr, os.ErrNotExist) {
			return rep, ErrCatalogMissingInRestore
		}
	}
	// Only what a run without the host lock cannot be writing right now: a base run may be mid-object in base/ (P7A5-r2-1).
	if err := CleanTemp(e.Paths.Repo, e.Now(), TempMinAge, "secrets", "wal"); err != nil {
		return rep, err
	}
	rc, err := e.loadRecipients()
	if err != nil {
		if errors.Is(err, seal.ErrNoRecipient) {
			// Nothing is written without a recipient, and the queue is not read: archive.sh drops segments while `.on` is absent.
			// A `.on` made earlier is removed so a recipient file that went bad stops the queue growing.
			rep.NoRecipient = true
			_ = os.Remove(filepath.Join(e.Paths.WALArchive, ".on"))
			return rep, nil
		}
		return rep, err
	}
	rep.RecipientsChanged = e.noteRecipients(ctx, rc)

	known, gapPending, err := e.recentWAL()
	if err != nil {
		return rep, err
	}
	onPath := filepath.Join(e.Paths.WALArchive, ".on")
	if _, err := os.Stat(onPath); errors.Is(err, os.ErrNotExist) {
		f, err := os.OpenFile(onPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
		if err != nil {
			return rep, err
		}
		_ = f.Close()
		rep.OnCreated = true
		if err := e.gap(ctx, w, rc, "recipients"); err != nil {
			return rep, err
		}
		rep.GapWritten = true
	} else if err != nil {
		return rep, err
	}
	gapPath := filepath.Join(e.Paths.WALArchive, ".gap")
	_, gapErr := os.Stat(gapPath)
	gapOpen := gapErr == nil
	if gapOpen {
		// The queue passed its limit and archive.sh dropped segments: close the window once, then drain what is queued. A line is written
		// again after a base that was taken while `.gap` is open, since what is dropped after that base is a hole in its window too.
		if wrote, err := e.gapOnce(ctx, w, rc, "queue"); err != nil {
			return rep, err
		} else if wrote {
			rep.GapWritten = true
		}
	}

	names, junk, err := e.queue()
	if err != nil {
		return rep, err
	}
	rep.Junk = junk
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		out, err := e.archiveOne(ctx, w, rc, known, name)
		if err != nil {
			// A drain that cannot go on (the repository disk is full) is exactly when the queue grows: the guard must still look.
			e.guardQueue(&rep, gapPath, gapOpen)
			return rep, err
		}
		switch out {
		case outArchived:
			rep.Archived++
		case outDuplicate:
			rep.Duplicates++
		case outConflict:
			rep.Conflicts = append(rep.Conflicts, name)
			rep.Waiting++
		case outOversize:
			// Not counted as waiting: no later run could archive it, and the drain of a restore must not stop for it.
			rep.Oversize = append(rep.Oversize, name)
		}
	}
	rep.OldestWaitingAt = e.oldestQueued()
	e.guardQueue(&rep, gapPath, gapOpen)
	if gapOpen && rep.Waiting == 0 {
		if err := os.Remove(gapPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return rep, err
		}
	}
	// Last, so that a `.gap` this run removed no longer counts as open.
	if gapPending || rep.GapWritten {
		if rep.NeedBase, err = e.baseOwed(gapPath); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

// baseSpacing is the least time between a base run and one that a `wal` run asks for. The markers that open a gap (`.on`, `.gap`) lie
// in a volume the postgres container writes: without it, code in there could have the host take base backups back to back.
const baseSpacing = time.Hour

// baseTried is the file in the ops directory that holds the start of the last base run, whoever started it and however it ended.
func (e *Env) baseTried() string { return filepath.Join(e.Paths.Ops, "base.tried") }

// baseOwed says whether this run asks its caller for a base: the newest gap line has no base after it (9.2). It is read from the
// catalog, so a request that was put off, or whose base failed, is made again by a later run; baseSpacing later, so that a base that
// cannot succeed is not a failed run every minute. One `.gap` is owed one base: once a base was taken while the file is there, segments
// are still being dropped and another would open no window that this one does not.
func (e *Env) baseOwed(gapPath string) (bool, error) {
	lines, err := e.recentLines()
	if err != nil {
		return false, err
	}
	pending, lastBase := false, time.Time{}
	for _, l := range lines {
		switch l.Kind {
		case catalog.KindGap:
			pending = true
		case catalog.KindBase:
			pending, lastBase = false, l.At()
		}
	}
	if !pending {
		return false, nil
	}
	if fi, err := os.Lstat(gapPath); err == nil && !lastBase.IsZero() && !lastBase.Before(fi.ModTime().Truncate(time.Second)) {
		return false, nil
	}
	if b, err := readSmall(e.baseTried(), 64); err == nil {
		tried, perr := time.Parse(catalog.TimeLayout, strings.TrimSpace(string(b)))
		// A stamp from the future is a clock that was set back, not a reason to wait.
		if since := e.Now().Sub(tried); perr == nil && since >= 0 && since < baseSpacing {
			return false, nil
		}
	}
	return true, nil
}

// guardQueue makes `.gap` when segments are still waiting and the disk of the queue is under its floor: stop keeping segments before the
// queue stops the database (9.2). archive.sh drops what it is given while the file exists, and the next run closes the window with a gap
// line and asks for a base (not this one: a base before that line would not open the window again). An empty queue is not what fills a disk, so dropping segments then would only cost recovery window; and a run
// that has just found `.gap` open (it removes it when the queue is empty) never makes it again in the same pass.
func (e *Env) guardQueue(rep *WALReport, gapPath string, gapOpen bool) {
	if gapOpen {
		return
	}
	names, _, err := e.queue()
	if err != nil || len(names) == 0 || !e.queueFull() {
		return
	}
	if f, err := os.OpenFile(gapPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640); err == nil {
		_ = f.Close()
		rep.QueueGuard = true
	}
}

type outcome int

const (
	outArchived outcome = iota
	outDuplicate
	outConflict
	outOversize
)

// queue lists the waiting files in name order, so segments of a timeline go in sequence. Dot files are archive.sh's own.
func (e *Env) queue() (names, junk []string, err error) {
	ents, err := os.ReadDir(e.Paths.WALArchive)
	if err != nil {
		return nil, nil, err
	}
	for _, ent := range ents {
		n := ent.Name()
		if strings.HasPrefix(n, ".") {
			continue
		}
		if !ent.Type().IsRegular() || !queueNameRe.MatchString(n) {
			junk = append(junk, n)
			continue
		}
		names = append(names, n)
	}
	sort.Strings(names)
	return names, junk, nil
}

// recentLines are the lines of the newest two monthly files, read without the catalog lock.
func (e *Env) recentLines() ([]catalog.Line, error) {
	names, err := catalog.ListFiles(e.Paths.Repo)
	if err != nil {
		return nil, err
	}
	if len(names) > 2 {
		names = names[len(names)-2:]
	}
	var out []catalog.Line
	for i, n := range names {
		b, err := readSmall(filepath.Join(e.Paths.Repo, n), 256<<20)
		if err != nil {
			return nil, err
		}
		body := string(b)
		// A piece of the newest file with no newline is not a line, whole as it may look: the next writer cuts it. Taken for one,
		// it makes its queued segment a duplicate, the plain copy is deleted, and then the line goes and the segment is lost.
		if i == len(names)-1 {
			body = body[:strings.LastIndexByte(body, '\n')+1]
		}
		for _, text := range strings.Split(body, "\n") {
			if text == "" {
				continue
			}
			ln, err := catalog.ParseLine([]byte(text))
			if err != nil {
				// A line that does not read is for verify to name.
				continue
			}
			out = append(out, ln)
		}
	}
	return out, nil
}

// recentWAL maps the names of the WAL lines of the newest two monthly files to their plain hash: a segment archived again after a
// crash is looked up here. A segment older than two months is not in the queue. gapPending says that the newest gap line there has no
// base after it.
func (e *Env) recentWAL() (known map[string]string, gapPending bool, err error) {
	lines, err := e.recentLines()
	if err != nil {
		return nil, false, err
	}
	known = map[string]string{}
	for _, l := range lines {
		switch l.Kind {
		case catalog.KindWAL:
			known[l.Name] = l.Plain
		case catalog.KindGap:
			gapPending = true
		case catalog.KindBase:
			gapPending = false
		}
	}
	return known, gapPending, nil
}

// archiveOne encrypts one queued file and gives it a line, in the order of 9.4: the object under a temporary name, fsync; then, inside
// the catalog transaction, the rename and its line, fsync; then the plain copy goes.
func (e *Env) archiveOne(ctx context.Context, w *catalog.Writer, rc *seal.Recipients, known map[string]string, name string) (outcome, error) {
	// The queue belongs to the postgres container (uid 999) and this runs as root, so the file is opened as hostile input (openPlain) and hashed
	// and encrypted through that one handle: a name swapped for a link or a FIFO afterwards changes nothing that is read.
	root, err := os.OpenRoot(e.Paths.WALArchive)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	src := filepath.Join(e.Paths.WALArchive, name)
	f, info, err := openPlain(root, name)
	if err != nil {
		return 0, fmt.Errorf("backup: the queued file %s: %w", name, err)
	}
	defer f.Close()
	if info.Size() > maxQueued {
		return outOversize, nil
	}
	// One byte over the limit is enough to see that the file grew after it was measured.
	plain, size, err := hashReader(io.LimitReader(f, maxQueued+1))
	if err != nil {
		return 0, err
	}
	if size > maxQueued {
		return outOversize, nil
	}
	obj := name + ".zst.age"
	if have, ok := known[obj]; ok {
		if have == plain {
			// Archived again after a crash: its line is there, so the copy only needs to go.
			_ = f.Close() // a file that is open cannot be removed everywhere
			return outDuplicate, os.Remove(src)
		}
		// Other content under a name that has a line: it stays queued, and the status says so (backup_verify_failed).
		return outConflict, nil
	}
	tl, ok := catalog.WALTimeline(obj)
	if !ok {
		return 0, fmt.Errorf("backup: %s has no timeline", name)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	rel := "wal/" + fmt.Sprintf("%08X", tl) + "/" + obj
	res, err := e.stageObject(rel, io.LimitReader(f, maxQueued+1), rc)
	_ = f.Close() // before the delete below: a file that is open cannot be removed everywhere
	if err != nil {
		return 0, err
	}
	defer res.discard()
	if res.PlainSHA256 != plain || res.PlainSize != size {
		// The queued file changed while it was read: archive.sh renames a finished copy, so this is a damaged volume.
		return 0, fmt.Errorf("backup: %s changed while it was archived", name)
	}
	err = w.Update(ctx, func(tx *catalog.Tx) error {
		sys, err := e.sysID(ctx, tx)
		if err != nil {
			return err
		}
		if err := res.publish(); err != nil {
			return err
		}
		// Not a plain Append: on a full disk the object may fit and its line not, and the next run cannot replace what it cannot
		// write beside. An object with no line stops verify before retention, the step that frees space (BACKUPFIX-S4-2).
		return appendOrDrop(tx, catalog.Line{
			Kind: catalog.KindWAL, Name: obj, Size: res.CipherSize, SHA256: res.CipherSHA256,
			SysID: sys, Rcpt: rc.Hash, Timeline: tl, Plain: res.PlainSHA256,
		})
	})
	if err != nil {
		return 0, err
	}
	known[obj] = plain
	return outArchived, os.Remove(src)
}

func hashReader(r io.Reader) (string, int64, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// gap writes a gap line.
func (e *Env) gap(ctx context.Context, w *catalog.Writer, rc *seal.Recipients, reason string) error {
	return w.Update(ctx, func(tx *catalog.Tx) error {
		sys, err := e.sysID(ctx, tx)
		if err != nil {
			return err
		}
		_, err = tx.Append(catalog.Line{Kind: catalog.KindGap, Reason: reason, SysID: sys, Rcpt: rc.Hash})
		return err
	})
}

// gapOnce writes the gap line of a queue overflow unless the newest window event already is one: `.gap` stays until the queue is
// empty, and the timer runs every minute.
func (e *Env) gapOnce(ctx context.Context, w *catalog.Writer, rc *seal.Recipients, reason string) (bool, error) {
	wrote := false
	err := w.Update(ctx, func(tx *catalog.Tx) error {
		lines, err := tx.Lines()
		if err != nil {
			return err
		}
		for i := len(lines) - 1; i >= 0; i-- {
			l := lines[i]
			if l.Kind == catalog.KindBase {
				break
			}
			if l.Kind == catalog.KindGap && l.Reason == reason {
				return nil
			}
		}
		sys, err := e.sysID(ctx, tx)
		if err != nil {
			return err
		}
		_, err = tx.Append(catalog.Line{Kind: catalog.KindGap, Reason: reason, SysID: sys, Rcpt: rc.Hash})
		wrote = err == nil
		return err
	})
	return wrote, err
}

// noteRecipients compares the hash of recipients.txt with the one the chained log last recorded (recipients.hash), notes every change with
// the fingerprints (9.3) and moves that hash only after the note went through: a note that could not be sent (the admin container is down
// for an upgrade) is tried again by the next run, since the chained log must hold the change. The first run only keeps the hash.
//
// recipients.pending is the queue of the hashes that were stamped and not yet noted, oldest first, one per line. It is what makes the log
// complete when the file changes again while a note keeps failing: A to B to C to D is noted as A to B, B to C and C to D, and A to B and
// back to A as A to B and B to A, one row for every recipient set that backups were really encrypted to. A retry also keeps the time the
// status row reports, since the stamp is written once per queued hash.
func (e *Env) noteRecipients(ctx context.Context, rc *seal.Recipients) bool {
	path := filepath.Join(e.Paths.Ops, "recipients.hash")
	old, err := readSmall(path, 128)
	cur := rc.Hash
	pendingPath := filepath.Join(e.Paths.Ops, "recipients.pending")
	var pend []string
	if pb, perr := readSmall(pendingPath, 1<<16); perr == nil {
		for _, l := range strings.Split(string(pb), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				pend = append(pend, l)
			}
		}
	}
	if err == nil && strings.TrimSpace(string(old)) == cur && len(pend) == 0 {
		return false
	}
	_ = os.MkdirAll(e.Paths.Ops, 0o700)
	if err != nil {
		// The first run, or a state file that was lost: nothing to compare.
		_ = writeFileAtomic(path, []byte(cur+"\n"), 0o600)
		_ = os.Remove(pendingPath)
		return false
	}
	last := strings.TrimSpace(string(old))
	savePending := func() {
		if len(pend) == 0 {
			_ = os.Remove(pendingPath)
			return
		}
		_ = writeFileAtomic(pendingPath, []byte(strings.Join(pend, "\n")+"\n"), 0o600)
	}
	tail := last
	if len(pend) > 0 {
		tail = pend[len(pend)-1]
	}
	if tail != cur {
		// A change that no earlier run has seen: its time is the time of the change, kept through every retry.
		_ = writeFileAtomic(filepath.Join(e.Paths.Ops, "recipients.changed"), []byte(e.Now().UTC().Format(catalog.TimeLayout)+"\n"), 0o600)
		pend = append(pend, cur)
		savePending()
	}
	for len(pend) > 0 {
		next := pend[0]
		if next != last {
			if e.Note != nil {
				if nerr := e.Note(ctx, "backup.recipients", map[string]string{"old": seal.Fingerprint(last), "new": seal.Fingerprint(next)}); nerr != nil {
					return true // the hash stays old and the queue stays: the next run sends the note again
				}
			}
			_ = writeFileAtomic(path, []byte(next+"\n"), 0o600)
			last = next
		}
		pend = pend[1:]
		savePending()
	}
	return true
}

// writeFileAtomic writes a small state file under a temporary name and renames it.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// oldestQueued is the time of the oldest file in the queue, or empty: the watch calls a segment that waits 15 minutes a late WAL (9.5).
func (e *Env) oldestQueued() string {
	names, _, err := e.queue()
	if err != nil || len(names) == 0 {
		return ""
	}
	var oldest time.Time
	for _, n := range names {
		if st, err := os.Lstat(filepath.Join(e.Paths.WALArchive, n)); err == nil && (oldest.IsZero() || st.ModTime().Before(oldest)) {
			oldest = st.ModTime()
		}
	}
	if oldest.IsZero() {
		return ""
	}
	return oldest.UTC().Format(catalog.TimeLayout)
}
