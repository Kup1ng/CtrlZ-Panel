package updates

import (
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
)

// The inbox (p6-ops 6.2 items 1 to 3). A file enters as <uuid>.part and is renamed to <sha256>.ctrlz by the hash of its bytes: by the
// page, by `ctrlz bundle import`, or by the mirror fetch below. Every 15 seconds the worker takes the oldest one that is not held back.
// What the inbox holds is hostile until the archive reader has read it: nothing here follows a link, waits on a FIFO or reads a name.

const (
	// maxInboxEntries is how many names one pass reads. The inbox holds a handful of files; more than this is a flood, and the rest is
	// seen on later passes as the first ones leave.
	maxInboxEntries = 4096
	// partKeep is how long a .part no open upload names stays (item 2).
	partKeep = 24 * time.Hour
	// noSpaceHold and noSpaceKeep are item 3: a file that does not fit waits an hour while others go first, and is deleted a day after
	// it came.
	noSpaceHold = time.Hour
	noSpaceKeep = 24 * time.Hour
	// poisonStrikes is how many passes in a row one file may fail with an error of the machinery before the others go first, and
	// poisonHold how long it then waits. A file the pass cannot finish (a manifest the store refuses, a file the disk fails on) would
	// otherwise be the oldest on every pass and keep every later file, an urgent correction among them, behind it.
	poisonStrikes = 3
	poisonHold    = 15 * time.Minute
)

const ctrlzExt = ".ctrlz"

// inboxHash reads the name of a bundle file: 64 lower-case hex digits and .ctrlz.
func inboxHash(name string) ([]byte, bool) {
	h, ok := strings.CutSuffix(name, ctrlzExt)
	if !ok || len(h) != 64 {
		return nil, false
	}
	b, err := hex.DecodeString(h)
	if err != nil || hex.EncodeToString(b) != h {
		return nil, false
	}
	return b, true
}

// isPartName says a name is a half-written file: <id>.part with an id of hex digits and dashes (an upload's uuid, or a random one).
func isPartName(name string) bool {
	id, ok := strings.CutSuffix(name, ".part")
	if !ok || len(id) < 8 || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c == '-') {
			return false
		}
	}
	return true
}

type inboxFile struct {
	name string
	mod  time.Time
}

// scanInbox removes what must not be there and returns the files that may be imported. The inbox is opened as one os.Root by the caller.
func (e *Engine) scanInbox(ctx context.Context, root *os.Root, now time.Time) ([]inboxFile, error) {
	d, err := openDir(root, ".")
	if err != nil {
		return nil, err
	}
	defer d.Close()
	infos, err := d.Readdir(maxInboxEntries)
	if err != nil && len(infos) == 0 {
		return nil, nil // an empty directory reads as EOF
	}
	var live map[uuid.UUID]bool
	var out []inboxFile
	for _, fi := range infos {
		name := fi.Name()
		switch {
		case fi.Mode().IsRegular() && isPartName(name):
			if now.Sub(fi.ModTime()) < partKeep {
				continue
			}
			if live == nil {
				l, err := e.liveUploads(ctx)
				if err != nil {
					return nil, err
				}
				live = l
			}
			if id, perr := uuid.Parse(strings.TrimSuffix(name, ".part")); perr == nil && live[id] {
				continue
			}
			_ = root.Remove(name)
		case fi.Mode().IsRegular():
			if _, ok := inboxHash(name); !ok {
				_ = root.Remove(name)
				continue
			}
			if _, held := e.heldBack[name]; held && now.Sub(fi.ModTime()) > noSpaceKeep {
				// A file that never fitted in a day is deleted (item 3).
				_ = root.Remove(name)
				delete(e.heldBack, name)
				continue
			}
			out = append(out, inboxFile{name: name, mod: fi.ModTime()})
		default:
			// A FIFO, a link, a device or a directory, whatever its name: removed (item 2). RemoveAll stays inside the root and does not
			// follow a link.
			_ = root.RemoveAll(name)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].mod.Equal(out[j].mod) {
			return out[i].mod.Before(out[j].mod)
		}
		return out[i].name < out[j].name
	})
	return out, nil
}

func (e *Engine) liveUploads(ctx context.Context) (map[uuid.UUID]bool, error) {
	live := map[uuid.UUID]bool{}
	err := e.db.Do(ctx, func(tx Tx) error {
		ids, err := tx.BundleUploadsLive(1024)
		for _, id := range ids {
			live[id] = true
		}
		return err
	})
	return live, err
}

// inbox is one pass over the inbox: clean it, then import the oldest file that is not held back. One import at a time (12).
func (e *Engine) inbox(ctx context.Context) error {
	root, err := openRoot(e.cfg.InboxDir)
	if err != nil {
		return err
	}
	defer root.Close()
	now := e.now()
	files, err := e.scanInbox(ctx, root, now)
	if err != nil {
		return err
	}
	present := map[string]bool{}
	for _, f := range files {
		present[f.name] = true
	}
	for n := range e.strikes {
		if !present[n] {
			delete(e.strikes, n)
			delete(e.poisoned, n)
		}
	}
	var blinked []error
	for _, f := range files {
		if until, held := e.heldBack[f.name]; held && now.Before(until) {
			continue
		}
		if until, held := e.poisoned[f.name]; held && now.Before(until) {
			continue
		}
		_, err := e.importInboxFile(ctx, root, f.name)
		e.noteStrike(ctx, f.name, now, err)
		if errors.Is(err, errStoreBlink) && !errors.Is(err, errLeaseLost) && ctx.Err() == nil && len(blinked) < blinkTries {
			// A store error is no strike, so a file that meets it on every pass (a query that fails for its kind only) would sit first for
			// ever and starve the files behind it. The pass goes on to the next file, a few at most so that a store that is down is not hammered
			// (O3b-r6-4); the error is still returned.
			blinked = append(blinked, err)
			continue
		}
		return errors.Join(append(blinked, err)...)
	}
	return errors.Join(blinked...)
}

// blinkTries is how many files one pass tries after a file met a store error.
const blinkTries = 3

// noteStrike counts a pass that ended in an error of the machinery against its file and holds the file back after poisonStrikes of them.
// A lost lease, a stopping worker and a store that failed under the read say nothing about the file.
func (e *Engine) noteStrike(ctx context.Context, name string, now time.Time, err error) {
	if err == nil {
		delete(e.strikes, name)
		delete(e.poisoned, name)
		return
	}
	if ctx.Err() != nil || errors.Is(err, errLeaseLost) || errors.Is(err, errStoreBlink) {
		return
	}
	e.strikes[name]++
	if e.strikes[name] >= poisonStrikes {
		e.poisoned[name] = now.Add(poisonHold)
		e.strikes[name] = 0
		e.log.Warn("inbox file held back after repeated failures")
	}
}

// importInboxFile imports one file by name and removes it unless it did not fit or the machinery failed.
func (e *Engine) importInboxFile(ctx context.Context, root *os.Root, name string) (Code, error) {
	sha, ok := inboxHash(name)
	if !ok {
		return "", nil
	}
	f, err := root.OpenFile(name, os.O_RDONLY|openExtra, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		_ = root.RemoveAll(name)
		return "", nil
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
		_ = f.Close()
		_ = root.RemoveAll(name)
		return "", nil
	}
	origin, err := e.originOf(ctx, sha, name)
	if err != nil {
		_ = f.Close()
		return "", blink(err) // only the store is read here
	}
	var want Kind
	if origin == OriginMirror {
		want = e.mirrorFiles[name]
	}
	res := e.importArchive(ctx, f, st.Size(), sha, origin, want)
	_ = f.Close()
	switch {
	case res.err != nil:
		return "", res.err
	case res.noSpace:
		e.log.Warn("inbox file does not fit", logattr.Enum("code", CodeNoSpace))
		if origin == OriginUpload {
			// The page is waiting on the row. A file kept for a later try would leave it "being checked" for up to a day and then go
			// with no word, so the upload ends here and the operator sends it again once there is room.
			if err := e.finishUploads(ctx, sha, CodeNoSpace); err != nil {
				return "", err
			}
			_ = root.Remove(name)
			delete(e.heldBack, name)
			return CodeNoSpace, nil
		}
		e.heldBack[name] = e.now().Add(noSpaceHold)
		return CodeNoSpace, nil
	}
	final, done, err := e.afterImport(ctx, res, sha, origin)
	lost := errors.Is(err, errLeaseLost)
	if err != nil && !(lost && done) {
		return "", err
	}
	if err := e.finishUploads(ctx, sha, final); err != nil {
		return "", errors.Join(err, lostErr(lost))
	}
	// An import that finished while the lease went is closed like any other: its outcome is written, and the file would only be found
	// "unchanged" by the next holder. The pass ends after it (O3b-r6-1).
	_ = root.Remove(name)
	delete(e.heldBack, name)
	delete(e.mirrorFiles, name)
	return final, lostErr(lost)
}

// originOf says how a file reached the inbox: an upload row of the page names its hash, the mirror fetch of this run put it there, or a
// person copied it with `ctrlz bundle import` (a file the mirror put there before a restart is read as that, which only changes a label).
func (e *Engine) originOf(ctx context.Context, sha []byte, name string) (Origin, error) {
	var up bool
	err := e.db.Do(ctx, func(tx Tx) error {
		rows, err := tx.BundleUploadsReceivedBySHA256(sha)
		up = len(rows) > 0
		return err
	})
	switch {
	case err != nil:
		return "", err
	case up:
		return OriginUpload, nil
	case e.isMirrorFile(name):
		return OriginMirror, nil
	}
	return OriginCLI, nil
}

// finishUploads answers the upload rows of the page that this file belongs to: taken when it was read, failed with the code when it was
// refused.
func (e *Engine) finishUploads(ctx context.Context, sha []byte, code Code) error {
	return e.db.Do(ctx, func(tx Tx) error {
		rows, err := tx.BundleUploadsReceivedBySHA256(sha)
		if err != nil {
			return blink(err)
		}
		for _, u := range rows {
			state, c := "taken", ""
			if code != "" {
				state, c = "failed", string(code)
			}
			if _, err := tx.BundleUploadSetState(u.ID, state, c); err != nil {
				return err
			}
		}
		return nil
	})
}

func (e *Engine) isMirrorFile(name string) bool {
	_, ok := e.mirrorFiles[name]
	return ok
}
