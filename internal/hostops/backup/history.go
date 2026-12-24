package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

var historyNameRe = regexp.MustCompile(`^[0-9A-F]{8}\.history$`)

// HistoryObject is the object of the history file of a timeline, as a path below the repository.
func HistoryObject(timeline int) string {
	return fmt.Sprintf("wal/%08X/%08X.history.zst.age", timeline, timeline)
}

// ArchiveHistory puts the history file of the timeline that a restore has just made into the repository, with its `wal` line (9.6 step 7).
// It does not leave this to archive_command: the real server drops what it is given, with success, while `walarchive/.on` is absent, and on
// a new server the volume is first made by the start of that very server. A history file lost there is lost for good (PostgreSQL marks it
// done), the next restore then takes the same timeline number again, and no restore can follow the chain through it.
//
// It may be called again after a kill: a line with the same content is the answer. A case that no repeat can cure (no recipient to
// encrypt to, a line with other content under that name) is restore.ErrHistoryNotKept, so that the restore says so and goes on.
func (e *Env) ArchiveHistory(ctx context.Context, name string, content []byte) error {
	if !historyNameRe.MatchString(name) {
		return errors.New("backup: not the name of a history file")
	}
	obj := name + ".zst.age"
	tl, ok := catalog.WALTimeline(obj)
	if !ok {
		return fmt.Errorf("backup: %s has no timeline", name)
	}
	w, err := e.writer()
	if err != nil {
		return err
	}
	rc, err := e.loadRecipients()
	if err != nil {
		return fmt.Errorf("%w: %w", restore.ErrHistoryNotKept, err)
	}
	// The lock of a `wal` run: the minute timer runs while a restore is open and must not write this object at the same time. The restore
	// waits for it whatever this Env is set to, since it cannot come back later.
	wait := *e
	wait.SkipIfBusy = false
	release, _, err := wait.lockWAL(ctx)
	if err != nil {
		return err
	}
	defer release()
	sum := sha256.Sum256(content)
	plain := hex.EncodeToString(sum[:])
	return w.Update(ctx, func(tx *catalog.Tx) error {
		lines, err := tx.Lines()
		if err != nil {
			return err
		}
		for _, l := range lines {
			if l.Kind == catalog.KindWAL && l.Name == obj {
				if l.Plain == plain {
					return nil
				}
				// The object of a line is never written again (9.4): its line signs the bytes that are there.
				return fmt.Errorf("%w: the catalog holds another %s", restore.ErrHistoryNotKept, name)
			}
		}
		// The database is stopped here, or is the one being restored: the system is the one the chain names, as for the restore line.
		last, _, ok := tx.Last()
		if !ok {
			return errors.New("backup: the catalog is empty")
		}
		res, err := e.stageObject(HistoryObject(tl), bytes.NewReader(content), rc)
		if err != nil {
			return err
		}
		defer res.discard()
		if err := res.publish(); err != nil {
			return err
		}
		return appendOrDrop(tx, catalog.Line{
			Kind: catalog.KindWAL, Name: obj, Size: res.CipherSize, SHA256: res.CipherSHA256,
			SysID: last.SysID, Rcpt: rc.Hash, Timeline: tl, Plain: res.PlainSHA256,
		})
	})
}
