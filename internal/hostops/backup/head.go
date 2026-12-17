package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// HeadEvery is the spacing of `head` lines (9.1: every 15 minutes).
const HeadEvery = 15 * time.Minute

// HeadReport is what a head step did.
type HeadReport struct {
	Written  bool
	Skipped  bool // not due yet, or no database to ask
	Unsigned bool // the database no longer holds the row and hash of the head before, and no restore line names it as cut (9.4)
}

// HeadRun appends a `head` line: the newest config_log.seq and the newest audit_log id and entry hash, the export of the chain head outside
// the database that R44 asks for (9.4). It is signed only when the database still has the row and the hash of the head before it, or a
// `restore` line since then names that head as cut, so a chain rewritten in the past is never signed over. A refused head writes nothing and
// is reported: the status row then says so, and the watch raises audit_chain_broken (9.5). The check is repeated each run until the
// database agrees again or a restore line names the cut.
func (e *Env) HeadRun(ctx context.Context) (HeadReport, error) {
	var rep HeadReport
	statePath := filepath.Join(e.Paths.Ops, "head.at")
	if b, err := readSmall(statePath, 64); err == nil {
		if t, err := time.Parse(catalog.TimeLayout, strings.TrimSpace(string(b))); err == nil && e.Now().Sub(t) < HeadEvery {
			rep.Skipped = true
			return rep, nil
		}
	}
	w, err := e.writer()
	if err != nil {
		return rep, err
	}
	rc, err := e.loadRecipients()
	if err != nil {
		return rep, err
	}
	rows, err := e.PG.Query(ctx, "SELECT coalesce((SELECT max(seq) FROM ctrlz.config_log), 0), coalesce((SELECT id FROM ctrlz.audit_log ORDER BY id DESC LIMIT 1), 0), coalesce((SELECT encode(entry_hash, 'hex') FROM ctrlz.audit_log ORDER BY id DESC LIMIT 1), '')")
	if err != nil {
		rep.Skipped = true
		return rep, err
	}
	if len(rows) != 1 || len(rows[0]) != 3 {
		return rep, errors.New("backup: the head query answered an unexpected shape")
	}
	seq, err1 := strconv.ParseInt(rows[0][0], 10, 64)
	id, err2 := strconv.ParseInt(rows[0][1], 10, 64)
	if err1 != nil || err2 != nil || seq < 0 || id < 0 {
		return rep, errors.New("backup: the head query answered a value that is not a number")
	}
	hash := rows[0][2]
	err = w.Update(ctx, func(tx *catalog.Tx) error {
		lines, err := tx.Lines()
		if err != nil {
			return err
		}
		var prev *catalog.Line
		cut := false
		for i := range lines {
			l := lines[i]
			switch {
			case l.Kind == catalog.KindHead:
				prev, cut = &lines[i], false
			case l.Kind == catalog.KindRestore && prev != nil && l.Restore != nil &&
				l.Restore.CutHeadID == prev.Head.AuditID && l.Restore.CutHeadHash == prev.Head.AuditHash && prev.Head.AuditID != 0:
				cut = true
			}
		}
		if prev != nil && prev.Head.AuditID != 0 && !cut {
			// The row and the hash of the last signed head must still be in the database.
			held, found, err := e.PG.AuditHash(ctx, prev.Head.AuditID)
			if err != nil {
				return err
			}
			if !found || held != prev.Head.AuditHash {
				rep.Unsigned = true
				return nil
			}
		}
		sys, err := e.sysID(ctx, tx)
		if err != nil {
			return err
		}
		_, err = tx.Append(catalog.Line{Kind: catalog.KindHead, SysID: sys, Rcpt: rc.Hash, Head: &catalog.HeadInfo{ConfigSeq: seq, AuditID: id, AuditHash: hash}})
		rep.Written = err == nil
		return err
	})
	if err != nil {
		return rep, err
	}
	if rep.Written {
		_ = os.MkdirAll(e.Paths.Ops, 0o700)
		_ = writeFileAtomic(statePath, []byte(e.Now().UTC().Format(catalog.TimeLayout)+"\n"), 0o600)
	}
	return rep, nil
}
