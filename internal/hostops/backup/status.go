package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// OldVolumeKeep is how long the old data volume of a restore stays (9.6, D31).
const OldVolumeKeep = restore.OldVolumeKeep

func tm(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(opsrec.TimeLayout)
}

// stampOnce reads a time kept in a state file, or writes now when there is none. It is how "armed" and "recipients changed" are kept: the
// host tool is the only one that sees the moment, and a lost file only moves the reference later, which can raise no false alert.
func (e *Env) stampOnce(name string) string {
	p := filepath.Join(e.Paths.Ops, name)
	if b, err := readSmall(p, 64); err == nil {
		if t, err := time.Parse(catalog.TimeLayout, strings.TrimSpace(string(b))); err == nil {
			return tm(t)
		}
	}
	now := e.Now().UTC().Format(catalog.TimeLayout)
	_ = os.MkdirAll(e.Paths.Ops, 0o700)
	_ = writeFileAtomic(p, []byte(now+"\n"), 0o600)
	return now
}

// BuildStatus reads everything the status row of 9.4 holds. It reads the catalog (verified against the keys of this host), the queue, the
// disk, the pull's ack and the results of the checks that run less often. A catalog that does not verify is not an error of the row: it
// is what the row has to say, so verify_ok is false and the rest comes from what could be read. An uninitialised repository gives a row
// with Initialised false.
func (e *Env) BuildStatus(ctx context.Context, wal *WALReport) (opsrec.Status, error) {
	st := opsrec.Status{At: tm(e.Now())}
	chk := e.LoadChecks()
	st.VerifyAt, st.VerifyOK = chk.VerifyAt, chk.VerifyOK
	st.AuditOK, st.HeadUnsigned = chk.AuditOK, chk.HeadUnsigned
	st.RetentionHeld = chk.RetentionHeld
	if wal != nil {
		st.Conflicts = len(wal.Conflicts) + len(wal.Oversize)
		st.OldestWaitingAt = wal.OldestWaitingAt
		st.Waiting = wal.Waiting
	} else {
		if names, _, err := e.queue(); err == nil {
			st.Waiting = len(names)
		}
		st.OldestWaitingAt = e.oldestQueued()
	}
	if e.Disk != nil {
		if free, total, err := e.Disk(e.Paths.Repo); err == nil {
			st.FreeBytes, st.TotalBytes = int64(free), int64(total)
		}
	}
	if rs, err := restore.Load(restore.Path(e.Paths.Ops)); err == nil {
		// the end of the old volume's keep time only; whether the restore is open comes from the one rule below
		if rs.PreRestore != "" && rs.StoppedAt != "" {
			if t, err := time.Parse(time.RFC3339, rs.StoppedAt); err == nil {
				if _, serr := os.Lstat(rs.PreRestore); serr == nil {
					st.OldVolumeEndsAt = tm(t.Add(OldVolumeKeep))
				}
			}
		}
	}
	// One rule for the minute run, the lock and this row (P7B6-r2-2): a placeholder in finished_at keeps the restore open here as there.
	st.RestoreOpen = e.restoreOpen()
	// A `backup init` that stopped half way leaves recipients.txt with no key and no repository: nothing can be backed up, so the row
	// names no recipient, which is what keeps backup_no_recipient raised.
	never := !st.RestoreOpen && e.NeverInitialised()
	rc, err := e.loadRecipients()
	if err == nil && !never {
		st.Initialised = true
		st.RecipientHash = rc.Hash
		st.Recipients = []string{seal.Fingerprint(rc.Hash)}
		st.ArmedAt = e.stampOnce("armed.at")
		if b, err := readSmall(filepath.Join(e.Paths.Ops, "recipients.changed"), 64); err == nil {
			if t, err := time.Parse(catalog.TimeLayout, strings.TrimSpace(string(b))); err == nil {
				st.RecipientsChangedAt = tm(t)
			}
		}
	}
	failed := func() {
		f := false
		st.VerifyOK, st.VerifyAt = &f, tm(e.Now())
	}
	keys, kerr := e.LocalKeys()
	if kerr != nil {
		// No key and no catalog: `backup init` never ran, and the row says so. A repository that holds a catalog and has no key that reads
		// is not a new one: it can take no more lines, so it is a failed check. An open restore is in that state for a while by design.
		if never || st.RestoreOpen {
			st.Initialised = false
		} else {
			failed()
		}
		return st, nil
	}
	// The key is there, so `backup init` ran. A catalog that cannot be read, or that has no line a good while after init (the first minute
	// run writes one), is a repository that lost what it held: it is a failed check and not a row with nothing to say, which would close
	// backup_verify_failed and the window alerts behind it (P7B6-r1-19). The first minutes after init are an empty catalog and no fault.
	files, ferr := catalog.ReadFiles(e.Paths.Repo)
	if ferr != nil {
		failed()
		return st, nil
	}
	chain, verr := catalog.Verify(files, keys, nil)
	if verr != nil {
		if !errors.Is(verr, catalog.ErrEmpty) {
			failed()
		} else if armed := opsrec.Time(st.ArmedAt); !armed.IsZero() && e.Now().Sub(armed) > EmptyCatalogGrace {
			failed()
		}
		return st, nil
	}
	e.fillFromChain(&st, chain)
	return st, ctx.Err()
}

// fillFromChain adds what the lines say: the newest object of each kind, the recovery window, the last gap and the off-site state.
func (e *Env) fillFromChain(st *opsrec.Status, chain *catalog.Chain) {
	newest := map[string]opsrec.Newest{}
	kinds := map[catalog.Kind]string{catalog.KindBase: "base", catalog.KindWAL: "wal", catalog.KindClickHouse: "clickhouse", catalog.KindSecrets: "secrets"}
	// The newest of a kind is the one written last, not the one dated latest: a line that a clock running ahead dated would otherwise
	// stand for the newest one until that date, and hide that nothing was written since (the upgrade asks the newest wal line's age).
	for _, l := range chain.Lines {
		if k, ok := kinds[l.Kind]; ok && !(l.Kind == catalog.KindWAL && catalog.IsHistory(l.Name)) {
			newest[k] = opsrec.Newest{At: l.Time, Size: l.Size}
		}
	}
	if len(newest) > 0 {
		st.Newest = newest
	}
	exists := func(l catalog.Line) bool {
		_, err := os.Lstat(filepath.Join(e.Paths.Repo, filepath.FromSlash(catalog.ObjectPath(l))))
		return err == nil
	}
	if best, ok := NewestWindow(Windows(chain.Lines, exists), e.Now()); ok {
		st.WindowFrom, st.WindowTo = tm(best.From), tm(best.To)
	}
	if g, ok := LastGapWithoutBase(chain.Lines); ok {
		st.GapAt = tm(g.At())
	}
	if e.Paths.PullAck != "" {
		if l, ok := ReadAck(e.Paths.PullAck, chain); ok {
			st.AckedLine, st.AckedAt = l.N, l.Time
			st.CompleteSetAt = completeSetAt(chain, l.N)
		}
	}
}

// completeSetAt is the time of the newest complete set among the lines up to n: the oldest of the newest base, ClickHouse and secrets
// objects there. A set that lacks a kind is not complete, so the time is empty until the off-site machine holds one of each (9.5).
func completeSetAt(chain *catalog.Chain, n int64) string {
	var base, ch, sec time.Time
	for _, l := range chain.Lines {
		if l.N > n {
			break
		}
		switch l.Kind {
		case catalog.KindBase:
			base = l.At()
		case catalog.KindClickHouse:
			ch = l.At()
		case catalog.KindSecrets:
			sec = l.At()
		}
	}
	if base.IsZero() || ch.IsZero() || sec.IsZero() {
		return ""
	}
	least := base
	for _, t := range []time.Time{ch, sec} {
		if t.Before(least) {
			least = t
		}
	}
	return tm(least)
}

// WriteStatus builds the row and sends it. A failed send is returned: the host tool keeps the newest status in pending/ and the next five
// minutes send it again (recorder.go).
func (e *Env) WriteStatus(ctx context.Context, wal *WALReport) error {
	if e.Rec == nil {
		return nil
	}
	st, err := e.BuildStatus(ctx, wal)
	if err != nil {
		return err
	}
	// The pace moves even when the send failed: the row is kept in pending/ and goes with the next send, so a down admin container does
	// not make every minute rebuild the row.
	sendErr := e.Rec.Record(ctx, opsrec.Record{V: 1, Status: &st})
	now := e.Now().UTC().Format(catalog.TimeLayout)
	return errors.Join(sendErr, e.UpdateChecks(ctx, func(c *Checks) { c.StatusAt = now }))
}

// EmptyCatalogGrace is how long after the recipients were first seen an empty catalog is still the normal state of a new repository: the
// minute run writes its first line (the gap of a new volume) within a minute, so a quarter of an hour with none is a loss.
const EmptyCatalogGrace = 15 * time.Minute
