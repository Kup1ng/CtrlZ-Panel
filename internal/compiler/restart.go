package compiler

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// This file is the log restart of p7-admin-ops 9.8.
//
// A restore brings back a database whose log is older than what the nodes hold, and a node never goes back (SC 9.6). The restore therefore empties config_log,
// config_snapshot and node_quarantine, writes the head floor (the greatest head it knows of, restored, in the catalog or in the facts) and sets
// log_restart_wanted. While the flag is set the hub takes no Control stream and answers GetHead with Unavailable, so no node learns anything from an empty log.
//
// The compiler starts the new log. It looks at the flag at the start of every pass, before it reads an outbox row, and builds every tenant from the tables as
// for an empty log (the full pass, which needs no outbox row). The entries are kept in memory and written, with the snapshot of the last one and the
// clearing of the flag, in one transaction (Backend.RestartLog): a flag that is clear always has a log behind it, and a log is never half there.
//
// The first sequence is N, the greater of the floor plus 1 and the clock in Unix milliseconds. A log does not grow by a thousand entries a second, so the
// clock stays behind N for ever and a later restart is above it; a clock that is not above the floor is raised as log_restart_clock, and the log starts above
// the floor all the same. The first entry has 32 zero bytes as its previous hash, as the first entry of any log has: a node whose head is below N finds no entry
// that follows its own and takes the snapshot the signed head vouches for (logwork.go of the node). One entry is the usual case and the snapshot is then at N; a
// system whose tenants do not fit one entry writes several, consecutive from N, and the snapshot is at the last of them.

// maxRestartFirst leaves room below the end of a bigint for the entries of the restart and for the log that follows it.
const maxRestartFirst = math.MaxInt64 - 1<<32

// ErrFloorTooHigh is a head floor that no log can start above.
var ErrFloorTooHigh = errors.New("compiler: the head floor is too high for a log to start above it")

// restartBuf holds what a restart pass has built and not yet written.
type restartBuf struct {
	commits []*Commit
}

// logRestart is the clock-and-floor rule of 9.8: the first sequence of the new log, and whether the clock was not above the floor.
func logRestartFirst(now time.Time, floor *uint64) (first uint64, clockBehind bool) {
	var at uint64
	if ms := now.UnixMilli(); ms > 0 {
		at = uint64(ms)
	}
	first = at
	if floor != nil {
		if at <= *floor {
			clockBehind = true
		}
		if *floor+1 > first {
			first = *floor + 1
		}
	}
	if first == 0 {
		first = 1 // a sequence starts at 1
	}
	return first, clockBehind
}

// restartLog is one pass while the flag is set. It returns nil when the log was written (the view then holds it) or when another compiler wrote it first,
// and an error when the pass must be tried again; the flag is then still set and nothing was written.
func (c *Compiler) restartLog(ctx context.Context, now time.Time, st store.RestoreState) error {
	first, clockBehind := logRestartFirst(now, st.HeadFloor)
	// The sequence is a bigint in config_log and a uint64 at the nodes: a floor so high that the log would pass the bigint is not a head anyone holds
	// (a node's own report is not a head), and writing it would give a negative sequence. The flag stays and the operator corrects restore_state
	// (C1-r1-6).
	if first > maxRestartFirst {
		c.alert(ctx, Alert{Reason: ReasonLogRestart}, now)
		return ErrFloorTooHigh
	}
	// Nothing learned from an older log is true of the new one: the view, the owners, the retries and the budgets start from nothing.
	c.drop()
	v := NewView(1)
	v.Seq = first - 1
	c.view, c.loaded, c.full = v, true, true
	c.lastSnapSeq, c.sinceSnap, c.lastSnapAt = 0, 0, now
	c.restart = &restartBuf{}
	defer func() { c.restart = nil }()
	fail := func(err error) error {
		// The view moved past what the database holds, so it is dropped: the next pass starts the restart again from the flag.
		c.drop()
		return err
	}
	if clockBehind {
		c.alert(ctx, Alert{Reason: ReasonLogRestartClock}, now)
	}
	if err := c.fire(ctx, now); err != nil {
		if errors.Is(err, ErrHeadMoved) {
			// The fence of a restart says the log is empty, so a head that is not where it says means entries are there: the log was written to after the
			// restore emptied it. The same refusal as RestartLog's own, reached sooner.
			c.alert(ctx, Alert{Reason: ReasonLogRestart}, now)
			return fail(ErrLogNotEmpty)
		}
		return fail(err)
	}
	r := &Restart{Holder: c.cfg.Holder, First: first, Commits: c.restart.commits}
	if len(r.Commits) != 0 {
		// The file of the snapshot is in the store before the row is written, as Snapshot does.
		data, err := MarshalSnapshot(v.Snapshot())
		if err != nil {
			return fail(err)
		}
		h := sha256Sum(data)
		if err := c.cfg.Artifacts.Put(h, data); err != nil {
			return fail(err)
		}
		r.Snapshot = &store.SnapshotRow{Seq: v.Seq, EntryHash: v.Head, StoreRef: hexOf(h)}
	}
	if err := c.renew(ctx); err != nil {
		return fail(err)
	}
	err := c.cfg.Backend.RestartLog(ctx, r)
	switch {
	case err == nil:
		c.lastSnapSeq = v.Seq
		if r.Snapshot == nil {
			c.lastSnapSeq = 0
		}
		c.sinceSnap = 0
		return nil
	case errors.Is(err, ErrRestartDone):
		// Another compiler wrote the log while this one built its own: drop, and the next pass loads what is there.
		c.drop()
		return nil
	default:
		if !errors.Is(err, ErrLeaseLost) {
			c.alert(ctx, Alert{Reason: ReasonLogRestart}, now)
		}
		return fail(err)
	}
}
