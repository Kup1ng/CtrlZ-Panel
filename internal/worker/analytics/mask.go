package analytics

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"

	reader "github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The mask pass (7.3). A lightweight DELETE hides rows; it does not take them off the disk. dns_raw and counts_5m need nothing more,
// since their partitions drop whole within 31 days. The aggregates have month and week partitions that live for months, so the same
// nights rewrite the partitions that hold a delete mask with ALTER ... APPLY DELETED MASK. A nightly ALTER ... DELETE would rewrite
// every day's part for one tenant's Clear, so it is not used.
const (
	// maskBytesPerNight is how much the pass rewrites in a night (D31).
	maskBytesPerNight = 20 << 30
	// maskMinFree is the fraction of the disk that must stay free after the copy of a partition the rewrite makes.
	maskMinFree = 0.20
	// maskSkipTTL is the TTL horizon below which a partition is left to drop by itself.
	maskSkipTTL = 31 * 24 * time.Hour
)

// partitionID is what ClickHouse names a partition in system.parts: letters, digits, underscores and dashes. The text is the server's
// own, but it goes into a statement that takes no parameter, so it is checked.
var partitionID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func (j *Janitor) maskPass(ctx context.Context, now time.Time, open, masked []store.PurgeRow, stuck givenUp) error {
	parts, err := j.ch.MaskedParts(ctx)
	if err != nil {
		return fmt.Errorf("read parts: %w", err)
	}
	// Partitions of a Clear or an account purge go first, since those are the ones whose rows a person asked to be gone; then the
	// oldest. A Clear's rows are those below its floor, so a partition that starts below the latest such floor is one of them.
	var clearedBefore time.Time
	for _, p := range append(append([]store.PurgeRow(nil), open...), masked...) {
		if p.Reason != store.PurgeReasonRetention {
			clearedBefore = maxTime(clearedBefore, p.BeforeTS)
		}
	}
	var todo []Part
	for _, p := range parts {
		if !partitionID.MatchString(p.PartitionID) || !isAggregate(p.Table) {
			continue
		}
		// A partition whose last row expires within 31 days drops by itself, with the rows of the purge in it.
		if !p.TTLEnd.IsZero() && p.TTLEnd.Before(now.Add(maskSkipTTL)) {
			continue
		}
		todo = append(todo, p)
	}
	sort.SliceStable(todo, func(a, b int) bool {
		ca, cb := todo[a].MinTime.Before(clearedBefore), todo[b].MinTime.Before(clearedBefore)
		if ca != cb {
			return ca
		}
		return todo[a].MinTime.Before(todo[b].MinTime)
	})
	owed, err := j.owedRewrites(ctx)
	if err != nil {
		return err
	}
	date, _, _ := nightWindow(now)
	spent := j.spentIn(date)
	var errs []error
	for _, p := range todo {
		if ctx.Err() != nil {
			break
		}
		t := reader.Table(p.Table)
		if stuck[t] || spent+p.Bytes > maskBytesPerNight {
			continue
		}
		// The rewrite is a copy: the disk must keep a fifth free with the copy on it, looked at again for each partition.
		d, err := j.ch.Disk(ctx)
		if err != nil {
			return fmt.Errorf("read disk: %w", err)
		}
		if d.Total == 0 || float64(d.Free)-float64(owed)-float64(p.Bytes) < maskMinFree*float64(d.Total) {
			continue
		}
		if err := j.waitFree(ctx, t); err != nil {
			errs = append(errs, err)
			j.giveUp(stuck, t, err)
			continue
		}
		// Nothing runs on the table now, so what was owed for it has been written and is in free_space.
		owed -= j.rewriteEnded(t)
		// Counted before it is sent, not when it ends or is answered: a rewrite that the night gives up on, or whose answer is lost
		// after the server stored it, is still queued or running there and will take its place in the budget and on the disk. Only a
		// refusal takes it back. What was in truth never stored is dropped from owed once the table shows no mutation; the night's
		// budget keeps it, which errs on the side of rewriting less.
		owed += p.Bytes
		spent = j.rewriteAsked(t, p.Bytes)
		if err := j.ch.Exec(ctx, "ALTER TABLE ctrlz."+p.Table+" APPLY DELETED MASK IN PARTITION ID '"+p.PartitionID+"'"); err != nil {
			errs = append(errs, fmt.Errorf("mask %s: %w", p.Table, err))
			if errors.Is(err, ErrRefused) {
				owed -= p.Bytes
				spent = j.rewriteRefused(t, p.Bytes)
			}
			continue
		}
		if err := j.waitFree(ctx, t); err != nil {
			errs = append(errs, err)
			j.giveUp(stuck, t, err)
			continue
		}
		owed -= j.rewriteEnded(t)
	}
	return errors.Join(errs...)
}

// owedRewrites forgets the rewrites of the tables that have nothing running any more and returns the bytes of the others: copies the
// server has not written yet, so free_space still counts their room as free.
func (j *Janitor) owedRewrites(ctx context.Context) (uint64, error) {
	var owed uint64
	for _, t := range reader.Aggregates() {
		j.mu.Lock()
		b := j.mem.rewrites[t]
		j.mu.Unlock()
		if b == 0 {
			continue
		}
		pending, _, err := j.ch.Mutations(ctx, string(t))
		if err != nil {
			return 0, fmt.Errorf("read mutations: %w", err)
		}
		if pending == 0 {
			j.rewriteEnded(t)
			continue
		}
		owed += b
	}
	return owed, nil
}

// spentIn returns the bytes of the rewrites already asked for in the night of date, and starts the count again for a new night.
func (j *Janitor) spentIn(date string) uint64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.mem.maskDate != date {
		j.mem.maskDate, j.mem.maskSpent = date, 0
	}
	return j.mem.maskSpent
}

// rewriteAsked remembers a rewrite of t that is asked for and returns what the night has now spent.
func (j *Janitor) rewriteAsked(t reader.Table, bytes uint64) uint64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.mem.rewrites[t] += bytes
	j.mem.maskSpent += bytes
	return j.mem.maskSpent
}

// rewriteRefused takes back a rewrite of t that the server did not take and returns what the night has now spent.
func (j *Janitor) rewriteRefused(t reader.Table, bytes uint64) uint64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.mem.rewrites[t] -= bytes; j.mem.rewrites[t] == 0 {
		delete(j.mem.rewrites, t)
	}
	j.mem.maskSpent -= bytes
	return j.mem.maskSpent
}

// rewriteEnded forgets the rewrites of t and returns their bytes.
func (j *Janitor) rewriteEnded(t reader.Table) uint64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	b := j.mem.rewrites[t]
	delete(j.mem.rewrites, t)
	return b
}

func isAggregate(table string) bool {
	for _, t := range reader.Aggregates() {
		if string(t) == table {
			return true
		}
	}
	return false
}

// donePass marks a masked purge done once 31 days have passed since its removal and no aggregate partition that held a mask before the
// removal is left: the partitions skipped for their TTL have dropped by then, and the rest were rewritten. What is left a day later
// raises purge_backlog at 35 days.
func (j *Janitor) donePass(ctx context.Context, now time.Time, masked []store.PurgeRow) error {
	var due []store.PurgeRow
	for _, p := range masked {
		if now.Sub(p.MaskedAt) >= doneAfter {
			due = append(due, p)
		}
	}
	if len(due) == 0 {
		return nil
	}
	parts, err := j.ch.MaskedParts(ctx)
	if err != nil {
		return fmt.Errorf("read parts: %w", err)
	}
	var errs []error
	for _, p := range due {
		left := false
		for _, part := range parts {
			if isAggregate(part.Table) && !part.MaskedModified.IsZero() && part.MaskedModified.Before(p.MaskedAt) {
				left = true
				break
			}
		}
		if left {
			continue
		}
		if err := j.st.Done(ctx, p.Tenant, p.ID, now); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
