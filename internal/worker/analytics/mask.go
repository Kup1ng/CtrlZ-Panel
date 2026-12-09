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

func (j *Janitor) maskPass(ctx context.Context, now time.Time, open, masked []store.PurgeRow) error {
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
	var spent uint64
	var errs []error
	for _, p := range todo {
		if ctx.Err() != nil {
			break
		}
		if spent+p.Bytes > maskBytesPerNight {
			continue
		}
		// The rewrite is a copy: the disk must keep a fifth free with the copy on it, looked at again for each partition.
		d, err := j.ch.Disk(ctx)
		if err != nil {
			return fmt.Errorf("read disk: %w", err)
		}
		if d.Total == 0 || float64(d.Free)-float64(p.Bytes) < maskMinFree*float64(d.Total) {
			continue
		}
		if err := j.waitFreeName(ctx, p.Table); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := j.ch.Exec(ctx, "ALTER TABLE ctrlz."+p.Table+" APPLY DELETED MASK IN PARTITION ID '"+p.PartitionID+"'"); err != nil {
			errs = append(errs, fmt.Errorf("mask %s: %w", p.Table, err))
			continue
		}
		if err := j.waitFreeName(ctx, p.Table); err != nil {
			errs = append(errs, err)
			continue
		}
		spent += p.Bytes
	}
	return errors.Join(errs...)
}

func (j *Janitor) waitFreeName(ctx context.Context, table string) error {
	return j.waitFree(ctx, reader.Table(table))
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
