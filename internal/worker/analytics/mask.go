package analytics

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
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
	// maskSkipTTL is the horizon within which a partition is left to drop by itself.
	maskSkipTTL = 31 * 24 * time.Hour
	// dropSlack is what a drop may come after the last expiry: the server looks for expired parts every few hours, and a Date bucket
	// expires by the server's own day.
	dropSlack = 24 * time.Hour
)

// partitionID is what ClickHouse names a partition in system.parts: letters, digits, underscores and dashes. The text is the server's
// own, but it goes into a statement that takes no parameter, so it is checked.
var partitionID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// DropsBy is the time by which a partition of an aggregate table has dropped, whatever rows it still receives: the end of the month or
// week its key names, plus the TTL its key names (0002: (ttl_months, month) or (ttl_full_days, Monday)). It is not read from the rows
// present: a period that is still open keeps receiving them, so their latest expiry, and with it the drop of the whole partition, moves
// later every day, and a purge left to it would be called done while its rows were still on the disk (T407-admin-C1). It answers false
// for a key that is not of that form.
func DropsBy(table, partitionID string) (time.Time, bool) {
	ttlText, period, ok := strings.Cut(partitionID, "-")
	ttl, err := strconv.Atoi(ttlText)
	if !ok || err != nil || ttl < 0 || ttl > 255 {
		return time.Time{}, false
	}
	var end time.Time
	switch reader.Table(table) {
	case reader.TableCounts, reader.TableCategory:
		month, err := time.Parse("200601", period)
		if err != nil {
			return time.Time{}, false
		}
		end = month.AddDate(0, 1+ttl, 0)
	case reader.TableReason, reader.TableGeo, reader.TableDomain:
		monday, err := time.Parse("20060102", period)
		if err != nil {
			return time.Time{}, false
		}
		end = monday.AddDate(0, 0, 7+ttl)
	default:
		return time.Time{}, false
	}
	return end.Add(dropSlack), true
}

// maskPass rewrites what the night allows and says whether it left nothing: false when a partition that holds a mask stays for any reason
// but its TTL (the night's budget, the disk, a table given up, a failed statement, the window's end). Only such a night lets the 31 days
// of a Clear or an account purge begin (Store.Settle): a partition that stays masked may hold their rows, and its modification_time does not
// say (every later DELETE on the table gives every part a new one).
func (j *Janitor) maskPass(ctx context.Context, now time.Time, open, masked []store.PurgeRow, stuck givenUp) (bool, error) {
	parts, err := j.ch.MaskedParts(ctx)
	if err != nil {
		return false, fmt.Errorf("read parts: %w", err)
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
	left := false
	for _, p := range parts {
		if !isAggregate(p.Table) {
			continue
		}
		if !partitionID.MatchString(p.PartitionID) {
			left = true // never rewritten, so what it holds stays
			continue
		}
		// A partition that drops within 31 days however many rows still arrive takes the rows of the purge with it. Every other one,
		// an open month or week included, is rewritten.
		if end, ok := DropsBy(p.Table, p.PartitionID); ok && end.Before(now.Add(maskSkipTTL)) {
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
		return false, err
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
			left = true
			continue
		}
		// The rewrite is a copy: the disk must keep a fifth free with the copy on it, looked at again for each partition.
		d, err := j.ch.Disk(ctx)
		if err != nil {
			return false, fmt.Errorf("read disk: %w", err)
		}
		if d.Total == 0 || float64(d.Free)-float64(owed)-float64(p.Bytes) < maskMinFree*float64(d.Total) {
			left = true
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
	// Every failed statement and wait is in errs, so an error is a partition left too. A window that ended leaves what was not reached.
	return !left && len(errs) == 0 && ctx.Err() == nil, errors.Join(errs...)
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

// donePass marks a masked purge done, which closes an erasure, only once its rows are gone. For a Clear or an account purge that is 31
// days after the first night that left nothing unrewritten (applied_ts, Store.Settle): the partitions skipped for their TTL have dropped by
// then. A retention purge counts from masked_at; it closes no promise to a person. Both also wait while an aggregate partition masked
// before masked_at is left. What is not done at 35 days raises purge_backlog.
func (j *Janitor) donePass(ctx context.Context, now time.Time, masked []store.PurgeRow) error {
	var due []store.PurgeRow
	for _, p := range masked {
		since := p.MaskedAt
		if p.Reason != store.PurgeReasonRetention {
			if p.AppliedTS.IsZero() {
				continue // no night has yet left nothing of it
			}
			since = p.AppliedTS
		}
		if now.Sub(since) >= doneAfter {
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
