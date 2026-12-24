package analytics

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The waits of Delete Account (7.4, D31). The seven days in which the account can be brought back are not here: the database holds
// that length alone (ctrlz.account_grace).
const (
	// accountDay is how long the nodes get after the purge sequence is set, and how far ahead the before_ts of the purge is.
	accountDay = 24 * time.Hour
	// accountPage is how many ending accounts one read returns.
	accountPage = 100
)

// AccountStep is one run of the ten-minute job: for each account that is ending it takes the steps of 7.4 that are due, in order.
//
//	(a) when no policy_outbox row of the tenant is left, purge_seq becomes the newest config_log.seq, which holds the deletion of its
//	    records;
//	(b) wait until every active node has applied that sequence, or a day after it was seen, and until the grace of
//	    ctrlz.account_grace() has passed since deleted_at (the database decides the second: the column is on its clock, P7 5.11);
//	(c) unless the user kept the analytics, open the purge of everything the tenant has, with a before_ts a day ahead;
//	(d) worker_purge_tenant, which still refuses when a hold or a suspension landed meanwhile: the tenant then stays, without access,
//	    until an admin ends it, and account_purge_held is raised once.
//
// The order is needed because a purge first would delete the outbox row with the tenant and leave its claims on the nodes. Each step
// is a transaction of its own, and a failure on one account does not stop the others.
func (j *Janitor) AccountStep(ctx context.Context) error {
	now := j.now()
	var errs []error
	seen := map[uuid.UUID]bool{}
	after := uuid.Nil
	for ctx.Err() == nil {
		page, err := j.st.DeletingTenants(ctx, after, accountPage)
		if err != nil {
			return errors.Join(append(errs, fmt.Errorf("read ending accounts: %w", err))...)
		}
		for _, d := range page {
			seen[d.ID] = true
			if err := j.accountOne(ctx, now, d); err != nil {
				errs = append(errs, err)
			}
			after = d.ID
		}
		if len(page) < accountPage {
			break
		}
	}
	// An account that left the list (purged, or put back by an admin) takes its first-seen time with it, so a later ending starts clean.
	if ctx.Err() == nil {
		j.mu.Lock()
		for id := range j.mem.seqSeen {
			if !seen[id] {
				delete(j.mem.seqSeen, id)
			}
		}
		j.mu.Unlock()
	}
	return errors.Join(errs...)
}

func (j *Janitor) accountOne(ctx context.Context, now time.Time, d store.DeletingTenant) error {
	if !d.HasPurgeSeq {
		// (a). The sequence is read on the next run, which also starts the wait of (b).
		if _, err := j.st.PurgeSeqSet(ctx, d.ID); err != nil {
			return fmt.Errorf("set purge sequence: %w", err)
		}
		return nil
	}
	j.mu.Lock()
	first, ok := j.mem.seqSeen[d.ID]
	if !ok {
		first = now
		j.mem.seqSeen[d.ID] = first
	}
	j.mu.Unlock()
	if !d.Aged || !(d.Applied || now.Sub(first) >= accountDay) {
		return nil
	}
	// Step (b) is done: the nodes have cleared the account or a day passed. The record of the erasure says so before the purge is tried,
	// so an account that is refused (held) still shows the step it has passed (p7-admin-ops 5.5).
	if err := j.st.ErasureNodesCleared(ctx, d.ID, now); err != nil {
		return fmt.Errorf("stamp erasure nodes: %w", err)
	}
	// The store opens the purge once for each ending of the account, so asking at every run piles up nothing (C3-r1-4). The decision is
	// the database's and not this process's: a held account whose purge row the 30-day sweep removed gets a new one, and the erasure
	// record has a purge to follow when the hold ends (P7B2F-r2-2).
	if d.DeleteAnalytics {
		if err := j.st.AccountPurgeOpen(ctx, d.ID, now.Add(accountDay), now); err != nil {
			return fmt.Errorf("open account purge: %w", err)
		}
	}
	deleted, isHeld, err := j.st.TenantPurge(ctx, d.ID)
	switch {
	case err != nil:
		return fmt.Errorf("purge tenant: %w", err)
	case isHeld:
		if err := j.st.Alert(ctx, AlertAccountPurgeHeld, d.ID); err != nil && ctx.Err() == nil {
			j.log.Warn("account alert failed", logattr.Enum("error_class", errClass(err)))
		}
	case deleted:
		j.mu.Lock()
		delete(j.mem.seqSeen, d.ID)
		j.mu.Unlock()
	}
	return nil
}
