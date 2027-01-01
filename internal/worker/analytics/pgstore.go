package analytics

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// NewStore is the Store over the worker's Postgres pool. Every tenant statement runs in WithTenant (one tenant a transaction), and the
// purge table, which has no tenant row behind it once the tenant is gone, in WithGlobal under its own policy (3.3 item 2).
func NewStore(db *store.Store) Store { return pgStore{db: db} }

type pgStore struct{ db *store.Store }

func (s pgStore) Lease(ctx context.Context, name, holder string, secs int) (ok bool, err error) {
	err = s.db.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
		ok, err = g.LeaseTake(name, holder, secs)
		return err
	})
	return ok, err
}

func (s pgStore) OpenPurges(ctx context.Context, limit int) (out []store.PurgeRow, err error) {
	err = s.db.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
		out, err = g.PurgesOpen(limit, perTenantNight)
		return err
	})
	return out, err
}

func (s pgStore) StalePurges(ctx context.Context, before time.Time, limit int) (out []store.PurgeRow, err error) {
	err = s.db.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
		out, err = g.PurgesStale(before, limit)
		return err
	})
	return out, err
}

func (s pgStore) MaskedPurges(ctx context.Context, limit int) (out []store.PurgeRow, err error) {
	err = s.db.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
		out, err = g.PurgesMasked(limit)
		return err
	})
	return out, err
}

func (s pgStore) DuePurges(ctx context.Context, cutoff time.Time, limit int) (out []store.PurgeRow, err error) {
	err = s.db.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
		out, err = g.PurgesDue(cutoff, limit)
		return err
	})
	return out, err
}

func (s pgStore) Access(ctx context.Context, tenant uuid.UUID) (a store.PurgeAccess, ok bool, err error) {
	err = s.db.WithTenant(ctx, tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) (err error) {
		a, ok, err = tx.PurgeAccess()
		return err
	})
	return a, ok, err
}

func (s pgStore) JudgedFrom(ctx context.Context) (out []store.IngestJudged, err error) {
	err = s.db.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
		out, err = g.IngestJudgedFrom()
		return err
	})
	return out, err
}

func (s pgStore) Applied(ctx context.Context, tenant, id uuid.UUID, applied, floor time.Time) error {
	return s.db.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error { return g.PurgeApplied(tenant, id, applied, floor) })
}

func (s pgStore) Mask(ctx context.Context, tenant, id uuid.UUID, at, used time.Time) (ok bool, err error) {
	err = s.db.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
		ok, err = g.PurgeMask(tenant, id, at, used)
		return err
	})
	return ok, err
}

// settleBatch is how many purges one transaction records (rule bounded-sweeps).
const settleBatch = 500

func (s pgStore) Settle(ctx context.Context, maskedBy, at time.Time) error {
	for ctx.Err() == nil {
		var n int
		err := s.db.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
			n, err = g.PurgesSettle(maskedBy, at, settleBatch)
			return err
		})
		if err != nil || n < settleBatch {
			return err
		}
	}
	return ctx.Err()
}

func (s pgStore) Done(ctx context.Context, tenant, id uuid.UUID, at time.Time) error {
	return s.db.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error { return g.PurgeDone(tenant, id, at) })
}

// deleteDoneBatch is how many done purges one transaction removes (rule bounded-sweeps): a night that has to remove more takes
// several, each its own transaction, so one statement_timeout cannot undo them all.
const deleteDoneBatch = 500

func (s pgStore) DeleteDone(ctx context.Context, before time.Time) (total int, err error) {
	for ctx.Err() == nil {
		var n int
		err = s.db.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
			n, err = g.PurgesDeleteDone(before, deleteDoneBatch)
			return err
		})
		total += n
		if err != nil || n < deleteDoneBatch {
			return total, err
		}
	}
	return total, ctx.Err()
}

func (s pgStore) Alert(ctx context.Context, kind AlertKind, id uuid.UUID) error {
	params, err := closed.NewParams(alertParams{Reason: kind, ID: id})
	if err != nil {
		return err
	}
	return s.db.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, err := g.AlertOnce(alertSeverity(kind), kind.String(), alertKey(kind, id), params)
		return err
	})
}

// ErasureOverdueAlert raises the erasure_overdue alert of one erasure and stamps the erasure as alerted, in one transaction. The alert
// goes first: alerts rank below account_erasures, and a failure of either leaves the erasure listed for the next run, which raises the alert
// again at worst while it is still open (AlertOnce) and so never twice for an erasure whose alert was acknowledged.
func (s pgStore) ErasureOverdueAlert(ctx context.Context, id uuid.UUID, at time.Time) error {
	params, err := closed.NewParams(alertParams{Reason: AlertErasureOverdue, ID: id})
	if err != nil {
		return err
	}
	return s.db.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		if _, err := g.AlertOnce(alertSeverity(AlertErasureOverdue), AlertErasureOverdue.String(), alertKey(AlertErasureOverdue, id), params); err != nil {
			return err
		}
		_, err := g.ErasureOverdueAlerted(id, at)
		return err
	})
}

func (s pgStore) DeletingTenants(ctx context.Context, after uuid.UUID, limit int) (out []store.DeletingTenant, err error) {
	err = s.db.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
		out, err = g.DeletingTenants(after, limit)
		return err
	})
	return out, err
}

func (s pgStore) PurgeSeqSet(ctx context.Context, tenant uuid.UUID) (ok bool, err error) {
	err = s.db.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) (err error) {
		ok, err = tx.PurgeSeqSet()
		return err
	})
	return ok, err
}

func (s pgStore) AccountPurgeOpen(ctx context.Context, tenant uuid.UUID, before, raised time.Time) error {
	return s.db.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error { return g.AccountPurgeOpen(tenant, before, raised) })
}

// errTracesNotRun rolls back a purge whose traces run did nothing. It names no account: the job logs the class of an error only.
var errTracesNotRun = errors.New("analytics: purge rolled back, the traces run found the account not ready")

// TenantPurge first removes the rows the cascade of the purge cannot reach (invites, outbox notice messages, tickets and login codes
// that name the account), in a transaction of its own because they rank below what the cascade locks, and then purges the tenant. The
// first is idempotent and holds nothing the second needs, and does nothing for a held account (an admin ends a hold, the user does not, 7.4), so a purge that is refused leaves only rows that were of no
// use to an ending account. The other way round must not commit: when the first did nothing and the second would delete the tenant (a
// hold ended between them), the second is rolled back and the next run does both, because the numbers the first needs go with the users.
// The announcements written to the account are not among the first's rows: an admin's words to a held account are kept, so they go in
// the purge's own transaction and only when it deleted the tenant.
func (s pgStore) TenantPurge(ctx context.Context, tenant uuid.UUID) (deleted, held bool, err error) {
	var ran bool
	if err = s.db.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
		_, ran, err = g.TenantTracesPurge(tenant)
		return err
	}); err != nil {
		return false, false, err
	}
	if err = s.db.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
		deleted, held, err = g.TenantPurge(tenant)
		if err != nil || !deleted {
			return err
		}
		if !ran {
			return errTracesNotRun
		}
		// The erasure record says so in the transaction that deleted the tenant: once the row is gone nothing would ask again.
		if _, err = g.ErasurePurged(tenant, appclock.Now()); err != nil {
			return err
		}
		// Likewise the announcements addressed to it (p7-admin-ops 5.5): after the stamp, which is the lock order.
		_, err = g.TenantAnnouncementsPurge(tenant)
		return err
	}); err != nil {
		// Rolled back: nothing was deleted, whatever the function had answered inside the transaction.
		return false, false, err
	}
	if !deleted {
		return false, held, nil
	}
	// The two transactions above leave a gap: a login code or ticket that a request wrote for the account between the first one and the
	// commit of the purge is stamped with the tenant id, and no foreign key removes it (T314C-r1-2). Once the tenant is gone the same
	// function deletes what still names its id. A failure here is returned, so the job logs it and the account is not reported done by
	// mistake; the tenant row is already gone, so the next run does not ask again, and the rows that are left expire with their own sweep.
	err = s.db.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, _, err := g.TenantTracesPurge(tenant)
		return err
	})
	return deleted, held, err
}

// alertSeverity is the severity of an alert of this package: an erasure that outlived its 47 days is a broken promise to a user, the rest
// are warnings an admin reads at leisure.
func alertSeverity(k AlertKind) string {
	if k == AlertErasureOverdue {
		return "critical"
	}
	return "warning"
}

func (s pgStore) ErasureNodesCleared(ctx context.Context, tenant uuid.UUID, at time.Time) error {
	return s.db.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, err := g.ErasureNodesCleared(tenant, at)
		return err
	})
}

func (s pgStore) ErasureAnalytics(ctx context.Context, at time.Time, limit int) (n int, err error) {
	err = s.db.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
		n, err = g.ErasuresAnalyticsStamp(at, limit)
		return err
	})
	return n, err
}

func (s pgStore) ErasuresOverdue(ctx context.Context, after uuid.UUID, limit int) (out []uuid.UUID, err error) {
	err = s.db.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
		out, err = g.ErasuresOverdue(after, limit)
		return err
	})
	return out, err
}
