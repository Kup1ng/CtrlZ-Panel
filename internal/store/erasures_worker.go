package store

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

// The worker's side of account_erasures (p7-admin-ops 5.5 and 12): the stamps of the five steps, the list of erasures that are overdue,
// and the sweep of the old ones. The table is global and holds random ids and times only; the worker holds SELECT, DELETE and UPDATE of
// the four stamps. Every stamp is written from the application clock the caller passes (clocks.yaml: stamp), and the 47 days of the
// overdue mark are decided in SQL on the database clock that stamped requested_at, like the page of erasures does.
//
// Each statement names its rows through the ordered locking subselect and repeats its condition outside it, like every other bounded
// write (internal/lint rule bounded-sweeps). An open row is one per tenant (account_erasures_open_uq), so the per-tenant statements
// take a limit of one.

const erasureOpen = ` undone_at IS NULL AND done_at IS NULL`

const qErasureNodesCleared = `UPDATE ctrlz.account_erasures SET nodes_cleared_at = $2::timestamptz
WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.account_erasures WHERE tenant_id = $1::uuid AND` + erasureOpen + ` AND nodes_cleared_at IS NULL` + keyOrder + ` LIMIT $3::int` + lockNoKeyUpdate + `))
  AND tenant_id = $1::uuid AND` + erasureOpen + ` AND nodes_cleared_at IS NULL`

// ErasureNodesCleared stamps step (b) of the end of an account: every active node has applied the sequence that deleted its records, or a
// day passed. It says whether it stamped; a row that is stamped already, done or undone is left alone, so a held account that is asked
// again every ten minutes keeps its first time.
func (g GlobalTx) ErasureNodesCleared(tenant uuid.UUID, at time.Time) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qErasureNodesCleared, tenant, at, int32(1))
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

// The purge of the tenant row (step d) ends the Postgres half. With keep_analytics there is no purge to wait for (the TTL ends the data),
// so the row is done at once and both analytics stamps are set with purged_at (5.5). nodes_cleared_at is set too when a crash lost its own
// stamp: the purge is refused until the nodes have cleared or a day has passed.
const qErasurePurged = `UPDATE ctrlz.account_erasures SET nodes_cleared_at = COALESCE(nodes_cleared_at, $2::timestamptz), purged_at = $2::timestamptz,
  analytics_masked_at = CASE WHEN keep_analytics THEN COALESCE(analytics_masked_at, $2::timestamptz) ELSE analytics_masked_at END,
  done_at = CASE WHEN keep_analytics THEN $2::timestamptz ELSE done_at END
WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.account_erasures WHERE tenant_id = $1::uuid AND` + erasureOpen + ` AND purged_at IS NULL` + keyOrder + ` LIMIT $3::int` + lockNoKeyUpdate + `))
  AND tenant_id = $1::uuid AND` + erasureOpen + ` AND purged_at IS NULL`

// ErasurePurged stamps step (d). The caller runs it in the transaction that deleted the tenant (TenantPurge), so a crash cannot leave a
// purged account with an erasure that never says so: the tenant row is gone and nothing would ask again.
func (g GlobalTx) ErasurePurged(tenant uuid.UUID, at time.Time) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qErasurePurged, tenant, at, int32(1))
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

// The analytics half of an erasure whose owner did not keep them: the account purge of P5 7.3 (reason 'account') masks the rows, and the
// removal from the disk follows. The masked stamp is set when any purge of the account has masked, and done_at when none is still open, so
// the row ends only after the data is off the disk. The tenant row is gone by then (purged_at is set), which is why the purge row is
// found by the tenant id it keeps and not through the tenant. Only a purge raised since this erasure was requested counts: an admin restore
// (9.9) brings the same tenant back, and its next ending asks for a new erasure while the 30-day sweep may not have removed the done purge of
// the earlier ending, which must neither stamp the new record as masked nor stand in for its purge (P7B2F-r3-1).
const qErasureAnalytics = `UPDATE ctrlz.account_erasures SET analytics_masked_at = COALESCE(analytics_masked_at, $1::timestamptz),
  done_at = CASE WHEN NOT EXISTS (SELECT 1 FROM ctrlz.analytics_purges o WHERE o.tenant_id = account_erasures.tenant_id AND o.reason = 'account' AND o.raised_at >= account_erasures.requested_at AND o.done_at IS NULL)
                 THEN $1::timestamptz END
WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.account_erasures WHERE NOT keep_analytics AND purged_at IS NOT NULL AND` + erasureOpen + `
    AND EXISTS (SELECT 1 FROM ctrlz.analytics_purges p WHERE p.tenant_id = account_erasures.tenant_id AND p.reason = 'account' AND p.raised_at >= account_erasures.requested_at AND p.masked_at IS NOT NULL)` +
	erasureAnalyticsDue + keyOrder + ` LIMIT $2::int` + lockNoKeyUpdate + `))
  AND NOT keep_analytics AND purged_at IS NOT NULL AND` + erasureOpen + erasureAnalyticsDue

// erasureAnalyticsDue keeps a row whose analytics are masked but not yet off the disk out of the pass until its purge is done. Such a row can
// wait for nights; without this it stayed in the batch of every run, and while 200 of them waited the same 200 lowest ids were rewritten at
// each tick and no higher id ever reached its masked or done stamp (P7B2F-r1-4). Every row the pass selects now moves forward: it gets its
// masked stamp, or its done stamp.
const erasureAnalyticsDue = `
    AND (analytics_masked_at IS NULL OR NOT EXISTS (SELECT 1 FROM ctrlz.analytics_purges o WHERE o.tenant_id = account_erasures.tenant_id AND o.reason = 'account' AND o.raised_at >= account_erasures.requested_at AND o.done_at IS NULL))`

// ErasuresAnalyticsStamp stamps the analytics steps of the erasures whose account is purged and did not keep its analytics, at most limit
// rows, and says how many it touched. A result of limit says more may wait.
func (g GlobalTx) ErasuresAnalyticsStamp(at time.Time, limit int) (int, error) {
	if limit < 1 {
		return 0, errors.New("store: erasure batch size must be positive")
	}
	tag, err := g.tx.Exec(g.ctx, qErasureAnalytics, at, int32(limit))
	if err != nil {
		return 0, sanitize(err)
	}
	return int(tag.RowsAffected()), nil
}

const qErasuresOverdue = `SELECT id FROM ctrlz.account_erasures WHERE id > $1::uuid AND` + erasureOpen + ` AND overdue_alerted_at IS NULL AND requested_at < now() - interval '47 days' ORDER BY id LIMIT $2::int`

// ErasuresOverdue lists the ids of the open erasures requested more than 47 days ago that have not raised their alert yet, after the id given,
// in id order (5.5 and 5.11: a row not done 47 days after the request raises erasure_overdue, once). The id is a random id of the erasure and names no
// one. A row leaves the list when ErasureOverdueAlerted stamps it, so a walk that stops at its page limit goes on from the rest at the next run.
func (g GlobalTx) ErasuresOverdue(after uuid.UUID, limit int) ([]uuid.UUID, error) {
	rows, err := g.tx.Query(g.ctx, qErasuresOverdue, after, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, id)
	}
	return out, sanitize(rows.Err())
}

const qErasureOverdueAlerted = `UPDATE ctrlz.account_erasures SET overdue_alerted_at = $2::timestamptz
WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.account_erasures WHERE id = $1::uuid AND overdue_alerted_at IS NULL` + keyOrder + ` LIMIT $3::int` + lockNoKeyUpdate + `))
  AND id = $1::uuid AND overdue_alerted_at IS NULL`

// ErasureOverdueAlerted records that the erasure raised its erasure_overdue alert, so no later run raises it again. The worker cannot read
// alerts, and the open-key index of alerts forgets an alert the moment an admin acknowledges it, so the memory has to live on the erasure
// itself (P7B2F-r1-1): an erasure held for 50 days is overdue by design, and an acknowledged alert must stay acknowledged. The caller
// raises the alert and calls this in one transaction, alert first (alerts rank below account_erasures), so a crash between them cannot
// leave an erasure that is stamped but never alerted. It says whether it stamped.
func (g GlobalTx) ErasureOverdueAlerted(id uuid.UUID, at time.Time) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qErasureOverdueAlerted, id, at, int32(1))
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

const qErasuresSweep = `DELETE FROM ctrlz.account_erasures WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.account_erasures WHERE (done_at < $1::timestamptz OR undone_at < $1::timestamptz)` +
	keyOrder + ` LIMIT $2::int` + lockUpdate + `)) AND (done_at < $1::timestamptz OR undone_at < $1::timestamptz)`

// ErasuresSweep deletes at most limit erasures that ended (done or undone) before cutoff, and says how many (5.5, 12: 400 days after done_at
// or undone_at). A row that is still open is never touched, however old: it is the one the overdue alert is about.
func (g GlobalTx) ErasuresSweep(cutoff time.Time, limit int) (int, error) {
	if limit < 1 {
		return 0, errors.New("store: sweep batch size must be positive")
	}
	tag, err := g.tx.Exec(g.ctx, qErasuresSweep, cutoff, int32(limit))
	if err != nil {
		return 0, sanitize(err)
	}
	return int(tag.RowsAffected()), nil
}
