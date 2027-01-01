package store

import (
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The worker's side of P5 7.3, 7.4 and 7.6: the open purges the nightly removal works on, the accounts that are ending, and the
// daily sweep of what has outlived its use. Every method runs as ctrlz_worker.

// PurgeRow is a row of analytics_purges (3.3 item 2). A zero time is NULL.
type PurgeRow struct {
	Tenant    uuid.UUID
	ID        uuid.UUID
	Endpoint  uuid.UUID // nil for the account
	Scope     string
	Reason    string
	BeforeTS  time.Time
	RedoUntil time.Time
	RaisedAt  time.Time
	AppliedTS time.Time
	MaskedAt  time.Time
	DoneAt    time.Time
}

// qPurgesOpen reads the open purges in the order the night works on them: a Clear or an account purge before a retention purge, then
// the oldest raise first, and at most $2 of one tenant. The order is in SQL because the read is capped: a retention purge stays open
// for as long as its old TTL class lasts (up to 12 months) and is read again every night, so with the order of Go alone a few
// thousand of them filled the read and a Clear raised later was never seen (C3-r1-6).
const qPurgesOpen = `SELECT tenant_id, id, endpoint_id, scope, reason, before_ts, redo_until, raised_at, applied_ts FROM (
  SELECT p.*, row_number() OVER (PARTITION BY p.tenant_id ORDER BY (p.reason = 'retention'), p.raised_at, p.id) AS n
  FROM ctrlz.analytics_purges p WHERE p.masked_at IS NULL) q
WHERE n <= $2 ORDER BY (reason = 'retention'), raised_at, id LIMIT $1`

// qPurgesStale is the purges that have not caught up in 35 days (7.3): a Clear or an account purge not done 35 days after its raise,
// and a retention purge still open whose last complete pass, or its raise when it has had none, is 35 days old. It is a query of its
// own and not a look at the capped read above, so a backlog behind many purges is still found.
const qPurgesStale = `SELECT tenant_id, id, endpoint_id, scope, reason, before_ts, redo_until, raised_at, applied_ts
FROM ctrlz.analytics_purges
WHERE (reason <> 'retention' AND done_at IS NULL AND raised_at < $1) OR (reason = 'retention' AND masked_at IS NULL AND COALESCE(applied_ts, raised_at) < $1)
ORDER BY raised_at, id LIMIT $2`

// qPurgesMasked is the Clears and account purges still waiting to be done, the latest masked first: the night takes the latest of their
// before_ts to order its partition rewrites, and the ones masked last carry it.
const qPurgesMasked = `SELECT tenant_id, id, endpoint_id, scope, reason, before_ts, redo_until, raised_at, applied_ts, masked_at
FROM ctrlz.analytics_purges WHERE masked_at IS NOT NULL AND done_at IS NULL AND reason <> 'retention' ORDER BY masked_at DESC, id LIMIT $1`

// qPurgesDue is the masked purges whose 31 days have passed: from applied_ts for a Clear or an account purge (a row with none is not
// due), from masked_at for a retention purge. It selects the due ones alone, since a settled row stays 31 more days and a capped read of
// all masked rows would fill with them (RESTOREFIX-S3-2). By masked_at, because what holds a purge back is a partition masked before
// that time: a row that is held never stands in front of one that is not.
const qPurgesDue = `SELECT tenant_id, id, endpoint_id, scope, reason, before_ts, redo_until, raised_at, applied_ts, masked_at
FROM ctrlz.analytics_purges WHERE masked_at IS NOT NULL AND done_at IS NULL
AND ((reason = 'retention' AND masked_at <= $1) OR (reason <> 'retention' AND applied_ts <= $1))
ORDER BY masked_at, id LIMIT $2`

func scanPurges(rows pgx.Rows, masked bool) ([]PurgeRow, error) {
	defer rows.Close()
	var out []PurgeRow
	for rows.Next() {
		var p PurgeRow
		var ep *uuid.UUID
		var redo, applied, maskedAt *time.Time
		var err error
		if masked {
			err = rows.Scan(&p.Tenant, &p.ID, &ep, &p.Scope, &p.Reason, &p.BeforeTS, &redo, &p.RaisedAt, &applied, &maskedAt)
		} else {
			err = rows.Scan(&p.Tenant, &p.ID, &ep, &p.Scope, &p.Reason, &p.BeforeTS, &redo, &p.RaisedAt, &applied)
		}
		if err != nil {
			return nil, sanitize(err)
		}
		if ep != nil {
			p.Endpoint = *ep
		}
		if redo != nil {
			p.RedoUntil = *redo
		}
		if applied != nil {
			p.AppliedTS = *applied
		}
		if maskedAt != nil {
			p.MaskedAt = *maskedAt
		}
		out = append(out, p)
	}
	return out, sanitize(rows.Err())
}

// PurgesOpen lists up to limit of the purges whose rows are not yet all removed, at most perTenant of one tenant, a Clear or an
// account purge first and the oldest raise first (7.3).
func (g GlobalTx) PurgesOpen(limit, perTenant int) ([]PurgeRow, error) {
	rows, err := g.tx.Query(g.ctx, qPurgesOpen, int32(limit), int32(perTenant))
	if err != nil {
		return nil, sanitize(err)
	}
	return scanPurges(rows, false)
}

// PurgesStale lists up to limit purges that have not caught up since before (7.3, qPurgesStale).
func (g GlobalTx) PurgesStale(before time.Time, limit int) ([]PurgeRow, error) {
	rows, err := g.tx.Query(g.ctx, qPurgesStale, before, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	return scanPurges(rows, false)
}

// PurgesMasked lists up to limit of the masked Clears and account purges that are not yet done (7.3, qPurgesMasked).
func (g GlobalTx) PurgesMasked(limit int) ([]PurgeRow, error) {
	rows, err := g.tx.Query(g.ctx, qPurgesMasked, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	return scanPurges(rows, true)
}

// PurgesDue lists up to limit of the masked purges whose 31 days began at or before cutoff (7.3, qPurgesDue).
func (g GlobalTx) PurgesDue(cutoff time.Time, limit int) ([]PurgeRow, error) {
	rows, err := g.tx.Query(g.ctx, qPurgesDue, cutoff, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	return scanPurges(rows, true)
}

// A purge is closed by the value of before_ts the pass used: a Clear that raised it meanwhile leaves the row open for the next night,
// so what the Clear hid is removed too. before_ts is also the one column the pass moves, for a retention purge whose floor is the
// reader's floor of the moment (7.3).
const qPurgeApplied = `UPDATE ctrlz.analytics_purges SET applied_ts = $3, before_ts = GREATEST(before_ts, $4)
WHERE tenant_id = $1 AND id = $2 AND masked_at IS NULL`

// PurgeApplied records that every table of the purge has been worked at the instant applied (a time of the application clock) and,
// for a retention purge, the floor of that instant.
func (g GlobalTx) PurgeApplied(tenant, id uuid.UUID, applied, floor time.Time) error {
	_, err := g.tx.Exec(g.ctx, qPurgeApplied, tenant, id, applied, floor)
	return sanitize(err)
}

const qPurgeMask = `UPDATE ctrlz.analytics_purges SET masked_at = $3 WHERE tenant_id = $1 AND id = $2 AND masked_at IS NULL AND before_ts = $4`

// PurgeMask ends the removal of the purge at the time at, only while before_ts is still the value the pass used. false is a purge a
// Clear raised in the meantime: it stays open.
func (g GlobalTx) PurgeMask(tenant, id uuid.UUID, at time.Time, used time.Time) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qPurgeMask, tenant, id, at, used)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

// applied_ts of a Clear or an account purge is the first night, at or after its mask, that left no aggregate partition unrewritten for any
// reason but its TTL (7.3): the 31 days to done count from it. A retention purge keeps its own meaning of the column, the time of its last
// complete pass, so it is never touched here. The first such night stands: a later one says nothing new about rows that are gone already.
// It is one statement over every row that qualifies and not a walk of a list the night read: a capped list fills with the rows already
// settled, which wait 31 days there, and the newer ones would never be recorded (RESTOREFIX-S3-2).
const purgeUnsettled = ` reason <> 'retention' AND masked_at IS NOT NULL AND masked_at <= $2 AND done_at IS NULL AND applied_ts IS NULL`

const qPurgesSettle = `UPDATE ctrlz.analytics_purges SET applied_ts = $1 WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.analytics_purges
   WHERE` + purgeUnsettled + keyOrder + ` LIMIT $3` + lockNoKeyUpdate + `)) AND` + purgeUnsettled

// PurgesSettle records at on at most limit of the Clears and account purges, of every tenant, that were masked at or before maskedBy and
// have no record yet, and returns how many. The caller repeats it, a transaction each, until it returns less than limit.
func (g GlobalTx) PurgesSettle(maskedBy, at time.Time, limit int) (int, error) {
	if limit < 1 {
		return 0, errors.New("store: sweep batch size must be positive")
	}
	tag, err := g.tx.Exec(g.ctx, qPurgesSettle, at, maskedBy, int32(limit))
	if err != nil {
		return 0, sanitize(err)
	}
	return int(tag.RowsAffected()), nil
}

const qPurgeDone = `UPDATE ctrlz.analytics_purges SET done_at = $3 WHERE tenant_id = $1 AND id = $2 AND masked_at IS NOT NULL AND done_at IS NULL`

// PurgeDone marks a masked purge done.
func (g GlobalTx) PurgeDone(tenant, id uuid.UUID, at time.Time) error {
	_, err := g.tx.Exec(g.ctx, qPurgeDone, tenant, id, at)
	return sanitize(err)
}

// The outer statement repeats the predicate because the key is (tenant_id, id) and the lock shape picks by id alone: a row of another tenant
// that carries the same id but is open must not go with the done one (C3-r2-4).
const qPurgesDeleteDone = `DELETE FROM ctrlz.analytics_purges WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.analytics_purges WHERE done_at IS NOT NULL AND done_at < $1` + keyOrder + ` LIMIT $2` + lockUpdate + `)) AND done_at IS NOT NULL AND done_at < $1`

// PurgesDeleteDone removes at most limit of the purges that were done before the time: a done row is kept 30 days (7.3). The caller
// repeats it, a transaction each, until it returns less than limit.
func (g GlobalTx) PurgesDeleteDone(before time.Time, limit int) (int, error) {
	if limit < 1 {
		return 0, errors.New("store: sweep batch size must be positive")
	}
	tag, err := g.tx.Exec(g.ctx, qPurgesDeleteDone, before, int32(limit))
	if err != nil {
		return 0, sanitize(err)
	}
	return int(tag.RowsAffected()), nil
}

// IngestJudged is what the removal reads of analytics_ingest_state: the time each stream's pieces were last judged from. A zero time
// is NULL.
type IngestJudged struct {
	Stream     string
	JudgedFrom time.Time
}

const qIngestJudged = `SELECT stream, judged_from FROM ctrlz.analytics_ingest_state ORDER BY stream`

// IngestJudgedFrom reads the two streams' judged_from (5.5).
func (g GlobalTx) IngestJudgedFrom() ([]IngestJudged, error) {
	rows, err := g.tx.Query(g.ctx, qIngestJudged)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []IngestJudged
	for rows.Next() {
		var j IngestJudged
		var at *time.Time
		if err := rows.Scan(&j.Stream, &at); err != nil {
			return nil, sanitize(err)
		}
		if at != nil {
			j.JudgedFrom = *at
		}
		out = append(out, j)
	}
	return out, sanitize(rows.Err())
}

// PurgeAccess is what a retention purge needs of its tenant: the retention and the floors, which give the reader's floor of a moment.
type PurgeAccess struct {
	Retention Retention
	Floors    []ReadFloorRow
}

const (
	qPurgeAccessTenant = `SELECT raw_retention_days, aggregate_retention_months FROM ctrlz.tenants WHERE id = $1`
	qPurgeAccessFloors = `SELECT endpoint_id, scope, cleared_at, set_at FROM ctrlz.analytics_read_floors WHERE tenant_id = $1`
)

// PurgeAccess reads the retention and the floors of the tenant of the transaction. ok is false for a tenant that is gone, whose
// purges use the floor they stored (7.3).
func (t Tx) PurgeAccess() (PurgeAccess, bool, error) {
	var out PurgeAccess
	var raw, agg int32
	found, err := notFound(t.tx.QueryRow(t.ctx, qPurgeAccessTenant, t.tenant).Scan(&raw, &agg))
	if err != nil || !found {
		return PurgeAccess{}, false, err
	}
	out.Retention = Retention{RawDays: int(raw), AggMonths: int(agg)}
	rows, err := t.tx.Query(t.ctx, qPurgeAccessFloors, t.tenant)
	if err != nil {
		return PurgeAccess{}, false, sanitize(err)
	}
	defer rows.Close()
	for rows.Next() {
		var f ReadFloorRow
		var ep *uuid.UUID
		if err := rows.Scan(&ep, &f.Scope, &f.ClearedAt, &f.SetAt); err != nil {
			return PurgeAccess{}, false, sanitize(err)
		}
		if ep != nil {
			f.EndpointID = *ep
		}
		out.Floors = append(out.Floors, f)
	}
	return out, true, sanitize(rows.Err())
}

// ---------------------------------------------------------------------------
// Delete Account, the worker's steps (7.4 (a) to (d))

// DeletingTenant is an account that has begun to end. Aged and Applied are decided by the database, because deleted_at is a
// database-clock column (clocks.yaml) that Go does not compare: Aged is past the grace of ctrlz.account_grace() since deleted_at,
// Applied is every active node's applied_seq at or past the purge sequence.
type DeletingTenant struct {
	ID              uuid.UUID
	DeleteAnalytics bool
	HasPurgeSeq     bool
	PurgeSeq        int64
	Aged            bool
	Applied         bool
}

const qDeletingTenants = `SELECT t.id, t.delete_analytics, t.purge_seq,
  t.deleted_at < now() - ctrlz.account_grace(),
  t.purge_seq IS NOT NULL AND NOT EXISTS (SELECT 1 FROM ctrlz.nodes n WHERE n.status = 'active' AND n.applied_seq < t.purge_seq)
FROM ctrlz.tenants t WHERE t.status = 'deleting' AND t.id > $1 ORDER BY t.id LIMIT $2`

// DeletingTenants pages through the accounts that are ending, in id order.
func (g GlobalTx) DeletingTenants(after uuid.UUID, limit int) ([]DeletingTenant, error) {
	rows, err := g.tx.Query(g.ctx, qDeletingTenants, after, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []DeletingTenant
	for rows.Next() {
		var d DeletingTenant
		var seq *int64
		var aged *bool
		if err := rows.Scan(&d.ID, &d.DeleteAnalytics, &seq, &aged, &d.Applied); err != nil {
			return nil, sanitize(err)
		}
		if seq != nil {
			d.HasPurgeSeq, d.PurgeSeq = true, *seq
		}
		d.Aged = aged != nil && *aged
		out = append(out, d)
	}
	return out, sanitize(rows.Err())
}

// qPurgeSeqSet is step (a): once the tenant's outbox is empty, every deletion of its records is in the config log, and the newest
// sequence there is the one the nodes must reach. It sets the sequence once (purge_seq IS NULL), for a deleting tenant only (the
// policies worker_purge_seq and worker_purge_seq_bound say so as well).
const qPurgeSeqSet = `UPDATE ctrlz.tenants SET purge_seq = (SELECT COALESCE(max(c.seq), 0) FROM ctrlz.config_log c)
WHERE id = $1 AND status = 'deleting' AND purge_seq IS NULL AND NOT EXISTS (SELECT 1 FROM ctrlz.policy_outbox o WHERE o.tenant_id = $1)`

// PurgeSeqSet runs step (a) for the tenant of the transaction and says whether it set the sequence.
func (t Tx) PurgeSeqSet() (bool, error) {
	tag, err := t.tx.Exec(t.ctx, qPurgeSeqSet, t.tenant)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

// The purge is opened once for each ending of the account. A purge row of the tenant that was raised since its deleted_at is the proof: it
// may be open, masked or done, and it counts until the 30-day sweep (PurgesDeleteDone) removes it. Without the proof an account held for
// longer than the sweep (an admin hold during a dispute) would have no purge row left when the hold ends, and the erasure record, which
// finishes only by reading the account purge, would stay open for good (P7B2F-r2-2). A purge raised before deleted_at belongs to an earlier
// ending of the same tenant (a restore brought it back) and does not count. The tenant has to be deleting still when the statement runs:
// an undo that began before the end of the grace can commit after the worker read its list (P7 5.11), and an account that is active
// again must not have its analytics purged. The table itself refuses the row inside the grace (the trigger account_purge_waits).
const qAccountPurgeOpen = `INSERT INTO ctrlz.analytics_purges (tenant_id, scope, before_ts, reason, raised_at)
SELECT $1::uuid, 'all', $2::timestamptz, 'account', $3::timestamptz
WHERE EXISTS (SELECT 1 FROM ctrlz.tenants d WHERE d.id = $1::uuid AND d.status = 'deleting')
  AND NOT EXISTS (SELECT 1 FROM ctrlz.analytics_purges p JOIN ctrlz.tenants t ON t.id = p.tenant_id
                   WHERE p.tenant_id = $1::uuid AND p.reason = 'account' AND p.raised_at >= COALESCE(t.deleted_at, '-infinity'::timestamptz))
ON CONFLICT (tenant_id, endpoint_id, scope, reason) WHERE masked_at IS NULL DO NOTHING`

// AccountPurgeOpen is step (c): the purge of everything the tenant's analytics hold, with a before_ts one day ahead so no row that
// could still arrive survives it. It opens nothing when the account already has a purge of this ending, so the caller may ask at every
// run, a held account included, and a purge that the sweep removed during a long hold is opened again.
func (g GlobalTx) AccountPurgeOpen(tenant uuid.UUID, before, raised time.Time) error {
	_, err := g.tx.Exec(g.ctx, qAccountPurgeOpen, tenant, before, raised)
	return sanitize(err)
}

const qWorkerPurgeTenant = `SELECT ctrlz_fn.worker_purge_tenant($1)`

const qWorkerPurgeTenantTraces = `SELECT ctrlz_fn.worker_purge_tenant_traces($1)`

// TenantTracesPurge deletes the rows of the four global tables that name an ending account's tenant or phone with no foreign key (its
// invites and the security notice SMS to its phone, its tickets and login codes), which the cascade of TenantPurge cannot reach. The caller
// runs it in a transaction of its own just before TenantPurge: the phones are read from the users it still has, and the tables rank
// below the outbox the cascade locks, so one transaction could not take both in lock order. Running it twice is harmless.
//
// ran is false, and nothing is deleted, for a tenant that is present and not ready: not deleting, not past its grace or its sequence, or
// held by an admin (the function answers -1). The caller must then not commit a purge of that tenant, because the numbers go with its users
// and no later run could delete by them. For a tenant that is gone it runs, by the id alone.
func (g GlobalTx) TenantTracesPurge(id uuid.UUID) (rows int, ran bool, err error) {
	var n int32
	if err := g.tx.QueryRow(g.ctx, qWorkerPurgeTenantTraces, id).Scan(&n); err != nil {
		return 0, false, sanitize(err)
	}
	if n < 0 {
		return 0, false, nil
	}
	return int(n), true, nil
}

// TenantPurge is step (d). It returns true when the tenant row was deleted, held true for a hold or a suspension that landed after
// the account began to end (the tenant stays, and the job raises an alert once), and false with no error for a tenant that is not
// ready or is gone: the next run asks again.
func (g GlobalTx) TenantPurge(id uuid.UUID) (deleted, held bool, err error) {
	// The function raises for a tenant that is held or not ready; the savepoint keeps the transaction alive for the answer.
	if e := g.tx.attempt(g.ctx, func() error { return g.tx.QueryRow(g.ctx, qWorkerPurgeTenant, id).Scan(&deleted) }); e != nil {
		e = sanitize(e)
		var se *Error
		if errors.As(e, &se) {
			switch se.code {
			case sqlstateAccountHeld:
				return false, true, nil
			case sqlstateNotPurgeable:
				return false, false, nil
			}
		}
		return false, false, e
	}
	return deleted, false, nil
}

// The announcements written to one account. announcements is a global table and its tenant_id a plain value, so the cascade of the purge
// does not reach the rows, and their title and body are an admin's free text that can name the person. One keyed DELETE per row in id order
// (the worker holds no UPDATE, so it cannot lock them first), each repeating the audience and the tenant: an announcement an admin has
// meanwhile changed to everyone or to a plan is not this account's any more and stays.
const (
	qTenantAnnouncementIDs    = `SELECT id FROM ctrlz.announcements WHERE audience = 'tenant' AND tenant_id = $1 ORDER BY id`
	qTenantAnnouncementDelete = `DELETE FROM ctrlz.announcements WHERE id = $1 AND audience = 'tenant' AND tenant_id = $2`
)

// TenantAnnouncementsPurge deletes the announcements addressed to the one tenant and returns how many went (p7-admin-ops 5.5). The caller
// runs it after TenantPurge in the same transaction, and only when that deleted the tenant: a purge that a hold refuses keeps the rows, and
// one that commits takes them with it. In the lock order announcements rank above what the purge holds (lockrank.RankAnnouncement).
func (g GlobalTx) TenantAnnouncementsPurge(tenant uuid.UUID) (int, error) {
	rows, err := g.tx.Query(g.ctx, qTenantAnnouncementIDs, tenant)
	if err != nil {
		return 0, sanitize(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return 0, sanitize(err)
	}
	n := 0
	for _, id := range ids {
		tag, err := g.tx.Exec(g.ctx, qTenantAnnouncementDelete, id, tenant)
		if err != nil {
			return n, sanitize(err)
		}
		n += int(tag.RowsAffected())
	}
	return n, nil
}

// ---------------------------------------------------------------------------
// The daily sweeps (7.6)

// The two bookkeeping tables are global, hold no tenant data and are written by the hub only for the last days: a row older than 400
// days is touched by no other statement, and the worker holds S and D only, so no row lock can come first (rowOrderExempt). Each
// delete is a batch bounded by the primary key (the physical address for the hour table: its key is one column that is not id), with the age repeated outside the subselect (sweepPrimaryKeys, rule bounded-sweeps).
const qCoverageSweep = `DELETE FROM ctrlz.activity_coverage WHERE ctid IN (SELECT ctid FROM ctrlz.activity_coverage WHERE hour < now() - interval '400 days' LIMIT $1) AND hour < now() - interval '400 days'`
const qGapsSweep = `DELETE FROM ctrlz.analytics_gaps WHERE (node_id, bucket) IN (SELECT node_id, bucket FROM ctrlz.analytics_gaps WHERE bucket < now() - interval '400 days' LIMIT $1) AND bucket < now() - interval '400 days'`

// The marks of a revoked node are deleted by its node_revoked job, and the hub refuses new ones; this takes what a transaction that
// was already in flight at the revoke wrote after the job (p5-analytics 11.5 item 5).
const qRevokedGapsSweep = `DELETE FROM ctrlz.analytics_gaps WHERE (node_id, bucket) IN (SELECT node_id, bucket FROM ctrlz.analytics_gaps WHERE node_id IN (SELECT id FROM ctrlz.nodes WHERE status = 'revoked') LIMIT $1) AND node_id IN (SELECT id FROM ctrlz.nodes WHERE status = 'revoked')`

// AnalyticsBookkeepingSweep deletes up to limit activity coverage hours, as many lost counter buckets older than 400 days and as
// many of revoked nodes. Both tables are global and hold no tenant data. It returns the largest of the three counts; limit or more
// says more may wait.
func (g GlobalTx) AnalyticsBookkeepingSweep(limit int) (int, error) {
	if limit < 1 {
		return 0, errors.New("store: sweep batch size must be positive")
	}
	a, err := g.tx.Exec(g.ctx, qCoverageSweep, int32(limit))
	if err != nil {
		return 0, sanitize(err)
	}
	b, err := g.tx.Exec(g.ctx, qGapsSweep, int32(limit))
	if err != nil {
		return int(a.RowsAffected()), sanitize(err)
	}
	c, err := g.tx.Exec(g.ctx, qRevokedGapsSweep, int32(limit))
	if err != nil {
		return int(max(a.RowsAffected(), b.RowsAffected())), sanitize(err)
	}
	return int(max(a.RowsAffected(), b.RowsAffected(), c.RowsAffected())), nil
}

// An Endpoint's floor goes when it can hide nothing more: it is older than 31 days (the hub takes no row older than 30, and the
// removal of what it hid ends 31 days past its masking) and no purge of that Endpoint is still open. The account's own floors stay:
// they are what keeps a decrease of retention from showing again when the value is raised (7.1).
// The two statements share one predicate, spelled once: the delete repeats the read's conditions (rule keyed-sweep), and so a purge
// that opened for the Endpoint between the read and the delete keeps the floor it needs.
const endpointFloorCond = ` tenant_id = $1 AND endpoint_id IS NOT NULL AND cleared_at < $3
AND NOT EXISTS (SELECT 1 FROM ctrlz.analytics_purges p WHERE p.tenant_id = analytics_read_floors.tenant_id AND p.endpoint_id = analytics_read_floors.endpoint_id AND p.done_at IS NULL)`
const qEndpointFloorIDs = `SELECT id FROM ctrlz.analytics_read_floors WHERE` + endpointFloorCond + ` ORDER BY id LIMIT $2`
const qEndpointFloorDelete = `DELETE FROM ctrlz.analytics_read_floors WHERE id = $2 AND` + endpointFloorCond

// EndpointFloorsSweep deletes up to limit Endpoint floors of the tenant that were set before cutoff and have no open purge.
func (t Tx) EndpointFloorsSweep(limit int, cutoff time.Time) (int, error) {
	if limit < 1 {
		return 0, errors.New("store: sweep batch size must be positive")
	}
	n, err := sweepKeyed(
		func() (pgx.Rows, error) { return t.tx.Query(t.ctx, qEndpointFloorIDs, t.tenant, int32(limit), cutoff) },
		func(id uuid.UUID) (pgconn.CommandTag, error) {
			return t.tx.Exec(t.ctx, qEndpointFloorDelete, t.tenant, id, cutoff)
		})
	return int(n), err
}
