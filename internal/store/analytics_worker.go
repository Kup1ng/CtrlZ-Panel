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

const qPurgesOpen = `SELECT tenant_id, id, endpoint_id, scope, reason, before_ts, redo_until, raised_at, applied_ts
FROM ctrlz.analytics_purges WHERE masked_at IS NULL ORDER BY raised_at, id LIMIT $1`

const qPurgesMasked = `SELECT tenant_id, id, endpoint_id, scope, reason, before_ts, redo_until, raised_at, applied_ts, masked_at
FROM ctrlz.analytics_purges WHERE masked_at IS NOT NULL AND done_at IS NULL ORDER BY masked_at, id LIMIT $1`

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

// PurgesOpen lists the purges whose rows are not yet all removed, oldest raise first. The caller orders and caps them (7.3).
func (g GlobalTx) PurgesOpen(limit int) ([]PurgeRow, error) {
	rows, err := g.tx.Query(g.ctx, qPurgesOpen, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	return scanPurges(rows, false)
}

// PurgesMasked lists the purges that are masked and not yet done: the ones that wait out the 31 days of the aggregates (7.3).
func (g GlobalTx) PurgesMasked(limit int) ([]PurgeRow, error) {
	rows, err := g.tx.Query(g.ctx, qPurgesMasked, int32(limit))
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

const qPurgeDone = `UPDATE ctrlz.analytics_purges SET done_at = $3 WHERE tenant_id = $1 AND id = $2 AND masked_at IS NOT NULL AND done_at IS NULL`

// PurgeDone marks a masked purge done.
func (g GlobalTx) PurgeDone(tenant, id uuid.UUID, at time.Time) error {
	_, err := g.tx.Exec(g.ctx, qPurgeDone, tenant, id, at)
	return sanitize(err)
}

const qPurgesDeleteDone = `DELETE FROM ctrlz.analytics_purges WHERE done_at IS NOT NULL AND done_at < $1`

// PurgesDeleteDone removes the purges that were done before the time: a done row is kept 30 days (7.3).
func (g GlobalTx) PurgesDeleteDone(before time.Time) (int, error) {
	tag, err := g.tx.Exec(g.ctx, qPurgesDeleteDone, before)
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
// database-clock column (clocks.yaml) that Go does not compare: Aged is 24 hours past deleted_at, Applied is every active node's
// applied_seq at or past the purge sequence.
type DeletingTenant struct {
	ID              uuid.UUID
	DeleteAnalytics bool
	HasPurgeSeq     bool
	PurgeSeq        int64
	Aged            bool
	Applied         bool
}

const qDeletingTenants = `SELECT t.id, t.delete_analytics, t.purge_seq,
  t.deleted_at < now() - interval '24 hours',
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

const qAccountPurgeOpen = `INSERT INTO ctrlz.analytics_purges (tenant_id, scope, before_ts, reason, raised_at) VALUES ($1, 'all', $2, 'account', $3)
ON CONFLICT (tenant_id, endpoint_id, scope, reason) WHERE masked_at IS NULL DO NOTHING`

// AccountPurgeOpen is step (c): the purge of everything the tenant's analytics hold, with a before_ts one day ahead so no row that
// could still arrive survives it. An open row of the same kind is left as it is.
func (g GlobalTx) AccountPurgeOpen(tenant uuid.UUID, before, raised time.Time) error {
	_, err := g.tx.Exec(g.ctx, qAccountPurgeOpen, tenant, before, raised)
	return sanitize(err)
}

const qWorkerPurgeTenant = `SELECT ctrlz_fn.worker_purge_tenant($1)`

// TenantPurge is step (d). It returns true when the tenant row was deleted, held true for a hold or a suspension that landed after
// the account began to end (the tenant stays, and the job raises an alert once), and false with no error for a tenant that is not
// ready or is gone: the next run asks again.
func (g GlobalTx) TenantPurge(id uuid.UUID) (deleted, held bool, err error) {
	if e := g.tx.QueryRow(g.ctx, qWorkerPurgeTenant, id).Scan(&deleted); e != nil {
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

// ---------------------------------------------------------------------------
// The daily sweeps (7.6)

const qCoverageSweep = `DELETE FROM ctrlz.activity_coverage WHERE hour IN (SELECT hour FROM ctrlz.activity_coverage WHERE hour < now() - interval '400 days' ORDER BY hour LIMIT $1)`
const qGapsSweep = `DELETE FROM ctrlz.analytics_gaps WHERE (node_id, bucket) IN (SELECT node_id, bucket FROM ctrlz.analytics_gaps WHERE bucket < now() - interval '400 days' ORDER BY node_id, bucket LIMIT $1)`

// AnalyticsBookkeepingSweep deletes up to limit activity coverage hours and as many lost counter buckets older than 400 days. Both
// tables are global and hold no tenant data. It returns what it deleted; a result of limit or more in either says more may wait.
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
	return int(max(a.RowsAffected(), b.RowsAffected())), nil
}

// An Endpoint's floor goes when it can hide nothing more: it is older than 31 days (the hub takes no row older than 30, and the
// removal of what it hid ends 31 days past its masking) and no purge of that Endpoint is still open. The account's own floors stay:
// they are what keeps a decrease of retention from showing again when the value is raised (7.1).
const qEndpointFloorIDs = `SELECT f.id FROM ctrlz.analytics_read_floors f WHERE f.tenant_id = $1 AND f.endpoint_id IS NOT NULL AND f.cleared_at < $3
AND NOT EXISTS (SELECT 1 FROM ctrlz.analytics_purges p WHERE p.tenant_id = f.tenant_id AND p.endpoint_id = f.endpoint_id AND p.done_at IS NULL)
ORDER BY f.id LIMIT $2`
const qEndpointFloorDelete = `DELETE FROM ctrlz.analytics_read_floors WHERE tenant_id = $1 AND id = $2 AND cleared_at < $3`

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
