package store

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

// The tenant's side of retention, Clear and Delete Account (docs/specs/p5-analytics.md 7.1, 7.2, 7.4). Every method is one
// statement under the tenant's row level security, and a route calls them in the order the spec's lock order names: the tenant row,
// then the floors, then the purges, then the preview results (3.3, "Lock order").

// Retention is the two values of the tenant's retention (T-312): the raw log's days and the counters' months.
type Retention struct {
	RawDays   int
	AggMonths int
}

const qRetentionLock = `SELECT raw_retention_days, aggregate_retention_months FROM ctrlz.tenants WHERE id = $1` + lockNoKeyUpdate

// RetentionLock reads the tenant's retention and locks the row, so two changes at once meet one after the other and each sees what
// the other stored: the floor of a change is written from the value it replaces (7.1).
func (t Tx) RetentionLock() (Retention, error) {
	var r Retention
	var raw, agg int32
	if err := t.tx.QueryRow(t.ctx, qRetentionLock, t.tenant).Scan(&raw, &agg); err != nil {
		return Retention{}, sanitize(err)
	}
	r.RawDays, r.AggMonths = int(raw), int(agg)
	return r, nil
}

const qRetentionSet = `UPDATE ctrlz.tenants SET raw_retention_days = $2, aggregate_retention_months = $3 WHERE id = $1`

// RetentionSet stores both values. A value outside the CHECK of the table is ErrConstraint.
func (t Tx) RetentionSet(r Retention) error {
	_, err := t.tx.Exec(t.ctx, qRetentionSet, t.tenant, int32(r.RawDays), int32(r.AggMonths))
	return sanitize(err)
}

// The floor's scope: "raw" hides the raw log only, "all" hides every table (3.3 item 7).
const (
	FloorScopeRaw = "raw"
	FloorScopeAll = "all"
)

// qFloorRaise writes a floor and keeps the greater time. The trigger of the table (analytics_read_floors_keep_greater) says the same
// in the database, so a write that raced this one or came from somewhere else never lowers a floor; GREATEST is here so that the
// returned row and the reader agree without a second look.
const qFloorRaise = `INSERT INTO ctrlz.analytics_read_floors (tenant_id, endpoint_id, scope, cleared_at) VALUES ($1, $2, $3, $4)
ON CONFLICT (tenant_id, endpoint_id, scope) DO UPDATE SET cleared_at = GREATEST(ctrlz.analytics_read_floors.cleared_at, EXCLUDED.cleared_at)`

// FloorRaise upserts the floor of the account (endpoint nil) or of one Endpoint at the application time at, for the scope.
func (t Tx) FloorRaise(endpoint uuid.UUID, scope string, at time.Time) error {
	if scope != FloorScopeRaw && scope != FloorScopeAll {
		return errors.New("store: unknown floor scope")
	}
	_, err := t.tx.Exec(t.ctx, qFloorRaise, t.tenant, nilUUID(endpoint), scope, at)
	return sanitize(err)
}

// The reasons of a purge row (3.3 item 2).
const (
	PurgeReasonClear     = "clear"
	PurgeReasonRetention = "retention"
	PurgeReasonAccount   = "account"
)

// PurgeRaise is what the tenant asks the nightly removal for. A zero RedoUntil is NULL (a clear has none).
type PurgeRaise struct {
	Endpoint  uuid.UUID // nil for the account
	Scope     string    // FloorScopeRaw or FloorScopeAll
	Reason    string
	BeforeTS  time.Time
	RedoUntil time.Time
	RaisedAt  time.Time // the application time: the janitor compares it with the hub's clock (7.3)
}

// qPurgeRaise opens the purge, or raises the open one: the unique index of 3.3 item 2 holds one open row for a tenant, an Endpoint
// (or the account), a scope and a reason, so a thousand clears are one row whose before_ts, redo_until and raised_at only grow. The
// conflict target repeats the partial index's predicate, which is how Postgres finds it.
const qPurgeRaise = `INSERT INTO ctrlz.analytics_purges (tenant_id, endpoint_id, scope, before_ts, reason, redo_until, raised_at) VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (tenant_id, endpoint_id, scope, reason) WHERE masked_at IS NULL DO UPDATE SET
  before_ts = GREATEST(ctrlz.analytics_purges.before_ts, EXCLUDED.before_ts),
  redo_until = GREATEST(ctrlz.analytics_purges.redo_until, EXCLUDED.redo_until),
  raised_at = GREATEST(ctrlz.analytics_purges.raised_at, EXCLUDED.raised_at)`

// PurgeRaise writes the row.
func (t Tx) PurgeRaise(p PurgeRaise) error {
	if p.Scope != FloorScopeRaw && p.Scope != FloorScopeAll {
		return errors.New("store: unknown purge scope")
	}
	var redo any
	if !p.RedoUntil.IsZero() {
		redo = p.RedoUntil
	}
	_, err := t.tx.Exec(t.ctx, qPurgeRaise, t.tenant, nilUUID(p.Endpoint), p.Scope, p.BeforeTS, p.Reason, redo, p.RaisedAt)
	return sanitize(err)
}

const qPreviewResultsDelete = `DELETE FROM ctrlz.filter_preview_results WHERE tenant_id = $1`

// PreviewResultsDelete removes the tenant's stored preview results: a result names what the tenant's devices queried, so a Clear, a
// decrease of retention and the end of the account take them away at once (7.2, 7.4). The job rows stay; the results are what hold
// names.
func (t Tx) PreviewResultsDelete() (int, error) {
	tag, err := t.tx.Exec(t.ctx, qPreviewResultsDelete, t.tenant)
	if err != nil {
		return 0, sanitize(err)
	}
	return int(tag.RowsAffected()), nil
}

// ---------------------------------------------------------------------------
// Delete Account (7.4)

const qTenantBeginDelete = `SELECT ctrlz_fn.tenant_begin_delete($1)`

// TenantBeginDelete ends the account of the transaction's tenant: status deleting, the time, and the user's choice about the
// analytics. false is an account that is not active (a call with no tenant setting too). A hold of an admin on the account, on one of
// its Endpoints or on one of its claims is ErrConflict with SQLSTATE CZ002 (IsAccountHeld says so), the one reason a route tells apart.
func (t Tx) TenantBeginDelete(deleteAnalytics bool) (bool, error) {
	var ok bool
	if err := t.tx.QueryRow(t.ctx, qTenantBeginDelete, deleteAnalytics).Scan(&ok); err != nil {
		return false, sanitize(err)
	}
	return ok, nil
}

// IsAccountHeld says an error is the database's refusal to end an account that an admin holds (CZ002).
func IsAccountHeld(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.code == sqlstateAccountHeld
}

const qShareLinksRevokeAll = `UPDATE ctrlz.setup_share_tokens SET revoked_at = now() WHERE tenant_id = $1
  AND id = ANY (ARRAY(SELECT id FROM ctrlz.setup_share_tokens WHERE tenant_id = $1 AND revoked_at IS NULL` + orderedUpdate + `))`

// ShareLinksRevokeAll ends every live share link of the tenant, for the Endpoints' sake (Delete Account, 7.4).
func (t Tx) ShareLinksRevokeAll() error {
	_, err := t.tx.Exec(t.ctx, qShareLinksRevokeAll, t.tenant)
	return sanitize(err)
}

const qDownloadLinksDeleteAll = `DELETE FROM ctrlz.profile_download_tokens WHERE tenant_id = $1
  AND id = ANY (ARRAY(SELECT id FROM ctrlz.profile_download_tokens WHERE tenant_id = $1` + orderedDelete + `))`

// DownloadLinksDeleteAll removes every download link of the tenant.
func (t Tx) DownloadLinksDeleteAll() error {
	_, err := t.tx.Exec(t.ctx, qDownloadLinksDeleteAll, t.tenant)
	return sanitize(err)
}
