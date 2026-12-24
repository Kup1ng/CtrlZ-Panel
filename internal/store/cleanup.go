package store

import (
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The reads and writes of the automatic cleanup of clients and addresses (docs/specs/p5-analytics.md 7.5, T-261, T-265, T-266).
// The settings are two columns of the tenant row that the account page writes; the daily job of internal/worker/periodic reads
// them, the coverage of the hub's activity stream, and the rows it may remove. Every removal repeats its whole predicate in the
// statement that deletes, so a row the tenant edited or a device that was seen after the read is left alone.

// CleanupDayValues are the values a cleanup setting may hold, the CHECK of migration 0108. A function and not a package variable,
// so that nothing can change the list a route validates against.
func CleanupDayValues() []int { return []int{30, 60, 90, 180, 365} }

// CleanupSettings is the pair of settings of an account. A nil value is off, the default.
type CleanupSettings struct {
	ClientDays *int
	IPDays     *int
}

const qCleanupSettings = `SELECT client_cleanup_days, ip_cleanup_days FROM ctrlz.tenants WHERE id = $1`

// CleanupSettings reads the account's two settings.
func (t Tx) CleanupSettings() (CleanupSettings, error) {
	var c, ip *int16
	if err := t.tx.QueryRow(t.ctx, qCleanupSettings, t.tenant).Scan(&c, &ip); err != nil {
		return CleanupSettings{}, sanitize(err)
	}
	return CleanupSettings{ClientDays: intOf(c), IPDays: intOf(ip)}, nil
}

const qCleanupSettingsSet = `UPDATE ctrlz.tenants SET client_cleanup_days = $2, ip_cleanup_days = $3
WHERE id = $1 AND (client_cleanup_days IS DISTINCT FROM $2 OR ip_cleanup_days IS DISTINCT FROM $3)`

// SetCleanupSettings replaces both settings and says whether either moved, so the caller writes an audit row for a change and
// none for a repeat. One statement decides it: a write that committed between a read and this one is seen. The database holds the
// allowed values (a CHECK); the route checks them first so a wrong one is a 422 and not a constraint error.
func (t Tx) SetCleanupSettings(s CleanupSettings) (bool, error) {
	tag, err := t.tx.Exec(t.ctx, qCleanupSettingsSet, t.tenant, smallOf(s.ClientDays), smallOf(s.IPDays))
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

func intOf(v *int16) *int {
	if v == nil {
		return nil
	}
	n := int(*v)
	return &n
}

func smallOf(v *int) *int16 {
	if v == nil {
		return nil
	}
	n := int16(*v)
	return &n
}

// CleanupTenant is an account that has a cleanup on.
type CleanupTenant struct {
	ID         uuid.UUID
	ClientDays *int
	IPDays     *int
}

// The tenants the job visits are the active ones that turned a setting on. An account that is suspended or being deleted is left
// as it is: a deleting account is about to lose every row. A hold (admin_hold, which the worker cannot read) does not stop the
// job, because spec 7.5 does not say it should.
const qCleanupTenants = `SELECT id, client_cleanup_days, ip_cleanup_days FROM ctrlz.tenants
WHERE id > $1::uuid AND status = 'active' AND (client_cleanup_days IS NOT NULL OR ip_cleanup_days IS NOT NULL)
ORDER BY id LIMIT $2`

// CleanupTenants pages through the accounts that have a cleanup on, in id order, after the given id (the nil id starts at the
// first).
func (g GlobalTx) CleanupTenants(after uuid.UUID, limit int) ([]CleanupTenant, error) {
	rows, err := g.tx.Query(g.ctx, qCleanupTenants, after, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CleanupTenant
	for rows.Next() {
		var t CleanupTenant
		var c, ip *int16
		if err := rows.Scan(&t.ID, &c, &ip); err != nil {
			return nil, sanitize(err)
		}
		t.ClientDays, t.IPDays = intOf(c), intOf(ip)
		out = append(out, t)
	}
	return out, sanitize(rows.Err())
}

const qCoverageHours = `SELECT hour, checks FROM ctrlz.activity_coverage WHERE hour >= $1::timestamptz AND hour < $2::timestamptz`

// CoverageHours reads the hours of the hub's activity coverage in [from, to): the number of five-minute checks that found
// every node's stream whole in each hour (spec 5.5). An hour with no row has none.
func (g GlobalTx) CoverageHours(from, to time.Time) (map[time.Time]int, error) {
	rows, err := g.tx.Query(g.ctx, qCoverageHours, from, to)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	out := map[time.Time]int{}
	for rows.Next() {
		var h time.Time
		var n int16
		if err := rows.Scan(&h, &n); err != nil {
			return nil, sanitize(err)
		}
		out[h.UTC()] = int(n)
	}
	return out, sanitize(rows.Err())
}

// CleanupEndpoint is what the job needs of an Endpoint before it touches its rows.
type CleanupEndpoint struct {
	ID uuid.UUID
	// Require says the Endpoint requires an authorized address, so its last row is never removed.
	Require bool
	// LossyAt is the last time the hub dropped an activity entry of this Endpoint; nil when it never did (spec 5.5).
	LossyAt *time.Time
}

const qCleanupEndpoints = `SELECT id, require_authorized_ips, activity_lossy_at FROM ctrlz.endpoints WHERE tenant_id = $1 ORDER BY id`

// CleanupEndpoints lists the tenant's Endpoints in id order.
func (t Tx) CleanupEndpoints() ([]CleanupEndpoint, error) {
	rows, err := t.tx.Query(t.ctx, qCleanupEndpoints, t.tenant)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CleanupEndpoint
	for rows.Next() {
		var e CleanupEndpoint
		if err := rows.Scan(&e.ID, &e.Require, &e.LossyAt); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, e)
	}
	return out, sanitize(rows.Err())
}

// Clients the cleanup may remove (spec 7.5): made by a node from what it saw (source auto), with nothing of the tenant's own on
// them (no alias, profile, group or level, not a custom client), not the client `default`, and not seen since the point. The
// worker holds S and D on clients and no UPDATE column, so a locking read is refused and the rows are read and then deleted one
// by one with the predicate repeated, as the revoked-node job does (qRevokedClientDelete).
const (
	cleanupClientsWhere = `tenant_id = $1 AND endpoint_id = $2
  AND source = 'auto' AND NOT is_custom AND label <> 'default'
  AND profile_id IS NULL AND profile2_id IS NULL AND alias IS NULL AND group_name IS NULL AND analytics_level IS NULL
  AND last_seen_at < $3::timestamptz`
	qCleanupClientIDs    = `SELECT id FROM ctrlz.clients WHERE ` + cleanupClientsWhere + ` ORDER BY id LIMIT $4`
	qCleanupClientDelete = `DELETE FROM ctrlz.clients WHERE ` + cleanupClientsWhere + ` AND id = $4`
)

// CleanupClientsDelete deletes, in id order, up to limit clients of the Endpoint that the cleanup may remove and that were seen
// last before the point, and says how many it deleted. A row that stays no longer matches, so a call that deletes fewer than
// limit has found the end.
func (t Tx) CleanupClientsDelete(endpoint uuid.UUID, before time.Time, limit int) (int, error) {
	n, err := sweepKeyed(
		func() (pgx.Rows, error) {
			return t.tx.Query(t.ctx, qCleanupClientIDs, t.tenant, endpoint, before, int32(limit))
		},
		func(id uuid.UUID) (pgconn.CommandTag, error) {
			return t.tx.Exec(t.ctx, qCleanupClientDelete, t.tenant, endpoint, before, id)
		})
	return int(n), err
}

// CleanupAddress is an authorized address the cleanup may remove, with when it was last seen (or created, when never seen).
type CleanupAddress struct {
	ID   uuid.UUID
	Seen time.Time
}

// Addresses the cleanup may remove (spec 7.5): the learned ones (secure_dns and ddns) and the manual ones the owner opted in,
// seen last before the point. Never a row that covers the address of an audit row of the last 90 days (a login came from it; no
// session stores an address), nor one that overlaps the prefix of an active or grace claim of the tenant (the stricter of "covers"
// and "is covered", so a /32 inside a claimed /24 stays too), nor a ddns row whose host still answers with it. The caller holds the
// Endpoint's row, which every writer of the Endpoint's authorized rows takes first, so what the statement reads cannot move under it.
// The 90 days are measured on the database clock, the one tenant_audit_log.at is stamped from (rule clock-source), not from a Go time.
const qCleanupAddresses = `SELECT a.id, COALESCE(a.last_seen_at, a.created_at) FROM ctrlz.authorized_ips a
WHERE a.tenant_id = $1 AND a.endpoint_id = $2 AND a.id > $4::uuid
  AND (a.source IN ('secure_dns', 'ddns') OR (a.source = 'manual' AND a.cleanup_opt_in))
  AND COALESCE(a.last_seen_at, a.created_at) < $3::timestamptz
  AND NOT EXISTS (SELECT 1 FROM ctrlz.tenant_audit_log l WHERE l.tenant_id = $1 AND l.at >= now() - interval '90 days' AND l.ip IS NOT NULL AND a.cidr >>= l.ip)
  AND NOT EXISTS (SELECT 1 FROM ctrlz.ip_claims c WHERE c.tenant_id = $1 AND c.state IN ('active', 'grace') AND a.cidr && c.cidr)
  AND NOT (a.source = 'ddns' AND EXISTS (SELECT 1 FROM ctrlz.endpoint_ddns_hosts h
    WHERE h.tenant_id = $1 AND h.endpoint_id = $2 AND h.id = a.ddns_host_id AND a.cidr::inet = ANY (h.last_ips)))
ORDER BY a.id LIMIT $5`

// CleanupAddresses reads, in id order, up to limit addresses of the Endpoint that the cleanup may remove: seen last before the
// point, with an id above after (the nil id starts at the first), and not named by an audit row of the last 90 days. The caller
// has the Endpoint's row locked and deletes with AuthorizedDelete.
func (t Tx) CleanupAddresses(endpoint uuid.UUID, before time.Time, after uuid.UUID, limit int) ([]CleanupAddress, error) {
	rows, err := t.tx.Query(t.ctx, qCleanupAddresses, t.tenant, endpoint, before, after, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CleanupAddress
	for rows.Next() {
		var a CleanupAddress
		if err := rows.Scan(&a.ID, &a.Seen); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, a)
	}
	return out, sanitize(rows.Err())
}

const qAuthorizedCount = `SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND endpoint_id = $2`

// AuthorizedCount counts the Endpoint's authorized rows, so the cleanup can keep one back when it would otherwise take the last
// row of an Endpoint that requires an authorized address (AuthorizedDelete refuses the whole batch then).
func (t Tx) AuthorizedCount(endpoint uuid.UUID) (int, error) {
	var n int
	if err := t.tx.QueryRow(t.ctx, qAuthorizedCount, t.tenant, endpoint).Scan(&n); err != nil {
		return 0, sanitize(err)
	}
	return n, nil
}
