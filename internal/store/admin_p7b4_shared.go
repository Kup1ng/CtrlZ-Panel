package store

import (
	"github.com/google/uuid"

	"time"
)

// Two methods that package B2 (users, p7-admin-ops 5) builds with these exact names and signatures, and that the routes of plans and caps
// need too: the row of tenant_admin_events every route marked R writes, and the counts beside each limit of the account. They are here only
// because B4 was built from the base before B2 landed. When B2 merges, THIS FILE IS DELETED: the duplicate declarations fail the build until
// it is, so the second copy cannot outlive the merge.

const qAdminEventAdd = `INSERT INTO ctrlz.tenant_admin_events (tenant_id, action, reason, note, admin_id) VALUES ($1, $2, $3, $4, $5)`

// AdminEventAdd records an act of an admin on the tenant with its reason and note (3 item 4). The note lives here and ends with the account.
func (t Tx) AdminEventAdd(action, reason, note string, admin uuid.UUID) error {
	_, err := t.tx.Exec(t.ctx, qAdminEventAdd, t.tenant, action, reason, note, nilUUID(admin))
	return sanitize(err)
}

const qAdminTenantUsage = `SELECT key, used FROM ctrlz_fn.admin_tenant_usage($1)`

// AdminTenantUsage counts what the tenant holds against each limit. now is the application's time, because api_tokens.expires_at is on the
// application clock and a definer function may not read a database clock for it (clocks.yaml).
func (t Tx) AdminTenantUsage(now time.Time) (map[string]int, error) {
	rows, err := t.tx.Query(t.ctx, qAdminTenantUsage, now)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var n int32
		if err := rows.Scan(&k, &n); err != nil {
			return nil, sanitize(err)
		}
		out[k] = int(n)
	}
	return out, sanitize(rows.Err())
}

// AdminTenantCore is the tenant row and its owner (the first user) in the facts TenantView starts from. Same shape as package B2's.
type AdminTenantCore struct {
	TenantID  uuid.UUID
	Status    string
	AdminHold bool
	PlanID    uuid.UUID
	PlanName  string

	UserID           uuid.UUID
	Phone            string
	Locale           string
	CreatedAt        time.Time
	LastLoginAt      *time.Time
	OneTimeExpiresAt *time.Time
	TOTPOn           bool
	Enforce          bool
}

const qAdminTenantCore = `SELECT t.id, t.status, t.admin_hold, t.plan_id, p.name, u.id, u.phone_e164, u.locale, u.created_at, u.last_login_at,
  ctrlz.one_time_expiry(u.must_reset, u.password_expires_at), u.totp_enabled_at IS NOT NULL, u.enforce_passkey
FROM ctrlz.tenants t
JOIN ctrlz.plans p ON p.id = t.plan_id
JOIN ctrlz.users u ON u.tenant_id = t.id
WHERE t.id = $1
ORDER BY u.id LIMIT 1`

// AdminTenantCoreRead reads the tenant of the transaction. found is false for a tenant that does not exist.
func (t Tx) AdminTenantCoreRead() (AdminTenantCore, bool, error) {
	var c AdminTenantCore
	err := t.tx.QueryRow(t.ctx, qAdminTenantCore, t.tenant).Scan(&c.TenantID, &c.Status, &c.AdminHold, &c.PlanID, &c.PlanName, &c.UserID, &c.Phone,
		&c.Locale, &c.CreatedAt, &c.LastLoginAt, &c.OneTimeExpiresAt, &c.TOTPOn, &c.Enforce)
	ok, err := notFound(err)
	return c, ok, err
}

// AdminEvent is a row of tenant_admin_events.
type AdminEvent struct {
	ID      uuid.UUID
	Action  string
	Reason  string
	Note    string
	AdminID *uuid.UUID
	At      time.Time
}

const qAdminEvents = `SELECT id, action, reason, note, admin_id, at FROM ctrlz.tenant_admin_events WHERE tenant_id = $1 ORDER BY at DESC, id DESC LIMIT 100`

// AdminEvents lists the newest acts of admins on the tenant.
func (t Tx) AdminEvents() ([]AdminEvent, error) {
	rows, err := t.tx.Query(t.ctx, qAdminEvents, t.tenant)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []AdminEvent
	for rows.Next() {
		var e AdminEvent
		if err := rows.Scan(&e.ID, &e.Action, &e.Reason, &e.Note, &e.AdminID, &e.At); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, e)
	}
	return out, sanitize(rows.Err())
}
