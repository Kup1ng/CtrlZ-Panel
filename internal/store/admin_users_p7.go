package store

import (
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// The admin's side of the user routes of P7 (docs/specs/p7-admin-ops.md 5, package B2). Everything here runs inside WithTenant as ctrlz_admin
// on the tenant of the path.
//
// Every read names tenant_id = $1 although row level security is on: the admin has an admin_read policy (USING true) on users, endpoints,
// profiles, ip_claims, tenant_entitlements and tenant_admin_events, and policies of one command are OR-ed, so the tenant_isolation
// predicate alone would not stop a child id of another tenant from being found. The statement does, and the two-tenant tests prove it.

// ---------------------------------------------------------------------------
// The definer functions of 3 items 6 and 7.

const qAdminUserReset = `SELECT outcome, retry_at, expires_at, revoked_sessions, revoked_tokens FROM ctrlz_fn.admin_user_reset($1, $2, $3)`

// UserReset is what ctrlz_fn.admin_user_reset decided.
type UserReset struct {
	// Outcome is ok, not_found, too_soon, daily_limit, use_reissue, use_forgot_password, nothing_to_reset or sign_in_needed (an account brought
	// back, 5.11). Nothing changed unless it is ok.
	Outcome string
	// RetryAt is the end of the 24 hours (or of the live one-time password) a too_soon waits for.
	RetryAt *time.Time
	// ExpiresAt is the end of the new one-time password of a password reset.
	ExpiresAt       *time.Time
	RevokedSessions int
	RevokedTokens   int
}

// AdminUserReset resets a user's password, TOTP or passkeys (5.3). The function does all of it, so no statement of this role can take a
// factor away without the notice, the alert and the bounds. kind is password, totp or passkeys; the hash is the one-time password's, hashed
// outside the transaction, and is ignored (NULL) for the other two.
func (t Tx) AdminUserReset(user uuid.UUID, kind string, oneTimeHash secret.String) (UserReset, error) {
	var hash any
	if kind == "password" {
		hash = oneTimeHash.Reveal()
	}
	var r UserReset
	var sessions, tokens int32
	if err := t.tx.QueryRow(t.ctx, qAdminUserReset, user, kind, hash).Scan(&r.Outcome, &r.RetryAt, &r.ExpiresAt, &sessions, &tokens); err != nil {
		return UserReset{}, sanitize(err)
	}
	r.RevokedSessions, r.RevokedTokens = int(sessions), int(tokens)
	return r, nil
}

const qAdminRevokeUserTokens = `SELECT ctrlz_fn.admin_revoke_user_tokens($1)`

// AdminRevokeUserTokens revokes the live API tokens of one user of the tenant of the transaction and returns how many.
func (t Tx) AdminRevokeUserTokens(user uuid.UUID) (int, error) {
	var n int32
	if err := t.tx.QueryRow(t.ctx, qAdminRevokeUserTokens, user).Scan(&n); err != nil {
		return 0, sanitize(err)
	}
	return int(n), nil
}

const qAdminBeginDelete = `SELECT ctrlz_fn.admin_begin_delete($1)`

// AdminBeginDelete starts the erasure of the tenant of the transaction (5.5). The outcome is ok, not_found, tenant_state (the account is
// already ending) or daily_limit (20 a day).
func (t Tx) AdminBeginDelete(deleteAnalytics bool) (string, error) {
	var out string
	if err := t.tx.QueryRow(t.ctx, qAdminBeginDelete, deleteAnalytics).Scan(&out); err != nil {
		return "", sanitize(err)
	}
	return out, nil
}

const qAdminUndoDelete = `SELECT ctrlz_fn.admin_undo_delete()`

// AdminUndoDelete takes back a deletion inside its grace, whoever asked for it (5.11). The outcome is ok, not_found or not_undoable.
func (t Tx) AdminUndoDelete() (string, error) {
	var out string
	if err := t.tx.QueryRow(t.ctx, qAdminUndoDelete).Scan(&out); err != nil {
		return "", sanitize(err)
	}
	return out, nil
}

const qAdminPhonesUnsettled = `SELECT ctrlz_fn.tenant_phones_unsettled()`

// AdminPhonesUnsettled says whether a restore left numbers of this account unsettled, which refuses an activation (9.7).
func (t Tx) AdminPhonesUnsettled() (bool, error) {
	var b bool
	if err := t.tx.QueryRow(t.ctx, qAdminPhonesUnsettled).Scan(&b); err != nil {
		return false, sanitize(err)
	}
	return b, nil
}

const qAdminTenantUsage = `SELECT key, used FROM ctrlz_fn.admin_tenant_usage($1)`

// AdminTenantUsage counts what the tenant holds against each limit. now is the application's time, because api_tokens.expires_at is on the
// application clock and a definer function may not read a database clock for it (clocks.yaml). The key password_set counts the users that
// hold a password: the admin cannot read the hash column.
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

// ---------------------------------------------------------------------------
// The account as the support page shows it (5.1).

// AdminTenantCore is the tenant row and its owner (the first user) in the facts TenantView starts from.
type AdminTenantCore struct {
	TenantID  uuid.UUID
	Status    string
	AdminHold bool
	PlanID    uuid.UUID
	PlanName  string

	UserID      uuid.UUID
	Phone       string
	Locale      string
	CreatedAt   time.Time
	LastLoginAt *time.Time
	// OneTimeExpiresAt is set while the user's password is an admin-issued one-time password.
	OneTimeExpiresAt *time.Time
	TOTPOn           bool
	Enforce          bool
	// DeleteUndoUntil is the last moment a deletion made now could be taken back, on the database clock: the delete dialog shows it.
	DeleteUndoUntil time.Time
}

const qAdminTenantCore = `SELECT t.id, t.status, t.admin_hold, t.plan_id, p.name, u.id, u.phone_e164, u.locale, u.created_at, u.last_login_at,
  ctrlz.one_time_expiry(u.must_reset, u.password_expires_at), u.totp_enabled_at IS NOT NULL, u.enforce_passkey,
  now() + ctrlz.account_grace()
FROM ctrlz.tenants t
JOIN ctrlz.plans p ON p.id = t.plan_id
JOIN ctrlz.users u ON u.tenant_id = t.id
WHERE t.id = $1
ORDER BY u.id LIMIT 1`

// AdminTenantCoreRead reads the tenant of the transaction. found is false for a tenant that does not exist.
func (t Tx) AdminTenantCoreRead() (AdminTenantCore, bool, error) {
	var c AdminTenantCore
	err := t.tx.QueryRow(t.ctx, qAdminTenantCore, t.tenant).Scan(&c.TenantID, &c.Status, &c.AdminHold, &c.PlanID, &c.PlanName, &c.UserID, &c.Phone,
		&c.Locale, &c.CreatedAt, &c.LastLoginAt, &c.OneTimeExpiresAt, &c.TOTPOn, &c.Enforce, &c.DeleteUndoUntil)
	ok, err := notFound(err)
	return c, ok, err
}

// LimitKeys are the limits of a plan in the order a page shows them (the PlanLimitKey of the admin document). A function and not a
// package variable, so no caller can change the list for the others; each call returns a fresh slice.
func LimitKeys() []string {
	return []string{"max_profiles", "max_endpoints", "max_clients_per_endpoint", "max_authorized_ips", "max_api_tokens", "max_rules_per_request",
		"max_rules_per_profile", "max_wildcards_per_profile", "max_realtime_sessions", "max_publishes_per_hour", "max_ip_claims", "max_log_rows_per_day"}
}

// AdminLimits are the plan's value and the tenant's own override for each limit, in LimitKeys order. A nil override follows the plan. Slices
// and not arrays, so a copy of the struct does not copy the limits.
type AdminLimits struct {
	Plan      []int
	Overrides []*int
}

const qAdminTenantLimits = `SELECT p.max_profiles, p.max_endpoints, p.max_clients_per_endpoint, p.max_authorized_ips, p.max_api_tokens, p.max_rules_per_request,
  p.max_rules_per_profile, p.max_wildcards_per_profile, p.max_realtime_sessions, p.max_publishes_per_hour, p.max_ip_claims,
  p.max_log_rows_per_day,
  e.max_profiles, e.max_endpoints, e.max_clients_per_endpoint, e.max_authorized_ips, e.max_api_tokens, e.max_rules_per_request,
  e.max_rules_per_profile, e.max_wildcards_per_profile, e.max_realtime_sessions, e.max_publishes_per_hour, e.max_ip_claims, e.max_log_rows_per_day
FROM ctrlz.tenants t
JOIN ctrlz.plans p ON p.id = t.plan_id
LEFT JOIN ctrlz.tenant_entitlements e ON e.tenant_id = t.id
WHERE t.id = $1`

// AdminTenantLimits reads the plan of the tenant beside the overrides.
func (t Tx) AdminTenantLimits() (AdminLimits, error) {
	n := len(LimitKeys())
	l := AdminLimits{Plan: make([]int, n), Overrides: make([]*int, n)}
	dest := make([]any, 0, 2*n)
	for i := range l.Plan {
		dest = append(dest, &l.Plan[i])
	}
	for i := range l.Overrides {
		dest = append(dest, &l.Overrides[i])
	}
	if err := t.tx.QueryRow(t.ctx, qAdminTenantLimits, t.tenant).Scan(dest...); err != nil {
		return AdminLimits{}, sanitize(err)
	}
	return l, nil
}

// AdminEndpoint is an Endpoint as the support page shows it: no name.
type AdminEndpoint struct {
	ID           uuid.UUID
	Type         string
	AdminState   string
	AdminHold    bool
	FirstQueryAt *time.Time
	LastQueryAt  *time.Time
}

const qAdminEndpoints = `SELECT id, type, admin_state, admin_hold, first_query_at, last_query_at FROM ctrlz.endpoints WHERE tenant_id = $1 ORDER BY id LIMIT 10000`

// AdminEndpoints lists the Endpoints of the tenant.
func (t Tx) AdminEndpoints() ([]AdminEndpoint, error) {
	rows, err := t.tx.Query(t.ctx, qAdminEndpoints, t.tenant)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []AdminEndpoint
	for rows.Next() {
		var e AdminEndpoint
		if err := rows.Scan(&e.ID, &e.Type, &e.AdminState, &e.AdminHold, &e.FirstQueryAt, &e.LastQueryAt); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, e)
	}
	return out, sanitize(rows.Err())
}

const qAdminEndpointHold = `UPDATE ctrlz.endpoints SET admin_hold = $3 WHERE tenant_id = $1 AND id = $2
RETURNING id, type, admin_state, admin_hold, first_query_at, last_query_at`

// AdminEndpointHold sets or clears the hold of one Endpoint of the tenant. found is false for an id that is not the tenant's.
func (t Tx) AdminEndpointHold(endpoint uuid.UUID, held bool) (AdminEndpoint, bool, error) {
	var e AdminEndpoint
	err := t.tx.QueryRow(t.ctx, qAdminEndpointHold, t.tenant, endpoint, held).Scan(&e.ID, &e.Type, &e.AdminState, &e.AdminHold, &e.FirstQueryAt, &e.LastQueryAt)
	ok, err := notFound(err)
	return e, ok, err
}

// AdminClaim is a claim of the tenant as the support page shows it.
type AdminClaim struct {
	ID              uuid.UUID
	EndpointID      uuid.UUID
	CIDR            string
	State           string
	Source          string
	ProvenAt        *time.Time
	ApprovedByAdmin bool
	// Overlaps says an active claim of another tenant overlaps this one. It asks for state 'active' alone, as qAdminClaimCols does (D82 has no grace), so the partial index ip_claims_live_cidr_idx serves the test (INT22-r1-3).
	Overlaps  bool
	CreatedAt time.Time
}

const qAdminClaims = `SELECT c.id, c.endpoint_id, c.cidr::text, c.state, c.source, c.proven_at, c.approved_by_admin, c.created_at,
  EXISTS (SELECT 1 FROM ctrlz.ip_claims o WHERE o.tenant_id <> c.tenant_id AND o.state = 'active' AND o.cidr && c.cidr)
FROM ctrlz.ip_claims c WHERE c.tenant_id = $1 AND c.state <> 'released' ORDER BY c.id LIMIT 256`

// AdminClaims lists the claims of the tenant that are not released.
func (t Tx) AdminClaims() ([]AdminClaim, error) {
	rows, err := t.tx.Query(t.ctx, qAdminClaims, t.tenant)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []AdminClaim
	for rows.Next() {
		var c AdminClaim
		if err := rows.Scan(&c.ID, &c.EndpointID, &c.CIDR, &c.State, &c.Source, &c.ProvenAt, &c.ApprovedByAdmin, &c.CreatedAt, &c.Overlaps); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, c)
	}
	return out, sanitize(rows.Err())
}

// AdminLockedProfile is a locked profile: its name is the one the lock note of the support page needs, and the hash is never read.
type AdminLockedProfile struct {
	ID       uuid.UUID
	Name     string
	Kind     string
	LockedAt time.Time
}

const qAdminLockedProfiles = `SELECT id, name, kind, locked_at FROM ctrlz.profiles WHERE tenant_id = $1 AND lock_state = 'locked' ORDER BY id LIMIT 1000`

// AdminLockedProfiles lists the profiles of the tenant that are locked.
func (t Tx) AdminLockedProfiles() ([]AdminLockedProfile, error) {
	rows, err := t.tx.Query(t.ctx, qAdminLockedProfiles, t.tenant)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []AdminLockedProfile
	for rows.Next() {
		var p AdminLockedProfile
		if err := rows.Scan(&p.ID, &p.Name, &p.Kind, &p.LockedAt); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, p)
	}
	return out, sanitize(rows.Err())
}

const qAdminProfileUnlock = `UPDATE ctrlz.profiles SET lock_state = 'unlocked', lock_password_hash = NULL, lock_message = NULL, locked_by = NULL, locked_at = NULL
WHERE tenant_id = $1 AND id = $2 AND lock_state = 'locked' RETURNING name`

// AdminProfileUnlock clears the five lock columns of a locked profile without its password (5.7, T-143). It returns the profile's name for
// the tenant's notice. found is false for a profile that is not the tenant's or is not locked; the route tells the two apart with
// AdminProfileExists. No version moves and no outbox row is written: a lock has no effect on nodes (P2 7.3).
func (t Tx) AdminProfileUnlock(profile uuid.UUID) (string, bool, error) {
	var name string
	err := t.tx.QueryRow(t.ctx, qAdminProfileUnlock, t.tenant, profile).Scan(&name)
	ok, err := notFound(err)
	return name, ok, err
}

const qAdminProfileExists = `SELECT EXISTS (SELECT 1 FROM ctrlz.profiles WHERE tenant_id = $1 AND id = $2)`

// AdminProfileExists says whether the tenant has the profile.
func (t Tx) AdminProfileExists(profile uuid.UUID) (bool, error) {
	var b bool
	err := t.tx.QueryRow(t.ctx, qAdminProfileExists, t.tenant, profile).Scan(&b)
	return b, sanitize(err)
}

const qAdminNotify = `INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params) VALUES ($1, $2, $3, $4::jsonb)`

// AdminNotify tells the tenant something an admin did, in the tenant's own notifications. kind is a fixed word of ours and params holds
// names the tenant already knows (a profile's name), never an admin's note.
func (t Tx) AdminNotify(kind, severity string, params []byte) error {
	if len(params) == 0 {
		params = []byte("{}")
	}
	_, err := t.tx.Exec(t.ctx, qAdminNotify, t.tenant, kind, severity, string(params))
	return sanitize(err)
}

const qAdminOpenFeedback = `SELECT count(*) FROM ctrlz.feedback_items WHERE tenant_id = $1 AND status IN ('new', 'read')`

// AdminOpenFeedback counts the tenant's feedback that is not yet answered or closed.
func (t Tx) AdminOpenFeedback() (int, error) {
	var n int64
	if err := t.tx.QueryRow(t.ctx, qAdminOpenFeedback, t.tenant).Scan(&n); err != nil {
		return 0, sanitize(err)
	}
	return int(n), nil
}

// AdminSecurity are the counts and flags of how the user signs in that the admin may read: no secret, no hash, no address.
type AdminSecurity struct {
	LivePasskeys int
	// LiveSessions counts sessions not ended by a revocation. The admin cannot read the expiry columns, so one that ran out and is not yet
	// swept is counted: the number is an upper bound, and zero is exact.
	LiveSessions int
}

const qAdminSecurity = `SELECT
  (SELECT count(*) FROM ctrlz.webauthn_credentials w WHERE w.tenant_id = $1 AND w.stale_at IS NULL),
  (SELECT count(*) FROM ctrlz.sessions s WHERE s.tenant_id = $1 AND s.revoked_at IS NULL)`

// AdminSecurityCounts reads the counts of the tenant's passkeys and sessions.
func (t Tx) AdminSecurityCounts() (AdminSecurity, error) {
	var a AdminSecurity
	var pk, ss int64
	if err := t.tx.QueryRow(t.ctx, qAdminSecurity, t.tenant).Scan(&pk, &ss); err != nil {
		return AdminSecurity{}, sanitize(err)
	}
	a.LivePasskeys, a.LiveSessions = int(pk), int(ss)
	return a, nil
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

const qAdminEventAdd = `INSERT INTO ctrlz.tenant_admin_events (tenant_id, action, reason, note, admin_id) VALUES ($1, $2, $3, $4, $5)`

// AdminEventAdd records an act of an admin on the tenant with its reason and note (3 item 4). The note lives here and ends with the account.
func (t Tx) AdminEventAdd(action, reason, note string, admin uuid.UUID) error {
	_, err := t.tx.Exec(t.ctx, qAdminEventAdd, t.tenant, action, reason, note, nilUUID(admin))
	return sanitize(err)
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

// ---------------------------------------------------------------------------
// Suspend, activate, and the erasure rows.

const qAdminSuspend = `UPDATE ctrlz.tenants SET status = 'suspended', admin_hold = $2 WHERE id = $1 AND status = 'active' RETURNING id`

// AdminSuspend moves the tenant from active to suspended, with the hold when stopDNS (5.2). moved is false when it was not active. The
// status trigger and the WHERE decide, and no counter or cap is spent by it, so it is a plain answer and not a store.Won.
func (t Tx) AdminSuspend(stopDNS bool) (moved bool, err error) {
	var id uuid.UUID
	return notFound(t.tx.QueryRow(t.ctx, qAdminSuspend, t.tenant, stopDNS).Scan(&id))
}

const qAdminActivate = `UPDATE ctrlz.tenants SET status = 'active', admin_hold = false WHERE id = $1 AND status = 'suspended' RETURNING id`

// AdminActivate moves the tenant from suspended to active and clears the hold (5.2). moved is false when it was not suspended. A tenant with
// numbers unsettled after a restore is refused by the status trigger (check_violation, ErrConstraint); the route asks AdminPhonesUnsettled first.
func (t Tx) AdminActivate() (moved bool, err error) {
	var id uuid.UUID
	return notFound(t.tx.QueryRow(t.ctx, qAdminActivate, t.tenant).Scan(&id))
}

const qAdminTenantStatus = `SELECT status FROM ctrlz.tenants WHERE id = $1`

// AdminTenantStatus reads the tenant's status; found is false for no such tenant.
func (t Tx) AdminTenantStatus() (string, bool, error) {
	var s string
	err := t.tx.QueryRow(t.ctx, qAdminTenantStatus, t.tenant).Scan(&s)
	ok, err := notFound(err)
	return s, ok, err
}

const qAccountOwner = `SELECT id, phone_e164 FROM ctrlz.users WHERE tenant_id = $1 ORDER BY id LIMIT 1`

// AccountOwner is the first user of an account, the one a deletion is confirmed with and a locked-out account is cleared for.
type AccountOwner struct {
	ID    uuid.UUID
	Phone string
}

// AccountOwner reads the account's first user. found is false for a tenant that does not exist. The tenant role reads it too (`ctrlz
// unlock-user`), so the statement names the tenant.
func (t Tx) AccountOwner() (AccountOwner, bool, error) {
	var o AccountOwner
	err := t.tx.QueryRow(t.ctx, qAccountOwner, t.tenant).Scan(&o.ID, &o.Phone)
	ok, err := notFound(err)
	return o, ok, err
}

// AdminErasure is a row of account_erasures.
type AdminErasure struct {
	ID                uuid.UUID
	TenantID          uuid.UUID
	RequestedAt       time.Time
	RequestedBy       string
	KeepAnalytics     bool
	NodesClearedAt    *time.Time
	PurgedAt          *time.Time
	AnalyticsMaskedAt *time.Time
	DoneAt            *time.Time
	UndoneAt          *time.Time
	// UndoUntil is set while the deletion can still be taken back, and Overdue when 47 days passed without the erasure being done (the
	// seven days of grace and then the 35 the analytics may take to leave the disk, with a margin). Both are judged by the database on its
	// own clock, which stamped requested_at and deleted_at.
	UndoUntil *time.Time
	Overdue   bool
	// What the administrator's deletion ended, which the undo dialog has to say: WasSuspended accounts come back suspended, and
	// HadSuspendedClaim means address claims that were suspended were released and stay so.
	WasSuspended      bool
	HadSuspendedClaim bool
}

const erasureColumns = `a.id, a.tenant_id, a.requested_at, a.requested_by, a.keep_analytics, a.nodes_cleared_at, a.purged_at, a.analytics_masked_at, a.done_at, a.undone_at,
  CASE WHEN a.undone_at IS NULL AND a.done_at IS NULL AND a.nodes_cleared_at IS NULL AND a.purged_at IS NULL
       THEN (SELECT t.deleted_at + ctrlz.account_grace() FROM ctrlz.tenants t
              WHERE t.id = a.tenant_id AND t.status = 'deleting' AND t.deleted_at > now() - ctrlz.account_grace()) END,
  (a.done_at IS NULL AND a.undone_at IS NULL AND a.requested_at < now() - interval '47 days'), a.was_suspended, a.had_suspended_claim`

func scanErasure(row interface{ Scan(...any) error }, e *AdminErasure) error {
	return row.Scan(&e.ID, &e.TenantID, &e.RequestedAt, &e.RequestedBy, &e.KeepAnalytics, &e.NodesClearedAt, &e.PurgedAt, &e.AnalyticsMaskedAt, &e.DoneAt,
		&e.UndoneAt, &e.UndoUntil, &e.Overdue, &e.WasSuspended, &e.HadSuspendedClaim)
}

const qAdminTenantErasure = `SELECT ` + erasureColumns + ` FROM ctrlz.account_erasures a WHERE a.tenant_id = $1 ORDER BY a.requested_at DESC, a.id DESC LIMIT 1`

// AdminTenantErasure reads the newest erasure row of the tenant; found is false when it never had one.
func (t Tx) AdminTenantErasure() (AdminErasure, bool, error) {
	var e AdminErasure
	err := scanErasure(t.tx.QueryRow(t.ctx, qAdminTenantErasure, t.tenant), &e)
	ok, err := notFound(err)
	return e, ok, err
}

const qAdminErasuresPage = `SELECT ` + erasureColumns + ` FROM ctrlz.account_erasures a
WHERE ($1::uuid IS NULL OR a.id < $1)
  AND ($2::text = '' OR ($2 = 'done' AND a.done_at IS NOT NULL) OR ($2 = 'open' AND a.done_at IS NULL AND a.undone_at IS NULL))
ORDER BY a.id DESC LIMIT $3`

// AdminErasuresPage lists erasure rows newest first. state is "", open (not done and not undone) or done. The rows are global and hold
// random ids and times only.
func (g GlobalTx) AdminErasuresPage(state string, before uuid.UUID, limit int) ([]AdminErasure, error) {
	rows, err := g.tx.Query(g.ctx, qAdminErasuresPage, nilUUID(before), state, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []AdminErasure
	for rows.Next() {
		var e AdminErasure
		if err := scanErasure(rows, &e); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, e)
	}
	return out, sanitize(rows.Err())
}

// ---------------------------------------------------------------------------
// The plan of a user the admin makes (5.6): admin_create_user writes it (CreateUser, admin_a6.go); this tells why it made nothing.

const qAdminPlanExists = `SELECT EXISTS (SELECT 1 FROM ctrlz.plans WHERE id = $1)`

// AdminPlanExists says whether a plan row exists. POST /users asks it when admin_create_user made nothing, to tell a plan that is not there
// (404) from a taken phone (409), in the transaction that tried to make the account.
func (g GlobalTx) AdminPlanExists(plan uuid.UUID) (bool, error) {
	var b bool
	err := g.tx.QueryRow(g.ctx, qAdminPlanExists, plan).Scan(&b)
	return b, sanitize(err)
}
