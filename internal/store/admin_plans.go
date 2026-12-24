package store

import (
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Kup1ng/CtrlZ-Panel/internal/caps"
)

// The plans and caps of the admin console (docs/specs/p7-admin-ops.md 7, T-563, T-336).
//
// Two kinds of method live here. The plan rows are global (a plan belongs to no tenant), so their methods are on GlobalTx and run as
// ctrlz_admin. What one tenant holds (its plan id, its own limits) is read and written under WithTenant on the tenant of the path, as the
// other admin routes that act on one account do, so tenant_isolation still applies to every statement and a tenant id the admin did not name
// finds no row.
//
// Every statement below names limit columns, because the page reads and writes them. None compares one: the spending of a limit stays with
// the statements of the tenant (ctrlz.cap_reached). Each constant is listed in caps.LimitStatements with the digest of its text, so a later
// edit that starts to compare a limit by hand fails the lint until it is read again.

// LimitOverrides is a tenant's own value for each limit; nil follows the plan (tenant_entitlements: NULL means the plan's value).
type LimitOverrides struct {
	MaxProfiles            *int
	MaxEndpoints           *int
	MaxClientsPerEndpoint  *int
	MaxAuthorizedIPs       *int
	MaxAPITokens           *int
	MaxRulesPerRequest     *int
	MaxRulesPerProfile     *int
	MaxWildcardsPerProfile *int
	MaxRealtimeSessions    *int
	MaxPublishesPerHour    *int
	MaxIPClaims            *int
	MaxLogRowsPerDay       *int
}

// Over returns the limits with each override that is set taken in place of the plan's value: what the tenant's own statements compare
// with (ctrlz_fn.tenant_plan applies the same COALESCE, and this must stay the same rule).
func (o LimitOverrides) Over(plan Limits) Limits {
	pick := func(own *int, planValue int) int {
		if own != nil {
			return *own
		}
		return planValue
	}
	return Limits{
		MaxProfiles: pick(o.MaxProfiles, plan.MaxProfiles), MaxEndpoints: pick(o.MaxEndpoints, plan.MaxEndpoints),
		MaxClientsPerEndpoint: pick(o.MaxClientsPerEndpoint, plan.MaxClientsPerEndpoint), MaxAuthorizedIPs: pick(o.MaxAuthorizedIPs, plan.MaxAuthorizedIPs),
		MaxAPITokens: pick(o.MaxAPITokens, plan.MaxAPITokens), MaxRulesPerRequest: pick(o.MaxRulesPerRequest, plan.MaxRulesPerRequest),
		MaxRulesPerProfile: pick(o.MaxRulesPerProfile, plan.MaxRulesPerProfile), MaxWildcardsPerProfile: pick(o.MaxWildcardsPerProfile, plan.MaxWildcardsPerProfile),
		MaxRealtimeSessions: pick(o.MaxRealtimeSessions, plan.MaxRealtimeSessions), MaxPublishesPerHour: pick(o.MaxPublishesPerHour, plan.MaxPublishesPerHour),
		MaxIPClaims: pick(o.MaxIPClaims, plan.MaxIPClaims), MaxLogRowsPerDay: pick(o.MaxLogRowsPerDay, plan.MaxLogRowsPerDay),
	}
}

// Any says whether at least one limit is the tenant's own.
func (o LimitOverrides) Any() bool {
	for _, p := range []*int{o.MaxProfiles, o.MaxEndpoints, o.MaxClientsPerEndpoint, o.MaxAuthorizedIPs, o.MaxAPITokens, o.MaxRulesPerRequest,
		o.MaxRulesPerProfile, o.MaxWildcardsPerProfile, o.MaxRealtimeSessions, o.MaxPublishesPerHour, o.MaxIPClaims, o.MaxLogRowsPerDay} {
		if p != nil {
			return true
		}
	}
	return false
}

// limitDests are the addresses of the fields of a Limits, in the order of the statements below.
func limitDests(l *Limits) []any {
	return []any{&l.MaxProfiles, &l.MaxEndpoints, &l.MaxClientsPerEndpoint, &l.MaxAuthorizedIPs, &l.MaxAPITokens, &l.MaxRulesPerRequest,
		&l.MaxRulesPerProfile, &l.MaxWildcardsPerProfile, &l.MaxRealtimeSessions, &l.MaxPublishesPerHour, &l.MaxIPClaims, &l.MaxLogRowsPerDay}
}

// limitArgs are the values of a Limits in the same order.
func limitArgs(l Limits) []any {
	return []any{int32(l.MaxProfiles), int32(l.MaxEndpoints), int32(l.MaxClientsPerEndpoint), int32(l.MaxAuthorizedIPs), int32(l.MaxAPITokens),
		int32(l.MaxRulesPerRequest), int32(l.MaxRulesPerProfile), int32(l.MaxWildcardsPerProfile), int32(l.MaxRealtimeSessions),
		int32(l.MaxPublishesPerHour), int32(l.MaxIPClaims), int32(l.MaxLogRowsPerDay)}
}

func overrideDests(o *LimitOverrides) []any {
	return []any{&o.MaxProfiles, &o.MaxEndpoints, &o.MaxClientsPerEndpoint, &o.MaxAuthorizedIPs, &o.MaxAPITokens, &o.MaxRulesPerRequest,
		&o.MaxRulesPerProfile, &o.MaxWildcardsPerProfile, &o.MaxRealtimeSessions, &o.MaxPublishesPerHour, &o.MaxIPClaims, &o.MaxLogRowsPerDay}
}

// int32Ptr turns an optional limit into the argument the statement binds: NULL for no override.
func int32Ptr(p *int) any {
	if p == nil {
		return nil
	}
	return int32(*p)
}

func overrideArgs(o LimitOverrides) []any {
	return []any{int32Ptr(o.MaxProfiles), int32Ptr(o.MaxEndpoints), int32Ptr(o.MaxClientsPerEndpoint), int32Ptr(o.MaxAuthorizedIPs),
		int32Ptr(o.MaxAPITokens), int32Ptr(o.MaxRulesPerRequest), int32Ptr(o.MaxRulesPerProfile), int32Ptr(o.MaxWildcardsPerProfile),
		int32Ptr(o.MaxRealtimeSessions), int32Ptr(o.MaxPublishesPerHour), int32Ptr(o.MaxIPClaims), int32Ptr(o.MaxLogRowsPerDay)}
}

// ---------------------------------------------------------------------------
// Plans (global)

// PlanRow is a plan with the number of tenants on it.
type PlanRow struct {
	ID          uuid.UUID
	Name        string
	Description string
	IsDefault   bool
	Tenants     int
	Limits      Limits
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// PlanWriteIn is what a plan is made or changed to: the whole row, as the route takes it.
type PlanWriteIn struct {
	Name        string
	Description string
	Limits      Limits
}

// planColumns is the select list every plan statement shares. Only qualified columns of the limit table (rule caps-and-endings).
const planColumns = `p.id, p.name, p.description, p.is_default, p.max_profiles, p.max_endpoints, p.max_clients_per_endpoint,
  p.max_authorized_ips, p.max_api_tokens, p.max_rules_per_request, p.max_rules_per_profile, p.max_wildcards_per_profile,
  p.max_realtime_sessions, p.max_publishes_per_hour, p.max_ip_claims, p.max_log_rows_per_day, p.created_at, p.updated_at`

// qPlansList reads every plan with its tenant count. The count is one grouped scan of tenants and not a subquery for each plan, so a list of
// fifty plans over a hundred thousand tenants reads the table once.
const qPlansList = `SELECT ` + planColumns + `, COALESCE(c.n, 0)
FROM ctrlz.plans p
LEFT JOIN (SELECT t.plan_id, count(*) AS n FROM ctrlz.tenants t GROUP BY t.plan_id) c ON c.plan_id = p.id
ORDER BY p.created_at, p.id LIMIT 100`

func scanPlan(row pgx.Row) (PlanRow, error) {
	var r PlanRow
	dest := append([]any{&r.ID, &r.Name, &r.Description, &r.IsDefault}, limitDests(&r.Limits)...)
	dest = append(dest, &r.CreatedAt, &r.UpdatedAt, &r.Tenants)
	err := row.Scan(dest...)
	return r, err
}

// Plans lists every plan, oldest first. At most caps.MaxPlans exist, so there is no cursor.
func (g GlobalTx) Plans() ([]PlanRow, error) {
	rows, err := g.tx.Query(g.ctx, qPlansList)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []PlanRow
	for rows.Next() {
		r, err := scanPlan(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, r)
	}
	return out, sanitize(rows.Err())
}

// qPlanLock reads one plan and locks its row. NO KEY UPDATE and not UPDATE: the foreign key of tenants.plan_id key-shares the row for every
// signup and every plan move, and a lock that conflicted with that would stall them for the length of an admin's request.
const qPlanLock = `SELECT ` + planColumns + `, (SELECT count(*) FROM ctrlz.tenants t WHERE t.plan_id = p.id)
FROM ctrlz.plans p WHERE p.id = $1` + lockNoKeyUpdate

// PlanLock reads a plan and holds its row until the transaction ends. found is false for no such plan.
func (g GlobalTx) PlanLock(id uuid.UUID) (PlanRow, bool, error) {
	r, err := scanPlan(g.tx.QueryRow(g.ctx, qPlanLock, id))
	ok, err := notFound(err)
	return r, ok, sanitize(err)
}

// qPlanClientCap reads the one limit a plan edit can move in a compiled record, without a lock. UpdatePlan decides from it whether to queue the
// plan_change job, which must be queued before the plan row is locked (admin_jobs ranks before plans), so the read cannot be the locked one.
const qPlanClientCap = `SELECT p.max_clients_per_endpoint FROM ctrlz.plans p WHERE p.id = $1`

// PlanClientCap is the plan's max_clients_per_endpoint as committed now; found is false for no such plan.
func (g GlobalTx) PlanClientCap(id uuid.UUID) (limit int, found bool, err error) {
	ok, err := notFound(g.tx.QueryRow(g.ctx, qPlanClientCap, id).Scan(&limit))
	return limit, ok, sanitize(err)
}

const qPlansLockAll = `SELECT id FROM ctrlz.plans` + orderedUpdate

// qPlanInsert adds the plan unless caps.MaxPlans plans exist. The comparison is "fewer than the cap" against a count taken after qPlansLockAll
// has locked every plan row: a second creator waits on those locks, and its own count (a new statement, so a new snapshot) sees the first
// one's row once that commits. The shared expression ctrlz.cap_reached is not used because ctrlz_admin has no EXECUTE on it and this
// package adds no migration; the two say the same ("spent >= cap" refuses).
const qPlanInsert = `INSERT INTO ctrlz.plans (name, description, is_default, max_profiles, max_endpoints, max_clients_per_endpoint, max_authorized_ips,
  max_api_tokens, max_rules_per_request, max_rules_per_profile, max_wildcards_per_profile, max_realtime_sessions, max_publishes_per_hour, max_ip_claims, max_log_rows_per_day)
SELECT $1::text, $2::text, false, $3::int, $4::int, $5::int, $6::int, $7::int, $8::int, $9::int, $10::int, $11::int, $12::int, $13::int, $14::int
WHERE (SELECT count(*) FROM ctrlz.plans) < $15::int
RETURNING id`

// PlanInsert makes a plan that is not the default. A loss is caps.MaxPlans reached. A name that exists is ErrConflict.
func (g GlobalTx) PlanInsert(in PlanWriteIn) (uuid.UUID, Won, error) {
	// Every plan row, in key order: the serialisation point of two creators (and of a delete against a creator).
	if _, err := g.tx.Exec(g.ctx, qPlansLockAll); err != nil {
		return uuid.Nil, Won{}, sanitize(err)
	}
	args := append([]any{in.Name, in.Description}, limitArgs(in.Limits)...)
	args = append(args, int32(caps.MaxPlans))
	var id uuid.UUID
	w, err := wonRow(g.tx.QueryRow(g.ctx, qPlanInsert, args...).Scan(&id))
	if err != nil || !w.Yes() {
		return uuid.Nil, Won{}, err
	}
	return id, w, nil
}

const qPlanUpdate = `UPDATE ctrlz.plans SET name = $2, description = $3, max_profiles = $4, max_endpoints = $5, max_clients_per_endpoint = $6,
  max_authorized_ips = $7, max_api_tokens = $8, max_rules_per_request = $9, max_rules_per_profile = $10, max_wildcards_per_profile = $11,
  max_realtime_sessions = $12, max_publishes_per_hour = $13, max_ip_claims = $14, max_log_rows_per_day = $15
WHERE id = $1`

// PlanUpdate rewrites the whole row of a plan. The caller holds the row (PlanLock). A name that another plan has is ErrConflict.
func (g GlobalTx) PlanUpdate(id uuid.UUID, in PlanWriteIn) (bool, error) {
	args := append([]any{id, in.Name, in.Description}, limitArgs(in.Limits)...)
	tag, err := g.tx.Exec(g.ctx, qPlanUpdate, args...)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

// qPlanDefaultLock locks the plan to promote and the one that holds the marker, in one statement and in key order. Two statements (the plan,
// then the default) would take the two rows in the order of the request, and PlanInsert locks every plan row in id order, so a
// creator and a make-default could each hold one and wait for the other (P7B4-r1-6). One ordered statement takes them in the same order as
// every other writer of plans.
const qPlanDefaultLock = `SELECT id, is_default FROM ctrlz.plans WHERE id = $1 OR is_default` + orderedUpdate
const qPlanDemote = `UPDATE ctrlz.plans SET is_default = false WHERE id = $1`
const qPlanPromote = `UPDATE ctrlz.plans SET is_default = true WHERE id = $1`

// PlanMakeDefault moves the default marker to the plan: the old default is demoted and this one promoted in the caller's transaction, and
// previous is the plan that was demoted (the nil id when this one was the default already, or none was). It locks both rows itself, so the
// caller must not hold the plan row first. Two moves at once to different plans queue on the old default's row; the second finds it no
// longer the default, promotes its own plan and meets the unique index plans_one_default, which is ErrConflict. found is false for no such
// plan.
func (g GlobalTx) PlanMakeDefault(id uuid.UUID) (previous uuid.UUID, found bool, err error) {
	rows, err := g.tx.Query(g.ctx, qPlanDefaultLock, id)
	if err != nil {
		return uuid.Nil, false, sanitize(err)
	}
	var wasDefault bool
	for rows.Next() {
		var rid uuid.UUID
		var def bool
		if err := rows.Scan(&rid, &def); err != nil {
			rows.Close()
			return uuid.Nil, false, sanitize(err)
		}
		switch {
		case rid == id:
			found, wasDefault = true, def
		case def:
			previous = rid
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return uuid.Nil, false, sanitize(err)
	}
	if !found {
		return uuid.Nil, false, nil
	}
	if wasDefault {
		return uuid.Nil, true, nil
	}
	if previous != uuid.Nil {
		if _, err := g.tx.Exec(g.ctx, qPlanDemote, previous); err != nil {
			return uuid.Nil, false, sanitize(err)
		}
	}
	tag, err := g.tx.Exec(g.ctx, qPlanPromote, id)
	if err != nil {
		return uuid.Nil, false, sanitize(err)
	}
	return previous, tag.RowsAffected() == 1, nil
}

// qPlanDelete never removes the default plan: the caller refuses it with its own code first, and this WHERE keeps the statement from
// removing one if the caller ever forgets. A plan a tenant holds fails the restricting foreign key (ErrConstraint).
const qPlanDelete = `DELETE FROM ctrlz.plans WHERE id = $1 AND NOT is_default`

// restrictAsConstraint reads SQLSTATE 23001 (restrict_violation: tenants.plan_id is ON DELETE RESTRICT, which raises it at once and not 23503 at
// the end of the statement) as a constraint violation. sanitize leaves 23001 unclassified for the whole store; this delete is the one place
// that must tell "a tenant is on the plan" from a fault, so the class is set here and not in the central table (P7B4 red-3).
func restrictAsConstraint(err error) error {
	var se *Error
	if errors.As(err, &se) && se.code == "23001" {
		return &Error{code: se.code, kind: ErrConstraint}
	}
	return err
}

// PlanDelete removes a plan. ErrConstraint means a tenant is on it. deleted is false when no row went (not found, or the default).
func (g GlobalTx) PlanDelete(id uuid.UUID) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qPlanDelete, id)
	if err != nil {
		return false, restrictAsConstraint(sanitize(err))
	}
	return tag.RowsAffected() == 1, nil
}

// ---------------------------------------------------------------------------
// One tenant's plan and own limits (under WithTenant)

// AdminTenantPlan is what the admin reads of the tenant's plan: the plan, its limits and the tenant's own overrides.
type AdminTenantPlan struct {
	PlanID   uuid.UUID
	PlanName string
	Plan     Limits
	Own      LimitOverrides
}

// Effective is the limits in force: the tenant's own value, else the plan's.
func (a AdminTenantPlan) Effective() Limits { return a.Own.Over(a.Plan) }

const qAdminTenantPlan = `SELECT p.id, p.name, p.max_profiles, p.max_endpoints, p.max_clients_per_endpoint, p.max_authorized_ips, p.max_api_tokens,
  p.max_rules_per_request, p.max_rules_per_profile, p.max_wildcards_per_profile, p.max_realtime_sessions, p.max_publishes_per_hour, p.max_ip_claims,
  p.max_log_rows_per_day,
  te.max_profiles, te.max_endpoints, te.max_clients_per_endpoint, te.max_authorized_ips, te.max_api_tokens, te.max_rules_per_request,
  te.max_rules_per_profile, te.max_wildcards_per_profile, te.max_realtime_sessions, te.max_publishes_per_hour, te.max_ip_claims, te.max_log_rows_per_day
FROM ctrlz.tenants t JOIN ctrlz.plans p ON p.id = t.plan_id
LEFT JOIN ctrlz.tenant_entitlements te ON te.tenant_id = t.id
WHERE t.id = $1`

// AdminTenantPlan reads the plan of the transaction's tenant with the limits of both the plan and the tenant. found is false for no such tenant.
func (t Tx) AdminTenantPlan() (AdminTenantPlan, bool, error) {
	var a AdminTenantPlan
	dest := append([]any{&a.PlanID, &a.PlanName}, limitDests(&a.Plan)...)
	dest = append(dest, overrideDests(&a.Own)...)
	err := t.tx.QueryRow(t.ctx, qAdminTenantPlan, t.tenant).Scan(dest...)
	ok, err := notFound(err)
	return a, ok, sanitize(err)
}

const qTenantPlanSet = `UPDATE ctrlz.tenants SET plan_id = $2 WHERE id = $1`

// AdminTenantPlanSet moves the tenant to a plan. ErrConstraint means the plan does not exist (the restricting foreign key).
func (t Tx) AdminTenantPlanSet(plan uuid.UUID) (bool, error) {
	tag, err := t.tx.Exec(t.ctx, qTenantPlanSet, t.tenant, plan)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

const qPlanExists = `SELECT EXISTS (SELECT 1 FROM ctrlz.plans p WHERE p.id = $1)`

// AdminPlanExists says whether a plan is there, so the route can answer 404 for an id that is no plan before it writes.
func (t Tx) AdminPlanExists(plan uuid.UUID) (bool, error) {
	var ok bool
	err := t.tx.QueryRow(t.ctx, qPlanExists, plan).Scan(&ok)
	return ok, sanitize(err)
}

// qEntitlementsSet writes the whole row of overrides. The row exists since the account was made (both creators insert it), and the upsert
// makes it if a restore or an old account lacks it.
const qEntitlementsSet = `INSERT INTO ctrlz.tenant_entitlements (tenant_id, max_profiles, max_endpoints, max_clients_per_endpoint, max_authorized_ips,
  max_api_tokens, max_rules_per_request, max_rules_per_profile, max_wildcards_per_profile, max_realtime_sessions, max_publishes_per_hour, max_ip_claims,
  max_log_rows_per_day)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
ON CONFLICT (tenant_id) DO UPDATE SET max_profiles = EXCLUDED.max_profiles, max_endpoints = EXCLUDED.max_endpoints,
  max_clients_per_endpoint = EXCLUDED.max_clients_per_endpoint, max_authorized_ips = EXCLUDED.max_authorized_ips,
  max_api_tokens = EXCLUDED.max_api_tokens, max_rules_per_request = EXCLUDED.max_rules_per_request,
  max_rules_per_profile = EXCLUDED.max_rules_per_profile, max_wildcards_per_profile = EXCLUDED.max_wildcards_per_profile,
  max_realtime_sessions = EXCLUDED.max_realtime_sessions, max_publishes_per_hour = EXCLUDED.max_publishes_per_hour,
  max_ip_claims = EXCLUDED.max_ip_claims, max_log_rows_per_day = EXCLUDED.max_log_rows_per_day`

// AdminEntitlementsSet replaces the tenant's own limits with o: a nil member follows the plan.
func (t Tx) AdminEntitlementsSet(o LimitOverrides) error {
	_, err := t.tx.Exec(t.ctx, qEntitlementsSet, append([]any{t.tenant}, overrideArgs(o)...)...)
	return sanitize(err)
}

// ---------------------------------------------------------------------------
// The people to page when a plan's value moves

const qTenantIDsOfPlan = `SELECT t.id FROM ctrlz.tenants t
WHERE t.plan_id = $1 AND t.status <> 'deleting' AND ($2::uuid IS NULL OR t.id > $2) ORDER BY t.id LIMIT $3`

// TenantIDsOfPlan pages the tenants that are on a plan, by id, for the plan_change job. A tenant that is being deleted is left out: its
// purge waits for an empty outbox, and nothing it compiles matters any more.
func (g GlobalTx) TenantIDsOfPlan(plan, after uuid.UUID, limit int) ([]uuid.UUID, error) {
	rows, err := g.tx.Query(g.ctx, qTenantIDsOfPlan, plan, nilUUID(after), int32(limit))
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

// LimitOrder is the limits in the one order every page and the account document show them (the PlanLimitKey list of the contract).
func LimitOrder() []string {
	return []string{"max_profiles", "max_endpoints", "max_clients_per_endpoint", "max_authorized_ips", "max_api_tokens", "max_rules_per_request",
		"max_rules_per_profile", "max_wildcards_per_profile", "max_realtime_sessions", "max_publishes_per_hour", "max_ip_claims", "max_log_rows_per_day"}
}

// Array is the limits in LimitOrder.
func (l Limits) Array() []int {
	return []int{l.MaxProfiles, l.MaxEndpoints, l.MaxClientsPerEndpoint, l.MaxAuthorizedIPs, l.MaxAPITokens, l.MaxRulesPerRequest,
		l.MaxRulesPerProfile, l.MaxWildcardsPerProfile, l.MaxRealtimeSessions, l.MaxPublishesPerHour, l.MaxIPClaims, l.MaxLogRowsPerDay}
}

// Array is the overrides in LimitOrder.
func (o LimitOverrides) Array() []*int {
	return []*int{o.MaxProfiles, o.MaxEndpoints, o.MaxClientsPerEndpoint, o.MaxAuthorizedIPs, o.MaxAPITokens, o.MaxRulesPerRequest,
		o.MaxRulesPerProfile, o.MaxWildcardsPerProfile, o.MaxRealtimeSessions, o.MaxPublishesPerHour, o.MaxIPClaims, o.MaxLogRowsPerDay}
}
