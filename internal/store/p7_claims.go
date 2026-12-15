package store

import (
	"time"

	"github.com/google/uuid"
)

// The claim half of the admin console (p7-admin-ops 6). ctrlz_admin reads every claim (policy admin_read) and holds UPDATE on
// ip_claims.state and nothing else of the table, so a state move is the only write it can make. Inside WithTenant that read policy still
// shows the claims of every tenant, which is why each statement below names the tenant itself: the predicate is not left to row level
// security, whose UPDATE policy is the only one that is tenant-bound.

// AdminClaimRow is a claim as the admin's page shows it. Phone is the account's number, which the page of claims shows with the claim
// (6.1). Overlaps says an active claim of another tenant overlaps this one.
type AdminClaimRow struct {
	ID         uuid.UUID
	TenantID   uuid.UUID
	Phone      string
	EndpointID uuid.UUID
	CIDR       string
	State      string
	Source     string
	ProvenAt   *time.Time
	Approved   bool
	Overlaps   bool
	CreatedAt  time.Time
}

// qAdminClaimCols is the one column list of both reads. Overlaps asks for state 'active' alone, although the page documents active and
// grace: the model of D82 has no grace, and the equality lets the planner use the partial index ip_claims_live_cidr_idx (active and
// suspended rows), where a test of 'grace' would make every row of the page a scan of the table.
const qAdminClaimCols = `c.id, c.tenant_id,
  COALESCE((SELECT u.phone_e164 FROM ctrlz.users u WHERE u.tenant_id = c.tenant_id ORDER BY u.created_at, u.id LIMIT 1), ''),
  c.endpoint_id, c.cidr::text, c.state, c.source, c.proven_at, c.approved_by_admin,
  EXISTS (SELECT 1 FROM ctrlz.ip_claims o WHERE o.tenant_id <> c.tenant_id AND o.state = 'active' AND o.cidr && c.cidr),
  c.created_at`

type rowScanner interface{ Scan(...any) error }

func scanAdminClaim(r rowScanner) (AdminClaimRow, error) {
	var c AdminClaimRow
	err := r.Scan(&c.ID, &c.TenantID, &c.Phone, &c.EndpointID, &c.CIDR, &c.State, &c.Source, &c.ProvenAt, &c.Approved, &c.Overlaps, &c.CreatedAt)
	return c, sanitize(err)
}

// The views of 6.1. `waiting` is the old queue of the approval (wider than /32, not approved, not proven). Since D82 no row can be in it,
// because the CHECKs of ip_claims keep every non-released claim proven and refuse an unproven one; the predicate is kept as the contract
// words it so a database that holds such a row (a restore of an older one) still shows it.
const qAdminClaimsPage = `SELECT ` + qAdminClaimCols + `
FROM ctrlz.ip_claims c
WHERE ($1::uuid IS NULL OR c.tenant_id = $1)
  AND ($2::uuid IS NULL OR c.id < $2)
  AND (($3::text = 'all')
    OR ($3::text = 'suspended' AND c.state = 'suspended')
    OR ($3::text = 'waiting' AND pg_catalog.masklen(c.cidr) < 32 AND NOT c.approved_by_admin
        AND (c.state IN ('pending_proof', 'grace') OR (c.state = 'active' AND c.proven_at IS NULL))))
ORDER BY c.id DESC LIMIT $4`

// AdminClaimsPage lists claims newest first, optionally of one tenant. view is waiting, suspended or all.
func (g GlobalTx) AdminClaimsPage(view string, tenant, before uuid.UUID, limit int) ([]AdminClaimRow, error) {
	rows, err := g.tx.Query(g.ctx, qAdminClaimsPage, nilUUID(tenant), nilUUID(before), view, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []AdminClaimRow
	for rows.Next() {
		c, err := scanAdminClaim(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, sanitize(rows.Err())
}

const qAdminClaimGet = `SELECT ` + qAdminClaimCols + ` FROM ctrlz.ip_claims c WHERE c.tenant_id = $1 AND c.id = $2`

// AdminClaimGet reads one claim of this tenant. A claim of another tenant is no row, whatever the read policy shows.
func (t Tx) AdminClaimGet(id uuid.UUID) (AdminClaimRow, bool, error) {
	c, err := scanAdminClaim(t.tx.QueryRow(t.ctx, qAdminClaimGet, t.tenant, id))
	ok, err := notFound(err)
	return c, ok, err
}

const qAdminClaimSuspend = `UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE tenant_id = $1 AND id = $2 AND state = 'active'`

// AdminClaimSuspend moves an active claim to suspended and says whether it did. A claim in another state is left as it is: the caller reads
// the false as claim_state. The state is in the predicate, so two admins who suspend at once give one success.
func (t Tx) AdminClaimSuspend(id uuid.UUID) (bool, error) {
	tag, err := t.tx.Exec(t.ctx, qAdminClaimSuspend, t.tenant, id)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

const qAdminClaimLift = `UPDATE ctrlz.ip_claims SET state = 'released' WHERE tenant_id = $1 AND id = $2 AND state = 'suspended'`

// AdminClaimLift ends the suspension of a claim by releasing it, and says whether it did. Released and not active: another tenant may hold
// the address by now, and only a new press of the Endpoint's link proves who does (D82; p7-admin-ops 6.3 as built).
func (t Tx) AdminClaimLift(id uuid.UUID) (bool, error) {
	tag, err := t.tx.Exec(t.ctx, qAdminClaimLift, t.tenant, id)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

const qFreeDNSEnabled = `SELECT enabled FROM ctrlz.free_dns_settings`

// FreeDNSEnabled reads the switch of the free DNS (D55), for a notice that says what a source gets after its claim ends.
func (t Tx) FreeDNSEnabled() (bool, error) {
	var on bool
	err := t.tx.QueryRow(t.ctx, qFreeDNSEnabled).Scan(&on)
	return on, sanitize(err)
}

const qAdminEventAdd = `INSERT INTO ctrlz.tenant_admin_events (tenant_id, action, reason, note, admin_id) VALUES ($1, $2, $3, $4, $5)`

// AdminEventAdd writes the row that says who did what to this tenant and why (p7-admin-ops 3 item 4). The note is free text of at most 300
// characters and lives here, with the account, and not in the audit log.
func (t Tx) AdminEventAdd(action, reason, note string, admin uuid.UUID) error {
	_, err := t.tx.Exec(t.ctx, qAdminEventAdd, t.tenant, action, reason, note, nilUUID(admin))
	return sanitize(err)
}
