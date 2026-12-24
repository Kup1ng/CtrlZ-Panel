package store

import (
	"errors"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The calls below are the SECURITY DEFINER functions that act for the tenant
// of the transaction. They read the tenant from the setting WithTenant made,
// never from an argument, so a caller cannot pass someone else's id.

// EndpointPair is a tenant's two DNS addresses for one Endpoint.
type EndpointPair struct {
	EndpointID    uuid.UUID
	PrimaryDNSIP  netip.Addr
	FallbackDNSIP netip.Addr
}

const qEndpointPairIPs = `SELECT endpoint_id, primary_dns_ip, fallback_dns_ip FROM ctrlz_fn.endpoint_pair_ips()`

// EndpointPairIPs returns the primary and fallback address of every Endpoint
// of the tenant, without reading node data (R4).
func (t Tx) EndpointPairIPs() ([]EndpointPair, error) {
	rows, err := t.tx.Query(t.ctx, qEndpointPairIPs)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []EndpointPair
	for rows.Next() {
		var p EndpointPair
		if err := rows.Scan(&p.EndpointID, &p.PrimaryDNSIP, &p.FallbackDNSIP); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, p)
	}
	return out, sanitize(rows.Err())
}

const qIPClaimRelease = `SELECT outcome FROM ctrlz_fn.ip_claim_release($1)`

// IPClaimRelease releases the tenant's own claim. A suspended claim is not
// released by its tenant: the outcome is "suspended".
//
// The function writes no policy_outbox row. A route that releases a claim that
// was active or in grace calls MarkDirty for the endpoint_set aggregate in the
// same transaction, or the nodes keep serving the claim it let go of, and the
// next tenant to be given the address shares it with them.
func (t Tx) IPClaimRelease(claim uuid.UUID) (string, error) {
	var out string
	if err := t.tx.QueryRow(t.ctx, qIPClaimRelease, claim).Scan(&out); err != nil {
		return "", sanitize(err)
	}
	return out, nil
}

// IPLinkResult is what ip_claim_link decided for one press of a claim link.
type IPLinkResult struct {
	ClaimID uuid.UUID // the claim written, or the one already held; the nil uuid when nothing was written
	Outcome string
	// Moved* name the claim the press took the address from (any tenant), for the notices; the nil uuid when it moved none.
	MovedClaim, MovedTenant, MovedEndpoint uuid.UUID
}

const qIPClaimLink = `SELECT claim_id, outcome, moved_claim_id, moved_tenant_id, moved_endpoint_id FROM ctrlz_fn.ip_claim_link($1, $2, $3)`

// IPClaimLink is a press of the Endpoint's claim link from addr (P3 4.6 and 7.5): the function decides in SQL, with the newest
// proof winning. Outcomes: active (a claim was written), already_active, locked is not an outcome (owner answer 72), unavailable (inside
// another Endpoint's range), suspended, quota_exceeded, legacy_off, endpoint_disabled, invalid_address, unsupported, invalid_batch,
// not_found. The caller holds the Endpoint's row (3.7 step 5) and marks the tenant's own endpoint_set when the outcome is active; the
// function marks the tenant moved from. Its notices are the caller's, after commit, because notifications rank below ip_claims.
func (t Tx) IPClaimLink(endpoint uuid.UUID, addr netip.Addr) (IPLinkResult, error) {
	var r IPLinkResult
	var id, mc, mt, me *uuid.UUID
	if err := t.tx.QueryRow(t.ctx, qIPClaimLink, endpoint, addr.Unmap(), t.batch).Scan(&id, &r.Outcome, &mc, &mt, &me); err != nil {
		return IPLinkResult{}, sanitize(err)
	}
	for _, p := range []struct {
		to   *uuid.UUID
		from *uuid.UUID
	}{{&r.ClaimID, id}, {&r.MovedClaim, mc}, {&r.MovedTenant, mt}, {&r.MovedEndpoint, me}} {
		if p.from != nil {
			*p.to = *p.from
		}
	}
	return r, nil
}

// IPAdminAddResult is what ctrlz_fn.ip_claim_admin_add decided for one range an admin adds.
type IPAdminAddResult struct {
	ClaimID uuid.UUID // the range written; the nil uuid for any outcome but "active"
	Outcome string
	// Released are the claims of accounts being deleted that the range displaced (0205); empty for any outcome but "active". The caller
	// tells those accounts after its commit, since a deletion can still be undone.
	Released []ReleasedClaim
}

// ReleasedClaim is a claim of another account that a range released.
type ReleasedClaim struct {
	Tenant   uuid.UUID    `json:"tenant_id"`
	Claim    uuid.UUID    `json:"claim_id"`
	Endpoint uuid.UUID    `json:"endpoint_id"`
	CIDR     netip.Prefix `json:"cidr"`
}

const qIPClaimAdminAdd = `SELECT claim_id, outcome, released FROM ctrlz_fn.ip_claim_admin_add($1, $2, $3)`

// IPClaimAdminAdd makes a range of the transaction's tenant on one of its Endpoints (P3 4.6 "Admin range", p7-admin-ops 6.5). The function
// acts for the tenant that WithTenant set and for no other, so found is false (and nothing was written) when no tenant is set: the caller
// answers that as an internal error and never as a success (CLAIMOWN). Outcomes: active (the range was written), invalid_batch,
// unsupported, invalid_address, not_found, node_address, not_proven, unavailable, quota_exceeded. The caller holds the Endpoint's row
// (3.7 step 5) and rolls the transaction back for any outcome but active. The function writes the endpoint_set mark itself, under this
// transaction's own batch: a batch is never shared between two ranges, or the compiler could read and delete the one row that stands for
// both (6.4 "No shared batch").
func (t Tx) IPClaimAdminAdd(endpoint uuid.UUID, p netip.Prefix) (IPAdminAddResult, bool, error) {
	var id *uuid.UUID
	var r IPAdminAddResult
	if err := t.tx.QueryRow(t.ctx, qIPClaimAdminAdd, endpoint, p, t.batch).Scan(&id, &r.Outcome, &r.Released); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return IPAdminAddResult{}, false, nil
		}
		return IPAdminAddResult{}, false, sanitize(err)
	}
	if id != nil {
		r.ClaimID = *id
	}
	return r, true, nil
}

// Announcement is a notice for the tenant.
type Announcement struct {
	ID       uuid.UUID
	Audience string // "all", "plan" or "tenant"
	Body     string
	StartsAt time.Time
	EndsAt   *time.Time
	// The fields P7 added (8.1). Title and the English texts are nil on an announcement made before they existed; Severity and Banner always have a
	// value (the columns default to info and true).
	Title    *string
	TitleEN  *string
	BodyEN   *string
	Severity string
	Banner   bool
}

const qAnnouncements = `SELECT id, audience, body, starts_at, ends_at, title, title_en, body_en, severity, banner FROM ctrlz_fn.announcements_for_tenant()`

// Announcements returns the notices that are live now and addressed to
// everybody or to this tenant. The table itself is not readable by the tenant
// role: a notice for one tenant must not be visible to another.
func (t Tx) Announcements() ([]Announcement, error) {
	rows, err := t.tx.Query(t.ctx, qAnnouncements)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []Announcement
	for rows.Next() {
		var a Announcement
		if err := rows.Scan(&a.ID, &a.Audience, &a.Body, &a.StartsAt, &a.EndsAt, &a.Title, &a.TitleEN, &a.BodyEN, &a.Severity, &a.Banner); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, a)
	}
	return out, sanitize(rows.Err())
}

// AggregateType says what a policy_outbox row asks the compiler to rebuild.
type AggregateType string

// The two aggregates of the outbox.
const (
	// AggregateProfile rebuilds one profile. aggregate_id is the profile id.
	AggregateProfile AggregateType = "profile"
	// AggregateEndpointSet rebuilds the tenant's Endpoint records and emits the
	// changed ones. aggregate_id is the tenant id.
	AggregateEndpointSet AggregateType = "endpoint_set"
)

const qMarkDirty = `INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id)
VALUES ($1, $2, $3, $4)
ON CONFLICT DO NOTHING`

// MarkDirty records, in the same transaction as the change, that an aggregate
// must be recompiled. A rule write makes one row per profile, not per rule,
// because of the unique key and ON CONFLICT DO NOTHING. Lock changes make no
// row at all: they are not compiled.
//
// A route that deletes a profile marks the profile and also the tenant's
// endpoint_set, in the same transaction. The database changes client stacks on
// its own when a profile goes (the promote_profile2 trigger moves Profile 2 up,
// and the foreign keys clear a deleted one) and writes no outbox row for it, so
// without the second mark the nodes keep a client record that names the dead
// profile.
func MarkDirty(tx Tx, agg AggregateType, aggregateID uuid.UUID) error {
	if _, err := tx.tx.Exec(tx.ctx, qMarkDirty, tx.tenant, string(agg), aggregateID, tx.batch); err != nil {
		return sanitize(err)
	}
	return nil
}

const qPhoneChangeComplete = `SELECT outcome FROM ctrlz_fn.auth_phone_change_complete($1)`

// PhoneChangeComplete finishes a phone change request (T-110). The tenant role
// cannot write the phone column, so this is the only path. The database checks
// that both OTPs were consumed after the request was made, for the right
// numbers and purposes, in the last ten minutes. Outcomes: ok, invalid (a
// missing, finished, expired or foreign request, or a code that does not count)
// and unavailable (the new number belongs to someone else).
func (t Tx) PhoneChangeComplete(request uuid.UUID) (string, error) {
	var out string
	if err := t.tx.QueryRow(t.ctx, qPhoneChangeComplete, request).Scan(&out); err != nil {
		return "", sanitize(err)
	}
	return out, nil
}

const qPhoneMarkVerified = `SELECT outcome FROM ctrlz_fn.auth_phone_mark_verified($1, $2)`

// PhoneMarkVerified sets phone_verified_at of a user an admin made, from the OTP
// that just logged them in or reset their password. The code must be a consumed login
// or reset code for the phone the locked row has NOW, verified or not (db-r6-7), so a code
// for a number the user has since left proves nothing. The outcome is ok (the phone is
// verified now, or already was), stale (the code is for this phone but too old to mark it
// verified) or invalid (not this phone's code, or no such user).
func (t Tx) PhoneMarkVerified(user, otp uuid.UUID) (string, error) {
	var out string
	if err := t.tx.QueryRow(t.ctx, qPhoneMarkVerified, user, otp).Scan(&out); err != nil {
		return "", sanitize(err)
	}
	return out, nil
}

const qTicketsRevoke = `SELECT 1 FROM ctrlz_fn.auth_tickets_revoke($1)`

// TicketsRevoke closes the user's open mfa and reset tickets. Every credential
// change calls it, so a ticket does not outlive the credential it was issued
// against. The admin's re-issue of a one-time password calls it too.
func (t Tx) TicketsRevoke(user uuid.UUID) error {
	var n int
	return sanitize(t.tx.QueryRow(t.ctx, qTicketsRevoke, user).Scan(&n))
}

const qUserFlags = `SELECT has_password FROM ctrlz_fn.auth_user_flags($1)`

// UserFlags says whether the user has a password, without loading the hash.
// found is false for a user of another tenant.
func (t Tx) UserFlags(user uuid.UUID) (hasPassword, found bool, err error) {
	err = t.tx.QueryRow(t.ctx, qUserFlags, user).Scan(&hasPassword)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, sanitize(err)
	}
	return hasPassword, true, nil
}

// TicketPut stores a login ticket on the transaction's own connection and returns its id
// (AuthLookups.TicketPut is the same statement for a caller with no transaction). The
// mfa ticket of a login is put here, while the user row is locked, so a re-issue of a
// one-time password or a password change cannot slip in between the check and the
// ticket; and so that a ticket is not left alive when the transaction rolls back (rule
// one-connection-per-request: the second connection this used to take is gone). A ticket
// of another tenant than the transaction's is refused.
func (t Tx) TicketPut(n NewTicket) (uuid.UUID, bool, error) {
	if n.Tenant != uuid.Nil && n.Tenant != t.tenant {
		return uuid.Nil, false, ErrConstraint
	}
	args, err := n.args()
	if err != nil {
		return uuid.Nil, false, err
	}
	var id uuid.UUID
	err = t.tx.QueryRow(t.ctx, qTicketPut, args...).Scan(&id)
	ok, err := notFound(err)
	return id, ok, err
}

// TicketTake spends a ticket inside the transaction. Of two requests with one ticket
// exactly one wins, as for AuthLookups.TicketTake (the row lock of the UPDATE makes the
// second wait for the first to end and then lose), and the spend commits or rolls back
// with the rest of the transaction: a request that fails after the check no longer burns
// the ticket (tenant-r1-1, tenant-r1-7). A ticket whose subject is another tenant's is
// refused, and the transaction ends with it.
func (t Tx) TicketTake(hash []byte, kind TicketKind) (Ticket, Won, error) {
	tk, err := scanTicket(t.tx.QueryRow(t.ctx, qTicketTake, hash, string(kind)))
	w, err := wonRow(err)
	if err != nil || !w.Yes() {
		return Ticket{}, w, sanitize(err)
	}
	if tk.Tenant != uuid.Nil && tk.Tenant != t.tenant {
		return Ticket{}, Won{}, ErrConstraint
	}
	return tk, w, nil
}

// The three helpers below are the only places the store hands an address to the database driver as a statement
// parameter or a scan target (the network-cut lint, rule 6, lists this file and no other store file for that). The
// driver takes `any`, which is where an address would be rendered as a string and cut by hand, so every other store
// file passes the result of one of these, an opaque value, and never the address itself (tenant-r16-17).

// addrArg binds an address as inet, and an invalid one as NULL. An IPv4-mapped IPv6 address is the same client as
// its IPv4 form.
func addrArg(ip netip.Addr) any {
	if !ip.IsValid() {
		return nil
	}
	return ip.Unmap()
}

// scanAddr is the scan target of a nullable inet column held in a *netip.Addr.
func scanAddr(dst **netip.Addr) any { return dst }

// scanPrefixes is the scan target of an inet[] column.
func scanPrefixes(dst *[]netip.Prefix) any { return dst }

// prefixesArg binds a list of prefixes as cidr[]. Like addrArg it is one of the few places an address-carrying value becomes the
// driver's `any`, so the network-cut lint lists it and the other store files pass its result.
func prefixesArg(ps []netip.Prefix) any { return ps }

// scanPrefix is the scan target of a cidr column held in a netip.Prefix.
func scanPrefix(dst *netip.Prefix) any { return dst }
