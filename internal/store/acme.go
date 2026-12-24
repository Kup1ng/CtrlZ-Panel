package store

import (
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The ACME tables of migration 0117 (docs/specs/p6-ops.md 3.2 items 1 and 2, 5.1 to 5.4). Every method runs in WithGlobal and its reach is the
// role's grants, so a method called by a role that lacks the column fails with ErrPermission, and the doc line names the role that is meant to
// call it: settings and accounts are the admin's (the gate, the EAB value, the terms) and the worker's (the account's life), orders are queued by
// either and driven by the worker alone, challenges are the worker's and the hub's.
//
// The statements that only the issuer runs (the locked read, its planner reads and the two retention sweeps) are in acme_issuer.go.

// ErrAcmeOrderOpen is returned by AcmeOrderQueue when an order of the same kind and names is open already (a test beside a real order is
// not the same; 3.2 item 2).
var ErrAcmeOrderOpen = errors.New("store: an acme order of this name set is open")

// AcmeSettings is the one settings row (5.4's gate and 5.6's switches).
type AcmeSettings struct {
	Enabled   bool
	CA        string
	AutoPanel bool
	AutoAdmin bool
	AcmeSightings
}

// AcmeSightings are the worker's columns of acme_settings (p6-ops 5.6, 5.11 item 4): when it last saw the CAA set and the CNAME of each public host,
// what it saw them for and the last look that got an answer.
type AcmeSightings struct {
	CAAPanelSeenAt   *time.Time
	CAAClaimSeenAt   *time.Time
	CAAAdminSeenAt   *time.Time
	CNAMEPanelSeenAt *time.Time
	CNAMEClaimSeenAt *time.Time
	CNAMEAdminSeenAt *time.Time
	// What the sightings of each web kind were made for, empty when the row holds none: the CAA times count only while their text equals
	// certcheck.CAASubject of the present host and account, the CNAME times and marks while theirs equals certcheck.CNAMESubject of the present host
	// and zone. The claim host is a name of the panel's certificate and goes with the panel's.
	CAAPanelSeenFor   string
	CAAAdminSeenFor   string
	CNAMEPanelSeenFor string
	CNAMEAdminSeenFor string
	DNSCheckedAt      *time.Time
	// A CNAME to another name stood at the challenge name at the last look (5.11 item 2). False is none seen.
	CNAMEPanelOther bool
	CNAMEClaimOther bool
	CNAMEAdminOther bool
}

const qAcmeSettingsGet = `SELECT enabled, ca, auto_panel, auto_admin, caa_panel_seen_at, caa_claim_seen_at, caa_admin_seen_at,
  cname_panel_seen_at, cname_claim_seen_at, cname_admin_seen_at, COALESCE(caa_panel_seen_for, ''), COALESCE(caa_admin_seen_for, ''),
  COALESCE(cname_panel_seen_for, ''), COALESCE(cname_admin_seen_for, ''), dns_checked_at,
  COALESCE(cname_panel_other, false), COALESCE(cname_claim_other, false), COALESCE(cname_admin_other, false)
FROM ctrlz.acme_settings`

// AcmeSettingsGet reads the settings row (admin and worker).
func (g GlobalTx) AcmeSettingsGet() (AcmeSettings, error) {
	var s AcmeSettings
	err := g.tx.QueryRow(g.ctx, qAcmeSettingsGet).Scan(&s.Enabled, &s.CA, &s.AutoPanel, &s.AutoAdmin, &s.CAAPanelSeenAt, &s.CAAClaimSeenAt, &s.CAAAdminSeenAt,
		&s.CNAMEPanelSeenAt, &s.CNAMEClaimSeenAt, &s.CNAMEAdminSeenAt, &s.CAAPanelSeenFor, &s.CAAAdminSeenFor, &s.CNAMEPanelSeenFor, &s.CNAMEAdminSeenFor,
		&s.DNSCheckedAt, &s.CNAMEPanelOther, &s.CNAMEClaimOther, &s.CNAMEAdminOther)
	return s, sanitize(err)
}

const qAcmeSettingsSet = `UPDATE ctrlz.acme_settings SET enabled = $1, ca = $2, auto_panel = $3, auto_admin = $4 WHERE singleton`

// AcmeSettingsSet writes the four switches (admin). The sightings are the worker's and are not touched.
func (g GlobalTx) AcmeSettingsSet(enabled bool, ca string, autoPanel, autoAdmin bool) error {
	_, err := g.tx.Exec(g.ctx, qAcmeSettingsSet, enabled, ca, autoPanel, autoAdmin)
	return sanitize(err)
}

// Every sighting column at once and as given: a record that is gone must take its sighting away (5.6), which a COALESCE of the old value could not do.
// The worker is the only writer of these columns and one worker holds the lease, so it loses no other write.
const qAcmeSightingsSet = `UPDATE ctrlz.acme_settings SET caa_panel_seen_at = $1, caa_claim_seen_at = $2, caa_admin_seen_at = $3,
  cname_panel_seen_at = $4, cname_claim_seen_at = $5, cname_admin_seen_at = $6,
  caa_panel_seen_for = NULLIF($7, ''), caa_admin_seen_for = NULLIF($8, ''), cname_panel_seen_for = NULLIF($9, ''), cname_admin_seen_for = NULLIF($10, ''),
  dns_checked_at = $11, cname_panel_other = $12, cname_claim_other = $13, cname_admin_other = $14 WHERE singleton`

// AcmeSightingsSet writes what the worker saw in DNS of the three public hosts (worker).
func (g GlobalTx) AcmeSightingsSet(s AcmeSightings) error {
	_, err := g.tx.Exec(g.ctx, qAcmeSightingsSet, s.CAAPanelSeenAt, s.CAAClaimSeenAt, s.CAAAdminSeenAt,
		s.CNAMEPanelSeenAt, s.CNAMEClaimSeenAt, s.CNAMEAdminSeenAt, s.CAAPanelSeenFor, s.CAAAdminSeenFor, s.CNAMEPanelSeenFor, s.CNAMEAdminSeenFor,
		s.DNSCheckedAt, s.CNAMEPanelOther, s.CNAMEClaimOther, s.CNAMEAdminOther)
	return sanitize(err)
}

// AcmeAccount is an account row as the admin reads it: everything but the two sealed columns.
type AcmeAccount struct {
	CA                    string
	KidURL                string
	EABKid                string
	TermsURL              string
	AcceptedTermsURL      string
	AcceptedBy            uuid.UUID
	AcceptedAt            *time.Time
	State                 string
	DeactivateRequestedAt *time.Time
	ErrorCode             string
}

// AcmeAccountSealed is the worker's view: the row and the two sealed columns, which only the worker opens (3.3).
type AcmeAccountSealed struct {
	AcmeAccount
	KeyCT     []byte
	EABHMACCT []byte
}

const acmeAccountColumns = `ca, COALESCE(kid_url, ''), COALESCE(eab_kid, ''), COALESCE(terms_url, ''), COALESCE(accepted_terms_url, ''), accepted_by, accepted_at, state,
deactivate_requested_at, COALESCE(error_code, '')`

func scanAcmeAccount(row pgx.Row, extra ...any) (AcmeAccount, error) {
	var a AcmeAccount
	var by *uuid.UUID
	dst := append([]any{&a.CA, &a.KidURL, &a.EABKid, &a.TermsURL, &a.AcceptedTermsURL, &by, &a.AcceptedAt, &a.State, &a.DeactivateRequestedAt, &a.ErrorCode}, extra...)
	err := row.Scan(dst...)
	if by != nil {
		a.AcceptedBy = *by
	}
	return a, err
}

const qAcmeAccountsAdmin = `SELECT ` + acmeAccountColumns + ` FROM ctrlz.acme_accounts ORDER BY ca`

// AcmeAccountsAdmin lists the three accounts without a sealed column (admin).
func (g GlobalTx) AcmeAccountsAdmin() ([]AcmeAccount, error) {
	rows, err := g.tx.Query(g.ctx, qAcmeAccountsAdmin)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []AcmeAccount
	for rows.Next() {
		a, err := scanAcmeAccount(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, a)
	}
	return out, sanitize(rows.Err())
}

const qAcmeAccountsWorker = `SELECT ` + acmeAccountColumns + `, key_ct, eab_hmac_ct FROM ctrlz.acme_accounts ORDER BY ca`

// qAcmeAccountsWorkerLock reads the rows to write them: the account of a CA is read and written in one transaction.
const qAcmeAccountsWorkerLock = qAcmeAccountsWorker + lockNoKeyUpdate

func collectAcmeAccountsWorker(rows pgx.Rows, err error) ([]AcmeAccountSealed, error) {
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []AcmeAccountSealed
	for rows.Next() {
		var s AcmeAccountSealed
		a, err := scanAcmeAccount(rows, &s.KeyCT, &s.EABHMACCT)
		if err != nil {
			return nil, sanitize(err)
		}
		s.AcmeAccount = a
		out = append(out, s)
	}
	return out, sanitize(rows.Err())
}

// AcmeAccountsWorker lists the accounts with their sealed columns (worker).
func (g GlobalTx) AcmeAccountsWorker() ([]AcmeAccountSealed, error) {
	return collectAcmeAccountsWorker(g.tx.Query(g.ctx, qAcmeAccountsWorker))
}

// AcmeAccountsWorkerLock is AcmeAccountsWorker with the rows locked, for the transaction that then writes one (worker).
func (g GlobalTx) AcmeAccountsWorkerLock() ([]AcmeAccountSealed, error) {
	return collectAcmeAccountsWorker(g.tx.Query(g.ctx, qAcmeAccountsWorkerLock))
}

// AcmeAccountWrite is what the worker's life of an account changes (5.2): the sealed key, where the CA keeps the account, the terms, the state
// and the code. A zero string or nil slice clears the column.
type AcmeAccountWrite struct {
	KeyCT                 []byte
	KidURL                string
	TermsURL              string
	AcceptedTermsURL      string
	State                 string
	DeactivateRequestedAt *time.Time
	ErrorCode             string
}

const qAcmeAccountWorkerSet = `UPDATE ctrlz.acme_accounts SET key_ct = $2, kid_url = $3, terms_url = $4, accepted_terms_url = $5, state = $6,
deactivate_requested_at = $7, error_code = $8 WHERE ca = $1`

// AcmeAccountWorkerSet writes the worker's columns of one account in one statement, so a clear (a deactivation, a lost key) is atomic (worker).
// It reports whether the account exists.
func (g GlobalTx) AcmeAccountWorkerSet(ca string, w AcmeAccountWrite) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qAcmeAccountWorkerSet, ca, w.KeyCT, emptyNull(w.KidURL), emptyNull(w.TermsURL), emptyNull(w.AcceptedTermsURL), w.State,
		w.DeactivateRequestedAt, emptyNull(w.ErrorCode))
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

// The terms are accepted only when the value is the stored one: the page shows a link, and a link that changed since is not what was read (5.2).
const qAcmeAccountAccept = `UPDATE ctrlz.acme_accounts SET accepted_terms_url = $2, accepted_by = $3, accepted_at = $4 WHERE ca = $1 AND terms_url = $2`

// AcmeAccountAccept records that the admin accepted the terms the page showed (admin). False means the account has no such terms_url.
func (g GlobalTx) AcmeAccountAccept(ca, termsURL string, admin uuid.UUID, at time.Time) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qAcmeAccountAccept, ca, termsURL, admin, at)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

const qAcmeAccountSetEAB = `UPDATE ctrlz.acme_accounts SET eab_kid = $2, eab_hmac_ct = $3 WHERE ca = $1`

// AcmeAccountSetEAB writes the EAB key id and the sealed secret (admin); the secret is never read back by the admin.
func (g GlobalTx) AcmeAccountSetEAB(ca, kid string, sealedHMAC []byte) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qAcmeAccountSetEAB, ca, kid, sealedHMAC)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

const qAcmeAccountDeactivate = `UPDATE ctrlz.acme_accounts SET deactivate_requested_at = COALESCE(deactivate_requested_at, $2) WHERE ca = $1`

// AcmeAccountRequestDeactivate sets the request to deactivate (admin), keeping the first time if there is one (5.2).
func (g GlobalTx) AcmeAccountRequestDeactivate(ca string, at time.Time) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qAcmeAccountDeactivate, ca, at)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

// AcmeOrder is an order row.
type AcmeOrder struct {
	ID            uuid.UUID
	CA            string
	Kind          string
	Purpose       string
	Names         []string
	State         string
	ErrorCode     string
	ErrorDetail   string
	MissingNodes  []uuid.UUID
	CertificateID uuid.UUID
	RequestedBy   uuid.UUID
	CreatedAt     time.Time
	FinishedAt    *time.Time
	NextTryAt     *time.Time
}

const acmeOrderColumns = `id, COALESCE(ca, ''), kind, purpose, names, state, COALESCE(error_code, ''), COALESCE(error_detail, ''), missing_nodes::text[],
certificate_id, requested_by, created_at, finished_at, next_try_at`

func scanAcmeOrder(row pgx.Row) (AcmeOrder, error) {
	var o AcmeOrder
	var missing []string
	var cert, by *uuid.UUID
	if err := row.Scan(&o.ID, &o.CA, &o.Kind, &o.Purpose, &o.Names, &o.State, &o.ErrorCode, &o.ErrorDetail, &missing, &cert, &by, &o.CreatedAt, &o.FinishedAt, &o.NextTryAt); err != nil {
		return o, err
	}
	for _, m := range missing {
		id, err := uuid.Parse(m)
		if err != nil {
			return o, fmt.Errorf("store: an acme order lists a node that is no uuid")
		}
		o.MissingNodes = append(o.MissingNodes, id)
	}
	if cert != nil {
		o.CertificateID = *cert
	}
	if by != nil {
		o.RequestedBy = *by
	}
	return o, nil
}

const qAcmeOrderQueue = `INSERT INTO ctrlz.acme_orders (kind, purpose, names, requested_by) VALUES ($1, $2, $3, $4) RETURNING id`

// AcmeOrderQueue makes a queued order (admin for `:issue` and a test, worker for a renewal). requestedBy is the nil uuid for the worker's own.
// ErrAcmeOrderOpen means an order of the same kind and names, test or not alike, is open.
func (g GlobalTx) AcmeOrderQueue(kind, purpose string, names []string, requestedBy uuid.UUID) (uuid.UUID, error) {
	var id uuid.UUID
	err := g.tx.QueryRow(g.ctx, qAcmeOrderQueue, kind, purpose, names, nilUUID(requestedBy)).Scan(&id)
	if err = sanitize(err); errors.Is(err, ErrConflict) {
		return uuid.Nil, ErrAcmeOrderOpen
	}
	return id, err
}

const qAcmeOrderGet = `SELECT ` + acmeOrderColumns + ` FROM ctrlz.acme_orders WHERE id = $1`

// AcmeOrderGet reads one order (admin and worker). ErrNotFound when there is none.
func (g GlobalTx) AcmeOrderGet(id uuid.UUID) (AcmeOrder, error) {
	o, err := scanAcmeOrder(g.tx.QueryRow(g.ctx, qAcmeOrderGet, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return o, ErrNotFound
	}
	return o, sanitize(err)
}

const qAcmeOrdersPage = `SELECT ` + acmeOrderColumns + ` FROM ctrlz.acme_orders WHERE ($1::uuid IS NULL OR id < $1) ORDER BY id DESC LIMIT $2`

// AcmeOrdersPage lists orders newest first (ids are uuidv7), for the page of 10.2 (admin and worker).
func (g GlobalTx) AcmeOrdersPage(before uuid.UUID, limit int) ([]AcmeOrder, error) {
	return collectAcmeOrders(g.tx.Query(g.ctx, qAcmeOrdersPage, nilUUID(before), int32(limit)))
}

const qAcmeOrdersOpen = `SELECT ` + acmeOrderColumns + ` FROM ctrlz.acme_orders WHERE state NOT IN ('done', 'failed') ORDER BY id LIMIT $1`

// AcmeOrdersOpen lists the orders that are not over, oldest first (worker, admin).
func (g GlobalTx) AcmeOrdersOpen(limit int) ([]AcmeOrder, error) {
	return collectAcmeOrders(g.tx.Query(g.ctx, qAcmeOrdersOpen, int32(limit)))
}

func collectAcmeOrders(rows pgx.Rows, err error) ([]AcmeOrder, error) {
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []AcmeOrder
	for rows.Next() {
		o, err := scanAcmeOrder(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, o)
	}
	return out, sanitize(rows.Err())
}

// The oldest order that waits to run and is due, locked without waiting: two workers never take one order twice (5.3 step 1; the lease says
// there is one, and this is what holds when it does not). An order in waiting_node is one of them: it is tried again when its hour has passed
// (5.3 step 6), and a claim of queued orders alone would leave it there for good.
const qAcmeOrderClaim = `SELECT ` + acmeOrderColumns + ` FROM ctrlz.acme_orders WHERE state IN ('queued', 'waiting_node') AND (next_try_at IS NULL OR next_try_at <= $1)
ORDER BY id LIMIT 1` + lockUpdateSkipLocked

// AcmeOrderClaim takes the oldest queued or waiting_node order that is due at now and locks it for the rest of the transaction (worker). ok is
// false when none.
func (g GlobalTx) AcmeOrderClaim(now time.Time) (AcmeOrder, bool, error) {
	o, err := scanAcmeOrder(g.tx.QueryRow(g.ctx, qAcmeOrderClaim, now))
	if errors.Is(err, pgx.ErrNoRows) {
		return AcmeOrder{}, false, nil
	}
	return o, err == nil, sanitize(err)
}

// AcmeOrderUpdate is what the worker writes to an order as it goes: the whole of the columns it owns, so a step is one statement.
type AcmeOrderUpdate struct {
	State         string
	CA            string
	ErrorCode     string
	ErrorDetail   string
	MissingNodes  []uuid.UUID
	CertificateID uuid.UUID
	FinishedAt    *time.Time
	NextTryAt     *time.Time
}

const qAcmeOrderSet = `UPDATE ctrlz.acme_orders SET state = $2, ca = $3, error_code = $4, error_detail = $5, missing_nodes = $6::uuid[], certificate_id = $7,
finished_at = CASE WHEN $8::timestamptz IS NOT NULL THEN GREATEST($8::timestamptz, created_at) WHEN $2::text IN ('done', 'failed') THEN pg_catalog.now() END,
next_try_at = $9 WHERE id = $1`

// AcmeOrderSet writes the worker's columns of an order (worker). False means the order is gone. A done or failed order always gets a finish
// time (now when the caller gives none), and a time never goes before the row's own: the database holds both (acme_orders_finished_check), and
// a worker clock a little behind the database's would otherwise fail the write of an order that ended at once.
func (g GlobalTx) AcmeOrderSet(id uuid.UUID, u AcmeOrderUpdate) (bool, error) {
	missing := u.MissingNodes
	if missing == nil {
		missing = []uuid.UUID{}
	}
	tag, err := g.tx.Exec(g.ctx, qAcmeOrderSet, id, u.State, emptyNull(u.CA), emptyNull(u.ErrorCode), emptyNull(u.ErrorDetail), missing, nilUUID(u.CertificateID),
		u.FinishedAt, u.NextTryAt)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

// At start an order left in presenting or validating is queued again (5.3 step 1). The rows are picked once, locked in id order.
const qAcmeOrdersRequeue = `UPDATE ctrlz.acme_orders SET state = 'queued' WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.acme_orders
  WHERE state IN ('presenting', 'validating')` + keyOrder + ` LIMIT $1::int` + lockNoKeyUpdate + `))`

// AcmeOrdersRequeue puts up to limit of the orders a restart interrupted back to queued and says how many (worker); one worker holds a few.
func (g GlobalTx) AcmeOrdersRequeue(limit int) (int, error) {
	tag, err := g.tx.Exec(g.ctx, qAcmeOrdersRequeue, int32(limit))
	if err != nil {
		return 0, sanitize(err)
	}
	return int(tag.RowsAffected()), nil
}

// AcmeChallenge is a challenge row as the worker reads it, without the value.
type AcmeChallenge struct {
	ID        uuid.UUID
	OrderID   uuid.UUID
	FQDN      string
	Needed    []uuid.UUID
	ReadyAt   *time.Time
	ExpiresAt time.Time
}

// AcmeChallengeHub is a challenge as the hub sends it to a node: the value is the TXT content, which is public.
type AcmeChallengeHub struct {
	AcmeChallenge
	Value string
}

const qAcmeChallengeInsert = `INSERT INTO ctrlz.acme_challenges (order_id, fqdn, value, expires_at) VALUES ($1, $2, $3, $4) RETURNING id`

// AcmeChallengeInsert writes the TXT a node is to answer with (worker). The database holds value to 43 base64url characters.
func (g GlobalTx) AcmeChallengeInsert(order uuid.UUID, fqdn, value string, expiresAt time.Time) (uuid.UUID, error) {
	var id uuid.UUID
	err := g.tx.QueryRow(g.ctx, qAcmeChallengeInsert, order, fqdn, value, expiresAt).Scan(&id)
	return id, sanitize(err)
}

func scanChallenge(row pgx.Row, extra ...any) (AcmeChallenge, error) {
	var c AcmeChallenge
	var needed []string
	dst := append([]any{&c.ID, &c.OrderID, &c.FQDN, &needed, &c.ReadyAt, &c.ExpiresAt}, extra...)
	if err := row.Scan(dst...); err != nil {
		return c, err
	}
	for _, n := range needed {
		id, err := uuid.Parse(n)
		if err != nil {
			return c, fmt.Errorf("store: an acme challenge lists a node that is no uuid")
		}
		c.Needed = append(c.Needed, id)
	}
	return c, nil
}

const acmeChallengeColumns = `id, order_id, fqdn, needed::text[], ready_at, expires_at`

const qAcmeChallengeGet = `SELECT ` + acmeChallengeColumns + ` FROM ctrlz.acme_challenges WHERE id = $1`

// AcmeChallengeGet reads a challenge without its value (worker; the admin holds no SELECT on expires_at). ErrNotFound when there is none.
func (g GlobalTx) AcmeChallengeGet(id uuid.UUID) (AcmeChallenge, error) {
	c, err := scanChallenge(g.tx.QueryRow(g.ctx, qAcmeChallengeGet, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, sanitize(err)
}

// The newest open challenges of the names of the live zones and no other row (5.3 step 3): the caller passes the exact names, the statement
// does not match a pattern, and the limit is the hub's 16.
const qAcmeChallengesForHub = `SELECT ` + acmeChallengeColumns + `, value FROM ctrlz.acme_challenges
WHERE expires_at > $1 AND fqdn = ANY ($2::text[]) ORDER BY id DESC LIMIT $3`

// AcmeChallengesForHub reads the newest open challenges whose name is one of fqdns (hub).
func (g GlobalTx) AcmeChallengesForHub(now time.Time, fqdns []string, limit int) ([]AcmeChallengeHub, error) {
	rows, err := g.tx.Query(g.ctx, qAcmeChallengesForHub, now, fqdns, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []AcmeChallengeHub
	for rows.Next() {
		var h AcmeChallengeHub
		c, err := scanChallenge(rows, &h.Value)
		if err != nil {
			return nil, sanitize(err)
		}
		h.AcmeChallenge = c
		out = append(out, h)
	}
	return out, sanitize(rows.Err())
}

const qAcmeChallengeNeeded = `UPDATE ctrlz.acme_challenges SET needed = $2::uuid[] WHERE id = $1`

// AcmeChallengeSetNeeded writes the nodes that must answer (hub), again when the name-server set changes (5.3 step 5).
func (g GlobalTx) AcmeChallengeSetNeeded(id uuid.UUID, needed []uuid.UUID) error {
	if needed == nil {
		needed = []uuid.UUID{}
	}
	_, err := g.tx.Exec(g.ctx, qAcmeChallengeNeeded, id, needed)
	return sanitize(err)
}

const qAcmeChallengeReady = `UPDATE ctrlz.acme_challenges SET ready_at = $2 WHERE id = $1 AND ready_at IS NULL`

// AcmeChallengeReady sets ready_at once (hub); false means it was set already.
func (g GlobalTx) AcmeChallengeReady(id uuid.UUID, at time.Time) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qAcmeChallengeReady, id, at)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

// AcmeAck is one node's answer to a challenge.
type AcmeAck struct {
	ChallengeID uuid.UUID
	NodeID      uuid.UUID
	AckedAt     time.Time
	SeenAt      *time.Time
}

// A repeated ack (the node's stream came back) moves the time and clears seen_at: the hub asks the node again from nothing (p6-ops 5.9), and a
// row that kept the old sighting would leave the node out of the worker's missing_nodes while the hub still waits for it.
const qAcmeAckRecord = `INSERT INTO ctrlz.acme_challenge_acks (challenge_id, node_id, acked_at) VALUES ($1, $2, $3)
ON CONFLICT (challenge_id, node_id) DO UPDATE SET acked_at = EXCLUDED.acked_at, seen_at = NULL`

// AcmeAckRecord writes the node's AcmeAck (hub).
func (g GlobalTx) AcmeAckRecord(challenge, node uuid.UUID, at time.Time) error {
	_, err := g.tx.Exec(g.ctx, qAcmeAckRecord, challenge, node, at)
	return sanitize(err)
}

// The sighting is written only over the ack it was taken after: a repeated ack written while the node was being asked has moved acked_at and
// cleared seen_at, and an answer that predates it must not put the old sighting back.
const qAcmeAckSeen = `UPDATE ctrlz.acme_challenge_acks SET seen_at = $3 WHERE challenge_id = $1 AND node_id = $2 AND acked_at = $4`

// AcmeAckSeen writes the time the prober saw the value in the node's answer (hub). ackedAt is the acked_at of the ack row the probe was started
// after; false means no such row stands (any more).
func (g GlobalTx) AcmeAckSeen(challenge, node uuid.UUID, at, ackedAt time.Time) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qAcmeAckSeen, challenge, node, at, ackedAt)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

const qAcmeAcks = `SELECT challenge_id, node_id, acked_at, seen_at FROM ctrlz.acme_challenge_acks WHERE challenge_id = $1 ORDER BY node_id`

// AcmeAcks lists the acks of one challenge (hub, worker, admin). A challenge has at most one per node, so the list is as long as the table of nodes.
func (g GlobalTx) AcmeAcks(challenge uuid.UUID) ([]AcmeAck, error) {
	rows, err := g.tx.Query(g.ctx, qAcmeAcks, challenge)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []AcmeAck
	for rows.Next() {
		var a AcmeAck
		if err := rows.Scan(&a.ChallengeID, &a.NodeID, &a.AckedAt, &a.SeenAt); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, a)
	}
	return out, sanitize(rows.Err())
}
