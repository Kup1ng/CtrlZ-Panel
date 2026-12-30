package store

import (
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The worker's half of the certificates table and the revocation requests (docs/specs/p6-ops.md 3.2 item 5, 5.3 step 8, 5.5). The database holds
// what a method here cannot: the worker inserts only an active issued row of wildcard, panel or admin, moves only the state and the ARI start of
// such a row, and reads every row but the sealed key; the admin asks to revoke only an active row of the three kinds (policies of 0117).
//
// Reading the rows to judge them is certs_admin.go's CertsActive, whose limit of 200 is above the 32 active issued rows the slots allow and
// the uploaded rows an admin retires by hand; the worker, which holds no intake key, judges the rest with internal/certcheck.

// ErrCertSlotsFull is returned when the kind has 32 active issued rows already (`cert_slots_full`, 5.3).
var ErrCertSlotsFull = errors.New("store: no free issue slot")

// ErrRevocationExists is returned when a revocation was asked for the row already.
var ErrRevocationExists = errors.New("store: this certificate has a revocation request")

// IssuedInsert is the row the issuer inserts: names and the two times come from the leaf, as certcheck read them, never from the order.
type IssuedInsert struct {
	Kind      string
	ChainPEM  string
	SealedKey []byte
	NotBefore time.Time
	NotAfter  time.Time
	Names     []string
	ACMECA    string
	AriStart  *time.Time
}

// The lowest free slot of the kind among the active rows, in the statement that inserts, so that two inserts cannot both see it free; the unique
// index (kind, issue_slot) where state = 'active' is what holds if they try. No free slot means no row and no RETURNING.
const qCertIssuedInsert = `INSERT INTO ctrlz.certificates (kind, chain_pem, wrapped_key_ct, not_before, not_after, state, names, source, acme_ca, ari_start, issue_slot)
SELECT $1::text, $2::text, $3::bytea, $4::timestamptz, $5::timestamptz, 'active', $6::text[], 'issued', $7::text, $8::timestamptz, s.slot
FROM (SELECT min(g) AS slot FROM generate_series(1, 32) g
      WHERE NOT EXISTS (SELECT 1 FROM ctrlz.certificates c WHERE c.kind = $1 AND c.state = 'active' AND c.issue_slot = g)) s
WHERE s.slot IS NOT NULL RETURNING id`

// CertIssuedInsert inserts an issued row, active, in the lowest free slot of its kind (worker). ErrCertSlotsFull when the 32 are taken. The
// order's `done` is written in the same transaction by AcmeOrderSet, so the row and the end of the order are one commit (5.3 step 8).
func (g GlobalTx) CertIssuedInsert(in IssuedInsert) (uuid.UUID, error) {
	var id uuid.UUID
	err := g.tx.QueryRow(g.ctx, qCertIssuedInsert, in.Kind, in.ChainPEM, in.SealedKey, in.NotBefore, in.NotAfter, in.Names, emptyNull(in.ACMECA), in.AriStart).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrCertSlotsFull
	}
	return id, sanitize(err)
}

// CertIssuedFreeSlot says whether the kind has a free slot, for the check that comes before the CA is asked (5.3, `cert_slots_full`).
const qCertSlotsUsed = `SELECT count(*) FROM ctrlz.certificates WHERE kind = $1 AND state = 'active' AND issue_slot IS NOT NULL`

// CertSlotsUsed counts the active issued rows of a kind (worker): at most 32 by the unique index.
func (g GlobalTx) CertSlotsUsed(kind string) (int, error) {
	var n int32
	err := g.tx.QueryRow(g.ctx, qCertSlotsUsed, kind).Scan(&n)
	return int(n), sanitize(err)
}

const qCertSetState = `UPDATE ctrlz.certificates SET state = $2 WHERE id = $1 AND source = 'issued'`

// CertSetState moves the state of an issued row (worker). False means no such issued row. The policy bounds the kinds; the unique index on the
// slot refuses making a retired row active in a slot another active row holds.
func (g GlobalTx) CertSetState(id uuid.UUID, state string) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qCertSetState, id, state)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

const qCertSetAriStart = `UPDATE ctrlz.certificates SET ari_start = $2 WHERE id = $1 AND source = 'issued'`

// CertSetAriStart writes the renewal point the CA gave (worker, 5.4); nil clears it.
func (g GlobalTx) CertSetAriStart(id uuid.UUID, at *time.Time) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qCertSetAriStart, id, at)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

// CertMeta is what the issuer and the cards read of a row beyond CertRow: the CA that issued it and the ARI start (worker and admin; the slot is the
// worker's alone and is not read).
type CertMeta struct {
	ID       uuid.UUID
	ACMECA   string
	AriStart *time.Time
}

const qCertMetaActive = `SELECT id, COALESCE(acme_ca, ''), ari_start FROM ctrlz.certificates WHERE kind = $1 AND state = 'active' ORDER BY id DESC LIMIT 200`

// CertMetaActive reads the CA and the ARI start of the active rows of a kind, newest first (worker, admin), beside CertsActive.
func (g GlobalTx) CertMetaActive(kind string) ([]CertMeta, error) {
	rows, err := g.tx.Query(g.ctx, qCertMetaActive, kind)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CertMeta
	for rows.Next() {
		var m CertMeta
		if err := rows.Scan(&m.ID, &m.ACMECA, &m.AriStart); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, m)
	}
	return out, sanitize(rows.Err())
}

// Revocation is a request to revoke a row at its CA (5.5).
type Revocation struct {
	CertificateID uuid.UUID
	Reason        string
	RequestedBy   uuid.UUID
	CreatedAt     time.Time
	NextTryAt     *time.Time
	DoneAt        *time.Time
	ErrorCode     string
}

const qRevocationRequest = `INSERT INTO ctrlz.certificate_revocations (certificate_id, reason, requested_by) VALUES ($1, $2, $3)`

// RevocationRequest asks for a revocation (admin). The policy admits an active row of wildcard, panel or admin only, so a row that is not one
// is ErrPermission; a second request for a row is ErrRevocationExists.
func (g GlobalTx) RevocationRequest(cert uuid.UUID, reason string, by uuid.UUID) error {
	_, err := g.tx.Exec(g.ctx, qRevocationRequest, cert, reason, nilUUID(by))
	if err = sanitize(err); errors.Is(err, ErrConflict) {
		return ErrRevocationExists
	}
	return err
}

const revocationColumns = `certificate_id, reason, requested_by, created_at, next_try_at, done_at, COALESCE(error_code, '')`

func scanRevocation(row pgx.Row) (Revocation, error) {
	var r Revocation
	var by *uuid.UUID
	err := row.Scan(&r.CertificateID, &r.Reason, &by, &r.CreatedAt, &r.NextTryAt, &r.DoneAt, &r.ErrorCode)
	if by != nil {
		r.RequestedBy = *by
	}
	return r, err
}

func collectRevocations(rows pgx.Rows, err error) ([]Revocation, error) {
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []Revocation
	for rows.Next() {
		r, err := scanRevocation(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, r)
	}
	return out, sanitize(rows.Err())
}

const qRevocationsDue = `SELECT ` + revocationColumns + ` FROM ctrlz.certificate_revocations WHERE done_at IS NULL AND (next_try_at IS NULL OR next_try_at <= $1)
ORDER BY created_at LIMIT $2`

// RevocationsDue lists the requests that are not done and are due at now, oldest first (worker). Only the CA's answer ends one (5.5).
func (g GlobalTx) RevocationsDue(now time.Time, limit int) ([]Revocation, error) {
	return collectRevocations(g.tx.Query(g.ctx, qRevocationsDue, now, int32(limit)))
}

const qRevocationsPage = `SELECT ` + revocationColumns + ` FROM ctrlz.certificate_revocations ORDER BY created_at DESC LIMIT $1`

// RevocationsPage lists the newest requests (admin, worker).
func (g GlobalTx) RevocationsPage(limit int) ([]Revocation, error) {
	return collectRevocations(g.tx.Query(g.ctx, qRevocationsPage, int32(limit)))
}

const qRevocationOutcome = `UPDATE ctrlz.certificate_revocations SET next_try_at = $2, done_at = $3, error_code = $4 WHERE certificate_id = $1`

// RevocationOutcome writes what the CA answered (worker): done_at ends the request, next_try_at asks again, the code says why not yet.
func (g GlobalTx) RevocationOutcome(cert uuid.UUID, nextTry, doneAt *time.Time, errorCode string) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qRevocationOutcome, cert, nextTry, doneAt, emptyNull(errorCode))
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

// Which of these rows are in revocation: the hub and domain-apply read the key and nothing else, to pick such a row last (5.5). The caller asks
// about the ids of the rows it chose among, so the answer is as long as its own list.
const qRevocationsOf = `SELECT certificate_id FROM ctrlz.certificate_revocations WHERE certificate_id = ANY ($1::uuid[])`

// RevocationsOf returns the ids among ids that have a revocation request, done or not (hub, domain-apply, worker, admin).
func (g GlobalTx) RevocationsOf(ids []uuid.UUID) (map[uuid.UUID]bool, error) {
	rows, err := g.tx.Query(g.ctx, qRevocationsOf, ids)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	out := map[uuid.UUID]bool{}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, sanitize(err)
		}
		out[id] = true
	}
	return out, sanitize(rows.Err())
}
