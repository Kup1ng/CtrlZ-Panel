package store

import (
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The statements the issuer alone runs (docs/specs/p6-ops.md 5.10 item 1): the locked read a step writes after, the reads
// its planner takes of orders, certificates and revocations, and retention. All of them run as ctrlz_worker under the
// grants of migration 0117; none needs a grant that migration does not give.

const qAcmeOrderLock = qAcmeOrderGet + lockNoKeyUpdate

// AcmeOrderLock reads one order and locks its row until the transaction ends (worker). A step that writes only the columns it
// changes has to know the order has not ended meanwhile, and the lock is what keeps that true until the commit. ErrNotFound
// when there is none.
func (g GlobalTx) AcmeOrderLock(id uuid.UUID) (AcmeOrder, error) {
	o, err := scanAcmeOrder(g.tx.QueryRow(g.ctx, qAcmeOrderLock, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return o, ErrNotFound
	}
	return o, sanitize(err)
}

// Open orders sort first, so the limit can cut only ended ones: an order that has waited for a node for a month must still be
// there, or a second one would be made for the same names (5.4).
const qAcmeOrdersRecent = `SELECT ` + acmeOrderColumns + ` FROM ctrlz.acme_orders
WHERE state NOT IN ('done', 'failed') OR created_at >= $1 OR finished_at >= $1
ORDER BY (state IN ('done', 'failed')), id DESC LIMIT $2`

// AcmeOrdersRecent lists every order that is not over, then the others made or ended since the time, newest first in each
// group (worker).
func (g GlobalTx) AcmeOrdersRecent(since time.Time, limit int) ([]AcmeOrder, error) {
	return collectAcmeOrders(g.tx.Query(g.ctx, qAcmeOrdersRecent, since, int32(limit)))
}

// AcmeCert is a certificate row as the issuer judges it: the chain, the CA that issued it and its slot. The sealed key is
// not among the columns, and the role has no SELECT on it.
type AcmeCert struct {
	ID        uuid.UUID
	Kind      string
	Source    string
	State     string
	ChainPEM  string
	ACMECA    string
	AriStart  *time.Time
	IssueSlot int
	CreatedAt time.Time
}

// Active rows sort first, so the limit can cut only rows that nothing chooses any more.
const qAcmeCerts = `SELECT id, kind, source, state, chain_pem, COALESCE(acme_ca, ''), ari_start, COALESCE(issue_slot, 0)::int4, created_at FROM ctrlz.certificates
WHERE kind IN ('wildcard', 'panel', 'admin') ORDER BY (state = 'active') DESC, id DESC LIMIT $1`

// AcmeCerts reads the wildcard, panel and admin rows, uploaded and issued, active or not (worker).
func (g GlobalTx) AcmeCerts(limit int) ([]AcmeCert, error) {
	rows, err := g.tx.Query(g.ctx, qAcmeCerts, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []AcmeCert
	for rows.Next() {
		var c AcmeCert
		var slot int32
		if err := rows.Scan(&c.ID, &c.Kind, &c.Source, &c.State, &c.ChainPEM, &c.ACMECA, &c.AriStart, &slot, &c.CreatedAt); err != nil {
			return nil, sanitize(err)
		}
		c.IssueSlot = int(slot)
		out = append(out, c)
	}
	return out, sanitize(rows.Err())
}

// Requests that are not done sort first, so a long history never hides one that still has to be acted on.
const qAcmeRevocations = `SELECT ` + revocationColumns + ` FROM ctrlz.certificate_revocations WHERE done_at IS NULL OR done_at >= $1
ORDER BY (done_at IS NOT NULL), created_at DESC LIMIT $2`

// AcmeRevocations lists the requests that are not done and those done since the time (worker).
func (g GlobalTx) AcmeRevocations(doneSince time.Time, limit int) ([]Revocation, error) {
	return collectRevocations(g.tx.Query(g.ctx, qAcmeRevocations, doneSince, int32(limit)))
}

// Retention (5.10 item 1). An order that ended long ago goes, with its challenges and their acks by cascade. The role's
// restrictive delete policy holds the age of 180 days by the database's clock as well.
const qAcmeOrdersDeleteOld = `DELETE FROM ctrlz.acme_orders WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.acme_orders
   WHERE state IN ('done', 'failed') AND finished_at < $1::timestamptz` + keyOrder + ` LIMIT $2` + lockUpdateSkipLocked + `))
  AND state IN ('done', 'failed') AND finished_at < $1::timestamptz`

// AcmeOrdersDeleteOldBatch removes up to limit orders that ended before the time and says how many (worker).
func (g GlobalTx) AcmeOrdersDeleteOldBatch(before time.Time, limit int) (int64, error) {
	tag, err := g.tx.Exec(g.ctx, qAcmeOrdersDeleteOld, before, int32(limit))
	if err != nil {
		return 0, sanitize(err)
	}
	return tag.RowsAffected(), nil
}

// A challenge is of no use once it has expired: the hub reads unexpired ones alone. The role may not UPDATE the table, so it
// cannot lock rows in a subselect; the ids are read and each is deleted by name (sweepKeyed).
const qAcmeChallengesExpired = `SELECT id FROM ctrlz.acme_challenges WHERE expires_at < $1::timestamptz ORDER BY id LIMIT $2`

const qAcmeChallengeDeleteExpired = `DELETE FROM ctrlz.acme_challenges WHERE expires_at < $1::timestamptz AND id = $2`

// AcmeChallengesDeleteExpiredBatch removes up to limit challenges that expired before the time, their acks with them (worker).
func (g GlobalTx) AcmeChallengesDeleteExpiredBatch(before time.Time, limit int) (int64, error) {
	return sweepKeyed(
		func() (pgx.Rows, error) { return g.tx.Query(g.ctx, qAcmeChallengesExpired, before, int32(limit)) },
		func(id uuid.UUID) (pgconn.CommandTag, error) {
			return g.tx.Exec(g.ctx, qAcmeChallengeDeleteExpired, before, id)
		})
}
