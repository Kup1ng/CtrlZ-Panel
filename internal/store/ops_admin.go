package store

import (
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The admin's reads and drops for the P6 operations routes (p6-ops 10.1). Nothing here reaches a tenant row: bundles, uploads, ACME orders and
// certificates have no tenant, so these are plain GlobalTx methods and the admin's role is the only gate.

const qBundleByID = `SELECT ` + bundleColumns + ` FROM ctrlz.bundles WHERE id = $1`

// BundleByID reads one bundle row by its id (admin). ErrNotFound when there is none.
func (g GlobalTx) BundleByID(id uuid.UUID) (Bundle, error) {
	b, err := scanBundle(g.tx.QueryRow(g.ctx, qBundleByID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return b, ErrNotFound
	}
	return b, sanitize(err)
}

// A page is newest first by id (the ids are time-ordered), as the other admin pages are; kind ” means every kind.
const qBundlesPage = `SELECT ` + bundleColumns + ` FROM ctrlz.bundles
WHERE ($1::text = '' OR kind = $1) AND ($2::uuid IS NULL OR id < $2) ORDER BY id DESC LIMIT $3`

// BundlesPage lists bundle rows of a kind, or of every kind when kind is empty (admin). before is the last id of the previous page, or nil.
func (g GlobalTx) BundlesPage(kind string, before uuid.UUID, limit int) ([]Bundle, error) {
	rows, err := g.tx.Query(g.ctx, qBundlesPage, kind, nilUUID(before), int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []Bundle
	for rows.Next() {
		b, err := scanBundle(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, b)
	}
	return out, sanitize(rows.Err())
}

// The newest upload of an admin in any state, so the page shows a failed or taken one after the open one is gone (GET /bundle-uploads).
const qBundleUploadLatestOf = `SELECT ` + bundleUploadColumns + ` FROM ctrlz.bundle_uploads WHERE admin_id = $1 ORDER BY id DESC LIMIT 1`

// BundleUploadLatestOf reads the admin's newest upload (admin). ok is false when the admin has none.
func (g GlobalTx) BundleUploadLatestOf(admin uuid.UUID) (BundleUpload, bool, error) {
	u, err := scanBundleUpload(g.tx.QueryRow(g.ctx, qBundleUploadLatestOf, admin))
	if errors.Is(err, pgx.ErrNoRows) {
		return BundleUpload{}, false, nil
	}
	return u, err == nil, sanitize(err)
}

// A received upload is the worker's: it may be reading the file this moment, so the admin cannot drop its row. An open, failed or taken one goes.
const qBundleUploadDelete = `DELETE FROM ctrlz.bundle_uploads WHERE id = $1 AND admin_id = $2 AND state <> 'received'`

// BundleUploadDelete drops the admin's own upload that is not received (admin). False when there is no such row.
func (g GlobalTx) BundleUploadDelete(admin, id uuid.UUID) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qBundleUploadDelete, id, admin)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

// OrderAck is one node's part in one order's TXT relay: the node that acked a challenge of the order, with the node's name (5.3).
type OrderAck struct {
	OrderID uuid.UUID
	NodeID  uuid.UUID
	Name    string
	AckedAt time.Time
	SeenAt  *time.Time
}

// One row per node that acked a challenge of one of the orders; a node that acked two challenges shows once, with its first ack and its latest
// sighting, so the page reads "acked and seen per node" (5.3).
const qAcmeOrderAcks = `SELECT c.order_id, a.node_id, n.name, pg_catalog.min(a.acked_at), pg_catalog.max(a.seen_at)
FROM ctrlz.acme_challenges c
JOIN ctrlz.acme_challenge_acks a ON a.challenge_id = c.id
JOIN ctrlz.nodes n ON n.id = a.node_id
WHERE c.order_id = ANY ($1::uuid[])
GROUP BY c.order_id, a.node_id, n.name ORDER BY c.order_id, a.node_id`

// AcmeOrderAcks lists the acks of the given orders (admin).
func (g GlobalTx) AcmeOrderAcks(orders []uuid.UUID) ([]OrderAck, error) {
	rows, err := g.tx.Query(g.ctx, qAcmeOrderAcks, orders)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []OrderAck
	for rows.Next() {
		var a OrderAck
		if err := rows.Scan(&a.OrderID, &a.NodeID, &a.Name, &a.AckedAt, &a.SeenAt); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, a)
	}
	return out, sanitize(rows.Err())
}

const qRevocationsFor = `SELECT ` + revocationColumns + ` FROM ctrlz.certificate_revocations WHERE certificate_id = ANY ($1::uuid[])`

// RevocationsFor returns the revocation request of each of the ids that has one, by certificate id (admin, for the certificate list).
func (g GlobalTx) RevocationsFor(ids []uuid.UUID) (map[uuid.UUID]Revocation, error) {
	list, err := collectRevocations(g.tx.Query(g.ctx, qRevocationsFor, ids))
	if err != nil {
		return nil, err
	}
	out := make(map[uuid.UUID]Revocation, len(list))
	for _, r := range list {
		out[r.CertificateID] = r
	}
	return out, nil
}

const qCertByID = `SELECT id, kind, source, state, names, not_before, not_after, created_at, COALESCE(acme_ca, ''), ari_start FROM ctrlz.certificates WHERE id = $1`

// CertByID reads one certificate row without its chain (admin). ErrNotFound when there is none.
func (g GlobalTx) CertByID(id uuid.UUID) (CertRow, error) {
	var c CertRow
	err := g.tx.QueryRow(g.ctx, qCertByID, id).Scan(&c.ID, &c.Kind, &c.Source, &c.State, &c.Names, &c.NotBefore, &c.NotAfter, &c.CreatedAt, &c.ACMECA, &c.AriStart)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, sanitize(err)
}
