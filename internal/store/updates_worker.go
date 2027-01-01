package store

import (
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
)

// The statements the update worker (internal/updates, p6-ops 6.2 and 6.6) adds to those of bundles.go. They are the ones the comment of that
// file said would come with the importer: the close of a worker alert, the upload hand-over by hash, and the two sweeps of old requests
// and uploads. A method names the role it is for; the database holds the rest.

const qWorkerAlertClose = `SELECT ctrlz_fn.worker_alert_close($1::text, $2::text)`

// WorkerAlertClose ends the open alert of one kind and one key (worker, migration 0117's one door: the function closes the fourteen kinds
// of p6-ops 6.6 that the worker raises and no other). It says how many rows it closed, which is one or none. The key is closed.Key, as
// AlertOnce takes it, so what closes an alert is what raised it and no free text can name one.
func (g GlobalTx) WorkerAlertClose(kind string, key closed.Key) (int, error) {
	if key.String() == "" {
		return 0, ErrConstraint // a key part was off its closed list
	}
	var n int32
	if err := g.tx.QueryRow(g.ctx, qWorkerAlertClose, kind, key.String()).Scan(&n); err != nil {
		return 0, sanitize(err)
	}
	return int(n), nil
}

// bundleUploadHandoverLimit is how many uploads of one hash BundleUploadsReceivedBySHA256 returns. Two admins who upload the same file at
// the same time are two rows; more than a handful is nobody's honest use.
const bundleUploadHandoverLimit = 16

const qBundleUploadsReceivedBySHA = `SELECT ` + bundleUploadColumns + ` FROM ctrlz.bundle_uploads WHERE state = 'received' AND sha256 = $1 ORDER BY id LIMIT $2`

// BundleUploadsReceivedBySHA256 lists the received uploads whose file has this hash, oldest first (worker). The inbox names a file by the
// hash of its bytes (6.2 item 1), so this is how the file the worker imported finds the upload rows it answers: each one is then taken or
// failed, whatever the file's fate was.
func (g GlobalTx) BundleUploadsReceivedBySHA256(sha []byte) ([]BundleUpload, error) {
	rows, err := g.tx.Query(g.ctx, qBundleUploadsReceivedBySHA, sha, int32(bundleUploadHandoverLimit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []BundleUpload
	for rows.Next() {
		u, err := scanBundleUpload(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, u)
	}
	return out, sanitize(rows.Err())
}

const qBundleUploadsLive = `SELECT id FROM ctrlz.bundle_uploads WHERE state IN ('open', 'received') ORDER BY id LIMIT $1`

// BundleUploadsLive lists the ids of the uploads that still name a file (open or received), at most limit (worker). A `.part` in the inbox
// that none of them names is removed after a day (6.2 item 2). One open upload per admin bounds the open ones; the received ones are taken
// within a poll, so the list is short.
func (g GlobalTx) BundleUploadsLive(limit int) ([]uuid.UUID, error) {
	rows, err := g.tx.Query(g.ctx, qBundleUploadsLive, int32(limit))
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

// The two sweeps keep a request for 30 days and an upload for one (6.2 item 6's neighbours in 3.2 item 3). The database holds the same
// bound in a RESTRICTIVE DELETE policy on each table, so the cutoff here only has to be no later than the policy's: a worker whose clock is
// ahead deletes nothing the policy forbids. Each statement is a batch bounded by primary key, the shape the bounded-sweeps rule reads.
const qBundleRequestsDeleteOld = `DELETE FROM ctrlz.bundle_requests WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.bundle_requests
   WHERE created_at < $1::timestamptz` + keyOrder + ` LIMIT $2` + lockUpdateSkipLocked + `))
  AND created_at < $1::timestamptz`

// BundleRequestsDeleteOldBatch deletes at most limit requests created before the cutoff and returns how many; fewer than limit means none
// are left (worker). The caller runs it in its own transaction through sweepbatch.Drain.
func (g GlobalTx) BundleRequestsDeleteOldBatch(before time.Time, limit int) (int, error) {
	if limit < 1 {
		return 0, errors.New("store: sweep batch size must be positive")
	}
	tag, err := g.tx.Exec(g.ctx, qBundleRequestsDeleteOld, before, int32(limit))
	if err != nil {
		return 0, sanitize(err)
	}
	return int(tag.RowsAffected()), nil
}

const qBundleUploadsDeleteOld = `DELETE FROM ctrlz.bundle_uploads WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.bundle_uploads
   WHERE created_at < $1::timestamptz` + keyOrder + ` LIMIT $2` + lockUpdateSkipLocked + `))
  AND created_at < $1::timestamptz`

// BundleUploadsDeleteOldBatch deletes at most limit uploads created before the cutoff, whatever their state, and returns how many (worker).
// An upload that is still open a day after it began is a lost one: its `.part` goes by the rule of 6.2 item 2 and its row here.
func (g GlobalTx) BundleUploadsDeleteOldBatch(before time.Time, limit int) (int, error) {
	if limit < 1 {
		return 0, errors.New("store: sweep batch size must be positive")
	}
	tag, err := g.tx.Exec(g.ctx, qBundleUploadsDeleteOld, before, int32(limit))
	if err != nil {
		return 0, sanitize(err)
	}
	return int(tag.RowsAffected()), nil
}

const qBundleRollbacksRunning = `SELECT id FROM ctrlz.bundle_requests WHERE action = 'rollback' AND done_at IS NOT NULL AND result_code = $1 ORDER BY id LIMIT $2`

// BundleRollbacksRunning lists the rollback requests that still say RollbackRunning, at most limit (worker). The worker asks before it takes
// requests: it runs them one at a time under its lease, so each of these was left by a worker that stopped before it wrote the answer.
func (g GlobalTx) BundleRollbacksRunning(limit int) ([]uuid.UUID, error) {
	rows, err := g.tx.Query(g.ctx, qBundleRollbacksRunning, RollbackRunning, int32(limit))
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

const qBundleRequestSettle = `UPDATE ctrlz.bundle_requests SET result_code = $3 WHERE id = $1 AND done_at IS NOT NULL AND result_code = $2`

// BundleRequestSettle replaces the result of an answered request that still says from (worker). A rollback is answered when the worker
// takes it, with RollbackRunning, so that a worker that dies while the importer runs leaves a request that is closed and never run twice;
// this writes what the importer then answered. It changes nothing when the request was not answered, or says something else (a second
// writer, a settled one), and reports whether it did.
func (g GlobalTx) BundleRequestSettle(id uuid.UUID, from, to string) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qBundleRequestSettle, id, from, emptyNull(to))
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}
