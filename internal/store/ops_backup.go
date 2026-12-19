package store

import (
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// The rows of p7-admin-ops 9.1 and 9.4: ops_runs (one row per run of a backup or an upgrade, written by the host tool through
// `ctrlz-admin ops-record`) and ops_status (the one row the host tool rewrites every five minutes). Both are global tables; the admin
// role writes them and the worker only reads them (migration 0139), so a worker that cannot write cannot hide a missing backup.

// OpsRunRecord is one ops_runs row as the host reports it. Detail is JSON that opsrec.Decode already judged closed.
type OpsRunRecord struct {
	ID         string
	Kind       string
	State      string
	StartedAt  time.Time
	FinishedAt *time.Time
	Version    string
	Detail     []byte
}

// A record that arrives twice (the host keeps one in pending/ until the admin answers, and a send whose answer was lost is sent again) is
// the same row. A finished row never changes back: only a row still `running` takes the new state, so a late copy of an older record
// cannot undo a newer one. The kind and the start time are those of the first record.
const qOpsRunUpsert = `INSERT INTO ctrlz.ops_runs (id, kind, state, started_at, finished_at, version, detail)
VALUES ($1::uuid, $2, $3, $4, $5, NULLIF($6, ''), $7::jsonb)
ON CONFLICT (id) DO UPDATE SET state = EXCLUDED.state, finished_at = EXCLUDED.finished_at, detail = EXCLUDED.detail
WHERE ctrlz.ops_runs.state = 'running'`

// OpsRunUpsert writes one run.
func (g GlobalTx) OpsRunUpsert(r OpsRunRecord) error {
	_, err := g.tx.Exec(g.ctx, qOpsRunUpsert, r.ID, r.Kind, r.State, r.StartedAt, r.FinishedAt, r.Version, string(r.Detail))
	return sanitize(err)
}

const qOpsStatusSet = `INSERT INTO ctrlz.ops_status (singleton, at, detail) VALUES (true, pg_catalog.now(), $1::jsonb)
ON CONFLICT (singleton) DO UPDATE SET at = EXCLUDED.at, detail = EXCLUDED.detail`

// OpsStatusSet replaces the status row. `at` is the database's own clock, not the host's: the watch ages it, and a host whose clock is
// wrong must not be able to look fresh.
func (g GlobalTx) OpsStatusSet(detail []byte) error {
	_, err := g.tx.Exec(g.ctx, qOpsStatusSet, string(detail))
	return sanitize(err)
}

const qOpsStatusGet = `SELECT at, pg_catalog.now(), detail FROM ctrlz.ops_status WHERE singleton`

// OpsStatusGet reads the status row; found is false when the host never wrote one. now is the database's clock in the same statement, so the
// age of the row is judged by one clock and a worker whose own clock is off cannot call a fresh row stale.
func (g GlobalTx) OpsStatusGet() (at, now time.Time, detail []byte, found bool, err error) {
	err = g.tx.QueryRow(g.ctx, qOpsStatusGet).Scan(&at, &now, &detail)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, time.Time{}, nil, false, nil
	}
	if err != nil {
		return time.Time{}, time.Time{}, nil, false, sanitize(err)
	}
	return at, now, detail, true, nil
}

// OpsGood is the newest good run of a kind.
type OpsGood struct {
	Kind       string
	FinishedAt time.Time
}

const qOpsLastGood = `SELECT kind, max(finished_at) FROM ctrlz.ops_runs WHERE state = 'ok' AND finished_at IS NOT NULL GROUP BY kind`

// OpsLastGood is the time of the newest good run of each kind that has one.
func (g GlobalTx) OpsLastGood() ([]OpsGood, error) {
	rows, err := g.tx.Query(g.ctx, qOpsLastGood)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []OpsGood
	for rows.Next() {
		var o OpsGood
		if err := rows.Scan(&o.Kind, &o.FinishedAt); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, o)
	}
	return out, sanitize(rows.Err())
}

const qOpsUpgradeFailed = `SELECT state = 'failed' FROM ctrlz.ops_runs WHERE kind IN ('upgrade', 'rollback') ORDER BY started_at DESC LIMIT 1`

// OpsUpgradeFailed says whether the newest upgrade or rollback run failed; false when there is none.
func (g GlobalTx) OpsUpgradeFailed() (bool, error) {
	var failed bool
	err := g.tx.QueryRow(g.ctx, qOpsUpgradeFailed).Scan(&failed)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return failed, sanitize(err)
}
