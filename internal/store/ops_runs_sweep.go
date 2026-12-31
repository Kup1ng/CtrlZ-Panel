package store

import (
	"errors"
	"time"
)

// The worker's sweep of ops_runs (p7-admin-ops 12: "`ops_runs` after 400 days but the newest of each kind"). The table holds kinds, states, times,
// versions and closed words only (opsrec validates every record), and the worker holds SELECT and DELETE on it, so this is the one writer
// of its retention.
//
// What stays however old it is: the newest row of each kind, and the newest row of each kind that ended ok. The first is what the page shows
// as "last run"; the second is what the alert of a late rehearsal, base or ClickHouse set measures from (opsrec.Facts.LastGood), so a kind that
// has not been good for over 400 days still has its last good row to be late against, and is not read as "never run" (which would measure
// the rehearsal from the day the recipients were first set).

// opsRunsOld is the one condition of the sweep, written once and used in the batch's subselect and again outside it: a row that changed after
// the snapshot is checked against the outer WHERE only (internal/lint rule bounded-sweeps).
const opsRunsOld = `started_at < $1::timestamptz
  AND id NOT IN (SELECT DISTINCT ON (k.kind) k.id FROM ctrlz.ops_runs k ORDER BY k.kind, k.started_at DESC, k.id DESC)
  AND id NOT IN (SELECT DISTINCT ON (g.kind) g.id FROM ctrlz.ops_runs g WHERE g.state = 'ok' ORDER BY g.kind, g.started_at DESC, g.id DESC)`

// qOpsRunsSweep is bounded by primary key like every sweep. It does not lock the rows first: the worker has no UPDATE on the table, so FOR UPDATE
// is not open to it, and a row older than 400 days is written by nobody (the admin container updates only the running row of its own run,
// minutes old). internal/lint lockrows_test.go says so for this statement.
const qOpsRunsSweep = `DELETE FROM ctrlz.ops_runs WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.ops_runs WHERE ` + opsRunsOld + keyOrder + ` LIMIT $2::int)) AND ` + opsRunsOld

// OpsRunsSweep deletes at most limit ops_runs rows that started before cutoff, but never the newest row of a kind nor the newest ok row of a
// kind, and says how many it deleted.
func (g GlobalTx) OpsRunsSweep(cutoff time.Time, limit int) (int, error) {
	if limit < 1 {
		return 0, errors.New("store: sweep batch size must be positive")
	}
	tag, err := g.tx.Exec(g.ctx, qOpsRunsSweep, cutoff, int32(limit))
	if err != nil {
		return 0, sanitize(err)
	}
	return int(tag.RowsAffected()), nil
}
