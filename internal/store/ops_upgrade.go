package store

import (
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The reads of the upgrade page and of the watch that belong to package C3 (p7-admin-ops 10.7, 10.9 items 7 and 11). The rows are those of
// ops_runs that `ctrlz upgrade`, `ctrlz rollback` and `ctrlz os upgrade` write through `ctrlz-admin ops-record`; a row has a `class` in its
// detail, `panel` or `os` (a row written before the class existed has none and counts as `panel`).

// opsRunClass is the class of a run, with the default of a row that has none.
const opsRunClass = `COALESCE(detail->>'class', 'panel')`

// qOpsUpgradeFailed judges the NEWEST run of each class (10.9 item 7): a failed os run alerts too, and a good panel run after it does not
// close it. A run still `running` is not a failure (a killed run is found by the next run of the command), so only `failed` counts.
const qOpsUpgradeFailed = `SELECT COALESCE(bool_or(newest.state = 'failed'), false) FROM (
  SELECT DISTINCT ON (` + opsRunClass + `) state FROM ctrlz.ops_runs WHERE kind IN ('upgrade', 'rollback')
  ORDER BY ` + opsRunClass + `, started_at DESC, id DESC) newest`

// OpsUpgradeFailed says whether the newest upgrade or rollback run of any class failed; false when there is none.
func (g GlobalTx) OpsUpgradeFailed() (bool, error) {
	var failed bool
	err := g.tx.QueryRow(g.ctx, qOpsUpgradeFailed).Scan(&failed)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return failed, sanitize(err)
}

// OpsUpgradeRun is one upgrade, rollback or os run as the page reads it. Detail is the closed JSON the host wrote (opsrec.UpgradeDetail).
type OpsUpgradeRun struct {
	ID         uuid.UUID
	Kind       string
	State      string
	StartedAt  time.Time
	FinishedAt *time.Time
	Version    string
	Detail     []byte
}

const qOpsNewestPanelRun = `SELECT id, kind, state, started_at, finished_at, COALESCE(version, ''), detail FROM ctrlz.ops_runs
WHERE kind IN ('upgrade', 'rollback') AND ` + opsRunClass + ` = 'panel' ORDER BY started_at DESC, id DESC LIMIT 1`

// OpsNewestPanelRun is the newest upgrade or rollback run of class panel; found is false when the host never ran one.
func (g GlobalTx) OpsNewestPanelRun() (r OpsUpgradeRun, found bool, err error) {
	err = g.tx.QueryRow(g.ctx, qOpsNewestPanelRun).Scan(&r.ID, &r.Kind, &r.State, &r.StartedAt, &r.FinishedAt, &r.Version, &r.Detail)
	if errors.Is(err, pgx.ErrNoRows) {
		return OpsUpgradeRun{}, false, nil
	}
	if err != nil {
		return OpsUpgradeRun{}, false, sanitize(err)
	}
	return r, true, nil
}

// qOpsJudgedPanelRun is the newest panel run that carries a judgement of the way back and put the named release in use. The page asks for it
// when the newest run is one that moved nothing (a repair install, a run that stopped at a node, --nodes-only): such a run says nothing about
// the way back, and the judgement of the run that put the release in use is still the one that holds (C3-W22R3-1).
const qOpsJudgedPanelRun = `SELECT id, kind, state, started_at, finished_at, COALESCE(version, ''), detail FROM ctrlz.ops_runs
WHERE kind IN ('upgrade', 'rollback') AND ` + opsRunClass + ` = 'panel' AND COALESCE(detail->>'rollback', '') <> '' AND detail->>'to' = $1
ORDER BY started_at DESC, id DESC LIMIT 1`

// OpsNewestJudgedPanelRun is that run; found is false when none judged the release.
func (g GlobalTx) OpsNewestJudgedPanelRun(to string) (r OpsUpgradeRun, found bool, err error) {
	err = g.tx.QueryRow(g.ctx, qOpsJudgedPanelRun, to).Scan(&r.ID, &r.Kind, &r.State, &r.StartedAt, &r.FinishedAt, &r.Version, &r.Detail)
	if errors.Is(err, pgx.ErrNoRows) {
		return OpsUpgradeRun{}, false, nil
	}
	if err != nil {
		return OpsUpgradeRun{}, false, sanitize(err)
	}
	return r, true, nil
}

const qSchemaMinCode = `SELECT min_code FROM ctrlz.schema_compat`

// SchemaMinCode reads the live floor of schema_compat for the upgrade page; found is false for a database that has no row (which the
// start check of every service refuses, so the page shows "not known" and not a guess).
func (g GlobalTx) SchemaMinCode() (min int64, found bool, err error) {
	var v int32
	err = g.tx.QueryRow(g.ctx, qSchemaMinCode).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, sanitize(err)
	}
	return int64(v), true, nil
}
