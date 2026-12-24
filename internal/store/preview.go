package store

import (
	"time"

	"github.com/google/uuid"
)

// The filter mode preview's rows (docs/specs/p5-analytics.md 9): the job the tenant asks for, the claim and the end the worker writes,
// the result the tenant reads, and the sweep of the rows a worker that died left. Every statement names the tenant of the
// transaction and a whole key, so a job id of another tenant finds nothing (11.1).

// The closed statuses and end codes of a job (9.1). The page and the tests read the same values.
const (
	PreviewQueued    = "queued"
	PreviewRunning   = "running"
	PreviewDone      = "done"
	PreviewFailed    = "failed"
	PreviewCancelled = "cancelled"
)

// PreviewJob is a row of filter_preview_jobs. The versions are nil until the worker claims the job.
type PreviewJob struct {
	ID             uuid.UUID
	ProfileID      uuid.UUID
	FilterID       string
	FromMode       string
	ToMode         string
	WindowDays     int
	CatalogVersion *int64
	ProfileVersion *int64
	Status         string
	CoveredShare   *float64
	Error          string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

const previewColumns = `id, profile_id, filter_id, COALESCE(from_mode, ''), COALESCE(to_mode, ''), window_days, catalog_version, profile_version,
  status, covered_share::float8, COALESCE(error, ''), created_at, updated_at`

func scanPreview(r interface{ Scan(...any) error }) (PreviewJob, error) {
	var j PreviewJob
	err := r.Scan(&j.ID, &j.ProfileID, &j.FilterID, &j.FromMode, &j.ToMode, &j.WindowDays, &j.CatalogVersion, &j.ProfileVersion,
		&j.Status, &j.CoveredShare, &j.Error, &j.CreatedAt, &j.UpdatedAt)
	return j, err
}

// The profile's version is written with the job, not at the claim: a job waits in a queue that is one worker wide for the whole install,
// and a write the tenant makes while it waits must make the job `cancelled`, not be read into a result labelled with the old state.
const qPreviewCreate = `INSERT INTO ctrlz.filter_preview_jobs (tenant_id, profile_id, filter_id, from_mode, to_mode, window_days, profile_version)
VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`

// The outbox row carries the job id only, as the batch jobs' does (P2 3.5): the worker takes the tenant from the row's column.
const qPreviewOutbox = `INSERT INTO ctrlz.job_outbox (tenant_id, kind, args) VALUES ($1, 'filter_preview', jsonb_build_object('job_id', $2::text))`

// PreviewCreate records a job and the outbox row that makes the worker pick it up, in one transaction. profileVersion is the version
// the caller read before it read the filters that made `from`: a write between the two reads leaves the job with an older version
// than the state, so it ends `cancelled` and never as a result of a state that was not `from`. A tenant has one queued or running job
// (the unique index of 0003): a second is ErrConflict, which the caller answers as 409 job_running.
func (t Tx) PreviewCreate(profile uuid.UUID, filter, from, to string, windowDays int, profileVersion int64) (uuid.UUID, error) {
	var id uuid.UUID
	if err := t.tx.QueryRow(t.ctx, qPreviewCreate, t.tenant, profile, filter, from, to, int32(windowDays), profileVersion).Scan(&id); err != nil {
		return uuid.Nil, sanitize(err)
	}
	if _, err := t.tx.Exec(t.ctx, qPreviewOutbox, t.tenant, id.String()); err != nil {
		return uuid.Nil, sanitize(err)
	}
	return id, nil
}

const qPreviewGet = `SELECT ` + previewColumns + ` FROM ctrlz.filter_preview_jobs WHERE tenant_id = $1 AND id = $2`

// PreviewGet reads a job of the tenant; another tenant's id is not found.
func (t Tx) PreviewGet(id uuid.UUID) (PreviewJob, bool, error) {
	j, err := scanPreview(t.tx.QueryRow(t.ctx, qPreviewGet, t.tenant, id))
	ok, err := notFound(err)
	return j, ok, err
}

const qPreviewResult = `SELECT result::text FROM ctrlz.filter_preview_results WHERE tenant_id = $1 AND job_id = $2`

// PreviewResult reads the stored result of a job as JSON text; found is false when the row is gone (an hour old, a Clear, a
// Postgres crash that emptied the unlogged table).
func (t Tx) PreviewResult(job uuid.UUID) ([]byte, bool, error) {
	var s string
	ok, err := notFound(t.tx.QueryRow(t.ctx, qPreviewResult, t.tenant, job).Scan(&s))
	if err != nil || !ok {
		return nil, false, err
	}
	return []byte(s), true, nil
}

const qPreviewFullEndpoint = `SELECT EXISTS (SELECT 1 FROM ctrlz.endpoints WHERE tenant_id = $1 AND analytics_level = 'full' AND (profile_id = $2 OR profile2_id = $2))`

// PreviewHasFullEndpoint says whether an Endpoint of the profile logs at the Full level: only then are there raw rows to judge
// (3.6, `preview_full_only`).
func (t Tx) PreviewHasFullEndpoint(profile uuid.UUID) (bool, error) {
	var yes bool
	err := t.tx.QueryRow(t.ctx, qPreviewFullEndpoint, t.tenant, profile).Scan(&yes)
	return yes, sanitize(err)
}

const qPreviewRetention = `SELECT raw_retention_days FROM ctrlz.tenants WHERE id = $1`

// PreviewRetention is the tenant's raw retention in days, the upper bound of a window and the value a job's end compares.
func (t Tx) PreviewRetention() (int, error) {
	var d int32
	err := t.tx.QueryRow(t.ctx, qPreviewRetention, t.tenant).Scan(&d)
	return int(d), sanitize(err)
}

const qPreviewFloorsSince = `SELECT EXISTS (SELECT 1 FROM ctrlz.analytics_read_floors WHERE tenant_id = $1 AND set_at > $2::timestamptz)`

// PreviewFloorsSince says whether a floor of the tenant (a Clear, a retention decrease) was written after the time: a result
// computed over rows that a floor has since hidden is stale (9.2 step 6).
func (t Tx) PreviewFloorsSince(since time.Time) (bool, error) {
	var yes bool
	err := t.tx.QueryRow(t.ctx, qPreviewFloorsSince, t.tenant, since).Scan(&yes)
	return yes, sanitize(err)
}

const qPreviewProfileVersion = `SELECT version FROM ctrlz.profiles WHERE tenant_id = $1 AND id = $2`

// PreviewProfileVersion reads the version of the profile; found is false for a profile that is gone.
func (t Tx) PreviewProfileVersion(profile uuid.UUID) (int64, bool, error) {
	var v int64
	ok, err := notFound(t.tx.QueryRow(t.ctx, qPreviewProfileVersion, t.tenant, profile).Scan(&v))
	return v, ok, err
}

// The claim of a job: queued or running (a delivery River repeats claims again) becomes running, and the catalog version the result
// is judged against is written in the same statement. The profile's version is the one the job was created with; only a row with none
// takes the version of the claim.
const qPreviewClaim = `UPDATE ctrlz.filter_preview_jobs SET status = 'running', catalog_version = $3,
  profile_version = COALESCE(profile_version, (SELECT p.version FROM ctrlz.profiles p WHERE p.tenant_id = $1 AND p.id = filter_preview_jobs.profile_id))
WHERE tenant_id = $1 AND id = $2 AND status IN ('queued', 'running')
RETURNING ` + previewColumns

// PreviewClaim marks a job running and records the catalog version it pins. A job that ended, or
// is gone (a profile that was deleted takes its jobs with it), is a loss; run the work only on a win.
func (t Tx) PreviewClaim(id uuid.UUID, catalogVersion uint64) (PreviewJob, Won, error) {
	j, err := scanPreview(t.tx.QueryRow(t.ctx, qPreviewClaim, t.tenant, id, int64(catalogVersion)))
	w, err := wonRow(err)
	if err != nil || !w.Yes() {
		return PreviewJob{}, Won{}, err
	}
	return j, w, nil
}

const qPreviewDone = `UPDATE ctrlz.filter_preview_jobs SET status = 'done', covered_share = $3::numeric, error = NULL
WHERE tenant_id = $1 AND id = $2 AND status = 'running' RETURNING id`

const qPreviewResultInsert = `INSERT INTO ctrlz.filter_preview_results (tenant_id, job_id, result) VALUES ($1, $2, $3::jsonb)`

// PreviewFinish is the last statement of a job that did its work: done, with the covered share and the result row. The job row is
// updated first, where it is still running, so the result of a job that a sweep already ended is never stored; a loss stores
// nothing. The jsonb CHECK of the result (1 MiB) is ErrConstraint, which the caller ends as too_large.
func (t Tx) PreviewFinish(id uuid.UUID, covered float64, result []byte) (Won, error) {
	var got uuid.UUID
	w, err := wonRow(t.tx.QueryRow(t.ctx, qPreviewDone, t.tenant, id, covered).Scan(&got))
	if err != nil || !w.Yes() {
		return Won{}, err
	}
	if _, err := t.tx.Exec(t.ctx, qPreviewResultInsert, t.tenant, id, result); err != nil {
		return Won{}, sanitize(err)
	}
	return w, nil
}

const qPreviewEnd = `UPDATE ctrlz.filter_preview_jobs SET status = $3, error = $4
WHERE tenant_id = $1 AND id = $2 AND status IN ('queued', 'running') RETURNING id`

// PreviewEnd ends a job that has no result: `failed` with a closed error code, or `cancelled`.
func (t Tx) PreviewEnd(id uuid.UUID, status, errCode string) (Won, error) {
	var got uuid.UUID
	var code *string
	if errCode != "" {
		code = &errCode
	}
	return wonRow(t.tx.QueryRow(t.ctx, qPreviewEnd, t.tenant, id, status, code).Scan(&got))
}

// A job is stale when it has been queued or running past the cutoff and nothing can still run it: no outbox row waits for the drain.
// The caller asks River about each candidate, as the batch jobs' sweep does (P2 3.5).
const qPreviewStale = `SELECT j.id FROM ctrlz.filter_preview_jobs j WHERE j.tenant_id = $1 AND j.status IN ('queued', 'running') AND j.updated_at < $2::timestamptz
  AND NOT EXISTS (SELECT 1 FROM ctrlz.job_outbox o WHERE o.tenant_id = $1 AND o.kind = 'filter_preview' AND o.args ->> 'job_id' = j.id::text)
ORDER BY j.id LIMIT $3::int`

// PreviewStale lists the tenant's active preview jobs not touched since the cutoff that have no outbox row.
func (t Tx) PreviewStale(cutoff time.Time, limit int) ([]uuid.UUID, error) {
	rows, err := t.tx.Query(t.ctx, qPreviewStale, t.tenant, cutoff, int32(limit))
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

const qPreviewEndStale = `UPDATE ctrlz.filter_preview_jobs SET status = 'failed', error = 'interrupted'
WHERE tenant_id = $1 AND id = $2 AND status IN ('queued', 'running') RETURNING id`

// PreviewEndStale marks the given jobs failed with `interrupted`, so the tenant's one place is free again, one keyed statement for
// each row. It returns how many it ended.
func (t Tx) PreviewEndStale(ids []uuid.UUID) (int, error) {
	n := 0
	for _, id := range ids {
		var got uuid.UUID
		ok, err := notFound(t.tx.QueryRow(t.ctx, qPreviewEndStale, t.tenant, id).Scan(&got))
		if err != nil {
			return n, err
		}
		if ok {
			n++
		}
	}
	return n, nil
}

// The rows are picked and locked once, in id order, and at most $3 of them (internal/store/locks.go): a tenant holds one place, so the
// batch is small, but a sweep must not be an unbounded or unordered writer of a table the API and the preview worker also write. FOR NO KEY
// UPDATE, not FOR UPDATE, because filter_preview_results holds a foreign key to the row and its insert takes FOR KEY SHARE on it. SKIP LOCKED
// because a row a worker is claiming this moment is not overdue in any sense that matters, and the next pass finds it.
const qPreviewEndOverdue = `UPDATE ctrlz.filter_preview_jobs SET status = 'failed', error = 'timeout'
WHERE tenant_id = $1 AND status = 'queued' AND id = ANY (ARRAY(SELECT id FROM ctrlz.filter_preview_jobs
  WHERE tenant_id = $1 AND status = 'queued' AND created_at < $2::timestamptz
  AND NOT EXISTS (SELECT 1 FROM ctrlz.job_outbox o WHERE o.tenant_id = $1 AND o.kind = 'filter_preview' AND o.args ->> 'job_id' = filter_preview_jobs.id::text)` +
	keyOrder + ` LIMIT $3` + lockNoKeyUpdate + ` SKIP LOCKED))`

// PreviewEndOverdue ends at most limit of the tenant's jobs that have waited in the queue since before the cutoff, `failed` with `timeout`. Previews
// run one at a time for the whole install, so a queued job stays live in River as long as the queue is long, and the sweep of rows River
// has lost would never free the tenant's one place. Only a `queued` row qualifies, so a job a worker has started is never cut off here.
func (t Tx) PreviewEndOverdue(cutoff time.Time, limit int) (int64, error) {
	tag, err := t.tx.Exec(t.ctx, qPreviewEndOverdue, t.tenant, cutoff, int32(limit))
	return tag.RowsAffected(), sanitize(err)
}

const qPreviewSourceRule = `SELECT EXISTS (SELECT 1 FROM ctrlz.rules WHERE tenant_id = $1 AND enabled AND match_kind = 'src_cc')`

// PreviewHasSourceRule says whether any profile of the tenant has an enabled rule by source country. The evaluator runs a pair as one
// stack, so a source rule of the pair's other profile needs the country of each client as much as the previewed profile's own does.
func (t Tx) PreviewHasSourceRule() (bool, error) {
	var yes bool
	err := t.tx.QueryRow(t.ctx, qPreviewSourceRule, t.tenant).Scan(&yes)
	return yes, sanitize(err)
}
