package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
)

// The registry's state, the revisions of each source, the requests of the admin, the overrides and the checks of domains (migration 0121,
// docs/specs/p6-catalog.md 3.2, 6.2, 6.3, 15.1). The worker is the one writer of sources and revisions; the admin reads them (never `body`, which its
// column grant leaves out), switches a source on or off, asks through requests and writes overrides.
//
// What is not here: the sweeps of 90-day-old revisions and requests. Each is a bounded-sweep statement the lint reads and pins, and S2 owns the hourly
// step that runs them. The grants are in place (the worker holds D on both).

// ErrCatalogRequestBusy is returned by CatalogRequestQueue when an identical request kept opening and ending under it: the caller asks again.
var ErrCatalogRequestBusy = errors.New("store: an identical catalog request keeps changing state; ask again")

// CatalogSource is a row of catalog_sources.
type CatalogSource struct {
	ID            string
	Class         string
	Enabled       bool
	State         string
	Failures      int32
	LastCheckedAt *time.Time
	LastSuccessAt *time.Time
	LastError     *string
	ETag          *string
	Parsing       []byte // sha256 of the body being parsed when the worker last died, or nil
	ParsingTries  int16
}

const catalogSourceCols = `id, class, enabled, state, failures, last_checked_at, last_success_at, last_error, etag, parsing, parsing_tries`

func scanCatalogSource(row interface{ Scan(...any) error }) (CatalogSource, error) {
	var s CatalogSource
	err := row.Scan(&s.ID, &s.Class, &s.Enabled, &s.State, &s.Failures, &s.LastCheckedAt, &s.LastSuccessAt, &s.LastError, &s.ETag, &s.Parsing, &s.ParsingTries)
	return s, err
}

// A source that is in the registry and has no row is made `ok` and enabled; one that has a row keeps its switch and its state, and only the class
// is rewritten (a registry may move a source from one class to another).
const qCatalogSourceEnsure = `INSERT INTO ctrlz.catalog_sources (id, class) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET class = EXCLUDED.class`

// CatalogSourceEnsure makes the row of a source of the registry, as the worker does at start (worker).
func (g GlobalTx) CatalogSourceEnsure(id, class string) error {
	_, err := g.tx.Exec(g.ctx, qCatalogSourceEnsure, id, class)
	return sanitize(err)
}

// Rows of a source that left the registry become `off`; the ids the registry holds are the parameter. The ordered shape keeps two writers in key order.
const qCatalogSourcesOff = `UPDATE ctrlz.catalog_sources SET state = 'off' WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.catalog_sources WHERE id <> ALL ($1::text[]) AND state <> 'off'` + orderedUpdate + `))`

// CatalogSourcesOff marks every source that is not in registry as off (worker).
func (g GlobalTx) CatalogSourcesOff(registry []string) (int, error) {
	tag, err := g.tx.Exec(g.ctx, qCatalogSourcesOff, registry)
	if err != nil {
		return 0, sanitize(err)
	}
	return int(tag.RowsAffected()), nil
}

const qCatalogSourceList = `SELECT ` + catalogSourceCols + ` FROM ctrlz.catalog_sources ORDER BY id`

// CatalogSources lists every source (worker, admin).
func (g GlobalTx) CatalogSources() ([]CatalogSource, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogSourceList)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogSource
	for rows.Next() {
		s, err := scanCatalogSource(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, s)
	}
	return out, sanitize(rows.Err())
}

const qCatalogSourceGet = `SELECT ` + catalogSourceCols + ` FROM ctrlz.catalog_sources WHERE id = $1`

// CatalogSourceGet reads one source; found is false when there is none.
func (g GlobalTx) CatalogSourceGet(id string) (CatalogSource, bool, error) {
	s, err := scanCatalogSource(g.tx.QueryRow(g.ctx, qCatalogSourceGet, id))
	ok, err := notFound(err)
	return s, ok, err
}

const qCatalogSourceSetEnabled = `UPDATE ctrlz.catalog_sources SET enabled = $2 WHERE id = $1`

// CatalogSourceSetEnabled switches a source on or off (admin). Switching `base` off is refused by the table's CHECK as ErrConstraint. found is false
// for an id that is not in the registry.
func (g GlobalTx) CatalogSourceSetEnabled(id string, enabled bool) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qCatalogSourceSetEnabled, id, enabled)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

// The result of one check of a source (6.2): its state, the count of failures in a row, the code of the last error, the entity tag the upstream gave
// (nil keeps the old one), and, when it worked, the time of the success: the time of the newest content that passed 6.2, which is now for a fetch and
// the bundle's created_at for a bundle (3.2 item 1). A time in the future is cut to now.
// A check that ends `ok` leaves a `stale` row `stale`: a 304 or an unchanged body brings no fresh content, so the row stays as the age alert says until the
// sync of the alerts (which reads the age) moves it to `ok` after a fresh revision. Without this the row would flap stale, ok, stale on every check of a
// source whose file stopped changing, and the admin's badge would read `ok` for the rest of the step. `failing` and `held` are written as given.
const qCatalogSourceChecked = `UPDATE ctrlz.catalog_sources SET state = CASE WHEN $2::text = 'ok' AND state = 'stale' THEN 'stale' ELSE $2::text END, failures = $3, last_error = $4, etag = COALESCE($5, etag),
  last_checked_at = now(), last_success_at = CASE WHEN $6 THEN LEAST(COALESCE($7::timestamptz, now()), now()) ELSE last_success_at END WHERE id = $1`

// CatalogSourceChecked records the result of a check (worker). lastError is a code of the vocabulary of 6.6, never a message. contentAt is the time of
// the content when success is true and it is not a fetch of now (a bundle's created_at); nil means now.
func (g GlobalTx) CatalogSourceChecked(id, state string, failures int32, lastError, etag *string, success bool, contentAt *time.Time) error {
	_, err := g.tx.Exec(g.ctx, qCatalogSourceChecked, id, state, failures, lastError, etag, success, contentAt)
	return sanitize(err)
}

// qCatalogSourceStateMove changes the state of a source only from the state the caller read, and writes nothing else: not last_checked_at, which belongs
// to a check, and not failures or last_error. The compare-and-set lets the alert sync mark a source `stale`, or bring it back to `ok`, without undoing the
// result of a check that committed in between (a source that failed or was held meanwhile keeps that state).
const qCatalogSourceStateMove = `UPDATE ctrlz.catalog_sources SET state = $3 WHERE id = $1 AND state = $2`

// CatalogSourceStateMove moves a source from one state to another when it is still in the first (worker), and says whether it moved. Only the sync of the
// alerts of 6.6 calls it, for `ok` and `stale`; the result of a check is CatalogSourceChecked's.
func (g GlobalTx) CatalogSourceStateMove(id, from, to string) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qCatalogSourceStateMove, id, from, to)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

// The body the worker starts to parse is written first, and the count of starts on the same body goes up, so a body that killed the worker twice is
// held and not tried again (6.2).
const qCatalogSourceParsing = `UPDATE ctrlz.catalog_sources SET parsing_tries = CASE WHEN parsing = $2 THEN parsing_tries + 1 ELSE 1 END, parsing = $2 WHERE id = $1 RETURNING parsing_tries`

// CatalogSourceParsing says that the worker starts to parse the body with this digest, and returns how many times it has started on it.
func (g GlobalTx) CatalogSourceParsing(id string, sha256 []byte) (int16, error) {
	var tries int16
	err := g.tx.QueryRow(g.ctx, qCatalogSourceParsing, id, sha256).Scan(&tries)
	return tries, sanitize(err)
}

const qCatalogSourceParsingClear = `UPDATE ctrlz.catalog_sources SET parsing = NULL, parsing_tries = 0 WHERE id = $1`

// CatalogSourceParsingClear says that the parse ended, well or badly.
func (g GlobalTx) CatalogSourceParsingClear(id string) error {
	_, err := g.tx.Exec(g.ctx, qCatalogSourceParsingClear, id)
	return sanitize(err)
}

// Revisions ----------------------------------------------------------------------------------------

// CatalogRevision is a row of catalog_revisions without its body.
type CatalogRevision struct {
	ID              uuid.UUID
	SourceID        string
	SHA256          []byte
	UpstreamVersion *string
	UpstreamTime    *time.Time
	Bytes           int64
	Counts          []byte // JSON
	Origin          string
	State           string
	Reasons         []string
	Sample          []byte // JSON, or nil
	LicenceText     *string
	FetchedAt       time.Time
	DecidedBy       uuid.UUID // the nil uuid: no person decided
	DecidedAt       *time.Time
}

// CatalogRevisionNew is what the worker writes for a body it fetched. Body is the base alone (8.1).
type CatalogRevisionNew struct {
	SourceID        string
	SHA256          []byte
	UpstreamVersion *string
	UpstreamTime    *time.Time
	Bytes           int64
	Counts          []byte
	Origin          string
	State           string
	Reasons         []string
	Sample          []byte
	LicenceText     *string
	Body            []byte
	FetchedAt       *time.Time // the bundle's created_at for a bundle (3.2 item 2); nil is now. A time in the future is cut to now.
}

const qCatalogRevisionInsert = `INSERT INTO ctrlz.catalog_revisions (source_id, sha256, upstream_version, upstream_time, bytes, counts, origin, state, reasons, sample, licence_text, body, fetched_at)
VALUES ($1, $2, $3, $4, $5, COALESCE($6, '{}'::jsonb), $7, $8, COALESCE($9, '{}'::text[]), $10, $11, $12, LEAST(COALESCE($13::timestamptz, now()), now())) RETURNING id`

// CatalogRevisionInsert records a revision (worker). ErrConflict when the source already has a revision with this digest: the caller reads that one.
func (g GlobalTx) CatalogRevisionInsert(r CatalogRevisionNew) (uuid.UUID, error) {
	var id uuid.UUID
	err := g.tx.QueryRow(g.ctx, qCatalogRevisionInsert, r.SourceID, r.SHA256, r.UpstreamVersion, r.UpstreamTime, r.Bytes, r.Counts, r.Origin, r.State,
		r.Reasons, r.Sample, r.LicenceText, r.Body, r.FetchedAt).Scan(&id)
	return id, sanitize(err)
}

// Every column but the body, which is the one the admin's grant leaves out.
const catalogRevisionCols = `id, source_id, sha256, upstream_version, upstream_time, bytes, counts, origin, state, reasons, sample, licence_text, fetched_at, decided_by, decided_at`

func scanCatalogRevision(row interface{ Scan(...any) error }) (CatalogRevision, error) {
	var r CatalogRevision
	var by *uuid.UUID
	err := row.Scan(&r.ID, &r.SourceID, &r.SHA256, &r.UpstreamVersion, &r.UpstreamTime, &r.Bytes, &r.Counts, &r.Origin, &r.State, &r.Reasons, &r.Sample,
		&r.LicenceText, &r.FetchedAt, &by, &r.DecidedAt)
	if by != nil {
		r.DecidedBy = *by
	}
	return r, err
}

const qCatalogRevisionGet = `SELECT ` + catalogRevisionCols + ` FROM ctrlz.catalog_revisions WHERE id = $1`

// CatalogRevisionGet reads one revision without its body (worker, admin).
func (g GlobalTx) CatalogRevisionGet(id uuid.UUID) (CatalogRevision, bool, error) {
	r, err := scanCatalogRevision(g.tx.QueryRow(g.ctx, qCatalogRevisionGet, id))
	ok, err := notFound(err)
	return r, ok, err
}

const qCatalogRevisionsOf = `SELECT ` + catalogRevisionCols + ` FROM ctrlz.catalog_revisions WHERE source_id = $1 ORDER BY fetched_at DESC, id DESC LIMIT $2`

// CatalogRevisionsOf lists the newest revisions of a source, at most limit (worker, admin).
func (g GlobalTx) CatalogRevisionsOf(source string, limit int) ([]CatalogRevision, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogRevisionsOf, source, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogRevision
	for rows.Next() {
		r, err := scanCatalogRevision(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, r)
	}
	return out, sanitize(rows.Err())
}

const qCatalogRevisionInState = `SELECT ` + catalogRevisionCols + ` FROM ctrlz.catalog_revisions WHERE source_id = $1 AND state = $2 ORDER BY fetched_at DESC, id DESC LIMIT 1`

// CatalogRevisionInState reads the newest revision of a source in one state, without its body. It exists so that a route that wants the accepted or the
// previous revision does not look for it in a window of the newest revisions, where a source that keeps changing upstream pushes it out.
func (g GlobalTx) CatalogRevisionInState(source, state string) (CatalogRevision, bool, error) {
	r, err := scanCatalogRevision(g.tx.QueryRow(g.ctx, qCatalogRevisionInState, source, state))
	ok, err := notFound(err)
	return r, ok, err
}

const qCatalogRevisionBody = `SELECT body FROM ctrlz.catalog_revisions WHERE id = $1`

// CatalogRevisionBody reads the stored body of a revision: the worker alone may (K1). found is false for no row or no body.
func (g GlobalTx) CatalogRevisionBody(id uuid.UUID) ([]byte, bool, error) {
	var b []byte
	ok, err := notFound(g.tx.QueryRow(g.ctx, qCatalogRevisionBody, id).Scan(&b))
	return b, ok && b != nil, err
}

// by is the nil uuid when no person decided: an automatic accept, hold, reject or move to previous. Such a move keeps whoever decided the row before, and
// its time, so an automatic change never makes a person's accept look unattributed (3.2 item 2). A row that becomes rejected loses its body, licence
// text and sample in the same statement (6.3): the raw files go with the caller's own cleanup of the artifact store.
const qCatalogRevisionDecide = `UPDATE ctrlz.catalog_revisions SET state = $2, reasons = COALESCE($3, reasons),
  decided_by = COALESCE($4::uuid, decided_by), decided_at = CASE WHEN $4::uuid IS NULL THEN decided_at ELSE now() END,
  body = CASE WHEN $2::text = 'rejected' THEN NULL ELSE body END,
  licence_text = CASE WHEN $2::text = 'rejected' THEN NULL ELSE licence_text END,
  sample = CASE WHEN $2::text = 'rejected' THEN NULL ELSE sample END WHERE id = $1`

// CatalogRevisionSetState moves a revision to a state (worker). reasons nil keeps the reasons. A caller that accepts a revision first moves the
// source's old accepted one to previous: the database allows one accepted and one held revision of a source (ErrConflict otherwise). A move to
// rejected clears the body, the licence text and the sample.
func (g GlobalTx) CatalogRevisionSetState(id uuid.UUID, state string, reasons []string, by uuid.UUID) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qCatalogRevisionDecide, id, state, reasons, nilUUID(by))
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

const qCatalogRevisionCountsSet = `UPDATE ctrlz.catalog_revisions SET counts = $2 WHERE id = $1`

// CatalogRevisionCountsSet replaces the counts of a revision (worker). It is how a revision that becomes `previous` carries the number of never-proxied
// names that leave if it comes back (6.3), which is known only when the revision that replaces it is decided.
func (g GlobalTx) CatalogRevisionCountsSet(id uuid.UUID, counts []byte) error {
	_, err := g.tx.Exec(g.ctx, qCatalogRevisionCountsSet, id, counts)
	return sanitize(err)
}

const qCatalogRevisionSampleSet = `UPDATE ctrlz.catalog_revisions SET sample = $2 WHERE id = $1`

// CatalogRevisionSampleSet replaces the sample of a revision (worker); nil clears it. A `previous` row that is judged again takes this judgement's sample
// with its counts, so a row once held and accepted by a person does not show the names of its earlier hold beside counts that do not match them (6.8 item 4).
func (g GlobalTx) CatalogRevisionSampleSet(id uuid.UUID, sample []byte) error {
	_, err := g.tx.Exec(g.ctx, qCatalogRevisionSampleSet, id, sample)
	return sanitize(err)
}

// Requests -----------------------------------------------------------------------------------------

// jsonObject turns a missing document into the empty object: an explicit NULL does not take the column default of a NOT NULL jsonb column, so a
// caller with nothing to say (a rebuild has no parameters, a fixture no inputs) would be refused with a constraint error.
func jsonObject(b []byte) []byte {
	if b == nil {
		return []byte("{}")
	}
	return b
}

// CatalogRequest is a row of catalog_requests.
type CatalogRequest struct {
	ID          uuid.UUID
	Kind        string
	Params      []byte
	State       string
	Error       *string
	CreatedAt   time.Time
	FinishedAt  *time.Time
	RequestedBy uuid.UUID
}

const qCatalogRequestInsert = `INSERT INTO ctrlz.catalog_requests (kind, params, params_sha256, requested_by) VALUES ($1, $2, $3, $4)
ON CONFLICT (kind, params_sha256) WHERE state IN ('queued', 'running') DO NOTHING RETURNING id`

const qCatalogRequestOpen = `SELECT id FROM ctrlz.catalog_requests WHERE kind = $1 AND params_sha256 = $2 AND state IN ('queued', 'running')`

// CatalogRequestQueue asks the worker for something (admin). paramsSHA256 is the digest of the canonical JSON of params, so that the same request twice
// while one is open is one request: created is false and id is the open one's.
func (g GlobalTx) CatalogRequestQueue(kind string, params, paramsSHA256 []byte, by uuid.UUID) (id uuid.UUID, created bool, err error) {
	// Under READ COMMITTED the worker may answer the open request between the INSERT that conflicted and the SELECT that names it: the SELECT then
	// finds nothing, and the ask is free to be made again. A second round is enough, because a third conflict needs a third request to open and end.
	for try := 0; try < 2; try++ {
		ok, err := notFound(g.tx.QueryRow(g.ctx, qCatalogRequestInsert, kind, jsonObject(params), paramsSHA256, nilUUID(by)).Scan(&id))
		if err != nil || ok {
			return id, ok, err
		}
		found, err := notFound(g.tx.QueryRow(g.ctx, qCatalogRequestOpen, kind, paramsSHA256).Scan(&id))
		if err != nil {
			return id, false, err
		}
		if found {
			return id, false, nil
		}
	}
	return id, false, ErrCatalogRequestBusy
}

const qCatalogRequestOpenOf = `SELECT id FROM ctrlz.catalog_requests WHERE kind = ANY ($1::text[]) AND state IN ('queued', 'running') AND ($2 = '' OR params->>'revision' = $2)
ORDER BY created_at, id LIMIT 1`

// CatalogRequestOpenOf finds a queued or running request of one of the kinds, of the revision when one is given (admin). A route uses it to keep one open
// decision for a revision and one open rebuild, which the digest of the parameters alone cannot do: two asks that differ in a note or in a subset are two
// digests.
func (g GlobalTx) CatalogRequestOpenOf(kinds []string, revision string) (uuid.UUID, bool, error) {
	var id uuid.UUID
	ok, err := notFound(g.tx.QueryRow(g.ctx, qCatalogRequestOpenOf, kinds, revision).Scan(&id))
	return id, ok, err
}

// One request at a time, the oldest first, and one a second worker holds is skipped (the shape of every take).
const qCatalogRequestTake = `UPDATE ctrlz.catalog_requests SET state = 'running', started_at = now()
WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.catalog_requests WHERE state = 'queued'` + keyOrder + ` LIMIT 1` + lockUpdateSkipLocked + `))
RETURNING id, kind, params, requested_by`

// CatalogRequestTake takes the oldest queued request and marks it running (worker); found is false when none is queued. RequestedBy is the admin who
// asked, which a revision they accept or reject keeps as decided_by (6.3); a request with no requester (the column is nullable) reads as the nil UUID.
func (g GlobalTx) CatalogRequestTake() (CatalogRequest, bool, error) {
	var r CatalogRequest
	var by *uuid.UUID
	ok, err := notFound(g.tx.QueryRow(g.ctx, qCatalogRequestTake).Scan(&r.ID, &r.Kind, &r.Params, &by))
	if by != nil {
		r.RequestedBy = *by
	}
	r.State = "running"
	return r, ok, err
}

// A request is `running` from its take until its answer, and a worker that dies between the two leaves it so for good: the partial unique index counts
// a running row as open, so the same ask would be answered with the dead row's id for ever. Age is counted from started_at, the take, and not from
// created_at: a request may wait in the queue for longer than any bound (a stopped worker, asks behind a 15-minute build), and one taken just now is
// not interrupted. A caller picks a bound just above the 15 minutes of a build (6.4); the worker that has just taken the lease, which has none running
// of its own, passes zero.
const qCatalogRequestsInterrupted = `UPDATE ctrlz.catalog_requests SET state = 'failed', error = 'interrupted', finished_at = now()
WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.catalog_requests WHERE state = 'running' AND COALESCE(started_at, created_at) <= now() - make_interval(secs => $1::double precision)` + orderedUpdate + `))`

// CatalogRequestsInterrupted fails the running requests taken at least age ago with the code `interrupted` and returns how many it failed (worker).
func (g GlobalTx) CatalogRequestsInterrupted(age time.Duration) (int, error) {
	tag, err := g.tx.Exec(g.ctx, qCatalogRequestsInterrupted, age.Seconds())
	if err != nil {
		return 0, sanitize(err)
	}
	return int(tag.RowsAffected()), nil
}

const qCatalogRequestFinish = `UPDATE ctrlz.catalog_requests SET state = $2, error = $3, finished_at = now() WHERE id = $1 AND state = 'running'`

// CatalogRequestFinish answers a running request (worker): state is done or failed, errCode a code and never a message.
func (g GlobalTx) CatalogRequestFinish(id uuid.UUID, state string, errCode *string) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qCatalogRequestFinish, id, state, errCode)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

const qCatalogRequestGet = `SELECT id, kind, params, state, error, created_at, finished_at, requested_by FROM ctrlz.catalog_requests WHERE id = $1`

// CatalogRequestGet reads one request (admin polls it for the answer, worker).
func (g GlobalTx) CatalogRequestGet(id uuid.UUID) (CatalogRequest, bool, error) {
	var r CatalogRequest
	var by *uuid.UUID
	ok, err := notFound(g.tx.QueryRow(g.ctx, qCatalogRequestGet, id).Scan(&r.ID, &r.Kind, &r.Params, &r.State, &r.Error, &r.CreatedAt, &r.FinishedAt, &by))
	if by != nil {
		r.RequestedBy = *by
	}
	return r, ok, err
}

// Overrides ----------------------------------------------------------------------------------------

// CatalogOverride is a row of catalog_overrides.
type CatalogOverride struct {
	ID        uuid.UUID
	Target    string
	Key       string
	Op        string
	Value     []byte // JSON, or nil
	Note      *string
	CreatedBy uuid.UUID
	CreatedAt time.Time
}

const qCatalogOverrideAdd = `INSERT INTO ctrlz.catalog_overrides (target, key, op, value, note, created_by) VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (target, key) DO NOTHING RETURNING id`

// CatalogOverrideAdd records an override (admin). created is false when the target and key already have one: a change of mind is a delete and a new row.
func (g GlobalTx) CatalogOverrideAdd(target, key, op string, value []byte, note *string, by uuid.UUID) (uuid.UUID, bool, error) {
	var id uuid.UUID
	ok, err := notFound(g.tx.QueryRow(g.ctx, qCatalogOverrideAdd, target, key, op, value, note, nilUUID(by)).Scan(&id))
	return id, ok, err
}

const qCatalogOverrideDelete = `DELETE FROM ctrlz.catalog_overrides WHERE id = $1`

// CatalogOverrideDelete removes an override (admin).
func (g GlobalTx) CatalogOverrideDelete(id uuid.UUID) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qCatalogOverrideDelete, id)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

const qCatalogOverrides = `SELECT id, target, key, op, value, note, created_by, created_at FROM ctrlz.catalog_overrides ORDER BY target, key`

// CatalogOverrides lists every override, in the order the builder replays them (worker, admin).
func (g GlobalTx) CatalogOverrides() ([]CatalogOverride, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogOverrides)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogOverride
	for rows.Next() {
		var o CatalogOverride
		var by *uuid.UUID
		if err := rows.Scan(&o.ID, &o.Target, &o.Key, &o.Op, &o.Value, &o.Note, &by, &o.CreatedAt); err != nil {
			return nil, sanitize(err)
		}
		if by != nil {
			o.CreatedBy = *by
		}
		out = append(out, o)
	}
	return out, sanitize(rows.Err())
}

// Domain checks and public sources ---------------------------------------------------------------------

// A dead domain keeps the time it died. A domain that answers again after being dead is simply alive: reregistered_at is not set here, because a
// domain that recovered is not one that was bought again (8.5); only a hit of New Domains sets it (CatalogDomainsReregistered).
const qCatalogDomainCheckSet = `INSERT INTO ctrlz.catalog_domain_check (pattern, state, checked_at, dead_since)
VALUES ($1, $2, now(), CASE WHEN $2 = 'dead' THEN now() END)
ON CONFLICT (pattern) DO UPDATE SET state = EXCLUDED.state, checked_at = now(),
  dead_since = CASE WHEN EXCLUDED.state = 'dead' THEN COALESCE(catalog_domain_check.dead_since, now()) ELSE NULL END`

// CatalogDomainCheckSet records the answer of a check of one service domain (worker).
func (g GlobalTx) CatalogDomainCheckSet(pattern, state string) error {
	_, err := g.tx.Exec(g.ctx, qCatalogDomainCheckSet, pattern, state)
	return sanitize(err)
}

// A base brings the first state of a new domain (8.5): the row is `unknown` and never asked, so the daily slice takes it before every other.
const qCatalogDomainCheckSeed = `INSERT INTO ctrlz.catalog_domain_check (pattern) SELECT p FROM unnest($1::text[]) AS p ORDER BY p ON CONFLICT (pattern) DO NOTHING`

// CatalogDomainChecksSeed makes a row of each pattern that has none, unknown and never asked (worker).
func (g GlobalTx) CatalogDomainChecksSeed(patterns []string) error {
	_, err := g.tx.Exec(g.ctx, qCatalogDomainCheckSeed, patterns)
	return sanitize(err)
}

// The one place reregistered_at is written (8.5): a hit of New Domains (7 item 6) on a pattern first seen more than 35 days ago. A pattern with no row
// or a younger one is no hit, so a service's own new domain does not raise it. One statement takes a whole batch, because a round trip a hit would
// hold the release lock for as long as a published list is long. The rows are locked in pattern order; the table is keyed by pattern and has no id,
// so the statement is listed in the row-order lint.
const qCatalogReregistered = `UPDATE ctrlz.catalog_domain_check SET reregistered_at = now()
WHERE pattern = ANY (ARRAY(SELECT pattern FROM ctrlz.catalog_domain_check WHERE pattern = ANY ($1::text[]) AND first_seen_at < now() - interval '35 days'
  ORDER BY pattern` + lockNoKeyUpdate + `))`

// CatalogDomainsReregistered records the hits of New Domains on service domains (worker), at most MaxCatalogBatch.
func (g GlobalTx) CatalogDomainsReregistered(patterns []string) error {
	if len(patterns) == 0 {
		return nil
	}
	if len(patterns) > MaxCatalogBatch {
		return errCatalogBatch
	}
	_, err := g.tx.Exec(g.ctx, qCatalogReregistered, patterns)
	return sanitize(err)
}

const qCatalogDomainChecksDue = `SELECT pattern FROM ctrlz.catalog_domain_check ORDER BY checked_at NULLS FIRST, pattern LIMIT $1`

// CatalogDomainChecksDue lists the patterns asked for longest ago, never-asked first, at most limit (worker): the daily slice of 8.5.
func (g GlobalTx) CatalogDomainChecksDue(limit int) ([]string, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogDomainChecksDue, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, p)
	}
	return out, sanitize(rows.Err())
}

const qCatalogPublicSourceSet = `INSERT INTO ctrlz.catalog_public_sources (id, version) VALUES ($1, $2)
ON CONFLICT (id) DO UPDATE SET version = EXCLUDED.version, updated_at = CASE WHEN catalog_public_sources.version = EXCLUDED.version THEN catalog_public_sources.updated_at ELSE now() END`

// CatalogPublicSourceSet records the version of one source of the current catalogue for the tenant's data-sources page (worker). The time moves only
// when the version does.
func (g GlobalTx) CatalogPublicSourceSet(id, version string) error {
	_, err := g.tx.Exec(g.ctx, qCatalogPublicSourceSet, id, version)
	return sanitize(err)
}

const qCatalogPublicSourcesPrune = `DELETE FROM ctrlz.catalog_public_sources WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.catalog_public_sources WHERE id <> ALL ($1::text[])` + orderedDelete + `))`

// CatalogPublicSourcesKeep deletes the rows of every source that is not in keep (worker).
func (g GlobalTx) CatalogPublicSourcesKeep(keep []string) error {
	_, err := g.tx.Exec(g.ctx, qCatalogPublicSourcesPrune, keep)
	return sanitize(err)
}

// CatalogPublicSource is one row of what the tenant sees.
type CatalogPublicSource struct {
	ID        string
	Version   string
	UpdatedAt time.Time
}

const qCatalogPublicSources = `SELECT id, version, updated_at FROM ctrlz.catalog_public_sources ORDER BY id`

// CatalogPublicSources reads the rows for the data-sources page; it is the tenant's (WithTenant), the table holds nothing of any tenant.
func (t Tx) CatalogPublicSources() ([]CatalogPublicSource, error) {
	return readCatalogPublicSources(t.ctx, t.tx)
}

// CatalogPublicSources is the same read for the admin and the worker.
func (g GlobalTx) CatalogPublicSources() ([]CatalogPublicSource, error) {
	return readCatalogPublicSources(g.ctx, g.tx)
}

func readCatalogPublicSources(ctx context.Context, tx *guardTx) ([]CatalogPublicSource, error) {
	rows, err := tx.Query(ctx, qCatalogPublicSources)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogPublicSource
	for rows.Next() {
		var r CatalogPublicSource
		if err := rows.Scan(&r.ID, &r.Version, &r.UpdatedAt); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, r)
	}
	return out, sanitize(rows.Err())
}
