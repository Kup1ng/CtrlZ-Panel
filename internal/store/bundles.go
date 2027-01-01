package store

import (
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The bundle store and update status of migration 0117 (docs/specs/p6-ops.md 3.2 items 3 and 4, 6.1, 6.2, 7.1). The worker writes the rows of
// `bundles` and answers the requests; the admin and the hub read, and an operator asks through BundleRequestCreate and the upload rows. A method
// names the role it is for; the database holds the rest.
//
// What is not here, and why. The retention of 6.2 item 6, the sweep of old requests and uploads, and the hourly re-signing of 6.2 item 9 are
// statements the bounded-sweeps lint reads and pins, so they come with the importer (O3b) that drives them. A rollback is a request to the
// kind's Importer (6.4) and is not a state move here: BundleActivate is the one move the worker makes, and it keeps the previous version.

// ErrBundleVersionConflict is returned when the kind has the version already (6.2 item 4: the same manifest is no change, another is
// `version_conflict`; the caller reads the row to tell which).
var ErrBundleVersionConflict = errors.New("store: bundle version exists")

// ErrBundleNotActivatable is returned by BundleActivate for a version whose row is not staged or previous. A failed row (files_missing, a
// refused import) was never verified in place, and 6.2 keeps it out of use until a new import replaces it: putting it into use would list it in
// every node's wanted_bundles and move the good version to previous.
var ErrBundleNotActivatable = errors.New("store: bundle version is not staged or previous")

// ErrUploadOpen is returned when the admin has an open upload already (one per admin, 10.2).
var ErrUploadOpen = errors.New("store: an upload is open")

// Bundle is a row of `bundles`.
type Bundle struct {
	ID             uuid.UUID
	Kind           string
	Version        int64
	SHA256         []byte
	ManifestSHA256 []byte
	StoreRef       string
	State          string
	MinVersion     *int64
	Tag            string
	Origin         string
	Signer         string
	SizeBytes      *int64
	BuiltAt        *time.Time
	ExpiresAt      *time.Time
	ActivatedAt    *time.Time
	ErrorCode      string
	CreatedAt      time.Time
}

const bundleColumns = `id, kind, version, sha256, manifest_sha256, store_ref, state, min_version, COALESCE(tag, ''), COALESCE(origin, ''), COALESCE(signer, ''),
size_bytes, built_at, expires_at, activated_at, COALESCE(error_code, ''), created_at`

func scanBundle(row pgx.Row) (Bundle, error) {
	var b Bundle
	err := row.Scan(&b.ID, &b.Kind, &b.Version, &b.SHA256, &b.ManifestSHA256, &b.StoreRef, &b.State, &b.MinVersion, &b.Tag, &b.Origin, &b.Signer,
		&b.SizeBytes, &b.BuiltAt, &b.ExpiresAt, &b.ActivatedAt, &b.ErrorCode, &b.CreatedAt)
	return b, err
}

func collectBundles(rows pgx.Rows, err error) ([]Bundle, error) {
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

// BundleStage is what the importer writes for a staged version (6.2 item 4).
type BundleStage struct {
	Kind           string
	Version        int64
	SHA256         []byte // of the archive, as the inbox named it
	ManifestSHA256 []byte
	StoreRef       string
	MinVersion     *int64
	Tag            string
	Origin         string
	Signer         string
	SizeBytes      int64
	BuiltAt        *time.Time
	ExpiresAt      *time.Time
}

const qBundleStage = `INSERT INTO ctrlz.bundles (kind, version, sha256, manifest_sha256, store_ref, state, min_version, tag, origin, signer, size_bytes, built_at, expires_at)
VALUES ($1, $2, $3, $4, $5, 'staged', $6, $7, $8, $9, $10, $11, $12) RETURNING id`

// BundleStage inserts a staged version (worker). ErrBundleVersionConflict when the kind has the version.
func (g GlobalTx) BundleStage(s BundleStage) (uuid.UUID, error) {
	var id uuid.UUID
	err := g.tx.QueryRow(g.ctx, qBundleStage, s.Kind, s.Version, s.SHA256, s.ManifestSHA256, s.StoreRef, s.MinVersion, emptyNull(s.Tag), emptyNull(s.Origin),
		emptyNull(s.Signer), s.SizeBytes, s.BuiltAt, s.ExpiresAt).Scan(&id)
	if err = sanitize(err); errors.Is(err, ErrConflict) {
		return uuid.Nil, ErrBundleVersionConflict
	}
	return id, err
}

const qBundleGet = `SELECT ` + bundleColumns + ` FROM ctrlz.bundles WHERE kind = $1 AND version = $2`

// BundleGet reads one version of a kind (worker, admin, hub). ErrNotFound when there is none.
func (g GlobalTx) BundleGet(kind string, version int64) (Bundle, error) {
	b, err := scanBundle(g.tx.QueryRow(g.ctx, qBundleGet, kind, version))
	if errors.Is(err, pgx.ErrNoRows) {
		return b, ErrNotFound
	}
	return b, sanitize(err)
}

const qBundlesOfKind = `SELECT ` + bundleColumns + ` FROM ctrlz.bundles WHERE kind = $1 ORDER BY version DESC LIMIT $2`

// qBundlesOfKindLock reads the rows of a kind to move them: the transaction of an activation locks the whole kind first.
const qBundlesOfKindLock = `SELECT ` + bundleColumns + ` FROM ctrlz.bundles WHERE kind = $1 ORDER BY id` + lockNoKeyUpdate

// BundlesOfKind lists the versions of a kind, newest first (worker, admin, hub).
func (g GlobalTx) BundlesOfKind(kind string, limit int) ([]Bundle, error) {
	return collectBundles(g.tx.Query(g.ctx, qBundlesOfKind, kind, int32(limit)))
}

const qBundlesLive = `SELECT ` + bundleColumns + ` FROM ctrlz.bundles WHERE state IN ('active', 'previous') ORDER BY kind, version DESC`

// BundlesLive lists the active and previous version of every kind: at most two a kind, eleven kinds (worker, admin, hub).
func (g GlobalTx) BundlesLive() ([]Bundle, error) {
	return collectBundles(g.tx.Query(g.ctx, qBundlesLive))
}

const qBundleSetState = `UPDATE ctrlz.bundles SET state = $2, activated_at = $3, error_code = $4 WHERE id = $1`

// BundleSetState writes the state of one row (worker). activatedAt is set when the row becomes active and kept as it is by the caller otherwise.
// The partial unique indexes refuse a second active or previous row of a kind, so a caller moves the old one first (BundleActivate does).
func (g GlobalTx) BundleSetState(id uuid.UUID, state string, activatedAt *time.Time, errorCode string) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qBundleSetState, id, state, activatedAt, emptyNull(errorCode))
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

// BundleActivate makes a version of a kind the active one and the old active the previous one, in one transaction (worker, 6.2 item 5). The old
// previous goes back to staged, so the retention judges it like any other version. ErrNotFound when the kind has no such version. Activating
// the active version changes nothing. ErrBundleNotActivatable when the row is failed: only a staged or a previous version goes into use.
func (g GlobalTx) BundleActivate(kind string, version int64, at time.Time) error {
	all, err := collectBundles(g.tx.Query(g.ctx, qBundlesOfKindLock, kind))
	if err != nil {
		return err
	}
	var target, active, previous *Bundle
	for i := range all {
		switch {
		case all[i].Version == version:
			target = &all[i]
		}
		switch all[i].State {
		case "active":
			active = &all[i]
		case "previous":
			previous = &all[i]
		}
	}
	if target == nil {
		return ErrNotFound
	}
	if target.State == "active" {
		return nil
	}
	// Before any row moves: a refused version leaves the old active and previous exactly as they were.
	if target.State != "staged" && target.State != "previous" {
		return ErrBundleNotActivatable
	}
	// Order matters: the partial unique indexes see each statement as it ends.
	// The old previous is staged even when it is the target (a rollback): the target must leave the previous slot before the old active takes it.
	if previous != nil {
		if _, err := g.BundleSetState(previous.ID, "staged", previous.ActivatedAt, ""); err != nil {
			return err
		}
	}
	if active != nil {
		if _, err := g.BundleSetState(active.ID, "previous", active.ActivatedAt, ""); err != nil {
			return err
		}
	}
	_, err = g.BundleSetState(target.ID, "active", &at, "")
	return err
}

const qBundleDelete = `DELETE FROM ctrlz.bundles WHERE id = $1 AND state NOT IN ('active', 'previous')`

// BundleDelete removes a version that is neither active nor previous (worker, 6.2 item 6: the active version is never deleted). False when the
// row is live or gone.
func (g GlobalTx) BundleDelete(id uuid.UUID) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qBundleDelete, id)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

// BundleRequest is an operator's request to the worker (6.1, 6.2 item 5).
type BundleRequest struct {
	ID         uuid.UUID
	Action     string
	Class      string
	Kind       string
	Version    int64
	CreatedBy  uuid.UUID
	CreatedAt  time.Time
	DoneAt     *time.Time
	ResultCode string
}

// RollbackRunning is the result_code of a `rollback` request from the moment the worker takes it until the importer's answer replaces it. A
// rollback is answered when it is taken so that it never runs twice; the word of its own is what tells one that is still running from one that
// did not go back.
const RollbackRunning = "running"

const bundleRequestColumns = `id, action, COALESCE(class, ''), COALESCE(kind, ''), COALESCE(version, 0), created_by, created_at, done_at, COALESCE(result_code, '')`

func scanBundleRequest(row pgx.Row) (BundleRequest, error) {
	var r BundleRequest
	var by *uuid.UUID
	err := row.Scan(&r.ID, &r.Action, &r.Class, &r.Kind, &r.Version, &by, &r.CreatedAt, &r.DoneAt, &r.ResultCode)
	if by != nil {
		r.CreatedBy = *by
	}
	return r, err
}

const qBundleRequestCreate = `INSERT INTO ctrlz.bundle_requests (action, class, kind, version, created_by) VALUES ($1, $2, $3, $4, $5) RETURNING id`

// BundleRequestCreate asks the worker to activate or roll back a version of a kind (kind and version, no class) or to fetch a class (a class,
// no kind or version); the CHECK of the table says which shape (admin).
func (g GlobalTx) BundleRequestCreate(r BundleRequest) (uuid.UUID, error) {
	var version any
	if r.Version != 0 {
		version = r.Version
	}
	var id uuid.UUID
	err := g.tx.QueryRow(g.ctx, qBundleRequestCreate, r.Action, emptyNull(r.Class), emptyNull(r.Kind), version, nilUUID(r.CreatedBy)).Scan(&id)
	return id, sanitize(err)
}

const qBundleRequestNext = `SELECT ` + bundleRequestColumns + ` FROM ctrlz.bundle_requests WHERE done_at IS NULL ORDER BY id LIMIT 1` + lockUpdateSkipLocked

// BundleRequestNext takes the oldest request not yet answered and locks it (worker). ok is false when there is none.
func (g GlobalTx) BundleRequestNext() (BundleRequest, bool, error) {
	r, err := scanBundleRequest(g.tx.QueryRow(g.ctx, qBundleRequestNext))
	if errors.Is(err, pgx.ErrNoRows) {
		return BundleRequest{}, false, nil
	}
	return r, err == nil, sanitize(err)
}

const qBundleRequestDone = `UPDATE ctrlz.bundle_requests SET done_at = $2, result_code = $3 WHERE id = $1 AND done_at IS NULL`

// BundleRequestDone writes the answer (worker). A result code of "ok" or a failure code of 6.6.
func (g GlobalTx) BundleRequestDone(id uuid.UUID, at time.Time, resultCode string) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qBundleRequestDone, id, at, emptyNull(resultCode))
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

const qBundleRequestsPage = `SELECT ` + bundleRequestColumns + ` FROM ctrlz.bundle_requests WHERE ($1::uuid IS NULL OR id < $1) ORDER BY id DESC LIMIT $2`

// BundleRequestsPage lists requests newest first (admin, worker).
func (g GlobalTx) BundleRequestsPage(before uuid.UUID, limit int) ([]BundleRequest, error) {
	rows, err := g.tx.Query(g.ctx, qBundleRequestsPage, nilUUID(before), int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []BundleRequest
	for rows.Next() {
		r, err := scanBundleRequest(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, r)
	}
	return out, sanitize(rows.Err())
}

const qBundleRollbacksNewest = `SELECT DISTINCT ON (kind) ` + bundleRequestColumns + ` FROM ctrlz.bundle_requests WHERE action = 'rollback' ORDER BY kind, id DESC`

// BundleRollbacksNewest is the newest rollback request of each kind that was ever asked to go back (admin): at most one a kind. Its result is how
// the Updates and Bundles pages learn that a rollback they were answered 202 for did not go back (6.2 item 5). The table keeps 30 days.
func (g GlobalTx) BundleRollbacksNewest() ([]BundleRequest, error) {
	rows, err := g.tx.Query(g.ctx, qBundleRollbacksNewest)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []BundleRequest
	for rows.Next() {
		r, err := scanBundleRequest(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, r)
	}
	return out, sanitize(rows.Err())
}

const qBundleRollbacksPending = `SELECT count(*) FROM ctrlz.bundle_requests WHERE action = 'rollback' AND kind = $1 AND (done_at IS NULL OR result_code = $2)`

// BundleRollbacksPending counts the rollback requests of a kind that wait or run (admin). The route refuses a second one: run after the first
// it would find nothing to go back to, and its answer would be the newest, read as a rollback that did not go through.
func (g GlobalTx) BundleRollbacksPending(kind string) (int, error) {
	var n int64
	err := g.tx.QueryRow(g.ctx, qBundleRollbacksPending, kind, RollbackRunning).Scan(&n)
	return int(n), sanitize(err)
}

// BundleUpload is a file on its way in by the page (10.2).
type BundleUpload struct {
	ID        uuid.UUID
	AdminID   uuid.UUID
	SizeBytes int64
	SHA256    []byte
	NextChunk int
	State     string
	ErrorCode string
	CreatedAt time.Time
}

const bundleUploadColumns = `id, admin_id, size_bytes, sha256, next_chunk, state, COALESCE(error_code, ''), created_at`

func scanBundleUpload(row pgx.Row) (BundleUpload, error) {
	var u BundleUpload
	var next int32
	err := row.Scan(&u.ID, &u.AdminID, &u.SizeBytes, &u.SHA256, &next, &u.State, &u.ErrorCode, &u.CreatedAt)
	u.NextChunk = int(next)
	return u, err
}

const qBundleUploadStart = `INSERT INTO ctrlz.bundle_uploads (admin_id, size_bytes, sha256) VALUES ($1, $2, $3) RETURNING id`

// BundleUploadStart opens an upload of size bytes for the admin (admin). ErrUploadOpen when the admin has one open.
func (g GlobalTx) BundleUploadStart(admin uuid.UUID, size int64, sha256 []byte) (uuid.UUID, error) {
	var id uuid.UUID
	err := g.tx.QueryRow(g.ctx, qBundleUploadStart, admin, size, sha256).Scan(&id)
	if err = sanitize(err); errors.Is(err, ErrConflict) {
		return uuid.Nil, ErrUploadOpen
	}
	return id, err
}

const qBundleUploadGet = `SELECT ` + bundleUploadColumns + ` FROM ctrlz.bundle_uploads WHERE id = $1`

// BundleUploadGet reads one upload by its id (worker, which takes every admin's upload). ErrNotFound when there is none. The admin side reads
// with BundleUploadGetOf, so that another admin's upload is not found (10.1).
func (g GlobalTx) BundleUploadGet(id uuid.UUID) (BundleUpload, error) {
	u, err := scanBundleUpload(g.tx.QueryRow(g.ctx, qBundleUploadGet, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return u, ErrNotFound
	}
	return u, sanitize(err)
}

const qBundleUploadGetOf = `SELECT ` + bundleUploadColumns + ` FROM ctrlz.bundle_uploads WHERE id = $1 AND admin_id = $2`

// BundleUploadGetOf reads one upload of one admin (admin). ErrNotFound when there is none or it is another admin's.
func (g GlobalTx) BundleUploadGetOf(admin, id uuid.UUID) (BundleUpload, error) {
	u, err := scanBundleUpload(g.tx.QueryRow(g.ctx, qBundleUploadGetOf, id, admin))
	if errors.Is(err, pgx.ErrNoRows) {
		return u, ErrNotFound
	}
	return u, sanitize(err)
}

const qBundleUploadOpenOf = `SELECT ` + bundleUploadColumns + ` FROM ctrlz.bundle_uploads WHERE admin_id = $1 AND state = 'open'`

// BundleUploadOpenOf reads the one open upload of an admin (admin), so a new code resumes after the chunks that arrived (10.2). ok is false when
// there is none.
func (g GlobalTx) BundleUploadOpenOf(admin uuid.UUID) (BundleUpload, bool, error) {
	u, err := scanBundleUpload(g.tx.QueryRow(g.ctx, qBundleUploadOpenOf, admin))
	if errors.Is(err, pgx.ErrNoRows) {
		return BundleUpload{}, false, nil
	}
	return u, err == nil, sanitize(err)
}

// The chunk number moves only forward by one and only while the upload is open: a repeat or a skipped chunk changes no row.
const qBundleUploadChunk = `UPDATE ctrlz.bundle_uploads SET next_chunk = next_chunk + 1 WHERE id = $1 AND admin_id = $2 AND state = 'open' AND next_chunk = $3`

// BundleUploadChunk counts chunk number chunk of the admin's own upload as received (admin). False when the upload is not the admin's, is not open
// or expects another chunk.
func (g GlobalTx) BundleUploadChunk(admin, id uuid.UUID, chunk int) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qBundleUploadChunk, id, admin, int32(chunk))
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

const qBundleUploadSetState = `UPDATE ctrlz.bundle_uploads SET state = $2, error_code = $3 WHERE id = $1`

const qBundleUploadReceived = `UPDATE ctrlz.bundle_uploads SET state = 'received' WHERE id = $1 AND admin_id = $2 AND state = 'open'`

// BundleUploadReceived closes the admin's own open upload as received once its last chunk is in (admin). False when the upload is not the
// admin's or is not open.
func (g GlobalTx) BundleUploadReceived(admin, id uuid.UUID) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qBundleUploadReceived, id, admin)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

// BundleUploadSetState moves a received upload to taken or failed (worker; the admin has BundleUploadReceived and no way to write a state of
// another admin's upload).
func (g GlobalTx) BundleUploadSetState(id uuid.UUID, state, errorCode string) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qBundleUploadSetState, id, state, emptyNull(errorCode))
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

// An upload that is complete and not yet taken, oldest first, locked without waiting (worker: the inbox hand-over of 6.2 item 1).
const qBundleUploadNextReceived = `SELECT ` + bundleUploadColumns + ` FROM ctrlz.bundle_uploads WHERE state = 'received' ORDER BY id LIMIT 1` + lockUpdateSkipLocked

// BundleUploadNextReceived takes the oldest received upload and locks it (worker). ok is false when there is none.
func (g GlobalTx) BundleUploadNextReceived() (BundleUpload, bool, error) {
	u, err := scanBundleUpload(g.tx.QueryRow(g.ctx, qBundleUploadNextReceived))
	if errors.Is(err, pgx.ErrNoRows) {
		return BundleUpload{}, false, nil
	}
	return u, err == nil, sanitize(err)
}

// NodeBundleWant is the version of a kind a node may fetch (7.1).
type NodeBundleWant struct {
	NodeID    uuid.UUID
	Kind      string
	Version   int64
	CreatedBy uuid.UUID
	CreatedAt time.Time
}

const qNodeBundleWantSet = `INSERT INTO ctrlz.node_bundle_wants (node_id, kind, version, created_by) VALUES ($1, $2, $3, $4)
ON CONFLICT (node_id, kind) DO UPDATE SET version = EXCLUDED.version, created_by = EXCLUDED.created_by, created_at = pg_catalog.now()`

// NodeBundleWantSet names the version of a kind a node may fetch, replacing the one it had (admin).
func (g GlobalTx) NodeBundleWantSet(node uuid.UUID, kind string, version int64, by uuid.UUID) error {
	_, err := g.tx.Exec(g.ctx, qNodeBundleWantSet, node, kind, version, nilUUID(by))
	return sanitize(err)
}

const qNodeBundleWantClear = `DELETE FROM ctrlz.node_bundle_wants WHERE node_id = $1 AND kind = $2`

// NodeBundleWantClear takes the want away (admin); false when there was none.
func (g GlobalTx) NodeBundleWantClear(node uuid.UUID, kind string) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qNodeBundleWantClear, node, kind)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

const qNodeBundleWantsOf = `SELECT node_id, kind, version, created_by, created_at FROM ctrlz.node_bundle_wants WHERE node_id = $1 ORDER BY kind`

// NodeBundleWantsOf lists what one node may fetch: at most one row a kind (hub for FetchBundle, worker, admin).
func (g GlobalTx) NodeBundleWantsOf(node uuid.UUID) ([]NodeBundleWant, error) {
	return collectWants(g.tx.Query(g.ctx, qNodeBundleWantsOf, node))
}

const qNodeBundleWantsOfKind = `SELECT node_id, kind, version, created_by, created_at FROM ctrlz.node_bundle_wants WHERE kind = $1 ORDER BY node_id LIMIT $2`

// NodeBundleWantsOfKind lists the nodes that want a kind, for the retention that keeps what a node wants (worker, admin).
func (g GlobalTx) NodeBundleWantsOfKind(kind string, limit int) ([]NodeBundleWant, error) {
	return collectWants(g.tx.Query(g.ctx, qNodeBundleWantsOfKind, kind, int32(limit)))
}

func collectWants(rows pgx.Rows, err error) ([]NodeBundleWant, error) {
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []NodeBundleWant
	for rows.Next() {
		var w NodeBundleWant
		var by *uuid.UUID
		if err := rows.Scan(&w.NodeID, &w.Kind, &w.Version, &by, &w.CreatedAt); err != nil {
			return nil, sanitize(err)
		}
		if by != nil {
			w.CreatedBy = *by
		}
		out = append(out, w)
	}
	return out, sanitize(rows.Err())
}

// UpdateClass is a row of update_status (6.1, 6.6).
type UpdateClass struct {
	Class            string
	State            string
	Enabled          bool
	Online           bool
	ActiveVersion    *int64
	AvailableVersion string
	AvailableNote    string
	LastError        string
	LastTryAt        *time.Time
	LastOKAt         *time.Time
	NextTryAt        *time.Time
	Failures         int
}

const updateClassColumns = `class, state, enabled, online, active_version, COALESCE(available_version, ''), COALESCE(available_note, ''), COALESCE(last_error, ''),
last_try_at, last_ok_at, next_try_at, failures`

const qUpdateStatusAll = `SELECT ` + updateClassColumns + ` FROM ctrlz.update_status ORDER BY class`

// UpdateStatusAll lists the ten classes (worker, admin, hub).
func (g GlobalTx) UpdateStatusAll() ([]UpdateClass, error) {
	rows, err := g.tx.Query(g.ctx, qUpdateStatusAll)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []UpdateClass
	for rows.Next() {
		var c UpdateClass
		var failures int32
		if err := rows.Scan(&c.Class, &c.State, &c.Enabled, &c.Online, &c.ActiveVersion, &c.AvailableVersion, &c.AvailableNote, &c.LastError,
			&c.LastTryAt, &c.LastOKAt, &c.NextTryAt, &failures); err != nil {
			return nil, sanitize(err)
		}
		c.Failures = int(failures)
		out = append(out, c)
	}
	return out, sanitize(rows.Err())
}

const qUpdateStatusSet = `UPDATE ctrlz.update_status SET state = $2, online = $3, active_version = $4, available_version = $5, available_note = $6, last_error = $7,
last_try_at = $8, last_ok_at = $9, next_try_at = $10, failures = $11 WHERE class = $1`

// UpdateStatusSet writes the worker's columns of one class in one statement (worker). `enabled` is the admin's and is not touched.
func (g GlobalTx) UpdateStatusSet(c UpdateClass) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qUpdateStatusSet, c.Class, c.State, c.Online, c.ActiveVersion, emptyNull(c.AvailableVersion), emptyNull(c.AvailableNote), emptyNull(c.LastError),
		c.LastTryAt, c.LastOKAt, c.NextTryAt, int32(c.Failures))
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

const qUpdateStatusEnable = `UPDATE ctrlz.update_status SET enabled = $2 WHERE class = $1`

// UpdateStatusEnable switches a class on or off (admin, audited `update.class`).
func (g GlobalTx) UpdateStatusEnable(class string, enabled bool) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qUpdateStatusEnable, class, enabled)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}
