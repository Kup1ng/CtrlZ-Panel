package store

import (
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// The versions of the catalogue and the files of each (migration 0121, docs/specs/p6-catalog.md 3.2, 6.5). Roles: the worker stages, builds, releases,
// fails and purges (S I U D on every table here); the compiler reads, takes the release lock and marks a bad version (U(state) only); the hub and the
// admin read. A method runs in WithGlobal and its reach is the role's grants, so a method called by a role without the column fails with ErrPermission.
//
// What is not here: the by-difference writes of a release (services, aliases, service domains, the three lists, the filter modes and states). They are
// the importer's (S2), each a statement of its own with the lint pins it needs, and they run in the transaction that CatalogRelease opens, after it.

// ErrCatalogVersionState is returned when a version is not in the state a step needs: a release of a version that is not staged, a build that
// finds the staged row gone. It is a lost race or a defect of the caller, never a user's input.
var ErrCatalogVersionState = errors.New("store: the catalog version is not in the state this step needs")

// CatalogVersion is a row of catalog_versions with the columns the importer and the admin page read.
type CatalogVersion struct {
	Version         int64
	Key             []byte
	SysnamesVersion *int64
	State           string
	Trigger         string
	Inputs          []byte // JSON
	Report          []byte // JSON
	BuiltAt         *time.Time
	ReleasedAt      *time.Time
	RetiredAt       *time.Time
	BuildMs         *int32
	CreatedAt       time.Time
}

const catalogVersionCols = `version, key, sysnames_version, state, trigger, inputs, report, built_at, released_at, retired_at, build_ms, created_at`

func scanCatalogVersion(row interface{ Scan(...any) error }) (CatalogVersion, error) {
	var v CatalogVersion
	err := row.Scan(&v.Version, &v.Key, &v.SysnamesVersion, &v.State, &v.Trigger, &v.Inputs, &v.Report, &v.BuiltAt, &v.ReleasedAt, &v.RetiredAt, &v.BuildMs, &v.CreatedAt)
	return v, err
}

const qCatalogReleaseLock = `SELECT ctrlz_fn.catalog_release_lock()`

// CatalogReleaseLock takes the lock of one release (6.5) until the transaction ends: the worker's release and restore and the compiler's compensation
// call it first, so two never write the references of the catalogue together. CatalogRelease takes it itself; the compiler calls this one, before the
// lock of the log (P4 6.4).
func (g GlobalTx) CatalogReleaseLock() error {
	_, err := g.tx.Exec(g.ctx, qCatalogReleaseLock)
	return sanitize(err)
}

// A version is the greater of the next number after the greatest and the Unix second of the database clock (6.4): a panel restored to an earlier
// state, or one whose old rows were dropped, never hands out a number that its nodes know for other content. One importer stages at a time (the
// primary key refuses a second).
const qCatalogVersionStage = `INSERT INTO ctrlz.catalog_versions (version, key, sysnames_version, trigger, inputs)
SELECT GREATEST(COALESCE(max(version), 0) + 1, floor(extract(epoch FROM now()))::bigint), $1::bytea, $2::bigint, $3::text, $4::jsonb FROM ctrlz.catalog_versions RETURNING version`

// CatalogVersionStage makes the staged row of a build and returns its number. key is the table hash key of the version; inputs is the JSON of 6.4.
func (g GlobalTx) CatalogVersionStage(key []byte, sysnames *int64, trigger string, inputs []byte) (int64, error) {
	var v int64
	err := g.tx.QueryRow(g.ctx, qCatalogVersionStage, key, sysnames, trigger, jsonObject(inputs)).Scan(&v)
	return v, sanitize(err)
}

const qCatalogVersionBuilt = `UPDATE ctrlz.catalog_versions SET report = $2, built_at = now(), build_ms = $3 WHERE version = $1 AND state = 'staged'`

// CatalogVersionBuilt records the report of a finished build on its staged row. ErrCatalogVersionState when the row is not staged any more.
func (g GlobalTx) CatalogVersionBuilt(version int64, report []byte, buildMs int32) error {
	tag, err := g.tx.Exec(g.ctx, qCatalogVersionBuilt, version, jsonObject(report), buildMs)
	if err != nil {
		return sanitize(err)
	}
	if tag.RowsAffected() != 1 {
		return ErrCatalogVersionState
	}
	return nil
}

// The three timestamps follow the state the row moves to: released when it becomes current, retired when it is retired or fails (the hourly step of
// 3.3 deletes the files 24 h after it).
const qCatalogVersionMove = `UPDATE ctrlz.catalog_versions SET state = $3::text,
  released_at = CASE WHEN $3::text = 'current' THEN now() ELSE released_at END,
  retired_at = CASE WHEN $3::text IN ('retired', 'failed') THEN COALESCE(retired_at, now()) ELSE retired_at END
WHERE version = $1 AND state = $2`

// CatalogVersionMove changes the state of one version when it is in `from`, and says whether it was. The unique indexes allow one current and one
// previous, so a caller moves the previous out before the current into its place (CatalogRelease does).
func (g GlobalTx) CatalogVersionMove(version int64, from, to string) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qCatalogVersionMove, version, from, to)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

const qCatalogVersionStampFailed = `UPDATE ctrlz.catalog_versions SET retired_at = now() WHERE version = $1 AND state = 'failed' AND retired_at IS NULL`

// CatalogVersionStampFailed sets retired_at of a failed version that has none: the compiler marks a version failed with the state alone (its grant),
// and the hourly step treats it as retired from now on (6.5).
func (g GlobalTx) CatalogVersionStampFailed(version int64) error {
	_, err := g.tx.Exec(g.ctx, qCatalogVersionStampFailed, version)
	return sanitize(err)
}

// CatalogReleased names what a release moved; 0 is none.
type CatalogReleased struct {
	Retired  int64 // the old previous, now retired
	Previous int64 // the old current, now previous
}

// params is NOT NULL, and an explicit NULL does not take the column's default, so the empty object is named (AdminJobInsert does the same).
const qCatalogReleaseLocations = `INSERT INTO ctrlz.admin_jobs (kind, params) VALUES ('locations_changed', '{}'::jsonb)`

const qCatalogVersionsHeld = `SELECT version, state FROM ctrlz.catalog_versions WHERE state IN ('previous', 'current')`

// CatalogRelease is the head of the release transaction of 6.5: the lock, the job when allowed_regions changes, and the three moves of the states,
// in the order the two unique indexes need. The caller writes the by-difference content in the same transaction after it. staged must be staged,
// otherwise ErrCatalogVersionState and the transaction is to be rolled back.
//
// The job comes first, before any row of the config band is locked: admin_jobs ranks above every one of them (lock-order), and a job a newer
// change supersedes must end before the rows are taken (the admin routes do the same, routes_xray.go).
func (g GlobalTx) CatalogRelease(staged int64, locationsChanged bool) (CatalogReleased, error) {
	var out CatalogReleased
	if err := g.CatalogReleaseLock(); err != nil {
		return out, err
	}
	if locationsChanged {
		if _, err := g.AdminJobsSupersede("locations_changed"); err != nil {
			return out, err
		}
		if _, err := g.tx.Exec(g.ctx, qCatalogReleaseLocations); err != nil {
			return out, sanitize(err)
		}
	}
	rows, err := g.tx.Query(g.ctx, qCatalogVersionsHeld)
	if err != nil {
		return out, sanitize(err)
	}
	var previous, current int64
	for rows.Next() {
		var v int64
		var state string
		if err := rows.Scan(&v, &state); err != nil {
			rows.Close()
			return out, sanitize(err)
		}
		if state == "previous" {
			previous = v
		} else {
			current = v
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, sanitize(err)
	}
	if previous != 0 {
		if ok, err := g.CatalogVersionMove(previous, "previous", "retired"); err != nil || !ok {
			return out, orVersionState(err)
		}
		out.Retired = previous
	}
	if current != 0 {
		if ok, err := g.CatalogVersionMove(current, "current", "previous"); err != nil || !ok {
			return out, orVersionState(err)
		}
		out.Previous = current
	}
	if ok, err := g.CatalogVersionMove(staged, "staged", "current"); err != nil || !ok {
		return out, orVersionState(err)
	}
	return out, nil
}

func orVersionState(err error) error {
	if err != nil {
		return err
	}
	return ErrCatalogVersionState
}

const qCatalogVersionGet = `SELECT ` + catalogVersionCols + ` FROM ctrlz.catalog_versions WHERE version = $1`

// CatalogVersionGet reads one version; found is false when there is none.
func (g GlobalTx) CatalogVersionGet(version int64) (CatalogVersion, bool, error) {
	v, err := scanCatalogVersion(g.tx.QueryRow(g.ctx, qCatalogVersionGet, version))
	ok, err := notFound(err)
	return v, ok, err
}

const qCatalogVersionList = `SELECT ` + catalogVersionCols + ` FROM ctrlz.catalog_versions ORDER BY version DESC LIMIT $1`

// CatalogVersionList lists the newest versions first, at most limit of them (the admin page and the worker's tests of the owed restore).
func (g GlobalTx) CatalogVersionList(limit int) ([]CatalogVersion, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogVersionList, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogVersion
	for rows.Next() {
		v, err := scanCatalogVersion(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, v)
	}
	return out, sanitize(rows.Err())
}

const (
	// catalogVersionHeadCols is catalogVersionCols with no inputs and no report, which are the large columns: a page that lists versions and
	// reads the report of two of them does not carry the reports of a hundred.
	catalogVersionHeadCols = `version, key, sysnames_version, state, trigger, NULL::jsonb, NULL::jsonb, built_at, released_at, retired_at, build_ms, created_at`
	qCatalogVersionHeads   = `SELECT ` + catalogVersionHeadCols + ` FROM ctrlz.catalog_versions ORDER BY version DESC LIMIT $1`
	qCatalogVersionBefore  = `SELECT ` + catalogVersionCols + ` FROM ctrlz.catalog_versions WHERE version < $1 ORDER BY version DESC LIMIT $2`
	qCatalogVersionInState = `SELECT ` + catalogVersionCols + ` FROM ctrlz.catalog_versions WHERE state = $1 ORDER BY version DESC LIMIT 1`
	qCatalogVersionsLive   = `SELECT ` + catalogVersionCols + ` FROM ctrlz.catalog_versions WHERE state IN ('current', 'previous') ORDER BY version DESC LIMIT 4`
)

func collectCatalogVersions(rows pgx.Rows, err error) ([]CatalogVersion, error) {
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogVersion
	for rows.Next() {
		v, err := scanCatalogVersion(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, v)
	}
	return out, sanitize(rows.Err())
}

// CatalogVersionHeads lists the newest versions first, at most limit, with no Inputs and no Report (both nil): the states and times only.
func (g GlobalTx) CatalogVersionHeads(limit int) ([]CatalogVersion, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogVersionHeads, int32(limit))
	return collectCatalogVersions(rows, err)
}

// CatalogVersionsBefore lists, newest first and at most limit, the versions with a number below before, with their report: a page of the version list
// reads one more row than it shows, because each summary is a delta against the version under it.
func (g GlobalTx) CatalogVersionsBefore(before int64, limit int) ([]CatalogVersion, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogVersionBefore, before, int32(limit))
	return collectCatalogVersions(rows, err)
}

// CatalogVersionInState reads the newest version in one state; found is false when there is none.
func (g GlobalTx) CatalogVersionInState(state string) (CatalogVersion, bool, error) {
	v, err := scanCatalogVersion(g.tx.QueryRow(g.ctx, qCatalogVersionInState, state))
	ok, err := notFound(err)
	return v, ok, err
}

const qCatalogPairRestoredSince = `SELECT EXISTS (SELECT 1 FROM ctrlz.catalog_versions
WHERE trigger = 'restore' AND inputs->>'pair' = 'true' AND state <> 'failed' AND released_at > $1)`

// CatalogPairRestoredSince says whether a restore of the whole pair went into use after at, whatever replaced it since: a later build retires
// a restore, and the restore still happened. A restore of one source, and the restore the worker owes after a refused build, are not one: they
// do not undo what a rollback was asked to. An owed restore that a rollback itself pays is marked as one. A version marked failed after its
// release is one the nodes never got. Rows are kept 90 days.
func (g GlobalTx) CatalogPairRestoredSince(at time.Time) (bool, error) {
	var ok bool
	err := g.tx.QueryRow(g.ctx, qCatalogPairRestoredSince, at).Scan(&ok)
	return ok, sanitize(err)
}

// CatalogVersionsLive reads the `current` and `previous` versions, newest first. They are what a restore, the retention of revisions and the alerts
// are judged against, and a window of the newest versions is not the way to find them: every failed build adds a row above them (the database allows one
// of each, so the limit is a bound and not a cut).
func (g GlobalTx) CatalogVersionsLive() ([]CatalogVersion, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogVersionsLive)
	return collectCatalogVersions(rows, err)
}

// CatalogDue is a version the hourly step may have work on (6.5).
type CatalogDue struct {
	Version   int64
	State     string
	RetiredAt *time.Time // nil for a failed version nobody stamped yet
}

// A retired or failed version has work when it still has rows of files to purge, when it has no retired_at to stamp (a failed one the compiler
// marked), or when it is past the 90 days after which its row goes (14). One whose files are gone and whose 90 days are not over is left out: it
// stays 90 days for its report, and listed it would fill the window of limit rows with old versions while the newest ones wait. The 24 h before
// a purge is the caller's to check.
const qCatalogVersionsDue = `SELECT v.version, v.state, v.retired_at FROM ctrlz.catalog_versions v
WHERE v.state IN ('retired', 'failed')
  AND (v.retired_at IS NULL
    OR (v.retired_at < now() - interval '90 days' AND v.version < (SELECT max(version) FROM ctrlz.catalog_versions))
    OR EXISTS (SELECT 1 FROM ctrlz.catalog_filter_table t WHERE t.version = v.version)
    OR EXISTS (SELECT 1 FROM ctrlz.catalog_file f WHERE f.version = v.version)
    OR EXISTS (SELECT 1 FROM ctrlz.catalog_rewrites r WHERE r.version = v.version)
    OR EXISTS (SELECT 1 FROM ctrlz.catalog_common_domains c WHERE c.version = v.version))
ORDER BY v.version LIMIT $1`

// CatalogVersionsDue lists the retired and the failed versions that have work, oldest first, at most limit.
func (g GlobalTx) CatalogVersionsDue(limit int) ([]CatalogDue, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogVersionsDue, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogDue
	for rows.Next() {
		var d CatalogDue
		if err := rows.Scan(&d.Version, &d.State, &d.RetiredAt); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, d)
	}
	return out, sanitize(rows.Err())
}

// The four deletes of a version's rows, each by the version (the leading column of the key of its table): the version is the unit the hourly step
// retires, and a table of one version is a bounded set (a few hundred rows of tables, one of each file, the rewrites and the common domains of one build).
const (
	qCatalogPurgeTables  = `DELETE FROM ctrlz.catalog_filter_table WHERE version = $1`
	qCatalogPurgeFiles   = `DELETE FROM ctrlz.catalog_file WHERE version = $1`
	qCatalogPurgeRewrite = `DELETE FROM ctrlz.catalog_rewrites WHERE version = $1`
	qCatalogPurgeCommon  = `DELETE FROM ctrlz.catalog_common_domains WHERE version = $1`
	qCatalogVersionDrop  = `DELETE FROM ctrlz.catalog_versions WHERE version = $1 AND state IN ('retired', 'failed') AND version < (SELECT max(version) FROM ctrlz.catalog_versions)`
	qCatalogStagedDrop   = `DELETE FROM ctrlz.catalog_versions WHERE version = $1 AND state = 'staged' RETURNING version`
)

// CatalogVersionPurge deletes the table, file, rewrite and common-domain rows of a version, 24 h after retired_at (the caller checks the age).
// The version row stays 90 days for its report. It refuses, with ErrCatalogVersionState, a version that is staged, current or previous.
func (g GlobalTx) CatalogVersionPurge(version int64) error {
	v, ok, err := g.CatalogVersionGet(version)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	if v.State != "retired" && v.State != "failed" {
		return ErrCatalogVersionState
	}
	// Four statements and not a loop over them: the SQL lints read the statement at each call as a constant.
	if _, err := g.tx.Exec(g.ctx, qCatalogPurgeTables, version); err != nil {
		return sanitize(err)
	}
	if _, err := g.tx.Exec(g.ctx, qCatalogPurgeFiles, version); err != nil {
		return sanitize(err)
	}
	if _, err := g.tx.Exec(g.ctx, qCatalogPurgeRewrite, version); err != nil {
		return sanitize(err)
	}
	if _, err := g.tx.Exec(g.ctx, qCatalogPurgeCommon, version); err != nil {
		return sanitize(err)
	}
	return nil
}

// CatalogVersionDrop deletes the row of a retired or failed version, 90 days after retired_at (the caller checks the age). The row with the greatest
// number stays, whatever its age: a number that was on the wire is not handed out again for other content (the next stage also numbers from the
// clock, 6.4).
func (g GlobalTx) CatalogVersionDrop(version int64) error {
	_, err := g.tx.Exec(g.ctx, qCatalogVersionDrop, version)
	return sanitize(err)
}

// CatalogStagedDrop deletes the row of a staged version with its files: the clean stop of a build (6.4). A version in another state is left as it is.
// The table, file and rewrite rows go with the version row (their foreign keys cascade), but catalog_common_domains has no foreign key (3.2), so its
// rows are deleted here: the hourly step only finds a version that still has a row, and an orphan of a dropped one would stay for ever.
func (g GlobalTx) CatalogStagedDrop(version int64) error {
	// The state check and the delete are one statement, so the row lock is taken before anything else is touched: a CatalogRelease that commits
	// staged -> current first makes this DELETE match nothing (READ COMMITTED re-evaluates the state on the new row version), and the common
	// domains of the now current version are then left alone (M1-r3-2). Reading the state first and purging after it left a window between them.
	var dropped int64
	ok, err := notFound(g.tx.QueryRow(g.ctx, qCatalogStagedDrop, version).Scan(&dropped))
	if err != nil || !ok {
		return err
	}
	if _, err := g.tx.Exec(g.ctx, qCatalogPurgeCommon, version); err != nil {
		return sanitize(err)
	}
	return nil
}

// Files of a version ------------------------------------------------------------------------------

const qCatalogFilterTableAdd = `INSERT INTO ctrlz.catalog_filter_table (filter_id, mode, version, hash, size, entries) VALUES ($1, $2, $3, $4, $5, $6)`

// CatalogFilterTableAdd records one filter table of a staged version; its file is in the artifact store under its hash (3.3).
func (g GlobalTx) CatalogFilterTableAdd(version int64, filter, mode string, hash []byte, size, entries int64) error {
	_, err := g.tx.Exec(g.ctx, qCatalogFilterTableAdd, filter, mode, version, hash, size, entries)
	return sanitize(err)
}

const qCatalogFileAdd = `INSERT INTO ctrlz.catalog_file (version, kind, hash, size, entries) VALUES ($1, $2, $3, $4, $5)`

// CatalogFileAdd records the service, category or no-redirect table of a staged version.
func (g GlobalTx) CatalogFileAdd(version int64, kind string, hash []byte, size, entries int64) error {
	_, err := g.tx.Exec(g.ctx, qCatalogFileAdd, version, kind, hash, size, entries)
	return sanitize(err)
}

const qCatalogRewriteAdd = `INSERT INTO ctrlz.catalog_rewrites (version, kind, name, target) VALUES ($1, $2, $3, $4)`

// CatalogRewriteAdd records one rewrite of a version (4 item 2).
func (g GlobalTx) CatalogRewriteAdd(version int64, kind, name, target string) error {
	_, err := g.tx.Exec(g.ctx, qCatalogRewriteAdd, version, kind, name, target)
	return sanitize(err)
}

const qCatalogCommonAdd = `INSERT INTO ctrlz.catalog_common_domains (version, pattern) VALUES ($1, $2)`

// CatalogCommonDomainAdd records one common domain of a version.
func (g GlobalTx) CatalogCommonDomainAdd(version int64, pattern string) error {
	_, err := g.tx.Exec(g.ctx, qCatalogCommonAdd, version, pattern)
	return sanitize(err)
}

// CatalogFilterTable is one filter table of a version, with the hash that names its file.
type CatalogFilterTable struct {
	Filter  string
	Mode    string
	Hash    []byte
	Size    int64
	Entries int64
}

const qCatalogTablesOf = `SELECT filter_id, mode, hash, size, entries FROM ctrlz.catalog_filter_table WHERE version = $1 ORDER BY filter_id, mode`

// CatalogTablesOf lists the filter tables of a version (worker, admin, compiler, hub).
func (g GlobalTx) CatalogTablesOf(version int64) ([]CatalogFilterTable, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogTablesOf, version)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogFilterTable
	for rows.Next() {
		var t CatalogFilterTable
		if err := rows.Scan(&t.Filter, &t.Mode, &t.Hash, &t.Size, &t.Entries); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, t)
	}
	return out, sanitize(rows.Err())
}

// CatalogFile is one single-file table of a version.
type CatalogFile struct {
	Kind    string
	Hash    []byte
	Size    int64
	Entries int64
}

const qCatalogFilesOf = `SELECT kind, hash, size, entries FROM ctrlz.catalog_file WHERE version = $1 ORDER BY kind`

// CatalogFilesOf lists the service, category and no-redirect tables of a version (worker, admin, compiler, hub).
func (g GlobalTx) CatalogFilesOf(version int64) ([]CatalogFile, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogFilesOf, version)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogFile
	for rows.Next() {
		var f CatalogFile
		if err := rows.Scan(&f.Kind, &f.Hash, &f.Size, &f.Entries); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, f)
	}
	return out, sanitize(rows.Err())
}

// The compiler's compensation (P4 6.4, p6-catalog 6.5) -------------------------------------------

// CatalogCompensation says what CompilerCatalogCompensate did.
type CatalogCompensation int

const (
	CompensationNone    CatalogCompensation = iota // nothing changed: no such version, staged, already failed or retired, or no previous to return to
	CompensationSwapped                            // the bad current version is failed and the previous one is current again
	CompensationMarked                             // the bad version, which was the previous one, is failed
)

const (
	qCompilerCatalogState = `SELECT state FROM ctrlz.catalog_versions WHERE version = $1`
	qCompilerCatalogPrev  = `SELECT version FROM ctrlz.catalog_versions WHERE state = 'previous'`
	qCompilerCatalogMove  = `UPDATE ctrlz.catalog_versions SET state = $3 WHERE version = $1 AND state = $2`
)

// CompilerCatalogCompensate acts on a version that two nodes failed to apply, after the caller took CatalogReleaseLock and read the states again by this
// call. While the bad version is current and there is a previous, the references swap at once: the bad one becomes failed and the previous current.
// A bad version that is now the previous one only becomes failed; a staged one is left; without a previous nothing changes. The compiler's grant is the state column alone, so
// retired_at is stamped later by the worker (CatalogVersionStampFailed).
func (g GlobalTx) CompilerCatalogCompensate(bad int64) (CatalogCompensation, error) {
	var state string
	ok, err := notFound(g.tx.QueryRow(g.ctx, qCompilerCatalogState, bad).Scan(&state))
	if err != nil || !ok {
		return CompensationNone, err
	}
	move := func(version int64, from, to string) (bool, error) {
		tag, err := g.tx.Exec(g.ctx, qCompilerCatalogMove, version, from, to)
		if err != nil {
			return false, sanitize(err)
		}
		return tag.RowsAffected() == 1, nil
	}
	switch state {
	case "current":
		var prev int64
		if ok, err := notFound(g.tx.QueryRow(g.ctx, qCompilerCatalogPrev).Scan(&prev)); err != nil || !ok {
			return CompensationNone, err
		}
		// The bad one leaves the current slot before the previous takes it: the unique index allows one current.
		if ok, err := move(bad, "current", "failed"); err != nil || !ok {
			return CompensationNone, orVersionState(err)
		}
		if ok, err := move(prev, "previous", "current"); err != nil || !ok {
			return CompensationNone, orVersionState(err)
		}
		return CompensationSwapped, nil
	case "previous":
		// A staged version was never on the wire, so two nodes cannot have failed it, and a number taken from reports must not end a build in progress.
		if ok, err := move(bad, state, "failed"); err != nil || !ok {
			return CompensationNone, orVersionState(err)
		}
		return CompensationMarked, nil
	}
	return CompensationNone, nil
}
