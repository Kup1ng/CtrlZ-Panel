package store

import (
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The by-difference writes of a release and the reads they are computed from (docs/specs/p6-catalog.md 3.2, 6.5, 8.6): services, their domains and
// aliases, the three lists, the filter modes and states. The worker is the only writer of this content (migration 0121). A release reads the
// rows in force, computes in Go what differs from the version it built, and sends only that, because the first release writes about 230,000
// rows and a later one a few hundred; every method takes arrays and one statement, in the key order the lock-order rule asks for.
//
// The release runs these inside the transaction that CatalogRelease opens: the lock first, then these. Nothing here takes a lock of a higher rank
// than the config band the catalog tables sit in.

// MaxCatalogBatch is how many rows one statement of this file carries; a caller with more sends several. Postgres takes an array of any length,
// and the bound keeps a statement well inside the worker's 60 s statement_timeout.
const MaxCatalogBatch = 10000

var errCatalogBatch = errors.New("store: too many rows for one statement")

// CatalogSvc is a row of catalog_service as the release reads and writes it. Empty strings are NULL in the columns that allow it.
type CatalogSvc struct {
	Slug           string
	WireID         int64
	Category       string
	NameEN, NameFA string
	NameFAReviewed bool
	Source         string
	License        string
	Logo           string
	Risk           bool
	// AllowedRegions are upper-case country codes; none means no limit (NULL).
	AllowedRegions []string
	Iranian        bool
	Origin         string
	State          string
}

const qCatalogServicesAll = `SELECT slug, wire_id, category_id, name_en, name_fa, name_fa_reviewed, COALESCE(source, ''), COALESCE(license, ''), COALESCE(logo_ref, ''),
  risk_flag, COALESCE(allowed_regions, '{}'::text[]), NOT redirect_allowed, origin, state FROM ctrlz.catalog_service ORDER BY slug`

// CatalogServicesAll lists every service, deprecated ones included (worker, admin). At most 5,000 rows (14).
func (g GlobalTx) CatalogServicesAll() ([]CatalogSvc, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogServicesAll)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogSvc
	for rows.Next() {
		var s CatalogSvc
		if err := rows.Scan(&s.Slug, &s.WireID, &s.Category, &s.NameEN, &s.NameFA, &s.NameFAReviewed, &s.Source, &s.License, &s.Logo, &s.Risk, &s.AllowedRegions,
			&s.Iranian, &s.Origin, &s.State); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, s)
	}
	return out, sanitize(rows.Err())
}

// A service that is in the version is `available` again (a slug that returns, 8.6); its wire id never changes, so the conflict arm does not name it.
// The sort is the lock order of the rows (rule lock-order).
const qCatalogServicesUpsert = `INSERT INTO ctrlz.catalog_service AS s (slug, wire_id, category_id, name_en, name_fa, name_fa_reviewed, source, license, logo_ref, risk_flag,
  allowed_regions, redirect_allowed, origin, state, version)
SELECT u.slug, u.wire_id, u.category, u.name_en, u.name_fa, u.reviewed, NULLIF(u.source, ''), NULLIF(u.license, ''), NULLIF(u.logo, ''), u.risk,
  string_to_array(NULLIF(u.regions, ''), ','), NOT u.iranian, u.origin, 'available', $14::bigint
FROM unnest($1::text[], $2::bigint[], $3::text[], $4::text[], $5::text[], $6::boolean[], $7::text[], $8::text[], $9::text[], $10::boolean[], $11::text[],
  $12::boolean[], $13::text[]) AS u(slug, wire_id, category, name_en, name_fa, reviewed, source, license, logo, risk, regions, iranian, origin)
ORDER BY u.slug
ON CONFLICT (slug) DO UPDATE SET category_id = EXCLUDED.category_id, name_en = EXCLUDED.name_en, name_fa = EXCLUDED.name_fa,
  name_fa_reviewed = EXCLUDED.name_fa_reviewed, source = EXCLUDED.source, license = EXCLUDED.license, logo_ref = EXCLUDED.logo_ref,
  risk_flag = EXCLUDED.risk_flag, allowed_regions = EXCLUDED.allowed_regions, redirect_allowed = EXCLUDED.redirect_allowed,
  origin = EXCLUDED.origin, state = 'available', version = EXCLUDED.version`

// CatalogServicesUpsert writes the services of a version that are new or changed (worker), at most MaxCatalogBatch of them. version is the catalogue
// version that made the change.
func (g GlobalTx) CatalogServicesUpsert(version int64, rows []CatalogSvc) error {
	if len(rows) == 0 {
		return nil
	}
	if len(rows) > MaxCatalogBatch {
		return errCatalogBatch
	}
	n := len(rows)
	slug, wire, cat := make([]string, n), make([]int64, n), make([]string, n)
	en, fa, rev := make([]string, n), make([]string, n), make([]bool, n)
	src, lic, logo := make([]string, n), make([]string, n), make([]string, n)
	risk, regions, iran, origin := make([]bool, n), make([]string, n), make([]bool, n), make([]string, n)
	for i, r := range rows {
		slug[i], wire[i], cat[i], en[i], fa[i], rev[i] = r.Slug, r.WireID, r.Category, r.NameEN, r.NameFA, r.NameFAReviewed
		src[i], lic[i], logo[i], risk[i], iran[i], origin[i] = r.Source, r.License, r.Logo, r.Risk, r.Iranian, r.Origin
		regions[i] = joinComma(r.AllowedRegions)
	}
	_, err := g.tx.Exec(g.ctx, qCatalogServicesUpsert, slug, wire, cat, en, fa, rev, src, lic, logo, risk, regions, iran, origin, version)
	return sanitize(err)
}

func joinComma(l []string) string {
	out := ""
	for i, s := range l {
		if i > 0 {
			out += ","
		}
		out += s
	}
	return out
}

// No build deletes a service row (8.6): a service the base no longer lists, and that an admin did not add, becomes `deprecated`. Its domains stay.
const qCatalogServicesDeprecate = `UPDATE ctrlz.catalog_service SET state = 'deprecated', version = $2 WHERE slug = ANY ($1::text[]) AND state <> 'deprecated'`

// CatalogServicesDeprecate marks the named services deprecated (worker).
func (g GlobalTx) CatalogServicesDeprecate(version int64, slugs []string) error {
	if len(slugs) == 0 {
		return nil
	}
	if len(slugs) > MaxCatalogBatch {
		return errCatalogBatch
	}
	_, err := g.tx.Exec(g.ctx, qCatalogServicesDeprecate, slugs, version)
	return sanitize(err)
}

// CatalogServiceDomain is a row of catalog_service_domain.
type CatalogServiceDomain struct {
	Slug, Pattern, Kind, Origin string
	Source, License             string
}

const qCatalogServiceDomainsAll = `SELECT slug, pattern, kind, origin, COALESCE(source, ''), COALESCE(license, '') FROM ctrlz.catalog_service_domain ORDER BY slug, pattern`

// CatalogServiceDomainsAll lists every service domain, the effective rows of the version in force (worker, admin). Up to 100,000 rows (14).
func (g GlobalTx) CatalogServiceDomainsAll() ([]CatalogServiceDomain, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogServiceDomainsAll)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogServiceDomain
	for rows.Next() {
		var d CatalogServiceDomain
		if err := rows.Scan(&d.Slug, &d.Pattern, &d.Kind, &d.Origin, &d.Source, &d.License); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, d)
	}
	return out, sanitize(rows.Err())
}

const qCatalogServiceDomainsUpsert = `INSERT INTO ctrlz.catalog_service_domain (slug, pattern, kind, origin, source, license)
SELECT u.slug, u.pattern, u.kind, u.origin, NULLIF(u.source, ''), NULLIF(u.license, '')
FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[]) AS u(slug, pattern, kind, origin, source, license)
ORDER BY u.slug, u.pattern
ON CONFLICT (slug, pattern) DO UPDATE SET kind = EXCLUDED.kind, origin = EXCLUDED.origin, source = EXCLUDED.source, license = EXCLUDED.license`

// CatalogServiceDomainsUpsert writes the domains that are new or changed (worker), at most MaxCatalogBatch.
func (g GlobalTx) CatalogServiceDomainsUpsert(rows []CatalogServiceDomain) error {
	if len(rows) == 0 {
		return nil
	}
	if len(rows) > MaxCatalogBatch {
		return errCatalogBatch
	}
	n := len(rows)
	slug, pat, kind, origin, src, lic := make([]string, n), make([]string, n), make([]string, n), make([]string, n), make([]string, n), make([]string, n)
	for i, r := range rows {
		slug[i], pat[i], kind[i], origin[i], src[i], lic[i] = r.Slug, r.Pattern, r.Kind, r.Origin, r.Source, r.License
	}
	_, err := g.tx.Exec(g.ctx, qCatalogServiceDomainsUpsert, slug, pat, kind, origin, src, lic)
	return sanitize(err)
}

const qCatalogServiceDomainsRemove = `DELETE FROM ctrlz.catalog_service_domain WHERE (slug, pattern) IN (SELECT u.slug, u.pattern FROM unnest($1::text[], $2::text[]) AS u(slug, pattern))`

// CatalogServiceDomainsRemove deletes the named (slug, pattern) rows (worker), at most MaxCatalogBatch.
func (g GlobalTx) CatalogServiceDomainsRemove(slugs, patterns []string) error {
	if len(slugs) != len(patterns) {
		return errors.New("store: slugs and patterns differ in length")
	}
	if len(slugs) == 0 {
		return nil
	}
	if len(slugs) > MaxCatalogBatch {
		return errCatalogBatch
	}
	_, err := g.tx.Exec(g.ctx, qCatalogServiceDomainsRemove, slugs, patterns)
	return sanitize(err)
}

// CatalogAlias is a row of catalog_service_alias.
type CatalogAlias struct{ Alias, Slug string }

const qCatalogAliasesAll = `SELECT alias, slug FROM ctrlz.catalog_service_alias ORDER BY alias`

// CatalogAliasesAll lists every alias (worker, admin). At most 10,000 rows (14).
func (g GlobalTx) CatalogAliasesAll() ([]CatalogAlias, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogAliasesAll)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogAlias
	for rows.Next() {
		var a CatalogAlias
		if err := rows.Scan(&a.Alias, &a.Slug); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, a)
	}
	return out, sanitize(rows.Err())
}

const qCatalogAliasesUpsert = `INSERT INTO ctrlz.catalog_service_alias (alias, slug)
SELECT u.alias, u.slug FROM unnest($1::text[], $2::text[]) AS u(alias, slug) ORDER BY u.alias
ON CONFLICT (alias) DO UPDATE SET slug = EXCLUDED.slug`

// CatalogAliasesUpsert writes the aliases that are new or point at another service (worker), at most MaxCatalogBatch.
func (g GlobalTx) CatalogAliasesUpsert(rows []CatalogAlias) error {
	if len(rows) == 0 {
		return nil
	}
	if len(rows) > MaxCatalogBatch {
		return errCatalogBatch
	}
	a, s := make([]string, len(rows)), make([]string, len(rows))
	for i, r := range rows {
		a[i], s[i] = r.Alias, r.Slug
	}
	_, err := g.tx.Exec(g.ctx, qCatalogAliasesUpsert, a, s)
	return sanitize(err)
}

const qCatalogAliasesRemove = `DELETE FROM ctrlz.catalog_service_alias WHERE alias = ANY ($1::text[])`

// CatalogAliasesRemove deletes the named aliases (worker), at most MaxCatalogBatch.
func (g GlobalTx) CatalogAliasesRemove(aliases []string) error {
	if len(aliases) == 0 {
		return nil
	}
	if len(aliases) > MaxCatalogBatch {
		return errCatalogBatch
	}
	_, err := g.tx.Exec(g.ctx, qCatalogAliasesRemove, aliases)
	return sanitize(err)
}

// The three lists ---------------------------------------------------------------------------------------------

// CatalogListRow is a row of the protected list or the denylist.
type CatalogListRow struct{ Pattern, Origin string }

const qCatalogProtectedAll = `SELECT pattern, origin FROM ctrlz.catalog_protected_domains ORDER BY pattern`

// CatalogProtectedAll lists the protected names (worker, admin). At most 20,000 rows (14).
func (g GlobalTx) CatalogProtectedAll() ([]CatalogListRow, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogProtectedAll)
	return collectListRows(rows, err)
}

const qCatalogDenylistAll = `SELECT pattern, origin FROM ctrlz.catalog_infra_denylist ORDER BY pattern`

// CatalogDenylistAll lists the infrastructure denylist (worker, admin). At most 5,000 rows (14).
func (g GlobalTx) CatalogDenylistAll() ([]CatalogListRow, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogDenylistAll)
	return collectListRows(rows, err)
}

// collectListRows reads the rows of a list query. The statement is sent at the call site as a constant, because the SQL lints read the text of every
// call, and a statement passed in as a parameter is not one they can judge.
func collectListRows(rows pgx.Rows, err error) ([]CatalogListRow, error) {
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogListRow
	for rows.Next() {
		var r CatalogListRow
		if err := rows.Scan(&r.Pattern, &r.Origin); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, r)
	}
	return out, sanitize(rows.Err())
}

const qCatalogProtectedUpsert = `INSERT INTO ctrlz.catalog_protected_domains (pattern, origin)
SELECT u.pattern, u.origin FROM unnest($1::text[], $2::text[]) AS u(pattern, origin) ORDER BY u.pattern
ON CONFLICT (pattern) DO UPDATE SET origin = EXCLUDED.origin`

// CatalogProtectedUpsert writes the protected names that are new or changed origin (worker), at most MaxCatalogBatch.
func (g GlobalTx) CatalogProtectedUpsert(rows []CatalogListRow) error {
	p, o, err := listColumns(rows)
	if err != nil || p == nil {
		return err
	}
	_, err = g.tx.Exec(g.ctx, qCatalogProtectedUpsert, p, o)
	return sanitize(err)
}

const qCatalogDenylistUpsert = `INSERT INTO ctrlz.catalog_infra_denylist (pattern, origin)
SELECT u.pattern, u.origin FROM unnest($1::text[], $2::text[]) AS u(pattern, origin) ORDER BY u.pattern
ON CONFLICT (pattern) DO UPDATE SET origin = EXCLUDED.origin`

// CatalogDenylistUpsert writes the denylist names that are new or changed origin (worker), at most MaxCatalogBatch.
func (g GlobalTx) CatalogDenylistUpsert(rows []CatalogListRow) error {
	p, o, err := listColumns(rows)
	if err != nil || p == nil {
		return err
	}
	_, err = g.tx.Exec(g.ctx, qCatalogDenylistUpsert, p, o)
	return sanitize(err)
}

// listColumns turns the rows of a list into the two arrays of its statement; both are nil when there is nothing to write.
func listColumns(rows []CatalogListRow) (patterns, origins []string, err error) {
	if len(rows) == 0 {
		return nil, nil, nil
	}
	if len(rows) > MaxCatalogBatch {
		return nil, nil, errCatalogBatch
	}
	p, o := make([]string, len(rows)), make([]string, len(rows))
	for i, r := range rows {
		p[i], o[i] = r.Pattern, r.Origin
	}
	return p, o, nil
}

const qCatalogProtectedRemove = `DELETE FROM ctrlz.catalog_protected_domains WHERE pattern = ANY ($1::text[])`

// CatalogProtectedRemove deletes the named protected names (worker), at most MaxCatalogBatch.
func (g GlobalTx) CatalogProtectedRemove(patterns []string) error {
	if len(patterns) > MaxCatalogBatch {
		return errCatalogBatch
	}
	if len(patterns) == 0 {
		return nil
	}
	_, err := g.tx.Exec(g.ctx, qCatalogProtectedRemove, patterns)
	return sanitize(err)
}

const qCatalogDenylistRemove = `DELETE FROM ctrlz.catalog_infra_denylist WHERE pattern = ANY ($1::text[])`

// CatalogDenylistRemove deletes the named denylist names (worker), at most MaxCatalogBatch.
func (g GlobalTx) CatalogDenylistRemove(patterns []string) error {
	if len(patterns) > MaxCatalogBatch {
		return errCatalogBatch
	}
	if len(patterns) == 0 {
		return nil
	}
	_, err := g.tx.Exec(g.ctx, qCatalogDenylistRemove, patterns)
	return sanitize(err)
}

// CatalogNoRedirect is a row of the never-proxied list as the release reads and writes it. Flags are the research flags of the base; MissingRuns counts
// the runs that an import row was missing from its source (9.1 item 4).
type CatalogNoRedirect struct {
	Pattern, Scope, Origin string
	Flags                  []string
	MissingRuns            int16
}

const qCatalogNoRedirectAll = `SELECT pattern, scope, origin, flags, missing_runs FROM ctrlz.catalog_no_redirect_domain ORDER BY pattern`

// CatalogNoRedirectAll lists the never-proxied list in force (worker; the admin search is the route's own). At most 200,000 rows (14).
func (g GlobalTx) CatalogNoRedirectAll() ([]CatalogNoRedirect, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogNoRedirectAll)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogNoRedirect
	for rows.Next() {
		var r CatalogNoRedirect
		if err := rows.Scan(&r.Pattern, &r.Scope, &r.Origin, &r.Flags, &r.MissingRuns); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, r)
	}
	return out, sanitize(rows.Err())
}

// K3: only P2's lookup, the importer's writers and the admin search name this table.
const qCatalogNoRedirectUpsert = `INSERT INTO ctrlz.catalog_no_redirect_domain (pattern, scope, origin, flags, missing_runs)
SELECT u.pattern, u.scope, u.origin, COALESCE(string_to_array(NULLIF(u.flags, ''), ','), '{}'::text[]), u.missing
FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::smallint[]) AS u(pattern, scope, origin, flags, missing)
ORDER BY u.pattern
ON CONFLICT (pattern) DO UPDATE SET scope = EXCLUDED.scope, origin = EXCLUDED.origin, flags = COALESCE(EXCLUDED.flags, '{}'::text[]),
  missing_runs = EXCLUDED.missing_runs`

// CatalogNoRedirectUpsert writes the rows of the never-proxied list that are new or changed (worker), at most MaxCatalogBatch. A row with no flags
// takes the empty list.
func (g GlobalTx) CatalogNoRedirectUpsert(rows []CatalogNoRedirect) error {
	if len(rows) == 0 {
		return nil
	}
	if len(rows) > MaxCatalogBatch {
		return errCatalogBatch
	}
	n := len(rows)
	p, sc, o, fl, miss := make([]string, n), make([]string, n), make([]string, n), make([]string, n), make([]int16, n)
	for i, r := range rows {
		p[i], sc[i], o[i], fl[i], miss[i] = r.Pattern, r.Scope, r.Origin, joinComma(r.Flags), r.MissingRuns
	}
	_, err := g.tx.Exec(g.ctx, qCatalogNoRedirectUpsert, p, sc, o, fl, miss)
	return sanitize(err)
}

const qCatalogNoRedirectRemove = `DELETE FROM ctrlz.catalog_no_redirect_domain WHERE pattern = ANY ($1::text[])`

// CatalogNoRedirectRemove deletes the named rows (worker), at most MaxCatalogBatch.
func (g GlobalTx) CatalogNoRedirectRemove(patterns []string) error {
	if len(patterns) == 0 {
		return nil
	}
	if len(patterns) > MaxCatalogBatch {
		return errCatalogBatch
	}
	_, err := g.tx.Exec(g.ctx, qCatalogNoRedirectRemove, patterns)
	return sanitize(err)
}

// Filters and their modes ---------------------------------------------------------------------------------------

// CatalogFilterInfo is the part of a catalog_filter row the importer reads.
type CatalogFilterInfo struct {
	ID     string
	WireID int64
	Native bool
	State  string
}

const qCatalogFiltersAll = `SELECT id, wire_id, kind = 'native', state FROM ctrlz.catalog_filter ORDER BY id`

// CatalogFiltersAll lists the filters (worker, admin).
func (g GlobalTx) CatalogFiltersAll() ([]CatalogFilterInfo, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogFiltersAll)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogFilterInfo
	for rows.Next() {
		var f CatalogFilterInfo
		if err := rows.Scan(&f.ID, &f.WireID, &f.Native, &f.State); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, f)
	}
	return out, sanitize(rows.Err())
}

// CatalogModeRow is a catalog_filter_mode row.
type CatalogModeRow struct {
	Filter, Mode string
	WireID       int64
	Version      int64
	Sources      []byte // JSON array of source ids
}

const qCatalogFilterModesAll = `SELECT filter_id, mode, wire_id, version, sources FROM ctrlz.catalog_filter_mode ORDER BY filter_id, mode`

// CatalogFilterModesAll lists the modes (worker, admin).
func (g GlobalTx) CatalogFilterModesAll() ([]CatalogModeRow, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogFilterModesAll)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogModeRow
	for rows.Next() {
		var m CatalogModeRow
		if err := rows.Scan(&m.Filter, &m.Mode, &m.WireID, &m.Version, &m.Sources); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, m)
	}
	return out, sanitize(rows.Err())
}

const qCatalogFilterModeSet = `UPDATE ctrlz.catalog_filter_mode SET version = $3, sources = $4 WHERE filter_id = $1 AND mode = $2`

// CatalogFilterModeSet records the version and the sources of one mode (worker).
func (g GlobalTx) CatalogFilterModeSet(filter, mode string, version int64, sources []byte) error {
	_, err := g.tx.Exec(g.ctx, qCatalogFilterModeSet, filter, mode, version, sources)
	return sanitize(err)
}

// A deprecated filter stays deprecated: only available and unavailable move (5.5).
const qCatalogFilterStateSet = `UPDATE ctrlz.catalog_filter SET state = $2 WHERE id = $1 AND state <> 'deprecated' AND state <> $2`

// CatalogFilterStateSet sets a filter available or unavailable (worker); a deprecated filter is left as it is.
func (g GlobalTx) CatalogFilterStateSet(id, state string) error {
	_, err := g.tx.Exec(g.ctx, qCatalogFilterStateSet, id, state)
	return sanitize(err)
}

// Revisions and requests, the parts of the hourly step -----------------------------------------------------

const qCatalogRevisionsByState = `SELECT ` + catalogRevisionCols + ` FROM ctrlz.catalog_revisions WHERE state = $1 ORDER BY source_id, fetched_at DESC, id DESC LIMIT $2`

// CatalogRevisionsByState lists the revisions in a state, at most limit (worker, admin): the accepted rows of every source for a build, the held ones
// for the page. The accepted and the held state have one row for each source at most.
func (g GlobalTx) CatalogRevisionsByState(state string, limit int) ([]CatalogRevision, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogRevisionsByState, state, int32(limit))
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

const qCatalogRevisionDelete = `DELETE FROM ctrlz.catalog_revisions WHERE id = $1`

// CatalogRevisionDelete deletes one revision (worker): a held one a newer one replaced, an old previous one, a rejected one past 90 days, or the row
// that a reopen removes. A geoip_versions row that names it makes this fail with ErrConstraint: the importer deletes those first (3.2).
func (g GlobalTx) CatalogRevisionDelete(id uuid.UUID) (bool, error) {
	tag, err := g.tx.Exec(g.ctx, qCatalogRevisionDelete, id)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

const qCatalogRequestsDeleteOld = `DELETE FROM ctrlz.catalog_requests WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.catalog_requests
   WHERE state IN ('done', 'failed') AND finished_at < $1::timestamptz` + keyOrder + ` LIMIT $2` + lockUpdateSkipLocked + `))
  AND state IN ('done', 'failed') AND finished_at < $1::timestamptz`

// CatalogRequestsDeleteOldBatch deletes at most limit finished requests that ended before the cutoff (worker; 14: 90 days). Fewer than limit means
// none are left. The caller runs it in its own transaction through sweepbatch.Drain.
func (g GlobalTx) CatalogRequestsDeleteOldBatch(before time.Time, limit int) (int, error) {
	if limit < 1 {
		return 0, errors.New("store: sweep batch size must be positive")
	}
	tag, err := g.tx.Exec(g.ctx, qCatalogRequestsDeleteOld, before, int32(limit))
	if err != nil {
		return 0, sanitize(err)
	}
	return int(tag.RowsAffected()), nil
}

const qCatalogNow = `SELECT now()`

// CatalogNow reads the database clock (worker): every age and date the importer judges is counted on it, never on the panel's clock (6.2).
func (g GlobalTx) CatalogNow() (time.Time, error) {
	var t time.Time
	err := g.tx.QueryRow(g.ctx, qCatalogNow).Scan(&t)
	return t, sanitize(err)
}

const qCatalogSourceEtagClear = `UPDATE ctrlz.catalog_sources SET etag = NULL WHERE id = $1`

// CatalogSourceEtagClear forgets the validator of a source's last body (worker): a reopen clears it so the next fetch brings the body again, and a source
// whose accepted revision lost a raw file loses it (6.2, 3.3).
func (g GlobalTx) CatalogSourceEtagClear(id string) error {
	_, err := g.tx.Exec(g.ctx, qCatalogSourceEtagClear, id)
	return sanitize(err)
}

const qCatalogSourceEtagSet = `UPDATE ctrlz.catalog_sources SET etag = $2 WHERE id = $1`

// CatalogSourceEtagSet stores the validator of a source's last body and nothing else (worker). The export's is written this way, after the decisions of
// its cuts, so a worker that stops between them leaves the old validator and the next fetch brings the body again (6.2).
func (g GlobalTx) CatalogSourceEtagSet(id, etag string) error {
	_, err := g.tx.Exec(g.ctx, qCatalogSourceEtagSet, id, etag)
	return sanitize(err)
}

// CatalogDomainCheck is a row of catalog_domain_check as the daily slice reads it.
type CatalogDomainCheck struct {
	Pattern   string
	State     string
	CheckedAt *time.Time
}

const qCatalogDomainChecksDueRows = `SELECT pattern, state, checked_at FROM ctrlz.catalog_domain_check ORDER BY checked_at NULLS FIRST, pattern LIMIT $1`

// CatalogDomainChecksDueRows is CatalogDomainChecksDue with the state and the time of each row, which the rule of 8.5 needs (two answers of NXDOMAIN at
// least 6 days apart make a domain dead).
func (g GlobalTx) CatalogDomainChecksDueRows(limit int) ([]CatalogDomainCheck, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogDomainChecksDueRows, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogDomainCheck
	for rows.Next() {
		var r CatalogDomainCheck
		if err := rows.Scan(&r.Pattern, &r.State, &r.CheckedAt); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, r)
	}
	return out, sanitize(rows.Err())
}
