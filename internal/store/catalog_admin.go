package store

import (
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The reads of the admin's catalogue routes (p6-catalog 15.1) that M1's methods do not cover. Everything here is a SELECT over tables the admin
// holds S on: the admin never writes a content table (0, finding 7), it asks through catalog_overrides and catalog_requests. Each statement is
// bounded by a LIMIT the caller passes or a constant, and none takes a tenant: the catalogue is global.

// CatalogSourceStat is what the sources list shows besides the source row: the counts of its accepted revision, the held revision and how many
// were rejected.
type CatalogSourceStat struct {
	SourceID       string
	AcceptedCounts []byte    // JSON of the accepted revision's counts, or nil
	HeldRevision   uuid.UUID // the nil uuid: none
	Rejected       int64
}

const qCatalogSourceStats = `SELECT source_id,
  (array_agg(counts) FILTER (WHERE state = 'accepted'))[1]::text,
  (array_agg(id) FILTER (WHERE state = 'held'))[1],
  count(*) FILTER (WHERE state = 'rejected')
FROM ctrlz.catalog_revisions GROUP BY source_id ORDER BY source_id LIMIT 1024`

// CatalogSourceStats reads one row per source that has a revision.
func (g GlobalTx) CatalogSourceStats() ([]CatalogSourceStat, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogSourceStats)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogSourceStat
	for rows.Next() {
		var s CatalogSourceStat
		var counts *string
		var held *uuid.UUID
		if err := rows.Scan(&s.SourceID, &counts, &held, &s.Rejected); err != nil {
			return nil, sanitize(err)
		}
		if counts != nil {
			s.AcceptedCounts = []byte(*counts)
		}
		if held != nil {
			s.HeldRevision = *held
		}
		out = append(out, s)
	}
	return out, sanitize(rows.Err())
}

// CatalogAdminMode is one mode of a filter with its entry count in the current version.
type CatalogAdminMode struct {
	ID      string
	Entries int64
}

// CatalogAdminFilter is a filter row of the admin's Filters tab.
type CatalogAdminFilter struct {
	ID, NameEN, NameFA, Category, State string
	Modes                               []CatalogAdminMode
}

const qCatalogAdminFilters = `SELECT f.id, f.name_en, f.name_fa, COALESCE(f.category_id, ''), f.state, COALESCE(m.mode, ''), COALESCE(t.entries, 0)
FROM ctrlz.catalog_filter f
LEFT JOIN ctrlz.catalog_filter_mode m ON m.filter_id = f.id
LEFT JOIN ctrlz.catalog_filter_table t ON t.filter_id = f.id AND t.mode = m.mode AND t.version = (SELECT version FROM ctrlz.catalog_versions WHERE state = 'current')
ORDER BY f.id, m.wire_id LIMIT 2048`

// CatalogAdminFilters lists the filters with their modes and the entries each mode has in the current version (0 when there is none yet).
func (g GlobalTx) CatalogAdminFilters() ([]CatalogAdminFilter, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogAdminFilters)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogAdminFilter
	for rows.Next() {
		var f CatalogAdminFilter
		var m CatalogAdminMode
		if err := rows.Scan(&f.ID, &f.NameEN, &f.NameFA, &f.Category, &f.State, &m.ID, &m.Entries); err != nil {
			return nil, sanitize(err)
		}
		if n := len(out); n == 0 || out[n-1].ID != f.ID {
			out = append(out, f)
		}
		if m.ID != "" {
			last := &out[len(out)-1]
			last.Modes = append(last.Modes, m)
		}
	}
	return out, sanitize(rows.Err())
}

const qCatalogCategoriesAll = `SELECT id, name_fa, name_en FROM ctrlz.catalog_service_category ORDER BY id LIMIT 64`

// CatalogCategoriesAll reads the service categories for the admin (the tenant's read is Tx.CatalogCategories).
func (g GlobalTx) CatalogCategoriesAll() ([]CategoryRow, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogCategoriesAll)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CategoryRow
	for rows.Next() {
		var c CategoryRow
		if err := rows.Scan(&c.ID, &c.NameFA, &c.NameEN); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, c)
	}
	return out, sanitize(rows.Err())
}

// CatalogAdminService is a service as the admin's Services tab and panel read it. Iranian is NOT redirect_allowed: the two are one fact (9.1).
type CatalogAdminService struct {
	Slug, Category, NameEN, NameFA, Logo, State, Origin string
	WireID                                              int32
	Iranian, NameFAReviewed, Risk                       bool
	AllowedRegions                                      []string
	Domains                                             int
	Dead, ReregisteredAgain                             bool
}

// The "registered again" flag shows for 90 days after the last hit (8.5, D31) and then ends by itself, so a wrong revision of New Domains leaves
// nothing behind that a person must clear. The row keeps its time; only the reading of it expires.
const catalogReregisteredSQL = `c.reregistered_at > now() - interval '90 days'`

const catalogAdminServiceSelect = `SELECT s.slug, s.category_id, s.name_en, s.name_fa, COALESCE(s.logo_ref, ''), s.state, s.origin, s.wire_id,
  NOT s.redirect_allowed, s.name_fa_reviewed, s.risk_flag, s.allowed_regions, d.n, COALESCE(d.dead, false), COALESCE(d.rereg, false)
FROM ctrlz.catalog_service s
LEFT JOIN LATERAL (
  SELECT count(*)::int AS n, bool_or(c.state = 'dead') AS dead, bool_or(` + catalogReregisteredSQL + `) AS rereg
  FROM ctrlz.catalog_service_domain x LEFT JOIN ctrlz.catalog_domain_check c ON c.pattern = x.pattern WHERE x.slug = s.slug) d ON true`

// $1 is the slug after which the page starts; the four filters are empty strings when unset. The flag filter is the four flags of 15.1.
const qCatalogAdminServices = catalogAdminServiceSelect + `
WHERE s.slug > $1
  AND ($2 = '' OR strpos(lower(s.slug || ' ' || s.name_en || ' ' || s.name_fa), lower($2)) > 0)
  AND ($3 = '' OR s.category_id = $3)
  AND ($4 = '' OR s.state = $4)
  AND ($5 = '' OR ($5 = 'dead' AND d.dead) OR ($5 = 'registered_again' AND d.rereg) OR ($5 = 'name_unreviewed' AND NOT s.name_fa_reviewed) OR ($5 = 'one_domain' AND d.n = 1))
ORDER BY s.slug LIMIT $6`

const qCatalogAdminServiceGet = catalogAdminServiceSelect + ` WHERE s.slug = $1`

func scanCatalogAdminService(row interface{ Scan(...any) error }) (CatalogAdminService, error) {
	var s CatalogAdminService
	err := row.Scan(&s.Slug, &s.Category, &s.NameEN, &s.NameFA, &s.Logo, &s.State, &s.Origin, &s.WireID, &s.Iranian, &s.NameFAReviewed, &s.Risk,
		&s.AllowedRegions, &s.Domains, &s.Dead, &s.ReregisteredAgain)
	return s, err
}

// CatalogAdminServices lists services by slug, after the given slug, at most limit. q matches the slug and both names; the others are exact.
func (g GlobalTx) CatalogAdminServices(q, category, state, flag, after string, limit int) ([]CatalogAdminService, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogAdminServices, after, q, category, state, flag, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogAdminService
	for rows.Next() {
		s, err := scanCatalogAdminService(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, s)
	}
	return out, sanitize(rows.Err())
}

// CatalogAdminServiceGet reads one service; found is false when there is none.
func (g GlobalTx) CatalogAdminServiceGet(slug string) (CatalogAdminService, bool, error) {
	s, err := scanCatalogAdminService(g.tx.QueryRow(g.ctx, qCatalogAdminServiceGet, slug))
	ok, err := notFound(err)
	return s, ok, err
}

// CatalogAdminDomain is a domain of a service with the state of its last check (8.5).
type CatalogAdminDomain struct {
	Pattern, Kind, Origin, Check         string
	CheckedAt, DeadSince, ReregisteredAt *time.Time
}

const qCatalogAdminDomains = `SELECT x.pattern, x.kind, x.origin, COALESCE(c.state, 'unknown'), c.checked_at, c.dead_since,
  CASE WHEN ` + catalogReregisteredSQL + ` THEN c.reregistered_at END
FROM ctrlz.catalog_service_domain x LEFT JOIN ctrlz.catalog_domain_check c ON c.pattern = x.pattern
WHERE x.slug = $1 ORDER BY x.pattern LIMIT 2001`

// CatalogAdminDomains lists the domains of a service, at most 2,001 (the limit of one service is 2,000, 14).
func (g GlobalTx) CatalogAdminDomains(slug string) ([]CatalogAdminDomain, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogAdminDomains, slug)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogAdminDomain
	for rows.Next() {
		var d CatalogAdminDomain
		if err := rows.Scan(&d.Pattern, &d.Kind, &d.Origin, &d.Check, &d.CheckedAt, &d.DeadSince, &d.ReregisteredAt); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, d)
	}
	return out, sanitize(rows.Err())
}

// CatalogAdminListRow is a row of one of the three lists.
type CatalogAdminListRow struct {
	Pattern, Origin, Scope string // Scope is empty for the lists that have none
	Flags                  []string
}

// One statement per list, because a table name is never put into a statement by a program (the SQL lint needs each to be a go/types constant at the call that sends it).
const (
	qCatalogListProtected = `SELECT pattern, origin, '', '{}'::text[] FROM ctrlz.catalog_protected_domains
WHERE pattern > $1 AND ($2 = '' OR strpos(pattern, lower($2)) > 0) AND ($3 = '' OR origin = $3) ORDER BY pattern LIMIT $4`
	qCatalogListInfra = `SELECT pattern, origin, '', '{}'::text[] FROM ctrlz.catalog_infra_denylist
WHERE pattern > $1 AND ($2 = '' OR strpos(pattern, lower($2)) > 0) AND ($3 = '' OR origin = $3) ORDER BY pattern LIMIT $4`
	qCatalogListNoRedirect = `SELECT pattern, origin, scope, flags FROM ctrlz.catalog_no_redirect_domain
WHERE pattern > $1 AND ($2 = '' OR strpos(pattern, lower($2)) > 0) AND ($3 = '' OR origin = $3) ORDER BY pattern LIMIT $4`
)

// CatalogAdminList lists one list by pattern, after the given pattern, at most limit. list is `protected`, `no-redirect` or `infra-denylist`
// and anything else reads no row. Each case sends its own constant at the call, because the SQL lint reads the argument of Query as a go/types
// constant and a variable that holds one is not.
func (g GlobalTx) CatalogAdminList(list, q, origin, after string, limit int) ([]CatalogAdminListRow, error) {
	var rows pgx.Rows
	var err error
	switch list {
	case "protected":
		rows, err = g.tx.Query(g.ctx, qCatalogListProtected, after, q, origin, int32(limit))
	case "no-redirect":
		rows, err = g.tx.Query(g.ctx, qCatalogListNoRedirect, after, q, origin, int32(limit))
	case "infra-denylist":
		rows, err = g.tx.Query(g.ctx, qCatalogListInfra, after, q, origin, int32(limit))
	default:
		return nil, nil
	}
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogAdminListRow
	for rows.Next() {
		var r CatalogAdminListRow
		if err := rows.Scan(&r.Pattern, &r.Origin, &r.Scope, &r.Flags); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, r)
	}
	return out, sanitize(rows.Err())
}

// The membership reads a route runs before it writes an override (15.1: iranian_name, covers_service, domain_refused, the limits). The build applies
// an override and does not judge it (build.Overrides), so a route that judged only the tables of the last build would let two requests that are each
// fine against the tables make a set the next build refuses (S3, the limits), and a refused build stops every release. So each read is of the
// effective state: the table with the pending overrides applied, (table minus the removes) plus the adds. An override the last build already
// applied changes nothing here, because the table holds its result and a set does not count a row twice.
//
// A name matches a row when it equals it or is under it, by the end of the string and not by a pattern, so no character of a name is a wildcard.
const (
	// effServiceBody is the services with their effective redirect_allowed: the `iranian` an override sets, else the table's, and a service the admin
	// added that the build has not made yet.
	effServiceBody = `SELECT s.slug, COALESCE(NOT (o.value->>'iranian')::boolean, s.redirect_allowed) AS redirect_allowed
    FROM ctrlz.catalog_service s LEFT JOIN ctrlz.catalog_overrides o ON o.target = 'service' AND o.key = s.slug
  UNION ALL
  SELECT o.key, NOT COALESCE((o.value->>'iranian')::boolean, false) FROM ctrlz.catalog_overrides o
    WHERE o.target = 'service' AND o.op = 'add' AND NOT EXISTS (SELECT 1 FROM ctrlz.catalog_service s WHERE s.slug = o.key)`
	// effDomainBody is the domains of the services: the table's less the pending removes, and the pending adds (key `<slug>/<pattern>`).
	effDomainBody = `SELECT d.slug, d.pattern, d.origin FROM ctrlz.catalog_service_domain d
    WHERE NOT EXISTS (SELECT 1 FROM ctrlz.catalog_overrides o WHERE o.target = 'service_domain' AND o.op = 'remove' AND o.key = d.slug || '/' || d.pattern)
  UNION ALL
  SELECT left(o.key, strpos(o.key, '/') - 1), substr(o.key, strpos(o.key, '/') + 1), 'admin' FROM ctrlz.catalog_overrides o
    WHERE o.target = 'service_domain' AND o.op = 'add' AND strpos(o.key, '/') > 1`

	qCatalogNoRedirectCovers = `WITH eff AS (
  SELECT n.pattern, n.scope FROM ctrlz.catalog_no_redirect_domain n
    WHERE NOT EXISTS (SELECT 1 FROM ctrlz.catalog_overrides o WHERE o.target = 'no_redirect' AND o.op = 'remove' AND o.key = n.pattern)
  UNION ALL
  SELECT o.key, COALESCE(o.value->>'scope', 'domain') FROM ctrlz.catalog_overrides o WHERE o.target = 'no_redirect' AND o.op = 'add')
SELECT EXISTS (SELECT 1 FROM eff WHERE pattern = $1 OR (scope = 'domain' AND right($1, length(pattern) + 1) = '.' || pattern))`
	qCatalogDenylistCovers = `WITH eff AS (
  SELECT t.pattern FROM ctrlz.catalog_infra_denylist t
    WHERE NOT EXISTS (SELECT 1 FROM ctrlz.catalog_overrides o WHERE o.target = 'infra_denylist' AND o.op = 'remove' AND o.key = t.pattern)
  UNION ALL
  SELECT o.key FROM ctrlz.catalog_overrides o WHERE o.target = 'infra_denylist' AND o.op = 'add')
SELECT EXISTS (SELECT 1 FROM eff WHERE pattern = $1 OR right($1, length(pattern) + 1) = '.' || pattern)`
	// $2 is the scope of the pattern the caller means to add: a row of scope host covers the one name, so only a row of scope domain reaches the
	// names under it.
	qCatalogCoveredService = `WITH eff_service AS (` + effServiceBody + `), eff_domain AS (` + effDomainBody + `)
SELECT d.slug FROM eff_domain d JOIN eff_service s ON s.slug = d.slug
  WHERE s.redirect_allowed AND d.origin IN ('base', 'admin') AND (d.pattern = $1 OR ($2 = 'domain' AND right(d.pattern, length($1) + 1) = '.' || $1))
  ORDER BY d.slug LIMIT 1`
	qCatalogIranianDomain = `WITH eff_service AS (` + effServiceBody + `), eff_domain AS (` + effDomainBody + `)
SELECT EXISTS (SELECT 1 FROM eff_domain d JOIN eff_service s ON s.slug = d.slug WHERE NOT s.redirect_allowed AND d.pattern = $1)`
	qCatalogDomainOwners = `WITH eff_domain AS (` + effDomainBody + `) SELECT DISTINCT slug FROM eff_domain WHERE pattern = $1 ORDER BY slug LIMIT 5`
)

// CatalogNoRedirectCovers reports whether a name is on the never-proxied list, or under a row of scope domain, counting the pending overrides.
func (g GlobalTx) CatalogNoRedirectCovers(name string) (bool, error) {
	var ok bool
	err := g.tx.QueryRow(g.ctx, qCatalogNoRedirectCovers, name).Scan(&ok)
	return ok, sanitize(err)
}

// One statement per list for the two reads of a list row, for the same reason CatalogAdminList has one each. A row is effective when the table holds
// it and no remove override hides it, or an add override gives it, in any scope: this is the measure CatalogSizes counts by (a UNION on the pattern),
// so the limit check and the sizes agree on what a new row is.
const (
	// The table's own row, with no override applied: its origin says who the next build gets the row from.
	qCatalogRowProtected  = `SELECT '', origin FROM ctrlz.catalog_protected_domains WHERE pattern = $1`
	qCatalogRowNoRedirect = `SELECT scope, origin FROM ctrlz.catalog_no_redirect_domain WHERE pattern = $1`
	qCatalogRowInfra      = `SELECT '', origin FROM ctrlz.catalog_infra_denylist WHERE pattern = $1`
	qCatalogHasProtected  = `SELECT (EXISTS (SELECT 1 FROM ctrlz.catalog_protected_domains t WHERE t.pattern = $1)
    AND NOT EXISTS (SELECT 1 FROM ctrlz.catalog_overrides o WHERE o.target = 'protected' AND o.op = 'remove' AND o.key = $1))
  OR EXISTS (SELECT 1 FROM ctrlz.catalog_overrides o WHERE o.target = 'protected' AND o.op = 'add' AND o.key = $1)`
	qCatalogHasInfra = `SELECT (EXISTS (SELECT 1 FROM ctrlz.catalog_infra_denylist t WHERE t.pattern = $1)
    AND NOT EXISTS (SELECT 1 FROM ctrlz.catalog_overrides o WHERE o.target = 'infra_denylist' AND o.op = 'remove' AND o.key = $1))
  OR EXISTS (SELECT 1 FROM ctrlz.catalog_overrides o WHERE o.target = 'infra_denylist' AND o.op = 'add' AND o.key = $1)`
	qCatalogHasNoRedirect = `SELECT (EXISTS (SELECT 1 FROM ctrlz.catalog_no_redirect_domain n WHERE n.pattern = $1)
    AND NOT EXISTS (SELECT 1 FROM ctrlz.catalog_overrides o WHERE o.target = 'no_redirect' AND o.op = 'remove' AND o.key = $1))
  OR EXISTS (SELECT 1 FROM ctrlz.catalog_overrides o WHERE o.target = 'no_redirect' AND o.op = 'add' AND o.key = $1)`
)

// CatalogListRow is the table's row of a list for a pattern, with its scope (only the never-proxied list has one) and its origin, whatever overrides
// are pending. The table is the output of the last build, which replays every override on the base and merges the base, the admin and the import: the
// row's origin is only the first of those that give it, and its scope the widest. Neither names the full set of sources, so a row of origin `admin`
// may be given by the import too, and a row of origin `base` and scope `domain` may be a base host row that another source widened. The list edit
// route reads it for what it can say (a row of scope `host` is host in every source; a row of scope `domain` is not narrowed) and writes an override
// when it cannot tell, never skipping one on the strength of the origin (A1C-r2-3, A1C-r3-1, A1C2-r1-4). A row the table does not hold says nothing
// about the sources behind a remove override either: the build hid them.
func (g GlobalTx) CatalogListRow(list, pattern string) (scope, origin string, found bool, err error) {
	// One call per statement, so the lint that pins the statements which name the never-proxied table reads each one.
	switch list {
	case "protected":
		found, err = notFound(g.tx.QueryRow(g.ctx, qCatalogRowProtected, pattern).Scan(&scope, &origin))
	case "no-redirect":
		found, err = notFound(g.tx.QueryRow(g.ctx, qCatalogRowNoRedirect, pattern).Scan(&scope, &origin))
	case "infra-denylist":
		found, err = notFound(g.tx.QueryRow(g.ctx, qCatalogRowInfra, pattern).Scan(&scope, &origin))
	}
	return scope, origin, found, err
}

// CatalogListHas reports whether the effective list (the table with the pending overrides applied) holds this pattern, in any scope. The list edit
// route reads it to count the rows an edit adds: a row the list already holds is no growth (A1C-r1-3), and a change of its scope is none either
// (A1C-r2-2).
func (g GlobalTx) CatalogListHas(list, pattern string) (bool, error) {
	var ok bool
	var err error
	switch list {
	case "protected":
		err = g.tx.QueryRow(g.ctx, qCatalogHasProtected, pattern).Scan(&ok)
	case "no-redirect":
		err = g.tx.QueryRow(g.ctx, qCatalogHasNoRedirect, pattern).Scan(&ok)
	case "infra-denylist":
		err = g.tx.QueryRow(g.ctx, qCatalogHasInfra, pattern).Scan(&ok)
	default:
		return false, nil
	}
	return ok, sanitize(err)
}

// CatalogDenylistCovers reports whether a name is on the infrastructure denylist or under a row of it, counting the pending overrides.
func (g GlobalTx) CatalogDenylistCovers(name string) (bool, error) {
	var ok bool
	err := g.tx.QueryRow(g.ctx, qCatalogDenylistCovers, name).Scan(&ok)
	return ok, sanitize(err)
}

// CatalogCoveredService returns a service that is not Iranian and holds a base or admin domain equal to the pattern, or, when scope is `domain`,
// under it.
func (g GlobalTx) CatalogCoveredService(pattern, scope string) (slug string, found bool, err error) {
	found, err = notFound(g.tx.QueryRow(g.ctx, qCatalogCoveredService, pattern, scope).Scan(&slug))
	return slug, found, err
}

// CatalogNoRedirectScope is the scope of a row of the never-proxied table (not of the pending overrides), and whether the table has the row. A delete
// of a removal puts that row back, and the check for a service that the row would cover needs the scope the row has.
func (g GlobalTx) CatalogNoRedirectScope(pattern string) (scope string, found bool, err error) {
	found, err = notFound(g.tx.QueryRow(g.ctx, `SELECT scope FROM ctrlz.catalog_no_redirect_domain WHERE pattern = $1`, pattern).Scan(&scope))
	return scope, found, err
}

// CatalogIranianDomain reports whether an Iranian service gives the pattern as one of its domains.
func (g GlobalTx) CatalogIranianDomain(pattern string) (bool, error) {
	var ok bool
	err := g.tx.QueryRow(g.ctx, qCatalogIranianDomain, pattern).Scan(&ok)
	return ok, sanitize(err)
}

// CatalogDomainOwners lists at most five services that hold the pattern as a domain.
func (g GlobalTx) CatalogDomainOwners(pattern string) ([]string, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogDomainOwners, pattern)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, s)
	}
	return out, sanitize(rows.Err())
}

// CatalogSizes are the row counts that the limits of 14 are judged against before an override is written: the rows the next build would hold.
type CatalogSizes struct {
	Services, ServiceDomains, NoRedirect, Protected, Denylist int64
}

// qCatalogSizes counts, for each set, the table minus the pending removes plus the pending adds (a set, so a row both in the table and in an
// override counts once). The never-proxied list has a statement of its own because the S8 lint names the statements that may read that table.
const (
	qCatalogSizes = `SELECT
  (SELECT count(*) FROM (SELECT slug FROM ctrlz.catalog_service UNION SELECT key FROM ctrlz.catalog_overrides WHERE target = 'service' AND op = 'add') x),
  (SELECT count(*) FROM ((SELECT slug || '/' || pattern FROM ctrlz.catalog_service_domain EXCEPT SELECT key FROM ctrlz.catalog_overrides WHERE target = 'service_domain' AND op = 'remove')
     UNION SELECT key FROM ctrlz.catalog_overrides WHERE target = 'service_domain' AND op = 'add') x),
  (SELECT count(*) FROM ((SELECT pattern FROM ctrlz.catalog_protected_domains EXCEPT SELECT key FROM ctrlz.catalog_overrides WHERE target = 'protected' AND op = 'remove')
     UNION SELECT key FROM ctrlz.catalog_overrides WHERE target = 'protected' AND op = 'add') x),
  (SELECT count(*) FROM ((SELECT pattern FROM ctrlz.catalog_infra_denylist EXCEPT SELECT key FROM ctrlz.catalog_overrides WHERE target = 'infra_denylist' AND op = 'remove')
     UNION SELECT key FROM ctrlz.catalog_overrides WHERE target = 'infra_denylist' AND op = 'add') x)`
	qCatalogNoRedirectSize = `SELECT count(*) FROM ((SELECT pattern FROM ctrlz.catalog_no_redirect_domain EXCEPT SELECT key FROM ctrlz.catalog_overrides WHERE target = 'no_redirect' AND op = 'remove')
  UNION SELECT key FROM ctrlz.catalog_overrides WHERE target = 'no_redirect' AND op = 'add') x`
)

// CatalogSizes counts the rows the content tables would hold once the pending overrides are applied.
func (g GlobalTx) CatalogSizes() (CatalogSizes, error) {
	var s CatalogSizes
	if err := g.tx.QueryRow(g.ctx, qCatalogSizes).Scan(&s.Services, &s.ServiceDomains, &s.Protected, &s.Denylist); err != nil {
		return s, sanitize(err)
	}
	err := g.tx.QueryRow(g.ctx, qCatalogNoRedirectSize).Scan(&s.NoRedirect)
	return s, sanitize(err)
}

// CatalogNodeVersion is a node with the catalogue version it reports.
type CatalogNodeVersion struct {
	ID             uuid.UUID
	Name           string
	CatalogVersion *int64 // nil: the node has not reported one
}

const qCatalogNodeVersions = `SELECT id, name, CASE WHEN version_info->>'catalog_version' ~ '^[0-9]{1,15}$' THEN (version_info->>'catalog_version')::bigint END
FROM ctrlz.nodes WHERE status <> 'revoked' ORDER BY slot LIMIT 8`

// CatalogNodeVersions reads the catalogue version each live node reports (N2 writes it into version_info; a node that has not is nil).
func (g GlobalTx) CatalogNodeVersions() ([]CatalogNodeVersion, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogNodeVersions)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogNodeVersion
	for rows.Next() {
		var n CatalogNodeVersion
		if err := rows.Scan(&n.ID, &n.Name, &n.CatalogVersion); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, n)
	}
	return out, sanitize(rows.Err())
}

// CatalogGeoipFile is one geoip file row in use, for the admin's GeoIP tab.
type CatalogGeoipFile struct {
	Kind, Version string
	BuiltAt       time.Time // the build epoch the file says, else the time the row was made
	Active        bool
}

const qCatalogGeoipFiles = `SELECT kind, version, COALESCE(build_epoch, created_at), active FROM ctrlz.geoip_versions WHERE active ORDER BY kind LIMIT 8`

// CatalogGeoipFiles reads the files in use, one per kind.
func (g GlobalTx) CatalogGeoipFiles() ([]CatalogGeoipFile, error) {
	rows, err := g.tx.Query(g.ctx, qCatalogGeoipFiles)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CatalogGeoipFile
	for rows.Next() {
		var f CatalogGeoipFile
		if err := rows.Scan(&f.Kind, &f.Version, &f.BuiltAt, &f.Active); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, f)
	}
	return out, sanitize(rows.Err())
}

const qCatalogOverrideGet = `SELECT id, target, key, op, value, note, created_by, created_at FROM ctrlz.catalog_overrides WHERE target = $1 AND key = $2`

// CatalogOverrideGet reads the one override of a target and key; found is false when there is none.
func (g GlobalTx) CatalogOverrideGet(target, key string) (CatalogOverride, bool, error) {
	var o CatalogOverride
	var by *uuid.UUID
	ok, err := notFound(g.tx.QueryRow(g.ctx, qCatalogOverrideGet, target, key).Scan(&o.ID, &o.Target, &o.Key, &o.Op, &o.Value, &o.Note, &by, &o.CreatedAt))
	if by != nil {
		o.CreatedBy = *by
	}
	return o, ok, err
}

const qCatalogOverrideByID = `SELECT id, target, key, op, value, note, created_by, created_at FROM ctrlz.catalog_overrides WHERE id = $1`

// CatalogOverrideByID reads one override; found is false when there is none.
func (g GlobalTx) CatalogOverrideByID(id uuid.UUID) (CatalogOverride, bool, error) {
	var o CatalogOverride
	var by *uuid.UUID
	ok, err := notFound(g.tx.QueryRow(g.ctx, qCatalogOverrideByID, id).Scan(&o.ID, &o.Target, &o.Key, &o.Op, &o.Value, &o.Note, &by, &o.CreatedAt))
	if by != nil {
		o.CreatedBy = *by
	}
	return o, ok, err
}
