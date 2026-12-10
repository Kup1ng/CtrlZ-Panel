package store

import (
	"time"

	"github.com/google/uuid"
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

const catalogAdminServiceSelect = `SELECT s.slug, s.category_id, s.name_en, s.name_fa, COALESCE(s.logo_ref, ''), s.state, s.origin, s.wire_id,
  NOT s.redirect_allowed, s.name_fa_reviewed, s.risk_flag, s.allowed_regions, d.n, COALESCE(d.dead, false), COALESCE(d.rereg, false)
FROM ctrlz.catalog_service s
LEFT JOIN LATERAL (
  SELECT count(*)::int AS n, bool_or(c.state = 'dead') AS dead, bool_or(c.reregistered_at IS NOT NULL) AS rereg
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

const qCatalogAdminDomains = `SELECT x.pattern, x.kind, x.origin, COALESCE(c.state, 'unknown'), c.checked_at, c.dead_since, c.reregistered_at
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

// One statement per list, because a table name is never put into a statement by a program (the lint reads each as a constant).
const (
	qCatalogListProtected = `SELECT pattern, origin, '', '{}'::text[] FROM ctrlz.catalog_protected_domains
WHERE pattern > $1 AND ($2 = '' OR strpos(pattern, lower($2)) > 0) AND ($3 = '' OR origin = $3) ORDER BY pattern LIMIT $4`
	qCatalogListInfra = `SELECT pattern, origin, '', '{}'::text[] FROM ctrlz.catalog_infra_denylist
WHERE pattern > $1 AND ($2 = '' OR strpos(pattern, lower($2)) > 0) AND ($3 = '' OR origin = $3) ORDER BY pattern LIMIT $4`
	qCatalogListNoRedirect = `SELECT pattern, origin, scope, flags FROM ctrlz.catalog_no_redirect_domain
WHERE pattern > $1 AND ($2 = '' OR strpos(pattern, lower($2)) > 0) AND ($3 = '' OR origin = $3) ORDER BY pattern LIMIT $4`
)

// CatalogAdminList lists one list by pattern, after the given pattern, at most limit. list is `protected`, `no-redirect` or `infra-denylist`
// and anything else reads no row.
func (g GlobalTx) CatalogAdminList(list, q, origin, after string, limit int) ([]CatalogAdminListRow, error) {
	var stmt string
	switch list {
	case "protected":
		stmt = qCatalogListProtected
	case "no-redirect":
		stmt = qCatalogListNoRedirect
	case "infra-denylist":
		stmt = qCatalogListInfra
	default:
		return nil, nil
	}
	rows, err := g.tx.Query(g.ctx, stmt, after, q, origin, int32(limit))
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

// The membership reads a route runs before it writes an override (15.1: iranian_name, covers_service, domain_refused). Each matches a name equal
// to a row or under one, by the end of the string and not by a pattern, so no character of a name is ever a wildcard.
const (
	qCatalogNoRedirectCovers = `SELECT EXISTS (SELECT 1 FROM ctrlz.catalog_no_redirect_domain
  WHERE pattern = $1 OR (scope = 'domain' AND right($1, length(pattern) + 1) = '.' || pattern))`
	qCatalogDenylistCovers = `SELECT EXISTS (SELECT 1 FROM ctrlz.catalog_infra_denylist WHERE pattern = $1 OR right($1, length(pattern) + 1) = '.' || pattern)`
	qCatalogCoveredService = `SELECT d.slug FROM ctrlz.catalog_service_domain d JOIN ctrlz.catalog_service s ON s.slug = d.slug
  WHERE s.redirect_allowed AND d.origin IN ('base', 'admin') AND (d.pattern = $1 OR right(d.pattern, length($1) + 1) = '.' || $1) ORDER BY d.slug LIMIT 1`
	qCatalogIranianDomain = `SELECT EXISTS (SELECT 1 FROM ctrlz.catalog_service_domain d JOIN ctrlz.catalog_service s ON s.slug = d.slug
  WHERE NOT s.redirect_allowed AND d.pattern = $1)`
	qCatalogDomainOwners = `SELECT slug FROM ctrlz.catalog_service_domain WHERE pattern = $1 ORDER BY slug LIMIT 5`
)

// CatalogNoRedirectCovers reports whether a name is on the never-proxied list, or under a row of scope domain.
func (g GlobalTx) CatalogNoRedirectCovers(name string) (bool, error) {
	var ok bool
	err := g.tx.QueryRow(g.ctx, qCatalogNoRedirectCovers, name).Scan(&ok)
	return ok, sanitize(err)
}

// CatalogDenylistCovers reports whether a name is on the infrastructure denylist or under a row of it.
func (g GlobalTx) CatalogDenylistCovers(name string) (bool, error) {
	var ok bool
	err := g.tx.QueryRow(g.ctx, qCatalogDenylistCovers, name).Scan(&ok)
	return ok, sanitize(err)
}

// CatalogCoveredService returns a service that is not Iranian and holds a base or admin domain equal to or under the pattern.
func (g GlobalTx) CatalogCoveredService(pattern string) (slug string, found bool, err error) {
	found, err = notFound(g.tx.QueryRow(g.ctx, qCatalogCoveredService, pattern).Scan(&slug))
	return slug, found, err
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

// CatalogSizes are the row counts that the limits of 14 are judged against before an override is written.
type CatalogSizes struct {
	Services, ServiceDomains, NoRedirect, Protected, Denylist int64
}

const qCatalogSizes = `SELECT (SELECT count(*) FROM ctrlz.catalog_service), (SELECT count(*) FROM ctrlz.catalog_service_domain),
  (SELECT count(*) FROM ctrlz.catalog_no_redirect_domain), (SELECT count(*) FROM ctrlz.catalog_protected_domains), (SELECT count(*) FROM ctrlz.catalog_infra_denylist)`

// CatalogSizes counts the rows of the content tables.
func (g GlobalTx) CatalogSizes() (CatalogSizes, error) {
	var s CatalogSizes
	err := g.tx.QueryRow(g.ctx, qCatalogSizes).Scan(&s.Services, &s.ServiceDomains, &s.NoRedirect, &s.Protected, &s.Denylist)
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
