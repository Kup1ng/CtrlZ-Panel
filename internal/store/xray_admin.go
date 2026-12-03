package store

import (
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The admin's half of the P4b location and Xray tables (docs/specs/p4b-proxy.md 3.2, 6.1, 13.1). Every method runs in WithGlobal as
// ctrlz_admin, so its reach is the role's grants: locations S I U, node_location_configs S I U D (the only role that reads a fragment
// besides the hub), node_location_config_state S, proxy_settings S and U of two columns, nodes U of the xray columns.
//
// Lock order of a route that writes a config: the admin_jobs row, then the node row (NodeFormLock), then the config row. The triggers
// of migration 0105 take the node row too, so a route that took a config row first and the node row after would meet a second one
// the other way round.

// AdminLocation is a row of locations. Country is empty for a label location and City is empty for a country alone.
type AdminLocation struct {
	ID      uuid.UUID
	WireID  int
	Country string
	City    string
	Label   string
}

const locationColumns = `l.id, l.wire_id, COALESCE(l.country_code::text, ''), COALESCE(l.city, ''), COALESCE(l.label, '')`

func scanLocation(row pgx.Row) (AdminLocation, error) {
	var l AdminLocation
	var wire int32
	err := row.Scan(&l.ID, &wire, &l.Country, &l.City, &l.Label)
	l.WireID = int(wire)
	return l, err
}

// qLocationsLock is the lock of the location routes (6.1: the wire id is taken under it). The one row of proxy_settings stands for it: the
// admin holds no advisory function, and every route that makes a location writes a config of it in the same transaction, so a lock on
// a row that nothing else of the routes touches is the whole of the serialisation that the wire id needs.
const qLocationsLock = `SELECT grant_width FROM ctrlz.proxy_settings` + lockNoKeyUpdate

// LocationsLock takes the lock under which a wire id is chosen.
func (g GlobalTx) LocationsLock() error {
	var w string
	return sanitize(g.tx.QueryRow(g.ctx, qLocationsLock).Scan(&w))
}

const qLocationsAll = `SELECT ` + locationColumns + ` FROM ctrlz.locations l ORDER BY l.wire_id`

// LocationsAll lists every location, oldest wire id first.
func (g GlobalTx) LocationsAll() ([]AdminLocation, error) {
	rows, err := g.tx.Query(g.ctx, qLocationsAll)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []AdminLocation
	for rows.Next() {
		l, err := scanLocation(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, l)
	}
	return out, sanitize(rows.Err())
}

const qLocationFindCountry = `SELECT ` + locationColumns + ` FROM ctrlz.locations l
WHERE l.country_code = $1 AND pg_catalog.lower(pg_catalog.btrim(l.city)) IS NOT DISTINCT FROM $2::text`

const qLocationFindLabel = `SELECT ` + locationColumns + ` FROM ctrlz.locations l
WHERE l.country_code IS NULL AND pg_catalog.lower(pg_catalog.btrim(l.label)) = $1`

// LocationFind reads a location by its key as SC 10.1 folds it: the country in upper case and the city folded, or a label alone. The
// caller passes the folded city (lower case, trimmed) and an empty one for a country alone.
func (g GlobalTx) LocationFind(country, foldedCity, foldedLabel string) (AdminLocation, bool, error) {
	var row pgx.Row
	if country != "" {
		var city any
		if foldedCity != "" {
			city = foldedCity
		}
		row = g.tx.QueryRow(g.ctx, qLocationFindCountry, country, city)
	} else {
		row = g.tx.QueryRow(g.ctx, qLocationFindLabel, foldedLabel)
	}
	l, err := scanLocation(row)
	ok, err := notFound(err)
	return l, ok, err
}

// qLocationInsert gives the new location the smallest number above the largest ever used (6.1). Locations are never deleted, so the
// largest present is the largest ever used. The number is read inside the statement and the caller holds LocationsLock.
const qLocationInsert = `INSERT INTO ctrlz.locations (wire_id, country_code, city, label)
VALUES ((SELECT COALESCE(max(wire_id), 0) + 1 FROM ctrlz.locations), $1, $2, $3)
RETURNING id, wire_id, COALESCE(country_code::text, ''), COALESCE(city, ''), COALESCE(label, '')`

// LocationInsert makes a location. country is upper case; city and label are the trimmed text, with an empty one for none. A country
// carries no label (the label of a country location is only a display name, SC 10.1). Past 65535 locations the CHECK refuses it.
func (g GlobalTx) LocationInsert(country, city, label string) (AdminLocation, error) {
	var c, ci, la any
	if country != "" {
		c = country
	}
	if city != "" {
		ci = city
	}
	if label != "" {
		la = label
	}
	l, err := scanLocation(g.tx.QueryRow(g.ctx, qLocationInsert, c, ci, la))
	return l, sanitize(err)
}

// XrayConfig is a row of node_location_configs with its location. Fragment is the credential of an exit: it leaves the process only
// through the reveal route and never into a log or an audit row.
type XrayConfig struct {
	ID              uuid.UUID
	NodeID          uuid.UUID
	Location        AdminLocation
	Tag             string
	Priority        int
	Enabled         bool
	Note            string
	Fragment        []byte
	SchemaVersion   string
	AcceptedUnknown []string
	// SHA256 is the hex digest of Fragment as the node hashes what it is sent (the text jsonb writes).
	SHA256    string
	CreatedAt time.Time
	UpdatedAt time.Time
}

const xrayConfigColumns = `c.id, c.node_id, ` + locationColumns + `, c.tag, c.priority, c.enabled, COALESCE(c.note, ''),
  c.fragment::text, c.schema_version, c.accepted_unknown,
  pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(c.fragment::text, 'UTF8')), 'hex'), c.created_at, c.updated_at`

func scanXrayConfig(row pgx.Row) (XrayConfig, error) {
	var c XrayConfig
	var wire, prio int32
	var frag string
	err := row.Scan(&c.ID, &c.NodeID, &c.Location.ID, &wire, &c.Location.Country, &c.Location.City, &c.Location.Label,
		&c.Tag, &prio, &c.Enabled, &c.Note, &frag, &c.SchemaVersion, &c.AcceptedUnknown, &c.SHA256, &c.CreatedAt, &c.UpdatedAt)
	c.Location.WireID, c.Priority, c.Fragment = int(wire), int(prio), []byte(frag)
	if c.AcceptedUnknown == nil {
		c.AcceptedUnknown = []string{}
	}
	return c, err
}

const xrayConfigFrom = ` FROM ctrlz.node_location_configs c JOIN ctrlz.locations l ON l.id = c.location_id`

const qXrayConfigsOfNode = `SELECT ` + xrayConfigColumns + xrayConfigFrom + ` WHERE c.node_id = $1 ORDER BY l.wire_id, c.priority, c.tag, c.id`

// XrayConfigsOfNode lists the configs of a node, by location, priority and tag. The fragments are in the rows: the route that
// lists drops them before it answers.
func (g GlobalTx) XrayConfigsOfNode(node uuid.UUID) ([]XrayConfig, error) {
	rows, err := g.tx.Query(g.ctx, qXrayConfigsOfNode, node)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []XrayConfig
	for rows.Next() {
		c, err := scanXrayConfig(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, c)
	}
	return out, sanitize(rows.Err())
}

const qXrayConfigGet = `SELECT ` + xrayConfigColumns + xrayConfigFrom + ` WHERE c.id = $1`

// XrayConfigGet reads one config.
func (g GlobalTx) XrayConfigGet(id uuid.UUID) (XrayConfig, bool, error) {
	c, err := scanXrayConfig(g.tx.QueryRow(g.ctx, qXrayConfigGet, id))
	ok, err := notFound(err)
	return c, ok, err
}

const qXrayConfigNode = `SELECT node_id FROM ctrlz.node_location_configs WHERE id = $1`

// XrayConfigNode reads the node of a config without a lock, so the route can take the node's row first.
func (g GlobalTx) XrayConfigNode(id uuid.UUID) (uuid.UUID, bool, error) {
	var n uuid.UUID
	ok, err := notFound(g.tx.QueryRow(g.ctx, qXrayConfigNode, id).Scan(&n))
	return n, ok, err
}

const qXrayConfigLock = `SELECT id FROM ctrlz.node_location_configs WHERE id = $1` + lockNoKeyUpdate

// XrayConfigLock locks the config row; false when it is gone. The caller holds the node's row already.
func (g GlobalTx) XrayConfigLock(id uuid.UUID) (bool, error) {
	var got uuid.UUID
	return notFound(g.tx.QueryRow(g.ctx, qXrayConfigLock, id).Scan(&got))
}

const qXrayConfigCount = `SELECT count(*), COALESCE(sum(octet_length(fragment::text)), 0) FROM ctrlz.node_location_configs WHERE node_id = $1`

// XrayConfigCount is the number of configs of a node and the bytes of their fragments, which the trigger of 3.2 item 2 bounds (64 and
// 2 MiB). The route reads them under the node's lock to answer xray_config_limit before the database does.
func (g GlobalTx) XrayConfigCount(node uuid.UUID) (rows int, bytes int64, err error) {
	var n, b int64
	if err := g.tx.QueryRow(g.ctx, qXrayConfigCount, node).Scan(&n, &b); err != nil {
		return 0, 0, sanitize(err)
	}
	return int(n), b, nil
}

const qXrayTagTaken = `SELECT EXISTS (SELECT 1 FROM ctrlz.node_location_configs WHERE node_id = $1 AND tag = $2 AND id <> $3)`

// XrayTagTaken says whether another config of the node holds the tag. except is the config that is being changed, or the nil id.
func (g GlobalTx) XrayTagTaken(node uuid.UUID, tag string, except uuid.UUID) (bool, error) {
	var yes bool
	if err := g.tx.QueryRow(g.ctx, qXrayTagTaken, node, tag, except).Scan(&yes); err != nil {
		return false, sanitize(err)
	}
	return yes, nil
}

// XrayConfigIn is what a write of a config gives the database. Fragment is the normal form of xrayschema.
type XrayConfigIn struct {
	Node            uuid.UUID
	Location        uuid.UUID
	Tag             string
	Priority        int
	Enabled         bool
	Note            string
	Fragment        []byte
	SchemaVersion   string
	AcceptedUnknown []string
}

const qXrayConfigInsert = `INSERT INTO ctrlz.node_location_configs (node_id, location_id, tag, priority, enabled, note, fragment, schema_version, accepted_unknown)
VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), $7::jsonb, $8, $9) RETURNING id`

// XrayConfigInsert adds one config. The trigger of 3.2 item 2 steps nodes.xray_rev, so the hub reads the configs again.
func (g GlobalTx) XrayConfigInsert(in XrayConfigIn) (uuid.UUID, error) {
	acc := in.AcceptedUnknown
	if acc == nil {
		acc = []string{}
	}
	var id uuid.UUID
	err := g.tx.QueryRow(g.ctx, qXrayConfigInsert, in.Node, in.Location, in.Tag, int32(in.Priority), in.Enabled, in.Note, string(in.Fragment), in.SchemaVersion, acc).Scan(&id)
	return id, sanitize(err)
}

// qXrayConfigUpdate keeps the fragment, its schema version and its accepted paths when the new ones are NULL: a change of the priority or
// of the switch never reads the fragment (13.1, PUT).
const qXrayConfigUpdate = `UPDATE ctrlz.node_location_configs SET location_id = $2, tag = $3, priority = $4, enabled = $5, note = NULLIF($6, ''),
  fragment = COALESCE($7::jsonb, fragment), schema_version = COALESCE($8::text, schema_version), accepted_unknown = COALESCE($9::text[], accepted_unknown)
WHERE id = $1`

// XrayConfigUpdate changes a config. A nil Fragment keeps the stored fragment with its schema version and accepted paths.
func (g GlobalTx) XrayConfigUpdate(id uuid.UUID, in XrayConfigIn) error {
	var frag, schema any
	var acc any
	if in.Fragment != nil {
		frag, schema = string(in.Fragment), in.SchemaVersion
		a := in.AcceptedUnknown
		if a == nil {
			a = []string{}
		}
		acc = a
	}
	_, err := g.tx.Exec(g.ctx, qXrayConfigUpdate, id, in.Location, in.Tag, int32(in.Priority), in.Enabled, in.Note, frag, schema, acc)
	return sanitize(err)
}

const qXrayConfigDelete = `DELETE FROM ctrlz.node_location_configs WHERE id = $1`

// XrayConfigDelete removes a config; its state row goes with it (ON DELETE CASCADE).
func (g GlobalTx) XrayConfigDelete(id uuid.UUID) error {
	_, err := g.tx.Exec(g.ctx, qXrayConfigDelete, id)
	return sanitize(err)
}

// XrayState is what a node reported of one config (node_location_config_state). Found rows belong to the config's own node only: a row
// the config's node did not write is dropped by the join.
type XrayState struct {
	ConfigID   uuid.UUID
	SHA256     string // hex of the fragment the node reports on, empty when it gave none
	State      string
	Error      string
	Healthy    *bool
	LatencyMS  *int
	ReportedAt time.Time
}

const qXrayStatesOfNode = `SELECT s.config_id, COALESCE(pg_catalog.encode(s.fragment_sha256, 'hex'), ''), s.state, COALESCE(s.error, ''), s.healthy, s.latency_ms, s.reported_at
FROM ctrlz.node_location_config_state s JOIN ctrlz.node_location_configs c ON c.id = s.config_id AND c.node_id = s.node_id
WHERE c.node_id = $1`

// XrayStatesOfNode reads the reports for the configs of a node.
func (g GlobalTx) XrayStatesOfNode(node uuid.UUID) (map[uuid.UUID]XrayState, error) {
	rows, err := g.tx.Query(g.ctx, qXrayStatesOfNode, node)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	out := map[uuid.UUID]XrayState{}
	for rows.Next() {
		var s XrayState
		var lat *int32
		if err := rows.Scan(&s.ConfigID, &s.SHA256, &s.State, &s.Error, &s.Healthy, &lat, &s.ReportedAt); err != nil {
			return nil, sanitize(err)
		}
		if lat != nil {
			v := int(*lat)
			s.LatencyMS = &v
		}
		out[s.ConfigID] = s
	}
	return out, sanitize(rows.Err())
}

// LocationConfigFact is one config as the locations page counts it: where it is, whether it is on, its priority and the node's report.
type LocationConfigFact struct {
	Location   uuid.UUID
	Node       uuid.UUID
	Enabled    bool
	Priority   int
	State      string // empty when nothing was reported
	Healthy    *bool
	LatencyMS  *int
	ReportedAt *time.Time
}

const qLocationConfigFacts = `SELECT c.location_id, c.node_id, c.enabled, c.priority, COALESCE(s.state, ''), s.healthy, s.latency_ms, s.reported_at
FROM ctrlz.node_location_configs c LEFT JOIN ctrlz.node_location_config_state s ON s.config_id = c.id AND s.node_id = c.node_id`

// LocationConfigFacts reads every config with its report, for GET /locations (at most 64 a node and four nodes).
func (g GlobalTx) LocationConfigFacts() ([]LocationConfigFact, error) {
	rows, err := g.tx.Query(g.ctx, qLocationConfigFacts)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []LocationConfigFact
	for rows.Next() {
		var f LocationConfigFact
		var prio int32
		var lat *int32
		if err := rows.Scan(&f.Location, &f.Node, &f.Enabled, &prio, &f.State, &f.Healthy, &lat, &f.ReportedAt); err != nil {
			return nil, sanitize(err)
		}
		f.Priority = int(prio)
		if lat != nil {
			v := int(*lat)
			f.LatencyMS = &v
		}
		out = append(out, f)
	}
	return out, sanitize(rows.Err())
}

// LocationAvail is a row of location_availability.
type LocationAvail struct {
	Node     uuid.UUID
	Location uuid.UUID
}

const qLocationAvailAll = `SELECT node_id, location_id FROM ctrlz.location_availability`

// LocationAvailAll reads which locations each node has available (an enabled config exists, 3.2 item 4).
func (g GlobalTx) LocationAvailAll() ([]LocationAvail, error) {
	rows, err := g.tx.Query(g.ctx, qLocationAvailAll)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []LocationAvail
	for rows.Next() {
		var a LocationAvail
		if err := rows.Scan(&a.Node, &a.Location); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, a)
	}
	return out, sanitize(rows.Err())
}

// qLocationProfileCounts counts, for each location, the profiles of every tenant with a target that names it: a rule, a folder, a service
// or the Default Rule. A profile counts once however many of its targets name the location. The admin role reads the four columns this
// needs and nothing else of those tables (migration 0109), so what leaves here is a number for each location and no tenant's data.
const qLocationProfileCounts = `SELECT t.location_id, pg_catalog.count(DISTINCT (t.tenant_id, t.profile_id))
FROM (
  SELECT tenant_id, profile_id, target_location_id AS location_id FROM ctrlz.rules WHERE target_kind = 'location'
  UNION ALL SELECT tenant_id, profile_id, target_location_id FROM ctrlz.rule_folders WHERE target_kind = 'location'
  UNION ALL SELECT tenant_id, profile_id, target_location_id FROM ctrlz.profile_services WHERE target_kind = 'location'
  UNION ALL SELECT tenant_id, profile_id, default_target_location_id FROM ctrlz.profile_options WHERE default_target_kind = 'location'
) t
GROUP BY t.location_id`

// LocationProfileCounts reads how many profiles target each location (13.1: the page warns with this number before a change that empties a
// location a pair uses). A location no profile targets is absent.
func (g GlobalTx) LocationProfileCounts() (map[uuid.UUID]int, error) {
	rows, err := g.tx.Query(g.ctx, qLocationProfileCounts)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	out := map[uuid.UUID]int{}
	for rows.Next() {
		var loc uuid.UUID
		var n int64
		if err := rows.Scan(&loc, &n); err != nil {
			return nil, sanitize(err)
		}
		out[loc] = int(n)
	}
	return out, sanitize(rows.Err())
}

const qLocationAvailable = `SELECT EXISTS (SELECT 1 FROM ctrlz.location_availability WHERE node_id = $1 AND location_id = $2)`

// LocationAvailable says whether the node has the location available now.
func (g GlobalTx) LocationAvailable(node, location uuid.UUID) (bool, error) {
	var yes bool
	if err := g.tx.QueryRow(g.ctx, qLocationAvailable, node, location).Scan(&yes); err != nil {
		return false, sanitize(err)
	}
	return yes, nil
}

const qLocationPeerHas = `SELECT EXISTS (SELECT 1 FROM ctrlz.node_pairs p
  JOIN ctrlz.location_availability a ON a.location_id = $2 AND a.node_id = CASE WHEN p.primary_node_id = $1 THEN p.fallback_node_id ELSE p.primary_node_id END
  WHERE p.primary_node_id = $1 OR p.fallback_node_id = $1)`

// LocationPeerHas says whether a node that shares a pair with this one has the location available: the location is then in use by the
// pair, and a change that takes it from this node takes it from the pair (13.1, location_removed).
func (g GlobalTx) LocationPeerHas(node, location uuid.UUID) (bool, error) {
	var yes bool
	if err := g.tx.QueryRow(g.ctx, qLocationPeerHas, node, location).Scan(&yes); err != nil {
		return false, sanitize(err)
	}
	return yes, nil
}

// ProxySettingsAdmin is the one row of proxy_settings as the admin reads it (the hub's reader is HubProxySettings).
const qProxySettingsGet = `SELECT grant_width, probe_urls FROM ctrlz.proxy_settings`

// ProxySettingsGet reads the settings.
func (g GlobalTx) ProxySettingsGet() (ProxySettings, error) {
	var p ProxySettings
	err := g.tx.QueryRow(g.ctx, qProxySettingsGet).Scan(&p.GrantWidth, &p.ProbeURLs)
	return p, sanitize(err)
}

const qProxySettingsLock = `SELECT grant_width, probe_urls FROM ctrlz.proxy_settings` + lockNoKeyUpdate

// ProxySettingsLock reads the settings and locks the row, so two admins are ordered.
func (g GlobalTx) ProxySettingsLock() (ProxySettings, error) {
	var p ProxySettings
	err := g.tx.QueryRow(g.ctx, qProxySettingsLock).Scan(&p.GrantWidth, &p.ProbeURLs)
	return p, sanitize(err)
}

const qProxySettingsSet = `UPDATE ctrlz.proxy_settings SET grant_width = $1, probe_urls = $2 WHERE singleton`

// ProxySettingsSet writes the settings; the hub sends them to the nodes with the next NodeConfig. updated_at is the touch trigger's: the
// admin holds UPDATE on the two columns alone (migration 0105).
func (g GlobalTx) ProxySettingsSet(p ProxySettings) error {
	urls := p.ProbeURLs
	if urls == nil {
		urls = []string{}
	}
	_, err := g.tx.Exec(g.ctx, qProxySettingsSet, p.GrantWidth, urls)
	return sanitize(err)
}

// qNodeXrayFetchSet asks a node to fetch a release. The counter moves with it: the hub reads the node's row again when xray_rev moved
// (11), and a trigger refuses a counter that goes down, so a plus one is the one write that always passes.
const qNodeXrayFetchSet = `UPDATE ctrlz.nodes SET xray_fetch_version = $2, xray_rev = xray_rev + 1 WHERE id = $1`

// NodeXrayFetchSet records the release the admin asked a node to fetch.
func (g GlobalTx) NodeXrayFetchSet(node uuid.UUID, version string) error {
	_, err := g.tx.Exec(g.ctx, qNodeXrayFetchSet, node, strings.TrimSpace(version))
	return sanitize(err)
}

const qNodeXrayFetchGet = `SELECT COALESCE(xray_fetch_version, '') FROM ctrlz.nodes WHERE id = $1`

// NodeXrayFetchGet reads the release asked for, empty for none.
func (g GlobalTx) NodeXrayFetchGet(node uuid.UUID) (string, error) {
	var v string
	err := g.tx.QueryRow(g.ctx, qNodeXrayFetchGet, node).Scan(&v)
	return v, sanitize(err)
}
