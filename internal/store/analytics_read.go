package store

import (
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// What the analytics reader (internal/analytics, P5 6.1) reads from Postgres. Each method is one statement under the tenant's
// row level security, and the reader calls them in transactions of their own that end before ClickHouse is asked, so the
// request never holds a connection while it waits for the other database (the rule of one connection per request).

// ReadFloorRow is a row of analytics_read_floors: a time before which the reader hides the tenant's data, for one Endpoint or,
// with EndpointID Nil, for the whole account. Scope is "raw" (the raw log only) or "all" (every table).
type ReadFloorRow struct {
	EndpointID uuid.UUID
	Scope      string
	ClearedAt  time.Time
	SetAt      time.Time
}

// AnalyticsAccessRow is everything the reader needs to know about the tenant before it builds a query.
type AnalyticsAccessRow struct {
	RawDays       int
	AggMonths     int
	HomeCountries []string
	Floors        []ReadFloorRow
	// EndpointLevels is the analytics level of every Endpoint of the tenant that still exists.
	EndpointLevels map[uuid.UUID]string
	// Gaps are the 5-minute buckets, within the last 35 days, whose counters are lost for good (the table holds no tenant
	// data; every tenant sees the same ones).
	Gaps []time.Time
	// OwnGaps are those of Gaps that count against a comparison with an earlier period (p5-analytics 6.5): all but the buckets
	// marked only by nodes of pairs that serve none of this tenant's Endpoints, so such a node cannot switch the figures off here.
	// A node that is in no pair any more counts, since it may have served the tenant.
	OwnGaps []time.Time
	// IngestState is the worst state of the two ingest streams: "ok", "delayed" or "stopped".
	IngestState string
	// IngestSilent is true when the hub has written no state row at all, or one of its rows is older than 90 s: the state above is then
	// not a measurement, and the status route must not call it ok. It is a flag apart from IngestState so that the coverage reasons,
	// which read only the state, stay as they were.
	IngestSilent bool
	// NewestTS is the newest time of a row the hub has inserted, of either stream (zero when none yet): the status route shows it.
	NewestTS time.Time
	// MaxRealtime is the tenant's number of Real-Time places (plans.max_realtime_sessions, D56), read here so that opening a stream
	// costs the one Postgres read of the Access and no second.
	MaxRealtime int
	// LogRowsPerDay is the tenant's daily ceiling of log rows for each node, and LogCuts the days of the last 90 on which the hub
	// refused rows of it, newest first (P5 5.6).
	LogRowsPerDay int
	LogCuts       []LogCut
}

// LogCut is one day the log of the tenant was cut: the UTC day (its midnight) and why, 'plan' or 'disk'.
type LogCut struct {
	Day    time.Time
	Reason string
}

const (
	qAnalyticsTenant = `SELECT raw_retention_days, aggregate_retention_months, home_countries::text[] FROM ctrlz.tenants WHERE id = $1`
	qAnalyticsFloors = `SELECT endpoint_id, scope, cleared_at, set_at FROM ctrlz.analytics_read_floors WHERE tenant_id = $1`
	qAnalyticsLevels = `SELECT id, analytics_level FROM ctrlz.endpoints WHERE tenant_id = $1`
	// One row a bucket, with whether it counts for this tenant (OwnGaps): others are the nodes of pairs that serve none of its Endpoints.
	qAnalyticsGaps = `WITH mine AS (
  SELECT m.node FROM ctrlz.endpoints e CROSS JOIN ctrlz.public_settings ps LEFT JOIN ctrlz.node_pairs gp ON gp.id = ps.global_pair_id
  CROSS JOIN LATERAL (VALUES (coalesce(e.pair_override_node_a, gp.primary_node_id)), (coalesce(e.pair_override_node_b, gp.fallback_node_id))) AS m(node)
  WHERE e.tenant_id = $1 AND m.node IS NOT NULL
), others AS (
  SELECT o.node FROM ctrlz.node_pairs np CROSS JOIN LATERAL (VALUES (np.primary_node_id), (np.fallback_node_id)) AS o(node)
  WHERE o.node NOT IN (SELECT node FROM mine)
)
SELECT bucket, bool_or(node_id NOT IN (SELECT node FROM others)) FROM ctrlz.analytics_gaps
WHERE bucket > now() - interval '35 days' GROUP BY bucket ORDER BY bucket DESC LIMIT 10000`
	// The age is judged with the database clock, as the hub writes updated_at with it: the hub writes every 10 s (P5 5.5), so a row
	// older than 90 s is a hub that has stopped reporting and says nothing about the ingest, whatever state it holds.
	qAnalyticsIngest = `SELECT state, newest_ts, updated_at < now() - interval '90 seconds' FROM ctrlz.analytics_ingest_state`
	qAnalyticsPlan   = `SELECT max_realtime_sessions, max_log_rows_per_day FROM ctrlz_fn.tenant_plan()`
	// A mark explains the holes of the rollups of raw rows too, which live 90 days whatever the raw retention is (3.5), so it is read for
	// as long: a period before a range that is older than the mark's memory would be compared with as if it were whole. Two reasons a day
	// bound the rows.
	qAnalyticsCuts = `SELECT day, reason FROM ctrlz.analytics_log_cuts WHERE tenant_id = $1 AND day >= CURRENT_DATE - 90 ORDER BY day DESC, reason LIMIT 182`
)

// AnalyticsAccess reads the retention, the floors, the home countries, the levels, the gaps, the ingest state, the plan's two analytics
// numbers and the cut days of the tenant of the transaction.
func (t Tx) AnalyticsAccess() (AnalyticsAccessRow, error) {
	var out AnalyticsAccessRow
	if err := t.tx.QueryRow(t.ctx, qAnalyticsTenant, t.tenant).Scan(&out.RawDays, &out.AggMonths, &out.HomeCountries); err != nil {
		return AnalyticsAccessRow{}, sanitize(err)
	}
	rows, err := t.tx.Query(t.ctx, qAnalyticsFloors, t.tenant)
	if err != nil {
		return AnalyticsAccessRow{}, sanitize(err)
	}
	for rows.Next() {
		var f ReadFloorRow
		var ep *uuid.UUID
		if err := rows.Scan(&ep, &f.Scope, &f.ClearedAt, &f.SetAt); err != nil {
			rows.Close()
			return AnalyticsAccessRow{}, sanitize(err)
		}
		if ep != nil {
			f.EndpointID = *ep
		}
		out.Floors = append(out.Floors, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return AnalyticsAccessRow{}, sanitize(err)
	}

	out.EndpointLevels = map[uuid.UUID]string{}
	rows, err = t.tx.Query(t.ctx, qAnalyticsLevels, t.tenant)
	if err != nil {
		return AnalyticsAccessRow{}, sanitize(err)
	}
	for rows.Next() {
		var id uuid.UUID
		var level string
		if err := rows.Scan(&id, &level); err != nil {
			rows.Close()
			return AnalyticsAccessRow{}, sanitize(err)
		}
		out.EndpointLevels[id] = level
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return AnalyticsAccessRow{}, sanitize(err)
	}

	rows, err = t.tx.Query(t.ctx, qAnalyticsGaps, t.tenant)
	if err != nil {
		return AnalyticsAccessRow{}, sanitize(err)
	}
	for rows.Next() {
		var b time.Time
		var own bool
		if err := rows.Scan(&b, &own); err != nil {
			rows.Close()
			return AnalyticsAccessRow{}, sanitize(err)
		}
		out.Gaps = append(out.Gaps, b)
		if own {
			out.OwnGaps = append(out.OwnGaps, b)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return AnalyticsAccessRow{}, sanitize(err)
	}

	out.IngestState = "ok"
	seen := 0
	rows, err = t.tx.Query(t.ctx, qAnalyticsIngest)
	if err != nil {
		return AnalyticsAccessRow{}, sanitize(err)
	}
	for rows.Next() {
		var s string
		var newest *time.Time
		var old bool
		if err := rows.Scan(&s, &newest, &old); err != nil {
			rows.Close()
			return AnalyticsAccessRow{}, sanitize(err)
		}
		seen++
		out.IngestSilent = out.IngestSilent || old
		if newest != nil && newest.After(out.NewestTS) {
			out.NewestTS = *newest
		}
		if s == "stopped" || (s == "delayed" && out.IngestState == "ok") {
			out.IngestState = s
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return AnalyticsAccessRow{}, sanitize(err)
	}
	// No row: the ingest is not configured or the hub has never run, and nobody measured anything.
	out.IngestSilent = out.IngestSilent || seen == 0
	if err := t.tx.QueryRow(t.ctx, qAnalyticsPlan).Scan(&out.MaxRealtime, &out.LogRowsPerDay); err != nil {
		return AnalyticsAccessRow{}, sanitize(err)
	}
	rows, err = t.tx.Query(t.ctx, qAnalyticsCuts, t.tenant)
	if err != nil {
		return AnalyticsAccessRow{}, sanitize(err)
	}
	for rows.Next() {
		var c LogCut
		if err := rows.Scan(&c.Day, &c.Reason); err != nil {
			rows.Close()
			return AnalyticsAccessRow{}, sanitize(err)
		}
		out.LogCuts = append(out.LogCuts, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return AnalyticsAccessRow{}, sanitize(err)
	}
	return out, nil
}

// ClientKey names one client of one Endpoint by the hash of its label, which is what the log rows carry (R16).
type ClientKey struct {
	EndpointID uuid.UUID
	Hash       uuid.UUID
}

// ClientName is what a ClientKey resolves to.
type ClientName struct {
	ID    uuid.UUID
	Label string
	Alias string
}

const qAnalyticsClientByID = `SELECT endpoint_id, label_hash, label FROM ctrlz.clients WHERE tenant_id = $1 AND id = $2`

// AnalyticsClientByID reads the Endpoint and the label hash of a client row, for the client filter. ok is false for an id
// that is not the tenant's, which the caller answers as an unknown id.
func (t Tx) AnalyticsClientByID(id uuid.UUID) (endpoint uuid.UUID, hash uuid.UUID, label string, ok bool, err error) {
	var h []byte
	e := t.tx.QueryRow(t.ctx, qAnalyticsClientByID, t.tenant, id).Scan(&endpoint, &h, &label)
	found, err := notFound(e)
	if err != nil || !found {
		return uuid.Nil, hash, "", false, err
	}
	copy(hash[:], h)
	return endpoint, hash, label, true, nil
}

// One probe of the index (tenant_id, endpoint_id, label_hash) for each pair.
const qAnalyticsClientsByHash = `SELECT c.endpoint_id, c.label_hash, c.id, c.label, COALESCE(c.alias, '')
FROM unnest($2::uuid[], $3::bytea[]) AS k(e, h)
JOIN ctrlz.clients c ON c.tenant_id = $1 AND c.endpoint_id = k.e AND c.label_hash = k.h`

// AnalyticsClientsByHash resolves at most 1,000 (Endpoint, hash) pairs to client rows. A pair that matches none is absent
// from the result.
func (t Tx) AnalyticsClientsByHash(keys []ClientKey) (map[ClientKey]ClientName, error) {
	out := map[ClientKey]ClientName{}
	if len(keys) == 0 {
		return out, nil
	}
	eps := make([]uuid.UUID, len(keys))
	hs := make([][]byte, len(keys))
	for i, k := range keys {
		eps[i] = k.EndpointID
		h := k.Hash // a copy, so that the slice does not alias the loop variable
		hs[i] = h[:]
	}
	rows, err := t.tx.Query(t.ctx, qAnalyticsClientsByHash, t.tenant, eps, hs)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	for rows.Next() {
		var k ClientKey
		var h []byte
		var n ClientName
		if err := rows.Scan(&k.EndpointID, &h, &n.ID, &n.Label, &n.Alias); err != nil {
			return nil, sanitize(err)
		}
		copy(k.Hash[:], h)
		out[k] = n
	}
	return out, sanitize(rows.Err())
}

const (
	qAnalyticsEndpointNames = `SELECT id, name FROM ctrlz.endpoints WHERE tenant_id = $1 AND id = ANY($2::uuid[])`
	qAnalyticsProfileNames  = `SELECT id, name FROM ctrlz.profiles WHERE tenant_id = $1 AND id = ANY($2::uuid[])`
	qAnalyticsRuleLabels    = `SELECT id, rule_key FROM ctrlz.rules WHERE tenant_id = $1 AND id = ANY($2::uuid[])`
)

// AnalyticsEndpointNames, AnalyticsProfileNames and AnalyticsRuleLabels resolve at most 1,000 ids each to the name the page
// shows. An id that is not the tenant's, or is gone, is absent from the result, and the reader shows it as deleted.
func (t Tx) AnalyticsEndpointNames(ids []uuid.UUID) (map[uuid.UUID]string, error) {
	if len(ids) == 0 {
		return map[uuid.UUID]string{}, nil
	}
	rows, err := t.tx.Query(t.ctx, qAnalyticsEndpointNames, t.tenant, ids)
	return scanIDNames(rows, err)
}

// AnalyticsProfileNames is AnalyticsEndpointNames for profiles.
func (t Tx) AnalyticsProfileNames(ids []uuid.UUID) (map[uuid.UUID]string, error) {
	if len(ids) == 0 {
		return map[uuid.UUID]string{}, nil
	}
	rows, err := t.tx.Query(t.ctx, qAnalyticsProfileNames, t.tenant, ids)
	return scanIDNames(rows, err)
}

// AnalyticsRuleLabels is AnalyticsEndpointNames for custom rules: the label is the rule's key (its pattern).
func (t Tx) AnalyticsRuleLabels(ids []uuid.UUID) (map[uuid.UUID]string, error) {
	if len(ids) == 0 {
		return map[uuid.UUID]string{}, nil
	}
	rows, err := t.tx.Query(t.ctx, qAnalyticsRuleLabels, t.tenant, ids)
	return scanIDNames(rows, err)
}

// scanIDNames reads the (id, name) rows of one of the three statements above.
func scanIDNames(rows pgx.Rows, err error) (map[uuid.UUID]string, error) {
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	out := map[uuid.UUID]string{}
	for rows.Next() {
		var id uuid.UUID
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, sanitize(err)
		}
		out[id] = name
	}
	return out, sanitize(rows.Err())
}
