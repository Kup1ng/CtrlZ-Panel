package store

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// The hub's analytics ingest (P5 5.3 to 5.5): the maps the writer judges rows by, the state rows, the gaps and the coverage. Each method
// is one transaction of the pool the caller holds, the ingest pool for the first three and the telemetry pool for the rest. The hub has no
// tenant here: the tables are global or the hub reads them under a named policy (migration 0108 item 8).

// The alerts of the ingest (5.5). params.key is the node's id or a fixed word, never a name.
const (
	HubAlertWALFull              HubAlertKind = "hub_wal_full"
	HubAlertClickHouseDisk       HubAlertKind = "clickhouse_disk"
	HubAlertIngestStopped        HubAlertKind = "ingest_stopped"
	HubAlertIngestBlockDropped   HubAlertKind = "ingest_block_dropped"
	HubAlertIngestDelayed        HubAlertKind = "ingest_delayed"
	HubAlertIngestCheckpointLost HubAlertKind = "ingest_checkpoint_lost"
	HubAlertIngestWALDropped     HubAlertKind = "ingest_wal_dropped"
	HubAlertNodeLogBudget        HubAlertKind = "node_log_budget"
	HubAlertNodeSpoolDropping    HubAlertKind = "node_spool_dropping"
	HubAlertLogBatchRefused      HubAlertKind = "log_batch_refused"
	// HubAlertIngestRefusedAfterRestore: what a node kept from before a restore could not be attributed to it, and is shown as lost.
	HubAlertIngestRefusedAfterRestore HubAlertKind = "ingest_refused_after_restore"
)

// HubIngestState is one row of analytics_ingest_state (5.5). A zero time is NULL, and a negative DiskFreePct is unknown.
type HubIngestState struct {
	NewestTS     time.Time
	LastInsertAt time.Time
	BacklogBytes int64
	State        string // ok, delayed or stopped
	JudgedFrom   time.Time
	DiskFreePct  int
}

const qHubIngestState = `INSERT INTO ctrlz.analytics_ingest_state (stream, newest_ts, last_insert_at, backlog_bytes, state, judged_from, disk_free_pct)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (stream) DO UPDATE SET newest_ts = EXCLUDED.newest_ts, last_insert_at = EXCLUDED.last_insert_at, backlog_bytes = EXCLUDED.backlog_bytes,
  state = EXCLUDED.state, judged_from = EXCLUDED.judged_from, disk_free_pct = EXCLUDED.disk_free_pct`

// HubIngestStateWrite writes the state row of a stream, 'logs' or 'counters'.
func (s *Store) HubIngestStateWrite(ctx context.Context, stream string, st HubIngestState) error {
	var pct any
	if st.DiskFreePct >= 0 && st.DiskFreePct <= 100 {
		pct = int16(st.DiskFreePct)
	}
	return s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		_, err := g.tx.Exec(g.ctx, qHubIngestState, stream, nullTime(st.NewestTS), nullTime(st.LastInsertAt), st.BacklogBytes, st.State, nullTime(st.JudgedFrom), pct)
		return sanitize(err)
	})
}

// The writer learns of a revoke only with its next maps, up to 30 s later, after the node_revoked job may have deleted the node's marks;
// a revoke is final, so a row written then would stay. The statement itself therefore refuses a revoked node.
const qHubGap = `INSERT INTO ctrlz.analytics_gaps (node_id, bucket) SELECT $1::uuid, $2::timestamptz
WHERE EXISTS (SELECT 1 FROM ctrlz.nodes WHERE id = $1::uuid AND status <> 'revoked') ON CONFLICT DO NOTHING`

// HubGapsAdd records 5-minute buckets whose counters are lost for good (a lost window, a counter record that did not open, a dropped
// block). It is idempotent, so a piece judged twice writes each bucket once, and writes nothing for a revoked or unknown node. The buckets of one call are written in order, one statement
// each, in one transaction.
func (s *Store) HubGapsAdd(ctx context.Context, node uuid.UUID, buckets []time.Time) error {
	return s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		for _, b := range buckets {
			if _, err := g.tx.Exec(g.ctx, qHubGap, node, b); err != nil {
				return sanitize(err)
			}
		}
		return nil
	})
}

// HubIngestTenant, HubIngestFloor and HubIngestNode are the rows the writer's maps are made of.
type (
	HubIngestTenant struct {
		ID                     uuid.UUID
		Status                 string
		RawRetentionDays       int
		AggregateRetentionMons int
	}
	HubIngestFloor struct {
		Tenant, Endpoint uuid.UUID // Endpoint is the zero id for the tenant-wide floor
		Scope            string
		ClearedAt        time.Time
	}
	HubIngestNode struct {
		ID     uuid.UUID
		Status string
	}
)

// HubIngestMapsRows is one consistent read of the four tables.
type HubIngestMapsRows struct {
	Tenants   []HubIngestTenant
	Endpoints map[uuid.UUID]uuid.UUID // Endpoint to tenant
	Floors    []HubIngestFloor
	Nodes     []HubIngestNode
}

const (
	qHubMapsTenants   = `SELECT id, status, raw_retention_days, aggregate_retention_months FROM ctrlz.tenants`
	qHubMapsEndpoints = `SELECT id, tenant_id FROM ctrlz.hub_endpoint_index`
	qHubMapsFloors    = `SELECT tenant_id, endpoint_id, scope, cleared_at FROM ctrlz.analytics_read_floors`
	qHubMapsNodes     = `SELECT id, status FROM ctrlz.nodes`
)

// HubIngestMaps reads the tenants, the Endpoint index, the read floors and the nodes in one read-only transaction (5.4): the writer
// judges a piece by one instant of them. Reading all Endpoints at once is a table of a few hundred thousand rows at the target size, read
// every 30 s on the ingest pool's one connection.
// REPEATABLE READ is what makes it one instant: at READ COMMITTED each of the four statements would see its own, and a pair change or a
// floor that commits between them would give a mixed map (T405-r1-3). A read-only transaction at this level cannot fail with 40001.
func (s *Store) HubIngestMaps(ctx context.Context) (out HubIngestMapsRows, err error) {
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true, Isolation: RepeatableRead}, func(g GlobalTx) error {
		out = HubIngestMapsRows{Endpoints: map[uuid.UUID]uuid.UUID{}}
		rows, err := g.tx.Query(g.ctx, qHubMapsTenants)
		if err != nil {
			return sanitize(err)
		}
		for rows.Next() {
			var t HubIngestTenant
			if err := rows.Scan(&t.ID, &t.Status, &t.RawRetentionDays, &t.AggregateRetentionMons); err != nil {
				rows.Close()
				return sanitize(err)
			}
			out.Tenants = append(out.Tenants, t)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return sanitize(err)
		}
		rows, err = g.tx.Query(g.ctx, qHubMapsEndpoints)
		if err != nil {
			return sanitize(err)
		}
		for rows.Next() {
			var ep, tenant uuid.UUID
			if err := rows.Scan(&ep, &tenant); err != nil {
				rows.Close()
				return sanitize(err)
			}
			out.Endpoints[ep] = tenant
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return sanitize(err)
		}
		rows, err = g.tx.Query(g.ctx, qHubMapsFloors)
		if err != nil {
			return sanitize(err)
		}
		for rows.Next() {
			var f HubIngestFloor
			var ep *uuid.UUID
			if err := rows.Scan(&f.Tenant, &ep, &f.Scope, &f.ClearedAt); err != nil {
				rows.Close()
				return sanitize(err)
			}
			if ep != nil {
				f.Endpoint = *ep
			}
			out.Floors = append(out.Floors, f)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return sanitize(err)
		}
		rows, err = g.tx.Query(g.ctx, qHubMapsNodes)
		if err != nil {
			return sanitize(err)
		}
		defer rows.Close()
		for rows.Next() {
			var n HubIngestNode
			if err := rows.Scan(&n.ID, &n.Status); err != nil {
				return sanitize(err)
			}
			out.Nodes = append(out.Nodes, n)
		}
		return sanitize(rows.Err())
	})
	return out, err
}

const qHubCoverage = `INSERT INTO ctrlz.activity_coverage (hour, checks) VALUES ($1, 1)
ON CONFLICT (hour) DO UPDATE SET checks = LEAST(ctrlz.activity_coverage.checks + 1, 32767)`

// HubCoverageCheck adds 1 to the checks of the hour that holds at (5.5). The hour is cut here, in UTC.
func (s *Store) HubCoverageCheck(ctx context.Context, at time.Time) error {
	hour := at.UTC().Truncate(time.Hour)
	return s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		_, err := g.tx.Exec(g.ctx, qHubCoverage, hour)
		return sanitize(err)
	})
}

const qHubLossy = `UPDATE ctrlz.endpoints SET activity_lossy_at = pg_catalog.now()
WHERE tenant_id = $1 AND id = $2 AND (activity_lossy_at IS NULL OR activity_lossy_at < pg_catalog.now() - interval '1 hour')`

// HubActivityLossy marks Endpoints whose activity may be short of rows (5.5), at most once an hour each, in one tenant's transaction in
// id order, one statement for each Endpoint. The caller took the tenant from HubEndpointTenants.
func (s *Store) HubActivityLossy(ctx context.Context, tenant uuid.UUID, endpoints []uuid.UUID) error {
	eps := append([]uuid.UUID(nil), endpoints...)
	sortUUIDs(eps)
	return s.WithTenant(ctx, tenant, TxOpts{}, func(tx Tx) error {
		for _, ep := range eps {
			if _, err := tx.tx.Exec(tx.ctx, qHubLossy, tenant, ep); err != nil {
				return sanitize(err)
			}
		}
		return nil
	})
}
