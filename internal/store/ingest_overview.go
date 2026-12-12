package store

import "time"

// IngestRow is one row of analytics_ingest_state as the admin Overview reads it (P5 8.9). Nothing in it is about a tenant. A zero time is
// NULL, and a negative DiskFreePct is NULL too.
type IngestRow struct {
	Stream       string
	State        string
	NewestTS     time.Time
	BacklogBytes int64
	DiskFreePct  int
	UpdatedAt    time.Time
}

const qIngestRows = `SELECT stream, state, newest_ts, backlog_bytes, disk_free_pct, updated_at FROM ctrlz.analytics_ingest_state ORDER BY stream`

// IngestRows reads the hub's ingest state, one row per stream (at most two). The admin role holds SELECT on the table (migration 0108), so
// this reaches no tenant data and needs no tenant scope.
func (g GlobalTx) IngestRows() ([]IngestRow, error) {
	rows, err := g.tx.Query(g.ctx, qIngestRows)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []IngestRow
	for rows.Next() {
		var r IngestRow
		var newest *time.Time
		var pct *int16
		if err := rows.Scan(&r.Stream, &r.State, &newest, &r.BacklogBytes, &pct, &r.UpdatedAt); err != nil {
			return nil, sanitize(err)
		}
		if newest != nil {
			r.NewestTS = *newest
		}
		r.DiskFreePct = -1
		if pct != nil {
			r.DiskFreePct = int(*pct)
		}
		out = append(out, r)
	}
	return out, sanitize(rows.Err())
}
