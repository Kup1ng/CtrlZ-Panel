package store

import "time"

// What the host's good runs left for the classes `panel` and `os` (p7-admin-ops 10.9 item 8, T-360). The worker's update engine reads it to
// judge a mirror hint for both classes and to give the class an age: a host that is offline has no online success, so the end of its last
// upgrade is the only success there is. A panel run that stopped at the nodes (`nodes_only`) leaves the panel where it was and records the
// manifest version it stands on, so it can be read like any other; the filter below still leaves it out, because a number that came from a
// run which changed nothing is no news.

const qHostClassRuns = `SELECT DISTINCT ON (` + opsRunClass + `) ` + opsRunClass + `, (detail->>'manifest_version')::bigint, COALESCE(finished_at, started_at)
FROM ctrlz.ops_runs
WHERE kind IN ('upgrade', 'rollback') AND state = 'ok' AND ` + opsRunClass + ` IN ('panel', 'os')
  AND detail->>'manifest_version' ~ '^[0-9]{1,18}$' AND (detail->>'nodes_only') IS DISTINCT FROM 'true'
ORDER BY ` + opsRunClass + `, started_at DESC, id DESC`

// HostRun is the newest good run of a class: the manifest version it put in use and when it ended.
type HostRun struct {
	Version    int64
	FinishedAt time.Time
}

// HostClassRuns returns the newest ok run of each class panel and os that has one, keyed by class.
func (g GlobalTx) HostClassRuns() (map[string]HostRun, error) {
	rows, err := g.tx.Query(g.ctx, qHostClassRuns)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	out := map[string]HostRun{}
	for rows.Next() {
		var class string
		var r HostRun
		if err := rows.Scan(&class, &r.Version, &r.FinishedAt); err != nil {
			return nil, sanitize(err)
		}
		out[class] = r
	}
	return out, sanitize(rows.Err())
}
