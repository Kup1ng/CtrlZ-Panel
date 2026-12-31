package store

import (
	"errors"

	"github.com/google/uuid"
)

// The node_revoked job's delete of analytics_gaps (p5-analytics 11.5 item 5). The table is global and a row names a node and a
// five-minute bucket, so what a revoked node reported as lost would otherwise mark every tenant's Statistics as partial until the
// bucket left the 35 days the reader looks back over. The marks a restore writes for the hours its ClickHouse set lacks carry the nil
// uuid (hostops/restore/chgap.go), so neither this delete nor the sweep of revoked nodes takes them; the 400-day sweep does.

const qNodeGapsDelete = `DELETE FROM ctrlz.analytics_gaps WHERE (node_id, bucket) IN (SELECT node_id, bucket FROM ctrlz.analytics_gaps WHERE node_id = ANY($1::uuid[]) LIMIT $2) AND node_id = ANY($1::uuid[])`

// NodeGapsDeleteBatch removes at most limit gap rows of the nodes and says how many it removed.
func (g GlobalTx) NodeGapsDeleteBatch(nodes []uuid.UUID, limit int) (int, error) {
	if limit < 1 {
		return 0, errors.New("store: sweep batch size must be positive")
	}
	tag, err := g.tx.Exec(g.ctx, qNodeGapsDelete, nodes, int32(limit))
	if err != nil {
		return 0, sanitize(err)
	}
	return int(tag.RowsAffected()), nil
}
