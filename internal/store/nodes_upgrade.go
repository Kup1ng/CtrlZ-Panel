package store

import (
	"time"

	"github.com/google/uuid"
)

// The admin's side of the node upgrade (p7-admin-ops 10.3, package C2): the target of a node and the one read `ctrlz-admin nodes` prints.
// Both run on a global transaction as ctrlz_admin. nodes is a global table, so no tenant is involved.

const qAdminSetNodeTarget = `SELECT ctrlz_fn.admin_set_node_target($1, $2)`

// AdminSetNodeTarget asks for node to run version of the node bundle, or clears its target (a nil version). The function owns every rule of
// a raise, so code running as ctrlz_admin cannot restart two nodes together; this only passes the question and returns its word:
// ok, not_found, not_active, below_installed, other_node_pending or too_soon. Nothing changed unless it is ok. The function writes no audit
// row (it is no_trail): the caller appends the chained row in the same transaction.
func (g GlobalTx) AdminSetNodeTarget(node uuid.UUID, version *int64) (string, error) {
	var arg any
	if version != nil {
		arg = *version
	}
	var out string
	if err := g.tx.QueryRow(g.ctx, qAdminSetNodeTarget, node, arg).Scan(&out); err != nil {
		return "", sanitize(err)
	}
	return out, nil
}

// NodeUpgradeRow is what `ctrlz-admin nodes` needs of one node: the columns of its row and the two counts that no column holds. VersionInfo is
// the JSON the hub wrote, handed on for the caller to read the keys it knows.
type NodeUpgradeRow struct {
	ID              uuid.UUID
	Slot            int
	Name            string
	Status          string
	TargetVersion   *int64
	TargetSetAt     *time.Time
	LastHeartbeatAt *time.Time
	VersionInfo     []byte
	AppliedSeq      int64
	// Head is the newest entry of the config log, the same for every node of a read.
	Head int64
	// OpenQuarantine is how many quarantine rows of the node a rollout must weigh: every row that is not cleared, but of the cut Endpoints
	// (section policy_cut, p4-nodes 7.6a) only those first reported since a target that was set in the last 15 minutes.
	OpenQuarantine int
	DNSWithdrawn   bool
	DNSHold        bool
	// GlobalRole is "primary" or "fallback" for a node of the global pair and "" for any other: `ctrlz upgrade` raises the fallback first and
	// the primary last (p7-admin-ops 10.9 item 4), so the half that serves the global names is restarted while its partner answers.
	GlobalRole string
}

// A cut Endpoint is one account's and can stand for days, so it counts only when it is news to the rollout that is being watched: not
// healed, and first reported after the node's target was set (p7-admin-ops 10.9 item 4). The age bound on the target is what keeps the
// count read before a raise (the baseline of `ctrlz upgrade`) free of cuts that an earlier raise would count and the new one would not,
// which would hide a cut the new version made. 15 minutes is longer than the 10 a node step is watched.
const qNodeUpgradeRows = `SELECT n.id, n.slot, n.name, n.status, n.target_version, n.target_set_at, n.last_heartbeat_at, n.version_info, n.applied_seq,
  (SELECT COALESCE(max(l.seq), 0) FROM ctrlz.config_log l),
  (SELECT count(*) FROM ctrlz.node_quarantine q WHERE q.node_id = n.id AND q.cleared_at IS NULL
     AND (q.section <> 'policy_cut' OR (n.target_set_at > now() - interval '15 minutes' AND q.reported_at > n.target_set_at))),
  n.dns_withdrawn, n.dns_hold,
  CASE WHEN p.primary_node_id = n.id THEN 'primary' WHEN p.fallback_node_id = n.id THEN 'fallback' ELSE '' END
FROM ctrlz.nodes n
LEFT JOIN ctrlz.public_settings ps ON true
LEFT JOIN ctrlz.node_pairs p ON p.id = ps.global_pair_id
ORDER BY n.slot, n.id`

// NodeUpgradeRows lists every node, in slot order. At most four exist (D25), so the read is not paged.
func (g GlobalTx) NodeUpgradeRows() ([]NodeUpgradeRow, error) {
	rows, err := g.tx.Query(g.ctx, qNodeUpgradeRows)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []NodeUpgradeRow
	for rows.Next() {
		var r NodeUpgradeRow
		var slot int16
		var quarantine int64
		if err := rows.Scan(&r.ID, &slot, &r.Name, &r.Status, &r.TargetVersion, &r.TargetSetAt, &r.LastHeartbeatAt, &r.VersionInfo, &r.AppliedSeq,
			&r.Head, &quarantine, &r.DNSWithdrawn, &r.DNSHold, &r.GlobalRole); err != nil {
			return nil, sanitize(err)
		}
		r.Slot, r.OpenQuarantine = int(slot), int(quarantine)
		out = append(out, r)
	}
	return out, sanitize(rows.Err())
}

const qLockNodesForTarget = `SELECT n.id, n.target_version FROM ctrlz.nodes n ORDER BY n.id` + lockNoKeyUpdate

// NodeTargetLocked locks every node row in id order, the order admin_set_node_target takes them in, and returns the target of node (nil
// when it has none or does not exist). The command reads it so that a clear of a target that was never set is not audited as a change: the
// function answers ok to it and changes nothing. Locking all rows in the function's own order, and not the one row, keeps two callers from
// waiting on each other; the function's own lock then finds the rows already held.
func (g GlobalTx) NodeTargetLocked(node uuid.UUID) (*int64, error) {
	rows, err := g.tx.Query(g.ctx, qLockNodesForTarget)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var target *int64
	for rows.Next() {
		var id uuid.UUID
		var t *int64
		if err := rows.Scan(&id, &t); err != nil {
			return nil, sanitize(err)
		}
		if id == node {
			target = t
		}
	}
	return target, sanitize(rows.Err())
}
