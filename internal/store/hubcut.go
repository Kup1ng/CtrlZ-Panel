package store

// Cut Endpoints (p4-nodes 7.6a "On the panel"; Plan.md D167 item 2). A node that cannot read the policy of an Endpoint and holds no healthy
// earlier version answers SERVFAIL for it and says so with a QuarantineReport of scope RECORD and section policy_cut, again each hour while
// the cut stands. It never says that a cut ended.
//
// The open node_quarantine row of section policy_cut, at most one for a node and an Endpoint, is the panel's record that the cut stands. The
// alerts follow the rows: a row has an alert of its own (kind endpoint_dns_cut) while its node has room under CutAlertsPerNode, and the
// cuts above that share one alert of the node (endpoint_dns_cut_many). HubCutReport raises them, HubCutClose ends a row when the hub judges
// the cut over (hubtel cut.go), and HubCutAlertsClose ends every alert that no row bears out any more.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
)

// HubCutSection is node_quarantine.section of a row that records a cut, and the QuarantineReport.section a node sends for one. Every other
// row has the empty section. The statements below spell it as a literal, as the SQL lints read constants.
const HubCutSection = "policy_cut"

// CutAlertsPerNode is how many cut Endpoints of one node are named by an alert of their own. The admin pages read the newest 50 alerts, open
// ones first, so a node with no bound (a failing disk, or a node that was taken over and reports the Endpoints of its pair) could push every
// other open alert out of sight.
const CutAlertsPerNode = 10

// HubCutOutcome is what a report of a cut did.
type HubCutOutcome int

const (
	// HubCutUnknown: no Endpoint has this id, or the node is not active. Nothing was written.
	HubCutUnknown HubCutOutcome = iota
	// HubCutSeen: the cut was known already; only the time it was last reported moved.
	HubCutSeen
	// HubCutOpened: a new cut, recorded and alerted.
	HubCutOpened
)

// HubCutRow is one open cut.
type HubCutRow struct {
	Node, Endpoint uuid.UUID
	// Quiet is how long ago the node last reported it, by the database's clock.
	Quiet time.Duration
	// Gone says the Endpoint was deleted or the node is not active, so nothing is cut any more.
	Gone bool
}

// cutItem is the item column of a cut: the Endpoint's id in hex, as the hub writes every item.
func cutItem(endpoint uuid.UUID) string { return hex.EncodeToString(endpoint[:]) }

// cutKey is params.key of the alert of one node and one Endpoint: an Endpoint both nodes of its pair cannot read is two alerts, and each
// ends by itself.
func cutKey(node, endpoint uuid.UUID) string { return node.String() + ":" + endpoint.String() }

// The tenant of the Endpoint, only for an active node: a report that was queued while the node was revoked must open nothing.
const qHubCutTenant = `SELECT e.tenant_id FROM ctrlz.hub_endpoint_index e, ctrlz.nodes n WHERE e.id = $1 AND n.id = $2 AND n.status = 'active'`

// Whether the open row of a cut, if there is one, was given an alert of its own.
const qHubCutOpen = `SELECT cut_alerted FROM ctrlz.node_quarantine WHERE node_id = $1 AND item = $2 AND section = 'policy_cut' AND cleared_at IS NULL LIMIT 1`

// The rows of a node that hold an alert of their own, an acknowledged one too: an ack must not make room for more while the cut stands.
const qHubCutNamed = `SELECT count(*) FROM ctrlz.node_quarantine WHERE node_id = $1 AND section = 'policy_cut' AND cleared_at IS NULL AND cut_alerted`

// cutRowsPerWrite bounds the two updates of one cut. A node and an Endpoint have one open row (HubCutReport opens none beside another),
// so the bound is never met; it says so to the statement.
const cutRowsPerWrite = 8

// A repeat moves last_reported_at, whatever seq and reason it carries: a node that forgot the cut and tells it anew must not look like a new
// failure to a rollout, which counts rows by reported_at (nodes_upgrade.go). $4 also marks a row that is given its alert only now.
const qHubCutSeen = `UPDATE ctrlz.node_quarantine SET last_reported_at = now(), cut_alerted = cut_alerted OR $4::boolean WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.node_quarantine
  WHERE node_id = $1 AND item = $2 AND section = 'policy_cut' AND cleared_at IS NULL` + keyOrder + ` LIMIT $3::int` + lockNoKeyUpdate + `))`

// The conflict is a cut that ended and is back while the node still repeats the seq of the first one (it keeps it for 24 h): the row is
// opened again, as of now.
const qHubCutAdd = `INSERT INTO ctrlz.node_quarantine (node_id, seq, item, reason, section, cut_alerted) VALUES ($1, $2, $3, $4, 'policy_cut', $5)
ON CONFLICT (node_id, seq, item, reason) DO UPDATE SET section = 'policy_cut', cut_alerted = excluded.cut_alerted, cleared_at = NULL,
  reported_at = now(), last_reported_at = now()`

// HubCutReport records one report of a cut Endpoint from a node, and raises its alert: one of its own while the node has fewer than
// CutAlertsPerNode, else the node's shared one. A repeat of a cut that has its alert raises nothing, so an alert an admin has acknowledged
// stays acknowledged while the cut stands. A repeat of a cut that has none gets one as soon as there is room, so that it is not left
// unnamed when the earlier ones heal. The shared alert is raised by a new cut only, for the same reason of the ack.
//
// The caller has judged the pair rule; this judges that the Endpoint exists and the node is active.
func (s *Store) HubCutReport(ctx context.Context, node, endpoint uuid.UUID, seq uint64, reason string) (out HubCutOutcome, err error) {
	if seq > math.MaxInt64 {
		return HubCutUnknown, errors.New("store: quarantine seq out of range")
	}
	item := cutItem(endpoint)
	err = s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		var tenant uuid.UUID
		known, err := notFound(g.tx.QueryRow(g.ctx, qHubCutTenant, endpoint, node).Scan(&tenant))
		if err != nil || !known {
			return err
		}
		var named bool
		open, err := notFound(g.tx.QueryRow(g.ctx, qHubCutOpen, node, item).Scan(&named))
		if err != nil {
			return err
		}
		// room says this report may give the cut its own alert. A cut that has one needs no count.
		room := false
		if !named {
			var n int
			if err := g.tx.QueryRow(g.ctx, qHubCutNamed, node).Scan(&n); err != nil {
				return sanitize(err)
			}
			room = n < CutAlertsPerNode
		}
		// The alert first: alerts rank before node_quarantine (internal/lockrank). One transaction, so there is never a row whose alert
		// was lost: a later report would see the row marked and raise nothing.
		if room {
			params, err := json.Marshal(map[string]string{
				"key": cutKey(node, endpoint), "node_id": node.String(), "endpoint_id": endpoint.String(), "tenant_id": tenant.String(),
			})
			if err != nil {
				return err
			}
			if _, err := g.tx.Exec(g.ctx, qHubAlert, "critical", string(HubAlertEndpointDNSCut), string(params)); err != nil {
				return sanitize(err)
			}
		}
		if open {
			out = HubCutSeen
			_, err := g.tx.Exec(g.ctx, qHubCutSeen, node, item, cutRowsPerWrite, room)
			return sanitize(err)
		}
		if !room {
			params, err := json.Marshal(map[string]string{"key": node.String(), "node_id": node.String()})
			if err != nil {
				return err
			}
			if _, err := g.tx.Exec(g.ctx, qHubAlert, "critical", string(HubAlertEndpointDNSCutMany), string(params)); err != nil {
				return sanitize(err)
			}
		}
		if _, err := g.tx.Exec(g.ctx, qHubCutAdd, node, int64(seq), item, reason, room); err != nil {
			return sanitize(err)
		}
		out = HubCutOpened
		return nil
	})
	if err != nil {
		return HubCutUnknown, err
	}
	return out, nil
}

// The item of a cut row is 32 hex digits, which reads as a uuid. The CASE keeps the cast away from the rows of other sections, whose item
// is no uuid.
const qHubCutRows = `SELECT q.node_id, q.item, (EXTRACT(EPOCH FROM now() - q.last_reported_at))::bigint, e.id IS NULL OR n.status <> 'active'
FROM ctrlz.node_quarantine q
JOIN ctrlz.nodes n ON n.id = q.node_id
LEFT JOIN ctrlz.hub_endpoint_index e ON e.id = CASE WHEN q.section = 'policy_cut' THEN q.item::uuid END
WHERE q.section = 'policy_cut' AND q.cleared_at IS NULL`

// HubCutRows lists the open cuts.
func (s *Store) HubCutRows(ctx context.Context) (out []HubCutRow, err error) {
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) error {
		rows, err := g.tx.Query(g.ctx, qHubCutRows)
		if err != nil {
			return sanitize(err)
		}
		defer rows.Close()
		for rows.Next() {
			var r HubCutRow
			var item string
			var quiet int64
			if err := rows.Scan(&r.Node, &item, &quiet, &r.Gone); err != nil {
				return sanitize(err)
			}
			id, err := hex.DecodeString(item)
			if err != nil || len(id) != len(r.Endpoint) {
				continue // not written by HubCutReport
			}
			copy(r.Endpoint[:], id)
			r.Quiet = time.Duration(quiet) * time.Second
			out = append(out, r)
		}
		return sanitize(rows.Err())
	})
	return out, err
}

const qHubCutClear = `UPDATE ctrlz.node_quarantine SET cleared_at = now() WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.node_quarantine
  WHERE node_id = $1 AND item = $2 AND section = 'policy_cut' AND cleared_at IS NULL` + keyOrder + ` LIMIT $3::int` + lockNoKeyUpdate + `))`

// HubCutClose clears the row of a cut. Its alerts are ended by HubCutAlertsClose, which reads the rows.
func (s *Store) HubCutClose(ctx context.Context, node, endpoint uuid.UUID) error {
	return s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		_, err := g.tx.Exec(g.ctx, qHubCutClear, node, cutItem(endpoint), cutRowsPerWrite)
		return sanitize(err)
	})
}

const qHubCutAlertsClose = `SELECT ctrlz_fn.hub_cut_alerts_close()`

// HubCutAlertsClose ends every open alert of a cut that the rows no longer bear out (migration 0201), and says how many: the alert of a
// cut with no open row, and the shared alert of a node that has no open cut without an alert of its own. It judges by the rows alone, so
// it also ends what a row left behind that went by another road, such as the log restart of a restore.
func (s *Store) HubCutAlertsClose(ctx context.Context) (closed int, err error) {
	err = s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		var n int32
		if err := g.tx.QueryRow(g.ctx, qHubCutAlertsClose).Scan(&n); err != nil {
			return sanitize(err)
		}
		closed = int(n)
		return nil
	})
	return closed, err
}
