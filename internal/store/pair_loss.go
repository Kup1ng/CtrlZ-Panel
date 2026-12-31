package store

import (
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// What a change of the global pair takes away (p4b-proxy 13.1, finding T404-loc-1). A location is shared only when both nodes of the
// pair have an enabled config of it, and every Endpoint is on the global pair (D30), so a node that joins it with no exits empties
// the set of every profile of every account. The pair routes ask these before they commit, and refuse an unconfirmed loss.

const qGlobalPairShared = `SELECT a.location_id FROM ctrlz.public_settings s
JOIN ctrlz.node_pairs p ON p.id = s.global_pair_id
JOIN ctrlz.location_availability a ON a.node_id = p.primary_node_id
JOIN ctrlz.location_availability b ON b.node_id = p.fallback_node_id AND b.location_id = a.location_id`

// GlobalPairShared lists the locations both nodes of the global pair have, none while there is no global pair.
func (g GlobalTx) GlobalPairShared() ([]uuid.UUID, error) {
	return idRows(g.tx.Query(g.ctx, qGlobalPairShared))
}

const qNodesShared = `SELECT a.location_id FROM ctrlz.location_availability a
JOIN ctrlz.location_availability b ON b.location_id = a.location_id
WHERE a.node_id = $1 AND b.node_id = $2`

// NodesShared lists the locations two nodes both have, which is what a pair of them would share.
func (g GlobalTx) NodesShared(a, b uuid.UUID) ([]uuid.UUID, error) {
	return idRows(g.tx.Query(g.ctx, qNodesShared, a, b))
}

// The count crosses tenants with the four columns the admin role may read (migration 0110) and no other, so what leaves here is two
// numbers. Each branch names its predicate literally, so that the partial index of its table serves it: anyone with an admin session
// can call the route, and it must not read every rule of every tenant. The services are judged without the regions of their catalog
// row, so an Auto service that loses the last location of its regions while others stay shared is not counted.
const qLocationLossHead = `SELECT pg_catalog.count(DISTINCT (t.tenant_id, t.profile_id)), pg_catalog.count(DISTINCT t.tenant_id)
FROM (
  `

// A target that names a lost location (the indexes of 0111).
const qLocationLossNamed = `SELECT tenant_id, profile_id FROM ctrlz.rules WHERE target_kind = 'location' AND target_location_id = ANY ($1::uuid[])
  UNION ALL SELECT tenant_id, profile_id FROM ctrlz.rule_folders WHERE target_kind = 'location' AND target_location_id = ANY ($1::uuid[])
  UNION ALL SELECT tenant_id, profile_id FROM ctrlz.profile_services WHERE target_kind = 'location' AND target_location_id = ANY ($1::uuid[])
  UNION ALL SELECT tenant_id, profile_id FROM ctrlz.profile_options WHERE default_target_kind = 'location' AND default_target_location_id = ANY ($1::uuid[])`

// An Auto or Random target names no location and loses it only when nothing is shared any more (the indexes of 0218).
const qLocationLossUnnamed = `
  UNION ALL SELECT tenant_id, profile_id FROM ctrlz.rules WHERE target_kind IN ('auto', 'random')
  UNION ALL SELECT tenant_id, profile_id FROM ctrlz.rule_folders WHERE target_kind IN ('auto', 'random')
  UNION ALL SELECT tenant_id, profile_id FROM ctrlz.profile_services WHERE target_kind IN ('auto', 'random')
  UNION ALL SELECT tenant_id, profile_id FROM ctrlz.profile_options WHERE default_target_kind IN ('auto', 'random')`

const qLocationLossTail = `
) t`

const qLocationLossUse = qLocationLossHead + qLocationLossNamed + qLocationLossTail

const qLocationLossUseNoneShared = qLocationLossHead + qLocationLossNamed + qLocationLossUnnamed + qLocationLossTail

// LocationLossUse counts the profiles and the accounts that lose a location when the given ones stop being shared; none says that
// nothing at all stays shared.
func (g GlobalTx) LocationLossUse(lost []uuid.UUID, none bool) (profiles, accounts int, err error) {
	if lost == nil {
		lost = []uuid.UUID{}
	}
	// Two calls and not a chosen string: a statement is a constant at its call (internal/lint TestNoDynamicSQL).
	var row pgx.Row
	if none {
		row = g.tx.QueryRow(g.ctx, qLocationLossUseNoneShared, lost)
	} else {
		row = g.tx.QueryRow(g.ctx, qLocationLossUse, lost)
	}
	var p, a int64
	if err := row.Scan(&p, &a); err != nil {
		return 0, 0, sanitize(err)
	}
	return int(p), int(a), nil
}
