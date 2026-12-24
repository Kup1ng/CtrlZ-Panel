package store

import (
	"net/netip"

	"github.com/google/uuid"
)

// The resolver document of a node (p4b-proxy 8, node_upstreams and node_resolver_rules of P4), read and replaced by the admin routes. The
// hub reads the same rows for NodeConfig (HubConfigLoad), so a write here reaches the node at the hub's next pass over the node's row.

// UpstreamRow is a node_upstreams row as the page shows it.
type UpstreamRow struct {
	ID        uuid.UUID
	Group     string
	Position  int
	Kind      string
	Address   string
	Bootstrap *netip.Addr
	TLSName   string
	TimeoutMS int
	HealthSec int
	Trusted   bool
	// Via is locations.id of via_location_id; nil for none.
	Via *uuid.UUID
}

// ResolverRuleRow is a node_resolver_rules row.
type ResolverRuleRow struct {
	Position   int
	MatchType  string
	MatchValue string
	Group      string
	Final      bool
}

// UpstreamIn is an upstream row to be written. ID is the id of a row that stays (its health history stays with it), or the nil uuid
// for a new one.
type UpstreamIn struct {
	ID        uuid.UUID
	Group     string
	Position  int
	Kind      string
	Address   string
	Bootstrap netip.Addr // invalid for none
	TLSName   string
	TimeoutMS int
	HealthSec int
	Trusted   bool
	Via       uuid.UUID // the nil uuid for none
}

const qNodeResolverMode = `SELECT resolve_mode FROM ctrlz.nodes WHERE id = $1`

// NodeResolverMode reads the mode of a node.
func (g GlobalTx) NodeResolverMode(node uuid.UUID) (string, bool, error) {
	var mode string
	ok, err := notFound(g.tx.QueryRow(g.ctx, qNodeResolverMode, node).Scan(&mode))
	return mode, ok, err
}

// ResolverVia is a location a node's resolver goes out through.
type ResolverVia struct{ Node, Location uuid.UUID }

// A node goes out through a location when one of its upstream rows names it and the node uses its upstream rows at all: in recursive
// mode it asks its own Unbound alone (p4-nodes 7.7), so a row left from another mode sends nothing anywhere.
const qResolverUsesLocation = `SELECT EXISTS (SELECT 1 FROM ctrlz.node_upstreams u JOIN ctrlz.nodes n ON n.id = u.node_id
  WHERE u.node_id = $1 AND u.via_location_id = $2 AND n.resolve_mode <> 'recursive')`

// ResolverUsesLocation says whether the node's resolver goes out through the location. A change that takes the location from the node
// takes that path too, whatever the other node of its pair has: the exit is dialled on the node itself (p4b-proxy 8.3).
func (g GlobalTx) ResolverUsesLocation(node, location uuid.UUID) (bool, error) {
	var yes bool
	if err := g.tx.QueryRow(g.ctx, qResolverUsesLocation, node, location).Scan(&yes); err != nil {
		return false, sanitize(err)
	}
	return yes, nil
}

const qResolverViaAll = `SELECT DISTINCT u.node_id, u.via_location_id FROM ctrlz.node_upstreams u JOIN ctrlz.nodes n ON n.id = u.node_id
  WHERE u.via_location_id IS NOT NULL AND n.resolve_mode <> 'recursive'`

// ResolverViaAll is ResolverUsesLocation for every node at once.
func (g GlobalTx) ResolverViaAll() ([]ResolverVia, error) {
	rows, err := g.tx.Query(g.ctx, qResolverViaAll)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []ResolverVia
	for rows.Next() {
		var x ResolverVia
		if err := rows.Scan(&x.Node, &x.Location); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, x)
	}
	return out, sanitize(rows.Err())
}

const qNodeUpstreamsOf = `SELECT id, group_name, position, kind, address, bootstrap_ip, COALESCE(tls_name, ''), timeout_ms, health_interval_s, trusted, via_location_id
FROM ctrlz.node_upstreams WHERE node_id = $1 ORDER BY group_name, position`

// NodeUpstreamsOf lists the upstream rows of a node, by group name and position.
func (g GlobalTx) NodeUpstreamsOf(node uuid.UUID) ([]UpstreamRow, error) {
	rows, err := g.tx.Query(g.ctx, qNodeUpstreamsOf, node)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []UpstreamRow
	for rows.Next() {
		var u UpstreamRow
		if err := rows.Scan(&u.ID, &u.Group, &u.Position, &u.Kind, &u.Address, scanAddr(&u.Bootstrap), &u.TLSName, &u.TimeoutMS, &u.HealthSec, &u.Trusted, &u.Via); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, u)
	}
	return out, sanitize(rows.Err())
}

const qNodeRulesOf = `SELECT position, match_type, COALESCE(match_value, ''), target_group, final_default FROM ctrlz.node_resolver_rules WHERE node_id = $1 ORDER BY position`

// NodeRulesOf lists the rule rows of a node in order.
func (g GlobalTx) NodeRulesOf(node uuid.UUID) ([]ResolverRuleRow, error) {
	rows, err := g.tx.Query(g.ctx, qNodeRulesOf, node)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []ResolverRuleRow
	for rows.Next() {
		var r ResolverRuleRow
		if err := rows.Scan(&r.Position, &r.MatchType, &r.MatchValue, &r.Group, &r.Final); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, r)
	}
	return out, sanitize(rows.Err())
}

const qNodeUpstreamIDs = `SELECT id FROM ctrlz.node_upstreams WHERE node_id = $1`

// NodeUpstreamIDs lists the ids of a node's upstream rows, so that a request may keep only ids the node has.
func (g GlobalTx) NodeUpstreamIDs(node uuid.UUID) (map[uuid.UUID]bool, error) {
	rows, err := g.tx.Query(g.ctx, qNodeUpstreamIDs, node)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	out := map[uuid.UUID]bool{}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, sanitize(err)
		}
		out[id] = true
	}
	return out, sanitize(rows.Err())
}

// resolverRowBound is the LIMIT of the three statements that touch every row of one node. The document holds at most 16 upstreams and
// 128 rules (nodeadmin), so the bound is never reached by a stored document; it is there so that each statement names its rows through the
// ordered locking subselect of locks.go and stays a bounded batch, like every other multi-row write of the store.
const resolverRowBound = 100_000

const (
	qUpstreamsDeleteExcept = `DELETE FROM ctrlz.node_upstreams WHERE node_id = $1 AND id = ANY (ARRAY(SELECT id FROM ctrlz.node_upstreams
  WHERE node_id = $1 AND NOT (id = ANY($2::uuid[]))` + keyOrder + ` LIMIT $3::int` + lockUpdate + `))`
	// The unique key is (node_id, group_name, position). Rows that stay are moved out of the way first, so that a swap of two positions
	// or a move between groups never meets its own key half way; the final write puts each at its place.
	qUpstreamsShift = `UPDATE ctrlz.node_upstreams SET position = position + 100000 WHERE node_id = $1 AND id = ANY (ARRAY(SELECT id FROM ctrlz.node_upstreams
  WHERE node_id = $1` + keyOrder + ` LIMIT $2::int` + lockNoKeyUpdate + `))`
	qUpstreamUpdate      = `UPDATE ctrlz.node_upstreams SET group_name = $3, position = $4, kind = $5, address = $6, bootstrap_ip = $7, tls_name = $8, timeout_ms = $9, health_interval_s = $10, trusted = $11, via_location_id = $12 WHERE id = $1 AND node_id = $2`
	qUpstreamInsert      = `INSERT INTO ctrlz.node_upstreams (node_id, group_name, position, kind, address, bootstrap_ip, tls_name, timeout_ms, health_interval_s, trusted, via_location_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`
	qResolverRulesDelete = `DELETE FROM ctrlz.node_resolver_rules WHERE node_id = $1 AND id = ANY (ARRAY(SELECT id FROM ctrlz.node_resolver_rules
  WHERE node_id = $1` + keyOrder + ` LIMIT $2::int` + lockUpdate + `))`
	qResolverRuleInsert = `INSERT INTO ctrlz.node_resolver_rules (node_id, position, match_type, match_value, target_group, final_default) VALUES ($1, $2, $3, $4, $5, $6)`
	qNodeResolveMode    = `UPDATE ctrlz.nodes SET resolve_mode = $2 WHERE id = $1`
)

// NodeResolverReplace replaces the mode, the upstream rows and the rule rows of a node in the caller's transaction. A row whose id is in
// the request keeps it, so the health the node reported for it stays attached; rows not named are deleted and rows with no id are new. The
// caller holds NodeUpstreamsLock and has checked the document, the ids (NodeUpstreamIDs) and the loops. A final default is stored with the
// match type domain and no value, which the CHECK accepts for it and the hub sends as no condition.
func (g GlobalTx) NodeResolverReplace(node uuid.UUID, mode string, ups []UpstreamIn, rules []ResolverRuleRow) error {
	keep := make([]uuid.UUID, 0, len(ups))
	for _, u := range ups {
		if u.ID != uuid.Nil {
			keep = append(keep, u.ID)
		}
	}
	if _, err := g.tx.Exec(g.ctx, qNodeResolveMode, node, mode); err != nil {
		return sanitize(err)
	}
	if _, err := g.tx.Exec(g.ctx, qResolverRulesDelete, node, int32(resolverRowBound)); err != nil {
		return sanitize(err)
	}
	if _, err := g.tx.Exec(g.ctx, qUpstreamsDeleteExcept, node, keep, int32(resolverRowBound)); err != nil {
		return sanitize(err)
	}
	if _, err := g.tx.Exec(g.ctx, qUpstreamsShift, node, int32(resolverRowBound)); err != nil {
		return sanitize(err)
	}
	for _, u := range ups {
		if u.ID != uuid.Nil {
			if _, err := g.tx.Exec(g.ctx, qUpstreamUpdate, u.ID, node, u.Group, u.Position, u.Kind, u.Address, addrArg(u.Bootstrap),
				emptyNull(u.TLSName), u.TimeoutMS, u.HealthSec, u.Trusted, nilUUID(u.Via)); err != nil {
				return sanitize(err)
			}
			continue
		}
		if _, err := g.tx.Exec(g.ctx, qUpstreamInsert, node, u.Group, u.Position, u.Kind, u.Address, addrArg(u.Bootstrap),
			emptyNull(u.TLSName), u.TimeoutMS, u.HealthSec, u.Trusted, nilUUID(u.Via)); err != nil {
			return sanitize(err)
		}
	}
	for _, r := range rules {
		mt, mv := r.MatchType, emptyNull(r.MatchValue)
		if r.Final {
			mt, mv = "domain", nil
		}
		if _, err := g.tx.Exec(g.ctx, qResolverRuleInsert, node, r.Position, mt, mv, r.Group, r.Final); err != nil {
			return sanitize(err)
		}
	}
	return nil
}

const qGeositeKnown = `SELECT EXISTS (SELECT 1 FROM ctrlz.catalog_service WHERE slug = $1)`

// GeositeKnown says whether a service slug is in the catalog, which is what a `geosite:<slug>` rule names (p6-catalog 11.4).
func (g GlobalTx) GeositeKnown(slug string) (bool, error) {
	var ok bool
	err := g.tx.QueryRow(g.ctx, qGeositeKnown, slug).Scan(&ok)
	return ok, sanitize(err)
}

const qNodeAddressHeld = `SELECT EXISTS (SELECT 1 FROM ctrlz.nodes n WHERE $1::inet IN (n.dns_advertised_ip, n.dns_bind_ip, n.free_advertised_ip, n.free_bind_ip))`

// NodeAddressHeld says whether any node row has the address as its dns or free advertised or bind address: the question the trigger
// node_upstreams_no_loop asks at commit for an upstream row (SC 5.2a, Loops), asked before the write so that the route answers upstream_loop
// by name. It compares by equality, as the trigger does; the caller has refused every form that embeds an IPv4 address.
func (g GlobalTx) NodeAddressHeld(a netip.Addr) (bool, error) {
	var held bool
	err := g.tx.QueryRow(g.ctx, qNodeAddressHeld, addrArg(a)).Scan(&held)
	return held, sanitize(err)
}

const qNodeBindSet = `UPDATE ctrlz.nodes SET dns_bind_ip = $2, proxy_bind_ip = $3 WHERE id = $1`

// NodeSetBind writes the two bind addresses of a node (p4b-proxy 9.1). The hub reads the row again and sends the next NodeConfig.
func (g GlobalTx) NodeSetBind(id uuid.UUID, dns, proxy netip.Addr) error {
	_, err := g.tx.Exec(g.ctx, qNodeBindSet, id, addrArg(dns), addrArg(proxy))
	return sanitize(err)
}
