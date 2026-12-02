package store

import (
	"context"
	"errors"
	"net/netip"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The role check of SC 5.2b (D82): the hub probes the role TXT of each address of an active node and holds or frees the node's
// Plain DNS through nodes.role_held. These are the statements it needs, on the control pool.

// HubRoleNode is an active node as the role prober reads it: the four addresses the decision is about, and the hold as it stands.
// FreeBind and FreeAdv are both invalid when the node has no FREE_IP.
type HubRoleNode struct {
	ID       uuid.UUID
	DNSBind  netip.Addr
	DNSAdv   netip.Addr
	FreeBind netip.Addr
	FreeAdv  netip.Addr
	Held     bool
}

const qHubRoleNodes = `SELECT id, COALESCE(host(dns_bind_ip), ''), COALESCE(host(dns_advertised_ip), ''), COALESCE(host(free_bind_ip), ''),
  COALESCE(host(free_advertised_ip), ''), role_held FROM ctrlz.nodes WHERE status = 'active' ORDER BY slot, id`

// HubRoleNodes lists the active nodes with their addresses and holds, one read, for one round of the role prober.
func (s *Store) HubRoleNodes(ctx context.Context) ([]HubRoleNode, error) {
	var out []HubRoleNode
	err := s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) error {
		rows, err := g.tx.Query(g.ctx, qHubRoleNodes)
		if err != nil {
			return sanitize(err)
		}
		defer rows.Close()
		for rows.Next() {
			var n HubRoleNode
			var a, b, c, d string
			if err := rows.Scan(&n.ID, &a, &b, &c, &d, &n.Held); err != nil {
				return sanitize(err)
			}
			n.DNSBind, n.DNSAdv, n.FreeBind, n.FreeAdv = addrOf(a), addrOf(b), addrOf(c), addrOf(d)
			out = append(out, n)
		}
		return sanitize(rows.Err())
	})
	return out, err
}

// qHubRoleSet writes the hold only when the four addresses are still the ones the decision was made for (SC 5.2b, Hold): a clear decided
// before an address edit that commits after it lifts nothing, because it names addresses the node no longer serves. The `IS DISTINCT FROM`
// on role_held makes a repeat a no-op, so the caller learns whether this call changed the row and says it once.
const qHubRoleSet = `UPDATE ctrlz.nodes SET role_held = $2::boolean
WHERE id = $1 AND status = 'active' AND role_held IS DISTINCT FROM $2::boolean
  AND dns_bind_ip IS NOT DISTINCT FROM $3::inet AND dns_advertised_ip IS NOT DISTINCT FROM $4::inet
  AND free_bind_ip IS NOT DISTINCT FROM $5::inet AND free_advertised_ip IS NOT DISTINCT FROM $6::inet`

// HubRoleSet sets nodes.role_held of the node to held, for the addresses of n, and says whether it changed the row. A node whose addresses
// moved, whose status left active, or whose hold already has the value, is not changed and is no error.
func (s *Store) HubRoleSet(ctx context.Context, n HubRoleNode, held bool) (bool, error) {
	var changed bool
	err := s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		tag, err := g.tx.Exec(g.ctx, qHubRoleSet, n.ID, held, addrArg(n.DNSBind), addrArg(n.DNSAdv), addrArg(n.FreeBind), addrArg(n.FreeAdv))
		if err != nil {
			return sanitize(err)
		}
		changed = tag.RowsAffected() == 1
		return nil
	})
	return changed, err
}

const qHubRoleNodeByID = `SELECT COALESCE(host(dns_bind_ip), ''), COALESCE(host(dns_advertised_ip), ''), COALESCE(host(free_bind_ip), ''),
  COALESCE(host(free_advertised_ip), ''), role_held FROM ctrlz.nodes WHERE id = $1 AND status = 'active'`

// HubRoleNodeByID reads one active node for a stream that opens before the role check has judged it in this process (a hub restart): the
// hold the last process left in the row is what the node is told first. ok is false for a node that is not active.
func (s *Store) HubRoleNodeByID(ctx context.Context, id uuid.UUID) (HubRoleNode, bool, error) {
	n := HubRoleNode{ID: id}
	ok := false
	err := s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) error {
		var a, b, c, d string
		err := g.tx.QueryRow(g.ctx, qHubRoleNodeByID, id).Scan(&a, &b, &c, &d, &n.Held)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return sanitize(err)
		}
		n.DNSBind, n.DNSAdv, n.FreeBind, n.FreeAdv = addrOf(a), addrOf(b), addrOf(c), addrOf(d)
		ok = true
		return nil
	})
	return n, ok, err
}
