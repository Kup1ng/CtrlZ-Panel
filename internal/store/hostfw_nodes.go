package store

import (
	"net/netip"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostfw"
)

// The reads of the host firewall's node file (p6-ops 9.5). Nodes and enrolments are the operator's machines and never tenant
// data, so these run in WithGlobal: the worker reads the rows the file is built from, the admin reads the proxy addresses
// when it confirms a node.

// Every row, revoked ones too: hostfw.Build keeps the proxy addresses of them all out of the sets.
const qHostFwNodes = `SELECT status IN ('pending', 'active'), dns_advertised_ip, panel_source_ip, dns_bind_ip, free_advertised_ip,
  proxy_bind_ip, proxy_advertised_ip
FROM ctrlz.nodes ORDER BY slot`

// An enrolment opens something only while it can still be used: an issued one until it expires (the hub refuses the token
// after that, whether or not the worker has moved the row to expired), a pending one, and an approved one until Poll has
// issued its certificate.
const qHostFwEnrolments = `SELECT e.state, e.bound_ip, e.enrolled_from, COALESCE(n.status IN ('pending', 'active'), false), e.cert_der IS NOT NULL
FROM ctrlz.node_enrollments e LEFT JOIN ctrlz.nodes n ON n.id = e.node_id
WHERE (e.state = 'issued' AND e.expires_at > pg_catalog.now())
   OR e.state = 'pending_approval'
   OR (e.state = 'approved' AND e.cert_der IS NULL)`

// HostFirewallRows reads what hostfw.Build needs, in the writer's one transaction.
func (g GlobalTx) HostFirewallRows() ([]hostfw.Node, []hostfw.Enrolment, error) {
	rows, err := g.tx.Query(g.ctx, qHostFwNodes)
	if err != nil {
		return nil, nil, sanitize(err)
	}
	defer rows.Close()
	var nodes []hostfw.Node
	for rows.Next() {
		var live bool
		var adv, source, bind, free, proxyBind, proxyAdv *netip.Addr
		if err := rows.Scan(&live, scanAddr(&adv), scanAddr(&source), scanAddr(&bind), scanAddr(&free), scanAddr(&proxyBind), scanAddr(&proxyAdv)); err != nil {
			return nil, nil, sanitize(err)
		}
		nodes = append(nodes, hostfw.Node{Live: live, DNSAdvertised: addrValue(adv), PanelSource: addrValue(source), DNSBind: addrValue(bind),
			FreeAdvertised: addrValue(free), ProxyBind: addrValue(proxyBind), ProxyAdvertised: addrValue(proxyAdv)})
	}
	if err := rows.Err(); err != nil {
		return nil, nil, sanitize(err)
	}
	er, err := g.tx.Query(g.ctx, qHostFwEnrolments)
	if err != nil {
		return nil, nil, sanitize(err)
	}
	defer er.Close()
	var enrols []hostfw.Enrolment
	for er.Next() {
		var e hostfw.Enrolment
		var bound, from *netip.Addr
		if err := er.Scan(&e.State, scanAddr(&bound), scanAddr(&from), &e.NodeLive, &e.HasCertificate); err != nil {
			return nil, nil, sanitize(err)
		}
		e.BoundIP, e.EnrollSource = addrValue(bound), addrValue(from)
		enrols = append(enrols, e)
	}
	return nodes, enrols, sanitize(er.Err())
}

// addrValue is the address of a nullable column: NULL is the invalid address, and an IPv4-mapped form is the IPv4 one.
func addrValue(a *netip.Addr) netip.Addr {
	if a == nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

const qNodeProxyAddresses = `SELECT proxy_bind_ip, proxy_advertised_ip FROM ctrlz.nodes`

// NodeProxyAddresses lists the proxy addresses, bind and advertised, of every node row: none of them is ever a node's
// panel_source_ip (hostfw.PanelSource).
func (g GlobalTx) NodeProxyAddresses() ([]netip.Addr, error) {
	rows, err := g.tx.Query(g.ctx, qNodeProxyAddresses)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []netip.Addr
	for rows.Next() {
		var bind, adv *netip.Addr
		if err := rows.Scan(scanAddr(&bind), scanAddr(&adv)); err != nil {
			return nil, sanitize(err)
		}
		for _, a := range []netip.Addr{addrValue(bind), addrValue(adv)} {
			if a.IsValid() {
				out = append(out, a)
			}
		}
	}
	return out, sanitize(rows.Err())
}
