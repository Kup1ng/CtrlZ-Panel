package audit

import "github.com/google/uuid"

// The admin events of the resolver and bind address routes (p4b-proxy 8.1, 9.1, 13.1). Counts and the mode, never an upstream's address,
// a host name, a rule's match value or a bind address: what an admin set is read back from the node's page, and an audit row is not the place
// that copies a list of operator hosts and the names a node is told to treat in a special way.

// ResolveModeName is the resolve mode of a node (nodes.resolve_mode).
type ResolveModeName string

// The three modes.
const (
	ResolveRecursive ResolveModeName = "recursive"
	ResolveUpstream  ResolveModeName = "upstream"
	ResolveHybrid    ResolveModeName = "hybrid"
)

// ParseResolveMode is the one way a text becomes a ResolveModeName; ok is false for anything that is not a member.
func ParseResolveMode(s string) (ResolveModeName, bool) {
	m := ResolveModeName(s)
	return m, m.Valid()
}

// Valid reports membership.
func (m ResolveModeName) Valid() bool {
	return m == ResolveRecursive || m == ResolveUpstream || m == ResolveHybrid
}

type (
	// NodeResolverUpdate records a replaced resolver document: the mode after the change and how many groups, upstreams and rules it has.
	NodeResolverUpdate struct {
		Node      uuid.UUID       `json:"-"`
		Mode      ResolveModeName `json:"mode"`
		Groups    int             `json:"groups"`
		Upstreams int             `json:"upstreams"`
		Rules     int             `json:"rules"`
	}
	// NodeBindChange records a change of the bind addresses of a node: which of the two changed.
	NodeBindChange struct {
		Node         uuid.UUID `json:"-"`
		DNSChanged   bool      `json:"dns_changed"`
		ProxyChanged bool      `json:"proxy_changed"`
	}
)

func (NodeResolverUpdate) Action() string { return "node.resolver_update" }
func (NodeBindChange) Action() string     { return "node.bind_change" }

func (e NodeResolverUpdate) Target() string { return idTarget("node", e.Node) }
func (e NodeBindChange) Target() string     { return idTarget("node", e.Node) }

func (NodeResolverUpdate) adminEvent() {}
func (NodeBindChange) adminEvent()     {}
