package nodeadmin

import (
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/route"
)

// The checks of the resolver document (p4b-proxy 8.1), for PUT /nodes/{id}/resolver. They are the checks the node's own constructor
// makes (resolve.NewUpstream) and the wire validator's (wire.ValidateNodeConfig), read ahead of the write: a row the node would refuse
// is never stored, because the node answers that by keeping its last config and says nothing the admin can see. The checks that need
// the database (a loop through a node address, a location the node has, a geosite tag in the catalog) are the route's.

// The numbers of D31 (p4b-proxy 12).
const (
	MaxUpstreams = 16
	MaxGroups    = 8
	MaxRules     = 128
	// MaxTimeoutMS is the bound of the node's constructor (maxUpstreamTimeout).
	MaxTimeoutMS = 60_000
	// MaxHealthSec is a bound of ours: a check once an hour at the slowest.
	MaxHealthSec = 3600

	DefaultTimeoutMS = 2000
	DefaultHealthSec = 30
)

// Upstream is one upstream row of the document. ID is set for a row that is already stored and is kept, so that a save which leaves a
// row as it was leaves its id, and with it the node's health history of it, alone.
type Upstream struct {
	ID        uuid.UUID
	Kind      string
	Address   string
	Bootstrap netip.Addr // invalid for none
	TLSName   string
	TimeoutMS int
	HealthSec int
	Trusted   bool
	Via       uuid.UUID // the location id, zero for none
}

// Group is an ordered list of upstreams under a name.
type Group struct {
	Name      string
	Upstreams []Upstream
}

// Rule is one row of the rule list. A final default has no match.
type Rule struct {
	MatchType  string
	MatchValue string
	Group      string
	Final      bool
}

// Resolver is the whole document of a node.
type Resolver struct {
	Mode   string
	Groups []Group
	Rules  []Rule
}

// Problem is the first thing wrong with a document: the API code, the field path the page shows it at (groups/0/upstreams/1/address) and a
// stable reason. It never holds the value that was refused.
type Problem struct {
	Code   string
	Field  string
	Reason string
}

func (p *Problem) Error() string { return p.Code + ": " + p.Field + ": " + p.Reason }

// The API codes a Problem carries (the httpx constants are the route's; this package does not import httpx).
const (
	CodeResolverInvalid = "resolver_invalid"
	CodeViaKind         = "via_location_kind"
)

func invalid(field, reason string) *Problem {
	return &Problem{Code: CodeResolverInvalid, Field: field, Reason: reason}
}

// Check judges the document and returns it in the form that is stored: a udp address as netip prints it, the bootstrap address of an
// encrypted upstream filled from a numeric host (the node does the same, and the column wants it), the defaults of the two timers
// applied. geoKnown says whether a geosite tag is in the catalog. Check changes nothing it was given.
func Check(in Resolver, geoKnown func(tag string) bool) (Resolver, *Problem) {
	switch in.Mode {
	case "recursive", "upstream", "hybrid":
	default:
		return Resolver{}, invalid("mode", "invalid")
	}
	if len(in.Groups) > MaxGroups {
		return Resolver{}, invalid("groups", "exceeded")
	}
	if len(in.Rules) > MaxRules {
		return Resolver{}, invalid("rules", "exceeded")
	}
	out := Resolver{Mode: in.Mode, Groups: make([]Group, 0, len(in.Groups)), Rules: make([]Rule, 0, len(in.Rules))}
	names := map[string]bool{}
	total := 0
	for gi, g := range in.Groups {
		gf := "groups/" + strconv.Itoa(gi)
		if !validGroupName(g.Name) {
			return Resolver{}, invalid(gf+"/name", "invalid")
		}
		if names[g.Name] {
			return Resolver{}, invalid(gf+"/name", "duplicate")
		}
		names[g.Name] = true
		// A group is made of its upstream rows and has no row of its own: an empty one would be dropped on the way to the node, and a
		// rule that names it would then fail the node's validator for the whole config.
		if len(g.Upstreams) == 0 {
			return Resolver{}, invalid(gf+"/upstreams", "empty")
		}
		total += len(g.Upstreams)
		if total > MaxUpstreams {
			return Resolver{}, invalid(gf+"/upstreams", "exceeded")
		}
		og := Group{Name: g.Name, Upstreams: make([]Upstream, 0, len(g.Upstreams))}
		for ui, u := range g.Upstreams {
			cu, p := checkUpstream(u, gf+"/upstreams/"+strconv.Itoa(ui))
			if p != nil {
				return Resolver{}, p
			}
			og.Upstreams = append(og.Upstreams, cu)
		}
		out.Groups = append(out.Groups, og)
	}
	if in.Mode != "recursive" && total == 0 {
		// The node refuses an upstream or hybrid config with no upstream row at all (p4-nodes 7.7).
		return Resolver{}, invalid("groups", "needs_upstream")
	}
	for ri, r := range in.Rules {
		rf := "rules/" + strconv.Itoa(ri)
		if r.Final {
			if ri != len(in.Rules)-1 {
				return Resolver{}, invalid(rf+"/final_default", "not_last")
			}
			if r.MatchType != "" || r.MatchValue != "" {
				return Resolver{}, invalid(rf+"/match_type", "final_has_match")
			}
		} else {
			if _, err := route.ParseRule(uint32(ri), r.MatchType, r.MatchValue, r.Group, false); err != nil {
				return Resolver{}, invalid(rf+"/match_value", "invalid")
			}
			if r.MatchType == "geosite" {
				// The tag is `geosite:<slug>` or `geosite:ir` (p6-catalog 11.4); the hub turns a slug into its wire form when it builds
				// the NodeConfig. An unknown slug is refused here, because the node would match nothing for it and say nothing.
				if tag := strings.TrimPrefix(r.MatchValue, "geosite:"); tag != "ir" && (geoKnown == nil || !geoKnown(tag)) {
					return Resolver{}, invalid(rf+"/match_value", "unknown_tag")
				}
			}
		}
		if !names[r.Group] {
			return Resolver{}, invalid(rf+"/group", "unknown")
		}
		out.Rules = append(out.Rules, r)
	}
	return out, nil
}

// validGroupName is the grammar of a group name: a lower case letter or digit, then letters, digits, hyphen and underscore, 32 at most. It
// is a name a rule and a row refer to and the page shows, so it holds no space, no control character and no script that could pass for
// another name.
func validGroupName(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case (c == '-' || c == '_') && i > 0:
		default:
			return false
		}
	}
	return true
}

func checkUpstream(u Upstream, f string) (Upstream, *Problem) {
	if u.TimeoutMS == 0 {
		u.TimeoutMS = DefaultTimeoutMS
	}
	if u.HealthSec == 0 {
		u.HealthSec = DefaultHealthSec
	}
	if u.TimeoutMS < 1 || u.TimeoutMS > MaxTimeoutMS {
		return u, invalid(f+"/timeout_ms", "out_of_range")
	}
	if u.HealthSec < 1 || u.HealthSec > MaxHealthSec {
		return u, invalid(f+"/health_interval_s", "out_of_range")
	}
	if strings.ContainsAny(u.Address, " \t\r\n@?#\\") || strings.Contains(u.Address, "://") || len(u.Address) == 0 || len(u.Address) > 300 {
		return u, invalid(f+"/address", "invalid")
	}
	for _, r := range u.Address + u.TLSName {
		if r < 0x21 || r > 0x7e {
			return u, invalid(f+"/address", "invalid") // printable ASCII, so a look-alike script is never a name
		}
	}
	switch u.Kind {
	case "udp":
		ap, err := netip.ParseAddrPort(u.Address)
		if err != nil || ap.Port() == 0 || checkUpstreamIP(ap.Addr()) != nil {
			return u, invalid(f+"/address", "invalid")
		}
		if u.Bootstrap.IsValid() || u.TLSName != "" {
			// A udp upstream is reached by the address it names: a second address or a name would say two things.
			return u, invalid(f+"/bootstrap_ip", "not_for_udp")
		}
		if u.Via != uuid.Nil {
			return u, &Problem{Code: CodeViaKind, Field: f + "/via_location_id", Reason: "kind"}
		}
		u.Address = net.JoinHostPort(AddrText(ap.Addr()), strconv.Itoa(int(ap.Port())))
		return u, nil
	case "doh", "dot", "doq":
	default:
		return u, invalid(f+"/kind", "invalid")
	}
	if u.Via != uuid.Nil && u.Kind != "doh" {
		// Only DoH carries many queries over one connection (p4b-proxy 8.3); the node refuses the other kinds too.
		return u, &Problem{Code: CodeViaKind, Field: f + "/via_location_id", Reason: "kind"}
	}
	hostport, path, _ := strings.Cut(u.Address, "/")
	if path != "" && u.Kind != "doh" {
		return u, invalid(f+"/address", "path_only_for_doh")
	}
	if !validPath(path) {
		return u, invalid(f+"/address", "invalid")
	}
	host := hostport
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host = h
		if n, err := strconv.ParseUint(p, 10, 16); err != nil || n == 0 {
			return u, invalid(f+"/address", "invalid")
		}
	} else {
		host = strings.TrimSuffix(strings.TrimPrefix(hostport, "["), "]")
	}
	numeric, numErr := netip.ParseAddr(host)
	if numErr != nil && !validHostName(host) {
		return u, invalid(f+"/address", "invalid")
	}
	boot := u.Bootstrap
	if numErr == nil {
		if checkUpstreamIP(numeric) != nil || (boot.IsValid() && boot != numeric) {
			return u, invalid(f+"/bootstrap_ip", "invalid")
		}
		boot = numeric
	}
	if !boot.IsValid() {
		return u, invalid(f+"/bootstrap_ip", "required") // an encrypted upstream named by hostname needs an address to dial first
	}
	if checkUpstreamIP(boot) != nil {
		return u, invalid(f+"/bootstrap_ip", "invalid")
	}
	if u.TLSName != "" {
		if !validHostName(u.TLSName) {
			return u, invalid(f+"/tls_name", "invalid")
		}
		if _, err := netip.ParseAddr(u.TLSName); err == nil {
			return u, invalid(f+"/tls_name", "invalid") // an IP literal would move the dial away from the bootstrap address
		}
	}
	u.Bootstrap = boot
	return u, nil
}

// checkUpstreamIP is the node's checkBootstrap: one canonical address, so that the loop checks, which compare by equality, see every
// way the node could be sent back to itself. The loopback address stays valid (the local Unbound is a udp upstream on it).
func checkUpstreamIP(a netip.Addr) error {
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.Zone() != "" || a.Is4In6() {
		return ErrAddress
	}
	if a.Is6() && a != netip.IPv6Loopback() && embedsIPv4(a) {
		return ErrAddress
	}
	return nil
}

// validHostName is a DNS name of letters, digits, hyphens and dots, labels of 1 to 63, at most 253 in all, that is not all digits and dots (a
// resolver may read such a text as an address that netip refuses, "127.1").
func validHostName(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	last := labels[len(labels)-1]
	letter := false
	for i := 0; i < len(last); i++ {
		if c := last[i] | 0x20; c >= 'a' && c <= 'z' {
			letter = true
		}
	}
	if !letter {
		return false
	}
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func validPath(p string) bool {
	if len(p) > 200 {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._~/%+=,-", c) >= 0) {
			return false
		}
	}
	return true
}

// LoopAddr is the address of an upstream that the loop rule compares with the addresses of the nodes (SC 5.2a, Loops): the bootstrap
// address, and for a udp upstream the address of its ip:port. Invalid when there is none.
func LoopAddr(u Upstream) netip.Addr {
	if u.Kind == "udp" {
		if ap, err := netip.ParseAddrPort(u.Address); err == nil {
			return ap.Addr()
		}
		return netip.Addr{}
	}
	return u.Bootstrap
}

// LoopField names the input of an upstream that LoopAddr's address came from, for the field of upstream_loop: the address itself for a udp
// upstream and for an encrypted one whose host is a numeric address, and the bootstrap address when the host is a name and the loop is the
// address the admin typed to dial it by.
func LoopField(u Upstream) string {
	if u.Kind == "udp" {
		return "address"
	}
	hostport, _, _ := strings.Cut(u.Address, "/")
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	} else {
		host = strings.TrimSuffix(strings.TrimPrefix(hostport, "["), "]")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "address"
	}
	return "bootstrap_ip"
}
