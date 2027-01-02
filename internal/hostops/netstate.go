package hostops

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"strings"
)

// NetAddr is an address an interface holds.
type NetAddr struct {
	Prefix netip.Prefix
	Global bool // scope global
}

// NetIface is an interface as `ip -j addr show` lists it.
type NetIface struct {
	Name  string
	MTU   int
	Addrs []NetAddr
}

// NetRoute is a route of the main table as `ip -j route show table main` lists it.
type NetRoute struct {
	Default  bool
	Prefix   netip.Prefix
	Via      netip.Addr
	Dev      string
	Protocol string
}

// NetState is the live network, read once per run and judged as a value.
type NetState struct {
	Ifaces  []NetIface
	Routes4 []NetRoute
	Routes6 []NetRoute
}

// maxIPJSON caps what a run reads of `ip -j`: a host with a million routes is not the panel host.
const maxIPJSON = 4 << 20

type ipAddrJSON struct {
	Ifname   string `json:"ifname"`
	MTU      int    `json:"mtu"`
	AddrInfo []struct {
		Local     string `json:"local"`
		Prefixlen int    `json:"prefixlen"`
		Scope     string `json:"scope"`
	} `json:"addr_info"`
}

type ipRouteJSON struct {
	Dst      string `json:"dst"`
	Gateway  string `json:"gateway"`
	Dev      string `json:"dev"`
	Protocol string `json:"protocol"`
}

// ParseIPAddr reads `ip -j addr show`.
func ParseIPAddr(b []byte) ([]NetIface, error) {
	if len(b) > maxIPJSON {
		return nil, errors.New("hostops: ip -j addr: output too large")
	}
	var in []ipAddrJSON
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, errors.New("hostops: ip -j addr: not the expected JSON")
	}
	var out []NetIface
	for _, i := range in {
		n := NetIface{Name: i.Ifname, MTU: i.MTU}
		for _, a := range i.AddrInfo {
			ad, err := netip.ParseAddr(a.Local)
			if err != nil {
				continue
			}
			p := netip.PrefixFrom(ad, a.Prefixlen)
			if !p.IsValid() {
				continue
			}
			n.Addrs = append(n.Addrs, NetAddr{Prefix: p, Global: a.Scope == "global"})
		}
		out = append(out, n)
	}
	return out, nil
}

// ParseIPRoute reads `ip -j route show table main`, for either family.
func ParseIPRoute(b []byte, v6 bool) ([]NetRoute, error) {
	if len(b) > maxIPJSON {
		return nil, errors.New("hostops: ip -j route: output too large")
	}
	var in []ipRouteJSON
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, errors.New("hostops: ip -j route: not the expected JSON")
	}
	var out []NetRoute
	for _, r := range in {
		nr := NetRoute{Dev: r.Dev, Protocol: r.Protocol}
		if r.Dst == "default" {
			nr.Default = true
		} else {
			p, err := parseDst(r.Dst, v6)
			if err != nil {
				continue
			}
			nr.Prefix = p
		}
		if r.Gateway != "" {
			if g, err := netip.ParseAddr(r.Gateway); err == nil {
				nr.Via = g
			}
		}
		out = append(out, nr)
	}
	return out, nil
}

// parseDst reads a route destination: `ip` prints a host route with no prefix length.
func parseDst(s string, v6 bool) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// ReadNet reads the live network through the runner.
func ReadNet(ctx context.Context, run Runner) (NetState, error) {
	var ns NetState
	b, err := run.Run(ctx, "ip", "-j", "addr", "show")
	if err != nil {
		return ns, err
	}
	if ns.Ifaces, err = ParseIPAddr(b); err != nil {
		return ns, err
	}
	for _, v6 := range []bool{false, true} {
		fam := "-4"
		if v6 {
			fam = "-6"
		}
		b, err := run.Run(ctx, "ip", "-j", fam, "route", "show", "table", "main")
		if err != nil {
			return ns, err
		}
		rs, err := ParseIPRoute(b, v6)
		if err != nil {
			return ns, err
		}
		if v6 {
			ns.Routes6 = rs
		} else {
			ns.Routes4 = rs
		}
	}
	return ns, nil
}

// isDockerIface says an interface is one of Docker's bridges or a container's end of one (veth), which the address checks leave
// to Docker.
func isDockerIface(name string) bool {
	if name == "docker0" || IsDockerNamedBridge(name) || strings.HasPrefix(name, "br-cz-") || strings.HasPrefix(name, "veth") {
		return true
	}
	return false
}

// CaptureHostFile makes the host file from the host as it is at install (p6-ops 9.3 step 4, 9.5): uplink4 and uplink6 are the
// interfaces that carry the IPv4 and IPv6 default routes, with what they hold; every other interface but lo and Docker's that
// holds IPv4 gets static4 lines; the resolvers are the nameserver lines of the live resolv.conf (the caller passes them).
// routerOf gives the router6 pairs of the IPv6 default route and dhcp6 the DHCPv6 server's pair: the kernel's neighbour table
// has them, and the caller reads that (a test passes values).
func CaptureHostFile(ns NetState, resolvers []netip.Addr, router6 []LinkPair, dhcp6 *LinkPair) HostFile {
	var h HostFile
	byName := map[string]NetIface{}
	for _, i := range ns.Ifaces {
		byName[i.Name] = i
	}
	for _, r := range ns.Routes4 {
		if !r.Default || !r.Via.IsValid() || h.Uplink4 != nil {
			continue
		}
		for _, a := range byName[r.Dev].Addrs {
			if a.Prefix.Addr().Is4() {
				h.Uplink4 = &Uplink4{Iface: r.Dev, Addr: a.Prefix, Gateway: r.Via}
				break
			}
		}
	}
	for _, r := range ns.Routes6 {
		if !r.Default || h.Uplink6 != "" {
			continue
		}
		h.Uplink6 = r.Dev
		// A route that an advertisement gave is protocol ra; a static one (cloud-init) is static or boot, and the router's
		// advertisements are then not expected at all.
		if r.Protocol == "ra" {
			h.Router6 = append(h.Router6, router6...)
			if len(h.Router6) > 2 {
				h.Router6 = h.Router6[:2]
			}
		} else if r.Via.IsValid() {
			h.Gateway6 = r.Via
		}
	}
	if h.Uplink6 != "" {
		h.DHCP6 = dhcp6
		for _, a := range byName[h.Uplink6].Addrs {
			if a.Global && a.Prefix.Addr().Is6() {
				h.Addr6 = append(h.Addr6, a.Prefix)
			}
		}
		for _, r := range ns.Routes6 {
			if r.Default || r.Dev != h.Uplink6 || r.Prefix == netip.MustParsePrefix("fe80::/64") {
				continue
			}
			h.Route6 = append(h.Route6, Route{Prefix: r.Prefix.Masked(), Via: r.Via})
		}
	}
	for _, i := range ns.Ifaces {
		if i.Name == "lo" || isDockerIface(i.Name) || (h.Uplink4 != nil && i.Name == h.Uplink4.Iface) {
			continue
		}
		s := Static4{Iface: i.Name, MTU: i.MTU}
		for _, a := range i.Addrs {
			if a.Prefix.Addr().Is4() {
				s.Addrs = append(s.Addrs, a.Prefix)
			}
		}
		if len(s.Addrs) == 0 {
			continue
		}
		for _, r := range ns.Routes4 {
			if r.Dev == i.Name && !r.Default && r.Protocol != "kernel" {
				s.Routes = append(s.Routes, Route{Prefix: r.Prefix.Masked(), Via: r.Via})
			}
		}
		if s.MTU == 1500 {
			s.MTU = 0 // the default; no line to hold
		}
		h.Static4 = append(h.Static4, s)
	}
	if len(resolvers) > MaxResolvers {
		resolvers = resolvers[:MaxResolvers]
	}
	h.Resolvers = resolvers
	return h
}

// CheckNet judges the live network against the host file (p6-ops 9.5) and returns the failures, each naming the input and the
// rule. It runs only once network-online.target is active: the first run at boot sits in sysinit.target, before any interface is
// configured. live are the nameservers of the live /run/systemd/resolve/resolv.conf.
func CheckNet(h HostFile, ns NetState, live []netip.Addr) []InputFailure {
	var fails []InputFailure
	bad := func(rule string) { fails = append(fails, InputFailure{"network", rule}) }
	byName := map[string]NetIface{}
	for _, i := range ns.Ifaces {
		byName[i.Name] = i
	}
	up4, up6 := "", h.Uplink6
	if h.Uplink4 != nil {
		up4 = h.Uplink4.Iface
		u := h.Uplink4
		ok := false
		for _, a := range byName[u.Iface].Addrs {
			if a.Prefix == u.Addr {
				ok = true
			}
		}
		if !ok {
			bad("uplink4 does not hold the address and prefix length of its line")
		}
		gw := false
		for _, r := range ns.Routes4 {
			if r.Default && r.Dev == u.Iface && r.Via == u.Gateway {
				gw = true
			}
		}
		if !gw {
			bad("uplink4 has no default route through the gateway of its line")
		}
	}
	// Every other interface that holds IPv4 must be named by static4 lines and hold exactly those.
	static := map[string]Static4{}
	for _, s := range h.Static4 {
		static[s.Iface] = s
	}
	allowedRoute := map[string]map[netip.Prefix]bool{}
	for _, i := range ns.Ifaces {
		if i.Name == "lo" || i.Name == up4 || isDockerIface(i.Name) {
			continue
		}
		s, named := static[i.Name]
		allowedRoute[i.Name] = map[netip.Prefix]bool{}
		held := map[netip.Prefix]bool{}
		for _, a := range i.Addrs {
			if a.Prefix.Addr().Is4() {
				held[a.Prefix] = true
				allowedRoute[i.Name][a.Prefix.Masked()] = true
			}
		}
		if len(held) > 0 && !named {
			bad("an interface other than uplink4 holds an IPv4 address and has no static4 lines")
			continue
		}
		want := map[netip.Prefix]bool{}
		for _, a := range s.Addrs {
			want[a] = true
			allowedRoute[i.Name][a.Masked()] = true
		}
		for p := range held {
			if !want[p] {
				bad("an interface holds an IPv4 address or prefix length its static4 lines do not name")
				break
			}
		}
		for _, r := range s.Routes {
			allowedRoute[i.Name][r.Prefix] = true
		}
	}
	for _, r := range ns.Routes4 {
		if r.Default || r.Dev == up4 || isDockerIface(r.Dev) {
			continue
		}
		if m, ok := allowedRoute[r.Dev]; !ok || !m[r.Prefix.Masked()] {
			bad("an IPv4 route that the static4 lines do not name")
		}
	}
	// IPv6 on uplink6.
	if up6 != "" {
		viaOK := false
		for _, r := range ns.Routes6 {
			if !r.Default || r.Dev != up6 {
				continue
			}
			if h.Gateway6.IsValid() {
				viaOK = viaOK || r.Via == h.Gateway6
				continue
			}
			for _, rt := range h.Router6 {
				if r.Via == rt.Addr {
					viaOK = true
				}
			}
		}
		if !viaOK {
			bad("uplink6 has no IPv6 default route through its router6 or gateway6 line")
		}
		have := map[netip.Prefix]bool{}
		for _, a := range h.Addr6 {
			have[a] = true
		}
		for _, a := range byName[up6].Addrs {
			if a.Global && a.Prefix.Addr().Is6() && !have[a.Prefix] {
				bad("uplink6 holds a global IPv6 address that no addr6 line names")
				break
			}
		}
		routes := map[Route]bool{}
		for _, r := range h.Route6 {
			routes[Route{Prefix: r.Prefix}] = true
		}
		for _, r := range ns.Routes6 {
			if r.Default || r.Dev != up6 || r.Prefix == netip.MustParsePrefix("fe80::/64") || r.Prefix.Addr().IsMulticast() {
				continue
			}
			if !routes[Route{Prefix: r.Prefix.Masked()}] {
				bad("uplink6 has an IPv6 route that no route6 line names")
				break
			}
		}
	}
	// A default route of either family may leave by uplink4 or uplink6 only.
	for _, rs := range [][]NetRoute{ns.Routes4, ns.Routes6} {
		for _, r := range rs {
			if r.Default && r.Dev != up4 && r.Dev != up6 && !isDockerIface(r.Dev) {
				bad("a default route leaves by an interface other than uplink4 and uplink6")
			}
		}
	}
	// A live resolver that is not pinned.
	pinned := map[netip.Addr]bool{}
	for _, a := range h.Resolvers {
		pinned[a] = true
	}
	for _, a := range live {
		if !pinned[a] {
			bad("the live resolver list holds an address that is not pinned in the host file")
			break
		}
	}
	return dedupeFailures(fails)
}

func dedupeFailures(in []InputFailure) []InputFailure {
	seen := map[InputFailure]bool{}
	var out []InputFailure
	for _, f := range in {
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Rule < out[j].Rule })
	return out
}

// ReadNeighbours gives the link-layer address of each IPv6 neighbour of an interface (`ip -j -6 neigh show dev IFACE`), which the
// install pairs with a router's address so the host file's router6 line holds both (p6-ops 9.4). An interface name that could not
// be a name is refused before it reaches a command line.
func ReadNeighbours(ctx context.Context, run Runner, iface string) (map[netip.Addr]string, error) {
	if !ValidIface(iface) {
		return nil, errors.New("hostops: not an interface name")
	}
	b, err := run.Run(ctx, "ip", "-j", "-6", "neigh", "show", "dev", iface)
	if err != nil {
		return nil, err
	}
	return ParseNeighbours(b)
}

// ParseNeighbours reads the JSON of `ip -j neigh`. An entry without a link-layer address (an incomplete or failed one) is left out.
func ParseNeighbours(b []byte) (map[netip.Addr]string, error) {
	var raw []struct {
		Dst    string `json:"dst"`
		LLAddr string `json:"lladdr"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, errors.New("hostops: ip neigh did not answer in JSON")
	}
	out := map[netip.Addr]string{}
	for _, r := range raw {
		a, err := netip.ParseAddr(r.Dst)
		if err != nil || r.LLAddr == "" {
			continue
		}
		out[a] = strings.ToLower(r.LLAddr)
	}
	return out, nil
}
