// Package hostops is what the panel host tool does to the host (p6-ops 9.3 to 9.5, 9.7): the firewall render and its run, the
// host file and the netplan override made from it, the chrony allow file, the worker's resolver lines, ApplyHost and the install
// steps. Everything that starts a program or reads the live network goes through the Runner seam, so a test judges each step on
// a host that is not one; the real runner is internal/hostexec.
//
// P7 extends this package (upgrade, rollback, backup); it adds files and changes none here.
package hostops

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// HostFilePath is the host file (root, 0644). `install` writes it from the host as it is then; only an operator changes it later
// (p6-ops 9.5). The firewall does not read the live network for what it allows: a forged advertisement must not widen the table.
const HostFilePath = "/etc/ctrlz/firewall.conf"

// MaxResolvers is how many pinned resolvers the host file holds.
const MaxResolvers = 3

// InputFailure names an input and the rule it broke, never the value: egress_proxy may carry credentials and the node file comes
// from a process that may have run foreign code (p6-ops 9.5).
type InputFailure struct {
	Input string
	Rule  string
}

func (f InputFailure) String() string { return f.Input + ": " + f.Rule }

// LinkPair is a neighbour as the host saw it: the link-local address and the MAC of a router or a DHCPv6 server.
type LinkPair struct {
	Addr netip.Addr
	MAC  string // lower case, aa:bb:cc:dd:ee:ff
}

// Route is an IP route of the main table.
type Route struct {
	Prefix netip.Prefix
	Via    netip.Addr // invalid: on-link
}

// Uplink4 is the interface that keeps DHCPv4, with the address, prefix length and default gateway it held at install.
type Uplink4 struct {
	Iface   string
	Addr    netip.Prefix
	Gateway netip.Addr
}

// Static4 is what an interface other than uplink4 held at install: its IPv4 addresses, routes and MTU. With the lines the
// netplan override gives it the same values by hand, so no DHCPv4 server sets them again.
type Static4 struct {
	Iface  string
	Addrs  []netip.Prefix
	Routes []Route
	MTU    int
}

// HostFile is /etc/ctrlz/firewall.conf.
type HostFile struct {
	Uplink4   *Uplink4
	Uplink6   string
	Router6   []LinkPair // at most two
	Gateway6  netip.Addr // a static IPv6 default route (no advertisement): type 134 is then accepted on no interface
	DHCP6     *LinkPair
	Addr6     []netip.Prefix
	Route6    []Route
	Static4   []Static4
	Resolvers []netip.Addr // at most MaxResolvers
}

var (
	ifaceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,14}$`)
	macRe   = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
)

// ValidIface reports whether s is an interface name the renderer may put between quotes: the kernel's limit of 15 characters and
// no character that could end a quoted nft string or a YAML key.
func ValidIface(s string) bool { return ifaceRe.MatchString(s) }

// ParseHostFile reads the host file. A line that does not parse is left out and reported, and the rest is used: a typing error
// must not keep Docker down (p6-ops 9.5), and it shows as host_firewall. A missing file is the empty HostFile with no failure
// (before the first install there is none).
func ParseHostFile(text string) (HostFile, []InputFailure) {
	var h HostFile
	var fails []InputFailure
	bad := func(rule string) { fails = append(fails, InputFailure{"firewall.conf", rule}) }
	st := map[string]*Static4{}
	var order []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		switch f[0] {
		case "uplink4":
			if len(f) != 4 || !ValidIface(f[1]) {
				bad("uplink4: expected IFACE ADDR/PREFIX GATEWAY")
				continue
			}
			p, e1 := netip.ParsePrefix(f[2])
			g, e2 := netip.ParseAddr(f[3])
			if e1 != nil || e2 != nil || !p.Addr().Is4() || !g.Is4() || h.Uplink4 != nil {
				bad("uplink4: expected one IPv4 address with its prefix length and an IPv4 gateway")
				continue
			}
			h.Uplink4 = &Uplink4{Iface: f[1], Addr: p, Gateway: g}
		case "uplink6":
			if len(f) != 2 || !ValidIface(f[1]) || h.Uplink6 != "" {
				bad("uplink6: expected one interface name")
				continue
			}
			h.Uplink6 = f[1]
		case "router6", "dhcp6":
			pair, ok := parsePair(f)
			if !ok {
				bad(f[0] + ": expected a link-local address and a MAC")
				continue
			}
			if f[0] == "dhcp6" {
				if h.DHCP6 != nil {
					bad("dhcp6: one line at most")
					continue
				}
				h.DHCP6 = &pair
				continue
			}
			if len(h.Router6) >= 2 {
				bad("router6: two lines at most")
				continue
			}
			h.Router6 = append(h.Router6, pair)
		case "gateway6":
			a, err := netip.ParseAddr(strings.Join(f[1:], ""))
			if len(f) != 2 || err != nil || !a.Is6() || a.Zone() != "" || h.Gateway6.IsValid() {
				bad("gateway6: expected one IPv6 address")
				continue
			}
			h.Gateway6 = a
		case "addr6":
			p, err := netip.ParsePrefix(strings.Join(f[1:], ""))
			if len(f) != 2 || err != nil || !p.Addr().Is6() {
				bad("addr6: expected an IPv6 address with its prefix length")
				continue
			}
			h.Addr6 = append(h.Addr6, p)
		case "route6":
			r, ok := parseRoute(f[1:], true)
			if !ok {
				bad("route6: expected PREFIX [via ADDRESS]")
				continue
			}
			h.Route6 = append(h.Route6, r)
		case "static4":
			if len(f) < 4 || !ValidIface(f[1]) {
				bad("static4: expected IFACE addr|route|mtu VALUE")
				continue
			}
			s := st[f[1]]
			if s == nil {
				s = &Static4{Iface: f[1]}
				st[f[1]] = s
				order = append(order, f[1])
			}
			switch f[2] {
			case "addr":
				p, err := netip.ParsePrefix(strings.Join(f[3:], ""))
				if len(f) != 4 || err != nil || !p.Addr().Is4() {
					bad("static4 addr: expected an IPv4 address with its prefix length")
					continue
				}
				s.Addrs = append(s.Addrs, p)
			case "route":
				r, ok := parseRoute(f[3:], false)
				if !ok {
					bad("static4 route: expected PREFIX [via ADDRESS]")
					continue
				}
				s.Routes = append(s.Routes, r)
			case "mtu":
				n, err := strconv.Atoi(strings.Join(f[3:], ""))
				if len(f) != 4 || err != nil || n < 576 || n > 9216 {
					bad("static4 mtu: expected a number from 576 to 9216")
					continue
				}
				s.MTU = n
			default:
				bad("static4: expected addr, route or mtu")
			}
		case "resolver":
			a, err := netip.ParseAddr(strings.Join(f[1:], ""))
			if len(f) != 2 || err != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() || a.Is4In6() {
				bad("resolver: expected one address")
				continue
			}
			if len(h.Resolvers) >= MaxResolvers {
				bad("resolver: three lines at most")
				continue
			}
			h.Resolvers = append(h.Resolvers, a)
		default:
			bad("an unknown line")
		}
	}
	for _, n := range order {
		h.Static4 = append(h.Static4, *st[n])
	}
	return h, fails
}

func parsePair(f []string) (LinkPair, bool) {
	if len(f) != 3 {
		return LinkPair{}, false
	}
	a, err := netip.ParseAddr(f[1])
	mac := strings.ToLower(f[2])
	if err != nil || !a.Is6() || a.Zone() != "" || !a.IsLinkLocalUnicast() || !macRe.MatchString(mac) {
		return LinkPair{}, false
	}
	return LinkPair{Addr: a, MAC: mac}, true
}

func parseRoute(f []string, v6 bool) (Route, bool) {
	if len(f) != 1 && !(len(f) == 3 && f[1] == "via") {
		return Route{}, false
	}
	p, err := netip.ParsePrefix(f[0])
	if err != nil || p.Addr().Is6() != v6 {
		return Route{}, false
	}
	r := Route{Prefix: p.Masked()}
	if len(f) == 3 {
		g, err := netip.ParseAddr(f[2])
		if err != nil || g.Is6() != v6 || g.Zone() != "" {
			return Route{}, false
		}
		r.Via = g
	}
	return r, true
}

// FormatHostFile writes the host file in the form ParseHostFile reads, in a fixed order so an unchanged host gives the same
// bytes and `install` run again leaves the file alone.
func FormatHostFile(h HostFile) string {
	var b strings.Builder
	b.WriteString("# Written by `ctrlz install` from the host as it was then (p6-ops 9.5). The firewall allows by these lines and reads\n")
	b.WriteString("# no live network state for what it opens. Change it by hand when the provider changes a router or a resolver, then run\n")
	b.WriteString("# `ctrlz install` (netplan override) and `ctrlz firewall apply`.\n")
	if u := h.Uplink4; u != nil {
		fmt.Fprintf(&b, "uplink4 %s %s %s\n", u.Iface, u.Addr, u.Gateway)
	}
	if h.Uplink6 != "" {
		fmt.Fprintf(&b, "uplink6 %s\n", h.Uplink6)
	}
	for _, r := range h.Router6 {
		fmt.Fprintf(&b, "router6 %s %s\n", r.Addr, r.MAC)
	}
	if h.Gateway6.IsValid() {
		fmt.Fprintf(&b, "gateway6 %s\n", h.Gateway6)
	}
	if h.DHCP6 != nil {
		fmt.Fprintf(&b, "dhcp6 %s %s\n", h.DHCP6.Addr, h.DHCP6.MAC)
	}
	for _, p := range h.Addr6 {
		fmt.Fprintf(&b, "addr6 %s\n", p)
	}
	for _, r := range h.Route6 {
		fmt.Fprintf(&b, "route6 %s\n", routeText(r))
	}
	s4 := append([]Static4(nil), h.Static4...)
	sort.Slice(s4, func(i, j int) bool { return s4[i].Iface < s4[j].Iface })
	for _, s := range s4 {
		for _, a := range s.Addrs {
			fmt.Fprintf(&b, "static4 %s addr %s\n", s.Iface, a)
		}
		for _, r := range s.Routes {
			fmt.Fprintf(&b, "static4 %s route %s\n", s.Iface, routeText(r))
		}
		if s.MTU != 0 {
			fmt.Fprintf(&b, "static4 %s mtu %d\n", s.Iface, s.MTU)
		}
	}
	for _, r := range h.Resolvers {
		fmt.Fprintf(&b, "resolver %s\n", r)
	}
	return b.String()
}

func routeText(r Route) string {
	if r.Via.IsValid() {
		return r.Prefix.String() + " via " + r.Via.String()
	}
	return r.Prefix.String()
}
