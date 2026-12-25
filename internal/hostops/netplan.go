package hostops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// NetplanPath is the override `install` writes (p6-ops 9.3 step 4). It sorts after cloud-init's 50-cloud-init.yaml, so netplan
// merges it over that file by definition name.
const NetplanPath = "/etc/netplan/90-ctrlz.yaml"

// RenderNetplan writes the override of a host file. carries gives, for an interface, the netplan definition that carries it
// (netplanDefs); an interface that is not in it is its own definition's name under `ethernets`, as cloud-init writes it on most images.
// The name matters because netplan merges by it: an override under another name is a second definition of the same interface with no
// address, and networkd takes whichever of the two files sorts first, so `ctrlz install` cut the lab's panel off the network (O18,
// base 4). The section matters as much: netplan refuses a bond, bridge or VLAN definition repeated as an ethernet.
//
//   - Every interface other than uplink4 that held IPv4 gets its addresses, routes and MTU by hand and `dhcp4: false`, so no DHCPv4
//     server on that link sets its address or netmask, and with them the on-link route the kernel adds by itself.
//   - uplink4 keeps what the provider's definition says about DHCPv4; uplink4 and uplink6 (the same interface or two) each take no DNS, NTP or search domain from DHCPv4,
//     DHCPv6 or an advertisement (networkd needs the two DHCP overrides alike), and carry the pinned resolvers as `nameservers`.
//
// The result is empty (no file) when the host file names nothing to override.
func RenderNetplan(h HostFile, carries map[string]netplanDef) string {
	type def struct {
		static *Static4
		uplink bool
	}
	defs := map[string]*def{}
	h = overridden(h, carries)
	get := func(n string) *def {
		if defs[n] == nil {
			defs[n] = &def{}
		}
		return defs[n]
	}
	for i := range h.Static4 {
		get(h.Static4[i].Iface).static = &h.Static4[i]
	}
	if h.Uplink4 != nil {
		get(h.Uplink4.Iface).uplink = true
	}
	if h.Uplink6 != "" {
		get(h.Uplink6).uplink = true
	}
	if len(defs) == 0 {
		return ""
	}
	ifaces := make([]string, 0, len(defs))
	for n := range defs {
		ifaces = append(ifaces, n)
	}
	sort.Strings(ifaces)
	var b strings.Builder
	b.WriteString("# Written by `ctrlz install` from /etc/ctrlz/firewall.conf (p6-ops 9.3 step 4). Do not edit: change the host file and run\n")
	b.WriteString("# `ctrlz install` again.\n")
	b.WriteString("network:\n  version: 2\n")
	var resolvers []string
	for _, r := range h.Resolvers {
		resolvers = append(resolvers, r.String())
	}
	// Each section's interfaces stand together, under one heading.
	sort.SliceStable(ifaces, func(i, j int) bool {
		return slices.Index(netplanSections(), carries[ifaces[i]].section()) < slices.Index(netplanSections(), carries[ifaces[j]].section())
	})
	section := ""
	for _, n := range ifaces {
		d := defs[n]
		if s := carries[n].section(); s != section {
			section = s
			fmt.Fprintf(&b, "  %s:\n", s)
		}
		if id := carries[n].id; id != "" && id != n {
			fmt.Fprintf(&b, "    %q: # %s\n", id, n) // quoted: a definition may be called `1` or `on`
		} else {
			fmt.Fprintf(&b, "    %s:\n", n)
		}
		if d.static != nil && !(h.Uplink4 != nil && h.Uplink4.Iface == n) {
			b.WriteString("      dhcp4: false\n")
			if len(d.static.Addrs) > 0 {
				b.WriteString("      addresses:\n")
				for _, a := range d.static.Addrs {
					fmt.Fprintf(&b, "        - %s\n", a)
				}
			}
			if len(d.static.Routes) > 0 {
				b.WriteString("      routes:\n")
				for _, r := range d.static.Routes {
					fmt.Fprintf(&b, "        - to: %s\n", r.Prefix)
					if r.Via.IsValid() {
						fmt.Fprintf(&b, "          via: %s\n", r.Via)
					} else {
						b.WriteString("          scope: link\n")
					}
				}
			}
			if d.static.MTU != 0 {
				fmt.Fprintf(&b, "      mtu: %d\n", d.static.MTU)
			}
		}
		if d.uplink {
			// Every uplink definition gets the same three blocks, whichever family it carries. The provider's definition can turn
			// on either DHCP family on this interface (cloud-init often sets dhcp6: true on the primary one), and networkd
			// refuses a definition with both on and different overrides; an interface with one family left alone would also keep
			// that family's resolvers (use-dns defaults to true) and an advertisement's RDNSS. No `dhcp4:` or `dhcp6:` line of
			// our own: the override merges over the way the provider configured the interface (a static address that a
			// `dhcp4: true` would make wait for a lease), and the overrides act only while that family is on (O10-r1-14 of
			// round 1, O10-r1-8 of round 2).
			b.WriteString("      dhcp4-overrides:\n        use-dns: false\n        use-ntp: false\n        use-domains: false\n")
			b.WriteString("      dhcp6-overrides:\n        use-dns: false\n        use-ntp: false\n        use-domains: false\n")
			b.WriteString("      ra-overrides:\n        use-dns: false\n        use-domains: false\n")
			if len(resolvers) > 0 {
				fmt.Fprintf(&b, "      nameservers:\n        addresses: [%s]\n", strings.Join(resolvers, ", "))
			}
		}
	}
	return b.String()
}

// netplanDef is the netplan definition that carries an interface, as `netplan status` tells it.
type netplanDef struct {
	id     string // "" when netplan names none: it does not manage the interface
	kind   string // the interface's type: ethernet, bond, bridge, vlan, ...
	shared bool   // other interfaces are carried by it too, as with a match on `en*`
}

// netplanSections are the parts of a netplan file the override writes, in the order it writes them.
func netplanSections() []string { return []string{"ethernets", "bonds", "bridges", "vlans"} }

// section is the part of the file the definition stands in, "" for a definition of a type the override has no section for (a tunnel, a
// dummy, a vrf, wifi): under another one netplan refuses the whole file as a change of its type. One netplan does not name is written as
// a new ethernet under the interface's own name, whatever the interface is: a `bridges` entry of ours would have netplan make a bridge.
func (d netplanDef) section() string {
	if d.id == "" {
		return "ethernets"
	}
	switch d.kind {
	case "", "ethernet", "virtual-ethernet": // the eth0 of a container is a veth, and stands under `ethernets:`
		return "ethernets"
	case "bond":
		return "bonds"
	case "bridge":
		return "bridges"
	case "vlan":
		return "vlans"
	}
	return ""
}

// overridden is the host file without the static4 interfaces that the override leaves alone, those with no section. Nothing is lost by
// it: the addresses and routes the lines name stay where netplan already has them.
func overridden(h HostFile, carries map[string]netplanDef) HostFile {
	h.Static4 = slices.DeleteFunc(slices.Clone(h.Static4), func(s Static4) bool { return carries[s.Iface].section() == "" })
	return h
}

// netplanID is a definition name the override repeats. netplan takes nearly any string; another one is not repeated.
var netplanID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// netplanDefs asks netplan which definition carries each interface. A netplan that does not answer is an error and not an empty
// answer: the override under the interface names is the form that cut the lab's panel off.
func netplanDefs(ctx context.Context, run Runner) (map[string]netplanDef, error) {
	b, err := run.Run(ctx, "netplan", "status", "--all", "--format", "json")
	if err != nil {
		return nil, errors.New("`netplan status` failed")
	}
	return parseNetplanDefs(b)
}

func parseNetplanDefs(b []byte) (map[string]netplanDef, error) {
	var in map[string]json.RawMessage
	if len(b) > maxIPJSON || json.Unmarshal(b, &in) != nil {
		return nil, errors.New("the answer of `netplan status` does not read")
	}
	defs, users := map[string]netplanDef{}, map[string]int{}
	for iface, raw := range in {
		var v struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		}
		// The answer also holds the state of netplan as a whole, which is no interface and has no id.
		if json.Unmarshal(raw, &v) != nil || !ValidIface(iface) || v.ID == "" {
			continue
		}
		defs[iface] = netplanDef{id: v.ID, kind: v.Type}
		users[v.ID]++
	}
	for iface, d := range defs {
		d.shared = users[d.id] > 1
		defs[iface] = d
	}
	return defs, nil
}

// netplanBlocked names an interface of the override whose definition the override can not be written under: an uplink that netplan does
// not manage or has no section for, one that carries other interfaces too, whose addresses and resolvers it would change with this
// one's, or one whose name it does not repeat. A second definition under the interface's name is no way round it: whichever of the two
// files sorts first is taken, so the host is either cut off or the override is not in force at all.
func netplanBlocked(h HostFile, carries map[string]netplanDef) error {
	h = overridden(h, carries)
	ifaces, up4 := []string{h.Uplink6}, ""
	if h.Uplink4 != nil {
		up4 = h.Uplink4.Iface
		ifaces = append(ifaces, up4)
	}
	for _, s := range h.Static4 {
		ifaces = append(ifaces, s.Iface)
	}
	sort.Strings(ifaces)
	for _, n := range ifaces {
		d, uplink := carries[n], n != "" && (n == h.Uplink6 || n == up4)
		why := ""
		switch {
		case d.id == "" && uplink:
			// The override's uplink definition holds no address and no route: alone it takes the interface over and leaves it bare.
			return fmt.Errorf("the netplan override was not written: netplan does not manage %s, an uplink, and the override alone would leave it with no address; define %s in /etc/netplan first and run `ctrlz install` again", n, n)
		case d.id == "":
			continue
		case d.section() == "":
			return fmt.Errorf("the netplan override was not written: the definition %q, which carries %s, an uplink, is of type %q, which the override has no section for; an uplink must be an ethernet, bond, bridge or VLAN", d.id, n, d.kind)
		case d.shared:
			why = "carries other interfaces too"
		case !netplanID.MatchString(d.id):
			why = "has a name that the override does not repeat"
		default:
			continue
		}
		return fmt.Errorf("the netplan override was not written: the definition %q, which carries %s, %s; give %s a definition of its own in /etc/netplan, with a plain name, and run `ctrlz install` again", d.id, n, why, n)
	}
	return nil
}

// staticLines is the static4 lines the override writes by hand, by interface: uplink4 keeps DHCPv4 and its own.
func staticLines(h HostFile) map[string]Static4 {
	lines := map[string]Static4{}
	for _, s := range h.Static4 {
		if h.Uplink4 == nil || h.Uplink4.Iface != s.Iface {
			lines[s.Iface] = s
		}
	}
	return lines
}

// ownRoute says a route is one that something configured: the kernel's own follow the addresses, and the default route is uplink4's.
func ownRoute(r NetRoute) bool { return !r.Default && r.Protocol != "kernel" }

// ofAnAddress says a route leads to nothing but the subnet of one of the addresses.
func ofAnAddress(addrs []netip.Prefix, to netip.Prefix) bool {
	return slices.ContainsFunc(addrs, func(a netip.Prefix) bool { return a.Masked() == to.Masked() })
}

// via is how a route is told in words.
func via(r NetRoute) string {
	if r.Via.IsValid() {
		return " through " + r.Via.String()
	}
	return " on the link"
}

// takenAway names an IPv4 address or route that a static4 interface holds and its lines do not name. The override turns DHCPv4 off there
// and writes only the named ones, so it would take it away, and the operator may be connected over it: it is refused before anything is
// written. It is the rule CheckNet holds the running host to.
func takenAway(h HostFile, ns NetState) error {
	lines := staticLines(h)
	for _, i := range ns.Ifaces {
		s, ok := lines[i.Name]
		if !ok {
			continue
		}
		for _, a := range i.Addrs {
			if reachable4(a) && !slices.Contains(s.Addrs, a.Prefix) {
				return fmt.Errorf("the netplan override was not written: %s holds %s, which its static4 lines in /etc/ctrlz/firewall.conf do not name, so the override would take the address away; make the lines say what the interface holds (to change an address, change it in /etc/netplan and run `netplan apply` first) and run `ctrlz install` again", i.Name, a.Prefix)
			}
		}
	}
	for _, r := range ns.Routes4 {
		s, ok := lines[r.Dev]
		if !ok || !ownRoute(r) {
			continue
		}
		to := r.Prefix.Masked()
		if !slices.ContainsFunc(s.Routes, func(w Route) bool { return w.Prefix == to }) && !ofAnAddress(s.Addrs, to) {
			return fmt.Errorf("the netplan override was not written: %s has the route to %s%s, which its static4 lines in /etc/ctrlz/firewall.conf do not name, so the override would take the route away; add a route line for it (to drop the route, drop it in /etc/netplan and run `netplan apply` first) and run `ctrlz install` again", r.Dev, r.Prefix, via(r))
		}
	}
	return nil
}

// released takes out of the live network the addresses and routes that the override netplan last accepted gave a static4 interface and
// that the host file no longer names. Changing such a line and running `install` again is how it is changed, so the old one is neither
// a reason to refuse nor one to wait for. What the override did not give, a DHCP lease above all, stays in.
func released(h HostFile, ns NetState, applied []byte) NetState {
	lines := staticLines(h)
	out := ns
	out.Routes4 = slices.DeleteFunc(slices.Clone(ns.Routes4), func(r NetRoute) bool {
		s, static := lines[r.Dev]
		if !static || r.Default || slices.Contains(s.Routes, Route{Prefix: r.Prefix.Masked(), Via: r.Via}) {
			return false
		}
		// RenderNetplan writes a route as these two lines.
		given := "\n        - to: " + r.Prefix.String() + "\n          scope: link\n"
		if r.Via.IsValid() {
			given = "\n        - to: " + r.Prefix.String() + "\n          via: " + r.Via.String() + "\n"
		}
		return strings.Contains(string(applied), given)
	})
	out.Ifaces = slices.Clone(ns.Ifaces)
	for i, f := range out.Ifaces {
		s, static := lines[f.Name]
		if !static {
			continue
		}
		out.Ifaces[i].Addrs = slices.DeleteFunc(slices.Clone(f.Addrs), func(a NetAddr) bool {
			// RenderNetplan writes an address, and nothing else, as such a line.
			return !slices.Contains(s.Addrs, a.Prefix) && strings.Contains(string(applied), "\n        - "+a.Prefix.String()+"\n")
		})
	}
	return out
}

// reachable4 says an address is an IPv4 one a host can be reached by; a link-local one comes and goes by itself.
func reachable4(a NetAddr) bool {
	return a.Prefix.Addr().Is4() && !a.Prefix.Addr().IsLinkLocalUnicast()
}

// reachedBy lists what the live network has on the interfaces of the host file: the addresses and the routes this host is reached by. It
// is read from the network and not held against the host file, so a file with an old address or gateway on a line
// does not leave that interface unlooked at.
func reachedBy(h HostFile, ns NetState) map[string]bool {
	has := map[string]bool{}
	up4 := ""
	if h.Uplink4 != nil {
		up4 = h.Uplink4.Iface
	}
	touched := map[string]bool{up4: true, h.Uplink6: true}
	for _, s := range h.Static4 {
		touched[s.Iface] = true
	}
	subnets := map[string][]netip.Prefix{}
	for _, i := range ns.Ifaces {
		for _, a := range i.Addrs {
			subnets[i.Name] = append(subnets[i.Name], a.Prefix)
			if touched[i.Name] && reachable4(a) {
				has[fmt.Sprintf("the address %s of %s", a.Prefix, i.Name)] = true
			}
		}
	}
	lines := staticLines(h)
	for _, r := range ns.Routes4 {
		if r.Default && up4 != "" && r.Dev == up4 {
			has[fmt.Sprintf("the default route of %s through %s", up4, r.Via)] = true
		}
		// A route to the subnet of an address stands and falls with the address, which is looked at itself; one that DHCP gave comes back as
		// the kernel's.
		if _, static := lines[r.Dev]; static && ownRoute(r) && !ofAnAddress(subnets[r.Dev], r.Prefix) {
			has[fmt.Sprintf("the route to %s of %s%s", r.Prefix, r.Dev, via(r))] = true
		}
	}
	// A route an advertisement gave comes back when the router next speaks, which can be later than this looks; it is judged only on a
	// host that has no IPv4 uplink to be reached by.
	for _, r := range ns.Routes6 {
		if r.Default && r.Dev == h.Uplink6 && (r.Protocol != "ra" || h.Uplink4 == nil) {
			has["the IPv6 default route of "+h.Uplink6] = true
		}
	}
	return has
}

// The look at the network after `netplan apply`. networkd works after the command has returned, and an address it is about to take away
// is still there at the first read: so the network is read only after netplanSettle, must stand netplanSteady reads in a row, and is
// given up after netplanReads of them, about a minute, which a DHCP lease needs far less than.
const (
	netplanSettle = 5 * time.Second
	netplanEvery  = 2 * time.Second
	netplanSteady = 3
	netplanReads  = 28
)

// stillReached waits until the network has all of before again and names the first thing that did not come back.
func stillReached(ctx context.Context, h HostFile, before map[string]bool, read func(context.Context) (NetState, error), sleep func(time.Duration)) error {
	if len(before) == 0 {
		return nil
	}
	want := make([]string, 0, len(before))
	for w := range before {
		want = append(want, w)
	}
	sort.Strings(want)
	lost, steady := "", 0
	sleep(netplanSettle)
	for range netplanReads {
		if ctx.Err() != nil {
			return errors.New("the time to look at it: the run was stopped")
		}
		lost = ""
		if ns, err := read(ctx); err != nil {
			lost = "the live network, which was not read"
		} else {
			now := reachedBy(h, ns)
			for _, w := range want {
				if !now[w] {
					lost = w
					break
				}
			}
		}
		if steady++; lost != "" {
			steady = 0
		}
		if steady == netplanSteady {
			return nil
		}
		sleep(netplanEvery)
	}
	if lost == "" {
		lost = "a network that stays the same"
	}
	return errors.New(lost)
}
