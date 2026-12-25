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
		return slices.Index(netplanSections, carries[ifaces[i]].section()) < slices.Index(netplanSections, carries[ifaces[j]].section())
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
var netplanSections = []string{"ethernets", "bonds", "bridges", "vlans"}

// section is the part of the file the definition stands in. One netplan does not name is written as a new ethernet under the
// interface's own name, whatever the interface is: a `bridges` entry of ours would have netplan make a bridge.
func (d netplanDef) section() string {
	if d.id != "" {
		switch d.kind {
		case "bond":
			return "bonds"
		case "bridge":
			return "bridges"
		case "vlan":
			return "vlans"
		}
	}
	return "ethernets"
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

// netplanBlocked names an interface of the override whose definition the override can not be written under: one that carries other
// interfaces too, whose addresses and resolvers it would change with this one's, or one whose name it does not repeat. A second
// definition under the interface's name is no way round it: whichever of the two files sorts first is taken, so the host is either cut
// off or the override is not in force at all.
func netplanBlocked(h HostFile, carries map[string]netplanDef) error {
	ifaces := []string{h.Uplink6}
	if h.Uplink4 != nil {
		ifaces = append(ifaces, h.Uplink4.Iface)
	}
	for _, s := range h.Static4 {
		ifaces = append(ifaces, s.Iface)
	}
	sort.Strings(ifaces)
	for _, n := range ifaces {
		d := carries[n]
		why := ""
		switch {
		case d.id == "":
			continue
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

// takenAway names an IPv4 address that a static4 interface holds and its lines do not name. The override turns DHCPv4 off there and
// writes only the named ones, so it would take that address away, and the operator may be connected to it: it is refused before
// anything is written. It is the rule CheckNet holds the running host to.
func takenAway(h HostFile, ns NetState) error {
	want := map[string][]netip.Prefix{}
	for _, s := range h.Static4 {
		if h.Uplink4 == nil || h.Uplink4.Iface != s.Iface {
			want[s.Iface] = s.Addrs
		}
	}
	for _, i := range ns.Ifaces {
		named, ok := want[i.Name]
		if !ok {
			continue
		}
		for _, a := range i.Addrs {
			if reachable4(a) && !slices.Contains(named, a.Prefix) {
				return fmt.Errorf("the netplan override was not written: %s holds %s, which its static4 lines in /etc/ctrlz/firewall.conf do not name, so the override would take the address away; make the lines say what the interface holds (to change an address, change it in /etc/netplan and run `netplan apply` first) and run `ctrlz install` again", i.Name, a.Prefix)
			}
		}
	}
	return nil
}

// released takes out of the live network the addresses that the override netplan last accepted gave a static4 interface and that the
// host file no longer names. Changing such a line and running `install` again is how the address is changed, so the old one is neither
// a reason to refuse nor one to wait for. An address the override did not give, a DHCP lease above all, stays in.
func released(h HostFile, ns NetState, applied []byte) NetState {
	named := map[string][]netip.Prefix{}
	for _, s := range h.Static4 {
		if h.Uplink4 == nil || h.Uplink4.Iface != s.Iface {
			named[s.Iface] = s.Addrs
		}
	}
	out := ns
	out.Ifaces = slices.Clone(ns.Ifaces)
	for i, f := range out.Ifaces {
		want, static := named[f.Name]
		if !static {
			continue
		}
		out.Ifaces[i].Addrs = slices.DeleteFunc(slices.Clone(f.Addrs), func(a NetAddr) bool {
			// RenderNetplan writes an address, and nothing else, as such a line.
			return !slices.Contains(want, a.Prefix) && strings.Contains(string(applied), "\n        - "+a.Prefix.String()+"\n")
		})
	}
	return out
}

// reachable4 says an address is an IPv4 one a host can be reached by; a link-local one comes and goes by itself.
func reachable4(a NetAddr) bool {
	return a.Prefix.Addr().Is4() && !a.Prefix.Addr().IsLinkLocalUnicast()
}

// reachedBy lists what the live network has on the interfaces the override touches: the addresses and the default routes this host is
// reached by. It is read from the network and not held against the host file, so a file with an old address or gateway on a line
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
	for _, i := range ns.Ifaces {
		for _, a := range i.Addrs {
			if touched[i.Name] && reachable4(a) {
				has[fmt.Sprintf("the address %s of %s", a.Prefix, i.Name)] = true
			}
		}
	}
	for _, r := range ns.Routes4 {
		if r.Default && up4 != "" && r.Dev == up4 {
			has[fmt.Sprintf("the default route of %s through %s", up4, r.Via)] = true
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
