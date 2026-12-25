package hostops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// NetplanPath is the override `install` writes (p6-ops 9.3 step 4). It sorts after cloud-init's 50-cloud-init.yaml, so netplan
// merges it over that file by definition name.
const NetplanPath = "/etc/netplan/90-ctrlz.yaml"

// RenderNetplan writes the override of a host file. names gives, for an interface, the name of the netplan definition that carries it
// (netplanNames); an interface that is not in it is its own definition's name, as cloud-init writes it on most images. The name matters
// because netplan merges by it: an override under another name is a second definition of the same interface with no address, and
// networkd takes whichever of the two files sorts first, so `ctrlz install` cut the lab's panel off the network (O18, base 4).
//
//   - Every interface other than uplink4 that held IPv4 gets its addresses, routes and MTU by hand and `dhcp4: false`, so no DHCPv4
//     server on that link sets its address or netmask, and with them the on-link route the kernel adds by itself.
//   - uplink4 keeps what the provider's definition says about DHCPv4; uplink4 and uplink6 (the same interface or two) each take no DNS, NTP or search domain from DHCPv4,
//     DHCPv6 or an advertisement (networkd needs the two DHCP overrides alike), and carry the pinned resolvers as `nameservers`.
//
// The result is empty (no file) when the host file names nothing to override.
func RenderNetplan(h HostFile, names map[string]string) string {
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
	b.WriteString("network:\n  version: 2\n  ethernets:\n")
	var resolvers []string
	for _, r := range h.Resolvers {
		resolvers = append(resolvers, r.String())
	}
	for _, n := range ifaces {
		d := defs[n]
		if id := names[n]; id != "" && id != n {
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

// netplanID is a definition name the override repeats. netplan takes nearly any string; another one is not repeated.
var netplanID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// netplanNames asks netplan which definition carries each interface. An interface netplan does not manage is left out, and so are
// interfaces that share one definition (a match on `en*`): the addresses of one of them must not be written into both. A netplan that
// does not answer gives no names; the override then goes by the interface names, and applyNetplan's look at the network judges it.
func netplanNames(ctx context.Context, run Runner) map[string]string {
	b, err := run.Run(ctx, "netplan", "status", "--all", "--format", "json")
	if err != nil {
		return nil
	}
	return parseNetplanNames(b)
}

func parseNetplanNames(b []byte) map[string]string {
	var in map[string]json.RawMessage
	if len(b) > maxIPJSON || json.Unmarshal(b, &in) != nil {
		return nil
	}
	names, users := map[string]string{}, map[string]int{}
	for iface, raw := range in {
		var v struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(raw, &v) != nil || !ValidIface(iface) || !netplanID.MatchString(v.ID) {
			continue
		}
		names[iface] = v.ID
		users[v.ID]++
	}
	for iface, id := range names {
		if users[id] > 1 {
			delete(names, iface)
		}
	}
	return names
}

// reachedBy lists what the host file names and the live network has: the addresses and the default routes this host is reached by. What
// the file names and the network lacks is not in it, so an operator who changes an address in the file is not held to the old one.
func reachedBy(h HostFile, ns NetState) map[string]bool {
	has := map[string]bool{}
	addrs := map[string][]NetAddr{}
	for _, i := range ns.Ifaces {
		addrs[i.Name] = i.Addrs
	}
	if u := h.Uplink4; u != nil {
		for _, a := range addrs[u.Iface] {
			if a.Prefix == u.Addr {
				has["the address of "+u.Iface] = true
			}
		}
		for _, r := range ns.Routes4 {
			if r.Default && r.Dev == u.Iface && r.Via == u.Gateway {
				has["the default route of "+u.Iface] = true
			}
		}
	}
	for _, s := range h.Static4 {
		for i, want := range s.Addrs {
			for _, a := range addrs[s.Iface] {
				if a.Prefix == want {
					has[fmt.Sprintf("address %d of %s", i+1, s.Iface)] = true
				}
			}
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
