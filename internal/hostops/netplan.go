package hostops

import (
	"fmt"
	"sort"
	"strings"
)

// NetplanPath is the override `install` writes (p6-ops 9.3 step 4). It sorts after cloud-init's 50-cloud-init.yaml, so netplan
// merges it over that file by definition name.
const NetplanPath = "/etc/netplan/90-ctrlz.yaml"

// RenderNetplan writes the override of a host file. The definition names are the interface names, which is what cloud-init's
// own definitions are called on the images this runs on; a host whose definitions have other names is a lab finding (O18), since
// netplan merges by name.
//
//   - Every interface other than uplink4 that held IPv4 gets its addresses, routes and MTU by hand and `dhcp4: false`, so no DHCPv4
//     server on that link sets its address or netmask, and with them the on-link route the kernel adds by itself.
//   - uplink4 keeps what the provider's definition says about DHCPv4; uplink4 and uplink6 (the same interface or two) each take no DNS, NTP or search domain from DHCPv4,
//     DHCPv6 or an advertisement (networkd needs the two DHCP overrides alike), and carry the pinned resolvers as `nameservers`.
//
// The result is empty (no file) when the host file names nothing to override.
func RenderNetplan(h HostFile) string {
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
	names := make([]string, 0, len(defs))
	for n := range defs {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("# Written by `ctrlz install` from /etc/ctrlz/firewall.conf (p6-ops 9.3 step 4). Do not edit: change the host file and run\n")
	b.WriteString("# `ctrlz install` again.\n")
	b.WriteString("network:\n  version: 2\n  ethernets:\n")
	var resolvers []string
	for _, r := range h.Resolvers {
		resolvers = append(resolvers, r.String())
	}
	for _, n := range names {
		d := defs[n]
		fmt.Fprintf(&b, "    %s:\n", n)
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
