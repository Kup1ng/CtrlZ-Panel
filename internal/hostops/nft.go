package hostops

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Table is the one nftables table of the panel host (p6-ops 9.5).
const Table = "ctrlz_panel"

// ComposeBridges are the eight fixed bridge names of the Compose networks (p6-ops 9.5, package DF). Every Compose network is
// `br-cz-*`, so these are the only names the table must know in advance.
func ComposeBridges() []string {
	return []string{"br-cz-ingress", "br-cz-hubin", "br-cz-web", "br-cz-app", "br-cz-egress", "br-cz-vkapi", "br-cz-vkadm", "br-cz-backend"}
}

var dockerNamedRe = regexp.MustCompile(`^br-[0-9a-f]{12}$`)

// IsDockerNamedBridge is the name Docker gives a network it names itself.
func IsDockerNamedBridge(name string) bool { return dockerNamedRe.MatchString(name) }

// special4 and special6 are the prefixes no egress accept may reach (p6-ops 9.5): every class of netclass but public, and the
// IPv6 prefixes that embed an IPv4 address. A test walks netclass and fails when a class other than public is missing.
func special4() []string {
	return []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
		"192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"}
}

func special6() []string {
	return []string{"::/128", "::1/128", "::ffff:0:0/96", "::/96", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32", "100::/64",
		"2001::/23", "2001:db8::/32", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8"}
}

// Special returns both lists, for the test that holds them to netclass.
func Special() (v4, v6 []netip.Prefix) {
	for _, s := range special4() {
		v4 = append(v4, netip.MustParsePrefix(s))
	}
	for _, s := range special6() {
		v6 = append(v6, netip.MustParsePrefix(s))
	}
	return v4, v6
}

// RenderInput is everything the template takes. Each value was parsed as an address, a port or an interface name before it got
// here, and the template writes only those parsed forms.
type RenderInput struct {
	Host HostFile
	// Nodes, Sources9443, Probes and RoleProbes are the node file's sets after its judgement.
	Nodes, Sources9443, Probes, RoleProbes []netip.Addr
	EnrolOpen                              bool
	// Proxy is egress_proxy's address and port; invalid when there is none.
	Proxy netip.AddrPort
	// DockerIfs are the Docker bridges that exist when the run renders: docker0 and each br-<12 hex>. The eight Compose names are
	// always in the set.
	DockerIfs []string
}

// Render writes the firewall file of p6-ops 9.5. The text depends on its input alone, so a second render of the same input is the
// same bytes and a second load changes nothing. No rule has `counter` and no set has a timeout (S6), so traffic and time never
// change the listing.
func Render(in RenderInput) string {
	r := &renderer{in: in}
	return r.render()
}

type renderer struct {
	in RenderInput
	b  strings.Builder
}

func (r *renderer) p(format string, a ...any) { fmt.Fprintf(&r.b, format, a...) }

func (r *renderer) render() string {
	r.p("# Written by `ctrlz firewall apply` (p6-ops 9.5). Do not edit: the next run replaces this file.\n")
	r.p("# One table, two base chains at priority -5 with policy drop. An accept ends only this table, so Docker's chains still judge it.\n")
	r.header()
	r.p("table inet %s {\n", Table)
	r.sets()
	r.input()
	r.forward()
	r.p("}\n")
	return r.b.String()
}

// header deletes the table of this file and the hand-made one of D80 when they exist and creates the table, in the one
// transaction nft makes of a file, so a second load changes nothing. A bare `table` statement creates it when it is absent, which
// makes the delete that follows safe.
func (r *renderer) header() {
	r.p("table inet %s\ndelete table inet %s\n", Table, Table)
	r.p("table inet ctrlz\ndelete table inet ctrlz\n")
}

func (r *renderer) sets() {
	in := r.in
	ifs := map[string]bool{"docker0": true}
	for _, n := range ComposeBridges() {
		ifs[n] = true
	}
	for _, n := range in.DockerIfs {
		if n == "docker0" || IsDockerNamedBridge(n) {
			ifs[n] = true
		}
	}
	names := make([]string, 0, len(ifs))
	for n := range ifs {
		names = append(names, n)
	}
	sort.Strings(names)
	r.p("\t# Every name of a Docker bridge. Every other interface but lo is outside, a host bridge such as br-lan included.\n")
	r.p("\tset docker_ifs {\n\t\ttype ifname\n\t\telements = { %s }\n\t}\n", quoteList(names))
	r.p("\tset bridge_self {\n\t\ttype ifname . ifname\n\t\telements = { %s }\n\t}\n", pairList(ComposeBridges()))
	r.addrSet("nodes", in.Nodes)
	r.addrSet("src9443_", in.Sources9443)
	r.addrSet("probes", in.Probes)
	r.addrSet("role_probes", in.RoleProbes)
	r.addrSet("resolvers", r.resolvers())
	r.p("\tset special4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge\n\t\telements = { %s }\n\t}\n", strings.Join(special4(), ", "))
	r.p("\tset special6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\tauto-merge\n\t\telements = { %s }\n\t}\n", strings.Join(special6(), ", "))
}

func (r *renderer) resolvers() []netip.Addr { return r.in.Host.Resolvers }

// addrSet writes the two sets of one name, name_4 and name_6: nft sets have one address family each. A trailing underscore on the
// base name is dropped, so the 9443 sources read src9443_4.
func (r *renderer) addrSet(name string, addrs []netip.Addr) {
	var v4, v6 []string
	for _, a := range addrs {
		if a.Is4() {
			v4 = append(v4, a.String())
		} else {
			v6 = append(v6, a.String())
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	n4, n6 := setName(name, "4"), setName(name, "6")
	r.p("\tset %s {\n\t\ttype ipv4_addr\n", n4)
	if len(v4) > 0 {
		r.p("\t\telements = { %s }\n", strings.Join(v4, ", "))
	}
	r.p("\t}\n\tset %s {\n\t\ttype ipv6_addr\n", n6)
	if len(v6) > 0 {
		r.p("\t\telements = { %s }\n", strings.Join(v6, ", "))
	}
	r.p("\t}\n")
}

func setName(base, fam string) string { return strings.TrimSuffix(base, "_") + "_" + fam }

func quoteList(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = strconv.Quote(n)
	}
	return strings.Join(q, ", ")
}

func pairList(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = strconv.Quote(n) + " . " + strconv.Quote(n)
	}
	return strings.Join(q, ", ")
}

const outside = `iifname != @docker_ifs`

func (r *renderer) input() {
	in := r.in
	h := in.Host
	r.p("\tchain input {\n\t\ttype filter hook input priority -5; policy drop;\n")
	r.p("\t\t# IPv4 TCP with IP options, from every interface and before every accept (the mitigation of R22).\n")
	r.p("\t\tip protocol tcp ip hdrlength != 5 drop\n")
	r.p("\t\tct state invalid drop\n\t\tct state established,related accept\n\t\tiifname \"lo\" accept\n")
	r.p("\t\t%s tcp dport { 22, 80, 443 } accept\n", outside)
	// A source accept also needs the fib check, so an address passes only on the interface the host routes it through.
	for _, fam := range []string{"4", "6"} {
		ip := ipKeyword(fam)
		r.p("\t\t%s %s saddr @src9443_%s fib saddr . iif oif exists tcp dport 9443 accept\n", outside, ip, fam)
		r.p("\t\t%s %s saddr @nodes_%s fib saddr . iif oif exists tcp dport 4460 accept\n", outside, ip, fam)
		r.p("\t\t%s %s saddr @nodes_%s fib saddr . iif oif exists udp dport 123 accept\n", outside, ip, fam)
	}
	if in.EnrolOpen {
		r.p("\t\t# An issued enrolment has no bound_ip yet: the install command fetches node.sh over 9443 first.\n")
		r.p("\t\t%s tcp dport 9443 accept\n", outside)
	}
	r.p("\t\t%s icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } accept\n", outside)
	r.p("\t\t%s icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request } accept\n", outside)
	r.p("\t\t%s ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept\n", outside)
	r.p("\t\t%s ip6 saddr fe80::/10 ip6 hoplimit 1 icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } accept\n", outside)
	// Router advertisements and DHCPv6 replies only on uplink6, from the senders the host file names: no switch authenticates a
	// source MAC, so this narrows what a neighbour may do and the run records a failure when the host's routes disagree.
	if h.Uplink6 != "" {
		// A static IPv6 default route (gateway6) means no advertisement is expected: type 134 is accepted on no interface.
		for _, rt := range h.Router6 {
			if h.Gateway6.IsValid() {
				break
			}
			r.p("\t\tiifname %q ip6 saddr %s ether saddr %s ip6 hoplimit 255 icmpv6 type nd-router-advert accept\n", h.Uplink6, rt.Addr, rt.MAC)
		}
		if h.DHCP6 != nil {
			r.p("\t\tiifname %q ip6 saddr %s ether saddr %s ip6 daddr fe80::/10 udp sport 547 udp dport 546 accept\n", h.Uplink6, h.DHCP6.Addr, h.DHCP6.MAC)
		}
	}
	// Docker bridge to the host itself: neighbour discovery on the eight bridges (conntrack never counts it as a reply), and the
	// egress proxy when it is the host's own.
	r.p("\t\tiifname { %s } ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept\n", quoteList(ComposeBridges()))
	if in.Proxy.IsValid() {
		r.p("\t\tiifname \"br-cz-egress\" %s daddr %s tcp dport %d accept\n", ipKeyword(famOf(in.Proxy.Addr())), in.Proxy.Addr(), in.Proxy.Port())
	}
	// Router solicitations (type 133) are dropped before the log rule: the containers on the IPv6 bridges send one at every start,
	// no router on a bridge answers, and Docker sets the routes itself. In the log they would share its 10 a minute with the drops
	// that show a missing rule (p6-ops 9.5, O10-r1-15).
	r.p("\t\ticmpv6 type nd-router-solicit drop\n")
	r.p("\t\tlimit rate 10/minute log prefix \"cz-in \"\n")
	r.p("\t}\n")
}

func (r *renderer) forward() {
	in := r.in
	r.p("\tchain forward {\n\t\ttype filter hook forward priority -5; policy drop;\n")
	r.p("\t\tip protocol tcp ip hdrlength != 5 drop\n")
	r.p("\t\tct state invalid drop\n\t\tct state established,related accept\n")
	r.p("\t\t# Traffic inside one bridge. Without br_netfilter a bridged frame never reaches this hook; with it the rule is needed.\n")
	r.p("\t\tmeta iifname . meta oifname @bridge_self accept\n")
	r.p("\t\t# A published port, matched after DNAT by the container's own port.\n")
	r.p("\t\t%s oifname \"br-cz-ingress\" ct status dnat tcp dport { 80, 443 } accept\n", outside)
	for _, fam := range []string{"4", "6"} {
		r.p("\t\t%s oifname \"br-cz-hubin\" ct status dnat %s saddr @src9443_%s fib saddr . iif oif exists tcp dport 9443 accept\n", outside, ipKeyword(fam), fam)
	}
	if in.EnrolOpen {
		r.p("\t\t%s oifname \"br-cz-hubin\" ct status dnat tcp dport 9443 accept\n", outside)
	}
	// hub_ingress: the prober, the TXT check and the role check ask nodes only.
	const hub = `iifname "br-cz-hubin" oifname != @docker_ifs`
	for _, fam := range []string{"4", "6"} {
		ip := ipKeyword(fam)
		r.p("\t\t%s %s daddr @probes_%s tcp dport { 53, 443, 853 } accept\n", hub, ip, fam)
		r.p("\t\t%s %s daddr @role_probes_%s tcp dport 53 accept\n", hub, ip, fam)
	}
	// egress: the worker reaches the outside on 53, 443 and 853 to an address outside the special sets, the proxy, and the pinned
	// resolvers on 53 alone.
	const eg = `iifname "br-cz-egress" oifname != @docker_ifs`
	for _, fam := range []string{"4", "6"} {
		ip := ipKeyword(fam)
		r.p("\t\t%s %s daddr != @special%s udp dport 53 accept\n", eg, ip, fam)
		r.p("\t\t%s %s daddr != @special%s tcp dport { 53, 443, 853 } accept\n", eg, ip, fam)
	}
	if in.Proxy.IsValid() {
		r.p("\t\t%s %s daddr %s tcp dport %d accept\n", eg, ipKeyword(famOf(in.Proxy.Addr())), in.Proxy.Addr(), in.Proxy.Port())
	}
	for _, fam := range []string{"4", "6"} {
		r.p("\t\t%s %s daddr @resolvers_%s udp dport 53 accept\n", eg, ipKeyword(fam), fam)
		r.p("\t\t%s %s daddr @resolvers_%s tcp dport 53 accept\n", eg, ipKeyword(fam), fam)
	}
	r.p("\t\tlimit rate 10/minute log prefix \"cz-fwd \"\n")
	r.p("\t}\n")
}

func ipKeyword(fam string) string {
	if fam == "6" {
		return "ip6"
	}
	return "ip"
}

func famOf(a netip.Addr) string {
	if a.Is6() {
		return "6"
	}
	return "4"
}

// Fallback is the file the host loads first at boot and again when a run finds the table not at policy drop (p6-ops 9.5): both
// base chains at drop, the IP-options drop, the established rule, lo, TCP 22 and neighbour discovery. It names no Docker bridge,
// since Docker starts only after a render loads. ApplyHost writes these bytes beside the tool and each run puts the file back
// when it differs.
func Fallback() string {
	var b strings.Builder
	b.WriteString("# The fallback table of the panel host (p6-ops 9.5), loaded at boot before any interface is up and whenever the rendered\n")
	b.WriteString("# table is not loaded. Written by ApplyHost: do not edit.\n")
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\ntable inet ctrlz\ndelete table inet ctrlz\n", Table, Table)
	fmt.Fprintf(&b, "table inet %s {\n", Table)
	b.WriteString("\tchain input {\n\t\ttype filter hook input priority -5; policy drop;\n")
	b.WriteString("\t\tip protocol tcp ip hdrlength != 5 drop\n")
	b.WriteString("\t\tct state invalid drop\n\t\tct state established,related accept\n\t\tiifname \"lo\" accept\n")
	b.WriteString("\t\ttcp dport 22 accept\n")
	b.WriteString("\t\tip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept\n")
	b.WriteString("\t}\n")
	b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority -5; policy drop;\n")
	b.WriteString("\t\tip protocol tcp ip hdrlength != 5 drop\n")
	b.WriteString("\t\tct state invalid drop\n\t\tct state established,related accept\n")
	b.WriteString("\t}\n}\n")
	return b.String()
}
