package hostops

// The node sources and the new firewall (p7-panel-convert 7 and 5.1 step 4). The hand-made firewall lets the nodes in by interface and
// source; the new one opens 9443, NTS and NTP to the addresses of the node file alone. A node that dials from any other address would
// lose the hub and its time source without an error on the panel, so the real sources are read and compared with the sets before the
// night. Every address here is one of the operator's own hosts (nodes, resolvers, this host), never a user's.

import (
	"bytes"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostfw"
)

// adoptSets are the sets of the node file that the new worker would write.
type adoptSets struct {
	ok                 bool
	file               hostfw.File
	nodes, sources9443 map[netip.Addr]bool
	probes, roleProbes []netip.Addr
	nodeList, sources  []netip.Addr
}

type adoptNode struct {
	id, name, status string
	age              int64 // seconds since the last Heartbeat; -1 when there was none
	n                hostfw.Node
}

// adoptAddr reads an address of a row or of a program's line; the zero value is "none".
func adoptAddr(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

// adoptHas says whether one of the addresses is in the set.
func adoptHas(set map[netip.Addr]bool, addrs []netip.Addr) bool {
	for _, a := range addrs {
		if set[a] {
			return true
		}
	}
	return false
}

// adoptTrusts says whether one of the router6 pairs names the router.
func adoptTrusts(pairs []LinkPair, router netip.Addr) bool {
	for _, p := range pairs {
		if p.Addr == router {
			return true
		}
	}
	return false
}

// adoptAllowed says whether one of the prefixes holds the address.
func adoptAllowed(prefixes []netip.Prefix, a netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// adoptRouter6 reads the router of the hand-made firewall.nft from its two `define` lines.
func adoptRouter6(nft string) (LinkPair, bool) {
	var ll, mac string
	for _, line := range strings.Split(nft, "\n") {
		f := strings.Fields(line)
		if len(f) != 4 || f[0] != "define" || f[2] != "=" {
			continue
		}
		switch f[1] {
		case "uplink6_router_ll":
			ll = f[3]
		case "uplink6_router_mac":
			mac = f[3]
		}
	}
	return parsePair([]string{"router6", ll, mac})
}

// firewallInputs derives firewall.conf from the live state as an install does, with two differences: the resolvers are those of the live
// .env and not of resolv.conf, and router6 is the router the hand-made firewall trusts today, not whatever the neighbour table holds.
func (c *adoptRun) firewallInputs() {
	ns, err := ReadNet(c.ctx, c.env.Run)
	if err != nil {
		c.r.refuse(AdoptInputsUnreadable, "the live network was not read")
		return
	}
	var pairs []LinkPair
	if b, err := readCapped(filepath.Join(c.p.Etc, "firewall.nft"), 1<<20); err == nil {
		if pair, ok := adoptRouter6(string(b)); ok {
			pairs = append(pairs, pair)
		}
	}
	h := CaptureHostFile(ns, c.env3.list(), pairs, nil)
	text := FormatHostFile(h)
	parsed, fails := ParseHostFile(text)
	for _, f := range fails {
		c.r.refuse(AdoptInputsUnreadable, "the derived firewall.conf: "+f.Rule)
	}
	if parsed.Uplink4 == nil {
		c.r.refuse(AdoptInputsUnreadable, "no IPv4 default route gives an uplink with an address")
	}
	for _, route := range ns.Routes6 {
		if route.Default && route.Protocol == "ra" && !adoptTrusts(pairs, route.Via) {
			c.r.refuse(AdoptRouterMissing, "the IPv6 default route comes from an advert and firewall.nft defines no router6 for that router")
			break
		}
	}
	// What the worker would get after the conversion, against what it gets today.
	if len(c.env3.v) == 3 {
		lines, _ := WorkerDNSLines(parsed.Resolvers)
		for i, line := range lines {
			_, v, _ := strings.Cut(line, "=")
			if adoptAddr(v) != c.env3.v[i].Unmap() {
				c.r.refuse(AdoptResolverMissing, "a resolver of the live .env is not in the derived firewall.conf")
				break
			}
		}
	}
	c.r.HostFile = text
}

// parseAdoptNodes reads the lines of the verb db-nodes.
func parseAdoptNodes(out string) ([]adoptNode, bool) {
	var nodes []adoptNode
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.SplitN(strings.TrimRight(line, "\r"), "|", 10)
		if len(f) != 10 {
			return nil, false
		}
		age, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil {
			age = -1
		}
		nodes = append(nodes, adoptNode{id: f[0], name: f[9], status: f[1], age: age, n: hostfw.Node{
			Live: f[1] == "pending" || f[1] == "active", DNSAdvertised: adoptAddr(f[3]), PanelSource: adoptAddr(f[4]), DNSBind: adoptAddr(f[5]),
			FreeAdvertised: adoptAddr(f[6]), ProxyBind: adoptAddr(f[7]), ProxyAdvertised: adoptAddr(f[8]),
		}})
	}
	return nodes, true
}

// parseAdoptEnrolments reads the lines of the verb db-enrolments.
func parseAdoptEnrolments(out string) ([]hostfw.Enrolment, bool) {
	var enrols []hostfw.Enrolment
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(strings.TrimRight(line, "\r"), "|")
		if len(f) != 5 {
			return nil, false
		}
		enrols = append(enrols, hostfw.Enrolment{State: f[0], BoundIP: adoptAddr(f[1]), EnrollSource: adoptAddr(f[2]),
			NodeLive: f[3] == "t", HasCertificate: f[4] == "t"})
	}
	return enrols, true
}

// adoptPeers reads the addresses that hold a connection to the node port. This host's own health checks come from loopback or from a
// gateway of the hub's networks, which the verb prints first, and are left out: no node can be there.
func adoptPeers(out string) []netip.Addr {
	var peers []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "gateway" {
			seen[adoptAddr(f[1])] = true
			continue
		}
		if len(f) < 4 {
			continue
		}
		ap, err := netip.ParseAddrPort(f[len(f)-1])
		if err != nil {
			continue
		}
		a := ap.Addr().Unmap()
		if !a.IsLoopback() && !seen[a] {
			seen[a] = true
			peers = append(peers, a)
		}
	}
	return peers
}

// adoptTimeClients reads `chronyc -n clients`: the addresses that asked for time within the last hour. An older entry may be an address
// a node no longer uses, and chrony keeps it until it restarts.
func adoptTimeClients(out string) []netip.Addr {
	var clients []netip.Addr
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		a := adoptAddr(f[0])
		if ntp, err := strconv.ParseUint(f[1], 10, 64); !a.IsValid() || a.IsLoopback() || err != nil || ntp == 0 {
			continue
		}
		last := f[5]
		if m, ok := strings.CutSuffix(last, "m"); ok {
			if n, err := strconv.Atoi(m); err != nil || n >= 60 {
				continue
			}
		} else if _, err := strconv.Atoi(last); err != nil {
			continue
		}
		clients = append(clients, a)
	}
	return clients
}

// buildSets is hostfw.Build and the reading of its file, as the new worker and the firewall run do them.
func (c *adoptRun) buildSets(nodes []hostfw.Node, enrols []hostfw.Enrolment) (adoptSets, bool) {
	// The other errors of Build come with a file that has a source left out, which the sources themselves are judged against below.
	file, err := hostfw.Build(nodes, enrols, c.env.Now(), c.env.AllowLab)
	if errors.Is(err, hostfw.ErrTooMany) {
		return adoptSets{}, false
	}
	b, err := hostfw.Marshal(file)
	if err != nil {
		return adoptSets{}, false
	}
	sets, _, err := hostfw.Parse(b, c.env.AllowLab)
	if err != nil {
		return adoptSets{}, false
	}
	s := adoptSets{ok: true, file: file, nodes: map[netip.Addr]bool{}, sources9443: map[netip.Addr]bool{}, probes: sets.Probes, roleProbes: sets.RoleProbes,
		nodeList: sets.Nodes, sources: sets.Sources9443}
	for _, a := range sets.Nodes {
		s.nodes[a], s.sources9443[a] = true, true
	}
	for _, a := range sets.Sources9443 {
		s.sources9443[a] = true
	}
	return s, true
}

// nodes is precondition 14: every active node is connected from an address of its own, and nothing that dials the node port or asks for
// time would be shut out by the new table.
func (c *adoptRun) nodes() {
	out, err := c.script("db-nodes")
	nodes, ok := parseAdoptNodes(out)
	eout, eerr := c.script("db-enrolments")
	enrols, eok := parseAdoptEnrolments(eout)
	if err != nil || !ok || eerr != nil || !eok {
		c.r.refuse(AdoptNodeSourceUnknown, "the node and enrolment rows were not read")
		return
	}
	for _, e := range enrols {
		if !e.BoundIP.IsValid() {
			c.r.refuse(AdoptEnrolmentOpen, "an enrolment without a bound address is open: the new firewall lets no address in for it, so it could not finish")
			break
		}
	}
	all := make([]hostfw.Node, len(nodes))
	for i := range nodes {
		all[i] = nodes[i].n
	}
	sets, ok := c.buildSets(all, enrols)
	if !ok {
		c.r.refuse(AdoptNodeSourceUnknown, "the node sets of the new firewall can not be built from the rows")
		return
	}
	c.sets = sets
	c.r.NodeFile = &sets.file
	c.r.Gate.Probes, c.r.Gate.RoleProbes = sets.probes, sets.roleProbes
	pout, err := c.script("hub-peers")
	if err != nil {
		c.r.refuse(AdoptNodeDisconnected, "the connections of the node port were not read")
		return
	}
	peers := adoptPeers(pout)
	connected := map[netip.Addr]bool{}
	for _, a := range peers {
		connected[a] = true
		if !sets.sources9443[a] {
			c.r.refuse(AdoptNodeSourceUnknown, "address "+a.String()+" holds a connection to the node port and is in no set of the new firewall")
			continue
		}
		c.r.Peers = append(c.r.Peers, a.String())
	}
	for _, n := range nodes {
		if n.status != "active" {
			continue
		}
		// The name is an admin's free text: quoted, beside the id that says which node it is.
		who := "node " + n.id + " (" + strconv.QuoteToASCII(n.name) + ")"
		// HeartbeatFresh and not the hub's write pace of 30 s: the column is written at that pace, so a healthy node reads up to 40 s old just
		// before its next write, and a tighter limit refuses a healthy fleet by chance (VM lab, adopt run 3). A node that is really gone is caught
		// within seconds by the connection check below.
		if n.age < 0 || n.age >= HeartbeatFresh {
			c.r.refuse(AdoptNodeDisconnected, who+" has sent no Heartbeat within "+strconv.Itoa(HeartbeatFresh)+" s")
		}
		own, ok := c.buildSets([]hostfw.Node{n.n}, nil)
		if !ok || !adoptHas(connected, own.nodeList) {
			c.r.refuse(AdoptNodeDisconnected, who+" holds no connection to the node port from an address of its own")
		}
	}
	tout, err := c.script("time-clients")
	if err != nil {
		c.r.refuse(AdoptNodeSourceUnknown, "the clients of chrony were not read")
		return
	}
	for _, a := range adoptTimeClients(tout) {
		if !sets.nodes[a] {
			c.r.refuse(AdoptNodeSourceUnknown, "address "+a.String()+" asks this host for time and is in no node's set")
		}
	}
}

// firewall renders the new table with the node sets and lets nft check it. Nothing is loaded.
func (c *adoptRun) firewall() {
	if !c.sets.ok || c.r.HostFile == "" {
		return // a refusal above says why
	}
	host, _ := ParseHostFile(c.r.HostFile)
	line, err := readCapped(filepath.Join(c.p.Opt, "secrets", "egress_proxy"), 4<<10)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		c.r.refuse(AdoptFirewallInvalid, "egress_proxy does not read")
		return
	}
	proxy, err := ParseProxy(string(line))
	if err != nil {
		c.r.refuse(AdoptFirewallInvalid, err.Error()) // fixed words: the line may hold a password
		return
	}
	ifs, err := c.env.Interfaces()
	if err != nil {
		c.r.refuse(AdoptFirewallInvalid, "the interfaces were not listed")
		return
	}
	c.r.Gate.DockerIfs = ifs
	text := Render(RenderInput{Host: host, Nodes: c.sets.nodeList, Sources9443: c.sets.sources, Probes: c.sets.probes,
		RoleProbes: c.sets.roleProbes, Proxy: proxy, DockerIfs: ifs})
	if _, err := c.env.Run.RunStdin(c.ctx, strings.NewReader(text), "nft", "-c", "-f", "-"); err != nil {
		c.r.refuse(AdoptFirewallInvalid, "nft does not take the rendered table")
	}
}

// adoptDirectives are the lines of a chrony configuration that do something, one space between words: a comment has no effect.
func adoptDirectives(b []byte) (directives, allows []string) {
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.ContainsRune("#!%;", rune(f[0][0])) {
			continue
		}
		if strings.EqualFold(f[0], "allow") {
			allows = append(allows, strings.Join(f[1:], " "))
			continue
		}
		directives = append(directives, strings.Join(f, " "))
	}
	return directives, allows
}

// adoptAllowPrefix is what one `allow` line lets in: nothing after the word is everything, an address is itself, and chrony also takes a
// prefix and the first one to three parts of an IPv4 address. A host name is not resolved and covers nothing.
func adoptAllowPrefix(arg string) []netip.Prefix {
	arg = strings.TrimSpace(strings.TrimPrefix(arg, "all"))
	if arg == "" {
		return []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	}
	if p, err := netip.ParsePrefix(arg); err == nil {
		return []netip.Prefix{p}
	}
	if a, err := netip.ParseAddr(arg); err == nil {
		return []netip.Prefix{netip.PrefixFrom(a, a.BitLen())}
	}
	parts := strings.Split(strings.TrimSuffix(arg, "."), ".")
	if len(parts) < 1 || len(parts) > 3 {
		return nil
	}
	a, err := netip.ParseAddr(strings.Join(parts, ".") + strings.Repeat(".0", 4-len(parts)))
	if err != nil {
		return nil
	}
	return []netip.Prefix{netip.PrefixFrom(a, 8*len(parts))}
}

// chrony is precondition 15: the live configuration does what the release's does, so replacing it takes nothing away, and every node
// address of the new set is let in today already. More allow lines than the set needs are printed, since they will go.
func (c *adoptRun) chrony() {
	live, err := readCapped(c.p.ChronyConf, 1<<20)
	if err != nil {
		c.r.refuse(AdoptChronyDiffers, c.p.ChronyConf+" does not read")
		return
	}
	have, allows := adoptDirectives(live)
	if want, ok := c.files["deploy/chrony/panel.conf"]; ok {
		need, _ := adoptDirectives(want)
		for _, d := range need {
			if !slices.Contains(have, d) {
				c.r.refuse(AdoptChronyDiffers, "the live configuration has no line `"+d+"`")
			}
		}
		for _, d := range have {
			if !slices.Contains(need, d) {
				c.r.refuse(AdoptChronyDiffers, "the line `"+d+"` of the live configuration would be lost")
			}
		}
	}
	entries, err := os.ReadDir(c.p.ChronyDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		c.r.refuse(AdoptChronyDiffers, c.p.ChronyDir+" does not read")
		return
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".conf") {
			continue // chrony does not read it either
		}
		b, err := readCapped(filepath.Join(c.p.ChronyDir, e.Name()), 64<<10)
		if err != nil {
			c.r.refuse(AdoptChronyDiffers, "the file "+e.Name()+" of the allow directory does not read")
			continue
		}
		other, more := adoptDirectives(bytes.TrimSpace(b))
		if len(other) > 0 {
			c.r.refuse(AdoptChronyDiffers, "the file "+e.Name()+" of the allow directory holds more than allow lines, which would be lost")
		}
		allows = append(allows, more...)
	}
	if !c.sets.ok {
		return
	}
	var prefixes []netip.Prefix
	for _, arg := range allows {
		got := adoptAllowPrefix(arg)
		prefixes = append(prefixes, got...)
		exact := len(got) == 1 && got[0].IsSingleIP() && c.sets.nodes[got[0].Addr()]
		if !exact {
			c.r.note("chrony: the line `allow " + arg + "` will go")
		}
	}
	for _, a := range c.sets.nodeList {
		if !adoptAllowed(prefixes, a) {
			c.r.refuse(AdoptChronyAllow, "chrony does not let in the node address "+a.String()+" today")
		}
	}
}
