package vmlab

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubprobe"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubrole"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The table of the bridge of `secrecy` (steps-secrecy.sh step_sec_lan_up) is a list of what the product may send between
// its machines. A flow of the product that is missing from it makes every run red, and the lab has never run, so the table
// is rendered here and evaluated as nft would for each flow the product sends all the time. The evaluator knows only the
// rule forms the table uses: a rule with another word fails the test rather than being skipped.

// lanFrame is one packet between two machines of the lab, as the rules see it.
type lanFrame struct {
	what           string
	srcMAC, dstMAC string
	src, dst       netip.Addr
	proto          string // tcp, udp, icmp, icmpv6, arp
	sport, dport   int
	syn, ack       bool
	icmpType       string
	toHost         bool // for the lab's host itself: the input hook judges it and no forward rule sees it
}

var reLanToken = regexp.MustCompile(`\{[^}]*\}|"[^"]*"|\S+`)

// lanNftWords are words of nft that a chain may not be named: nft then refuses the whole table, and no step that only a
// machine runs says so sooner. `fwd` is the one a run of the lab met. Hook names such as `forward` are no words of nft.
var lanNftWords = []string{"accept", "counter", "drop", "dup", "fwd", "log", "queue", "reset", "set", "map"}

// parseLanTable reads the chains of the rendered table: hook to rules, each rule its tokens.
func parseLanTable(t *testing.T, text string) map[string][][]string {
	t.Helper()
	chains := map[string][][]string{}
	hook := ""
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "" || l == "}" || l == "table bridge vmlab_lan {":
		case strings.HasPrefix(l, "chain "):
			if name := strings.Fields(l)[1]; slices.Contains(lanNftWords, name) {
				t.Fatalf("a chain is named %q, a word of nft, so nft refuses the table", name)
			}
		case strings.HasPrefix(l, "type filter hook "):
			hook = strings.Fields(l)[3]
			if !strings.Contains(l, "policy accept;") {
				t.Fatalf("a chain of the table does not accept by policy, so it could drop what the product sends: %q", l)
			}
		default:
			if hook == "" {
				t.Fatalf("a rule stands before any chain: %q", l)
			}
			chains[hook] = append(chains[hook], reLanToken.FindAllString(l, -1))
		}
	}
	return chains
}

func lanMembers(v string) []string {
	v = strings.TrimSuffix(strings.TrimPrefix(v, "{"), "}")
	var out []string
	for _, m := range strings.Split(v, ",") {
		out = append(out, strings.TrimSpace(m))
	}
	return out
}

func lanHasAddr(t *testing.T, set string, a netip.Addr) bool {
	t.Helper()
	for _, m := range lanMembers(set) {
		if p, err := netip.ParsePrefix(m); err == nil {
			if p.Contains(a) {
				return true
			}
			continue
		}
		b, err := netip.ParseAddr(m)
		if err != nil {
			t.Fatalf("%q is no address or prefix", m)
		}
		if a == b {
			return true
		}
	}
	return false
}

// lanLogs runs one frame through a chain and reports whether the chain logged it.
func lanLogs(t *testing.T, rules [][]string, f lanFrame) bool {
	t.Helper()
	logged := false
	family := "ip"
	if f.src.Is6() {
		family = "ip6"
	}
	if f.proto == "arp" {
		family = "arp"
	}
	for _, r := range rules {
		match := true
		for i := 0; i < len(r) && match; {
			bad := func() { t.Fatalf("the evaluator does not know the rule %q at %q", strings.Join(r, " "), r[i]) }
			next := func(k int) string {
				if i+k >= len(r) {
					bad()
				}
				return r[i+k]
			}
			// value reads `[!=] V` after a two-word selector and says whether `has` holds of V.
			value := func(has func(string) bool) {
				v, neg := next(2), false
				if v == "!=" {
					v, neg = next(3), true
					i++
				}
				match = has(v) != neg
				i += 3
			}
			switch r[i] {
			case "ether":
				switch next(1) {
				case "type":
					value(func(v string) bool { return slices.Contains(lanMembers(v), family) })
				case "saddr":
					value(func(v string) bool { return slices.Contains(lanMembers(v), f.srcMAC) })
				case "daddr":
					value(func(v string) bool { return slices.Contains(lanMembers(v), f.dstMAC) })
				default:
					bad()
				}
			case "ip", "ip6":
				a := f.src
				if next(1) == "daddr" {
					a = f.dst
				} else if next(1) != "saddr" {
					bad()
				}
				same := family == r[i]
				value(func(v string) bool { return same && lanHasAddr(t, v, a) })
				match = match && same
			case "tcp", "udp":
				proto := r[i]
				switch next(1) {
				case "flags":
					if strings.Join(r[i:min(i+8, len(r))], " ") != "tcp flags & (syn | ack) != syn" {
						bad()
					}
					match = f.proto == "tcp" && !(f.syn && !f.ack)
					i += 8
				case "sport", "dport":
					port := f.sport
					if next(1) == "dport" {
						port = f.dport
					}
					value(func(v string) bool { return slices.Contains(lanMembers(v), strconv.Itoa(port)) })
					match = match && f.proto == proto
				default:
					bad()
				}
			case "icmp", "icmpv6":
				proto := r[i]
				if next(1) != "type" {
					bad()
				}
				value(func(v string) bool { return slices.Contains(lanMembers(v), f.icmpType) })
				match = match && f.proto == proto
			case "accept":
				if i != len(r)-1 {
					bad()
				}
				return logged
			case "log":
				if next(1) != "prefix" || next(2) != `"VMLAB-LAN "` {
					bad()
				}
				logged = true
				i += 3
			case "counter":
				i++
			default:
				bad()
			}
		}
	}
	return logged
}

// lanRender runs step_sec_lan_up over stubs and returns the table it gave to nft, and the lab's addresses as lib.sh sets
// them.
func lanRender(t *testing.T) (string, map[string]string) {
	t.Helper()
	_, work, _ := runBash(t, `set -Eeuo pipefail
SCENARIO=secrecy
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
. "$LABDIR/steps.sh"
. "$LABDIR/steps-secrecy.sh"
stub() { case "$1" in nft) cat >"$WORK/lan.nft" ;; esac; }
SUDO=stub
sleep() { :; }
vm() { :; }
step_sec_lan_up
for r in panel node1 node2 client; do printf 'IP_%s=%s\nIP6_%s=%s\nMAC_%s=%s\n' "$r" "${IP4[$r]}" "$r" "${IP6[$r]}" "$r" "${MAC[$r]}"; done >"$WORK/lab.env"
for r in node1 node2; do printf 'DNS_%s=%s\nPROXY_%s=%s\nFREE_%s=%s\n' "$r" "${DNS_IP[$r]}" "$r" "${PROXY_IP[$r]}" "$r" "${FREE_IP[$r]}"; done >>"$WORK/lab.env"
printf 'GW4=%s\nGW6=%s\nEXIT=%s\nEXIT_PORT=%s\n' "$GW4" "$GW6" "$SEC_EXIT" "$SEC_EXIT_PORT" >>"$WORK/lab.env"
`)
	table, err := os.ReadFile(filepath.Join(work, "lan.nft"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(work, "lab.env"))
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			env[k] = v
		}
	}
	return string(table), env
}

type lanRoleNodes struct{ nodes []store.HubRoleNode }

func (s lanRoleNodes) HubRoleNodes(context.Context) ([]store.HubRoleNode, error) { return s.nodes, nil }
func (s lanRoleNodes) HubRoleNodeByID(context.Context, uuid.UUID) (store.HubRoleNode, bool, error) {
	return store.HubRoleNode{}, false, nil
}
func (s lanRoleNodes) HubRoleSet(context.Context, store.HubRoleNode, bool) (bool, error) {
	return false, nil
}

// lanHubDials runs one probe round and one role round of the hub against both nodes and returns every address it dialled:
// the product's own code says what the panel sends to a node every 5 seconds.
func lanHubDials(t *testing.T, env map[string]string) []netip.AddrPort {
	t.Helper()
	var mu sync.Mutex
	var out []netip.AddrPort
	dial := func(_ context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		ap, err := netip.ParseAddrPort(addr)
		if err != nil || network != "tcp" {
			t.Errorf("the hub dialled %s %q", network, addr)
		}
		out = append(out, ap)
		return nil, errors.New("recorded")
	}
	var targets []hubprobe.Target
	var roles []store.HubRoleNode
	for _, r := range []string{roleNode1, roleNode2} {
		dns, free := netip.MustParseAddr(env["DNS_"+r]), netip.MustParseAddr(env["FREE_"+r])
		id := uuid.New()
		targets = append(targets, hubprobe.Target{ID: id, Addr: dns, ProxyAddr: netip.MustParseAddr(env["PROXY_"+r])})
		roles = append(roles, store.HubRoleNode{ID: id, DNSBind: dns, DNSAdv: dns, FreeBind: free, FreeAdv: free})
	}
	zone := func() string { return "dns.lab.test" }
	p := hubprobe.New(hubprobe.Config{Targets: func() []hubprobe.Target { return targets }, Zone: zone, Dial: dial,
		Report: func(hubprobe.Result) {}, ReportProxy: func(hubprobe.ProxyResult) {}, Timeout: time.Second})
	p.Round(context.Background())
	hubrole.New(hubrole.Config{Store: lanRoleNodes{roles}, Probe: p, Zone: zone}).Round(context.Background())
	return out
}

// TestSecrecyBridgeRulesPassTheProductsFlows: every flow the product sends on its own between the machines of `secrecy`
// passes the table of the bridge unlogged, and what 11.5 does not allow is logged. Catches: a rule of the table that is
// missing for a periodic probe (the hub's role check on TCP 53 of DNS_IP and FREE_IP, the nodes' connect to a peer's
// PROXY_IP), no rule for a node's questions over IPv6, a rule so wide that a node's https to the panel passes, and no rule
// at all for the gateway, the host's resolver.
func TestSecrecyBridgeRulesPassTheProductsFlows(t *testing.T) {
	table, env := lanRender(t)
	chains := parseLanTable(t, table)
	if len(chains["forward"]) == 0 || len(chains["input"]) == 0 {
		t.Fatalf("the table has no forward or no input chain:\n%s", table)
	}
	addr := func(k string) netip.Addr { return netip.MustParseAddr(env[k]) }
	mac := func(role string) string {
		if env["MAC_"+role] == "" {
			t.Fatalf("lib.sh gives no MAC for %s", role)
		}
		return env["MAC_"+role]
	}
	const gatewayMAC = "02:00:00:00:00:01" // the bridge's own, which no rule may name
	syn := func(what, from string, src netip.Addr, to string, dst netip.Addr, port int) lanFrame {
		return lanFrame{what: what, srcMAC: mac(from), dstMAC: mac(to), src: src, dst: dst, proto: "tcp", sport: 40000, dport: port, syn: true}
	}
	udp := func(what, from string, src netip.Addr, sport int, to string, dst netip.Addr, dport int) lanFrame {
		return lanFrame{what: what, srcMAC: mac(from), dstMAC: mac(to), src: src, dst: dst, proto: "udp", sport: sport, dport: dport}
	}
	host := func(f lanFrame) lanFrame { f.dstMAC, f.toHost = gatewayMAC, true; return f }

	var allowed []lanFrame
	nodeOf := func(a netip.Addr) string {
		for _, r := range []string{roleNode1, roleNode2} {
			if a == addr("DNS_"+r) || a == addr("PROXY_"+r) || a == addr("FREE_"+r) {
				return r
			}
		}
		t.Fatalf("the hub dialled %s, which is no node of the lab", a)
		return ""
	}
	dials := lanHubDials(t, env)
	ports := map[string]bool{}
	for _, d := range dials {
		ports[d.String()] = true
		allowed = append(allowed, syn("the hub to "+d.String(), rolePanel, addr("IP_panel"), nodeOf(d.Addr()), d.Addr(), int(d.Port())))
	}
	for _, want := range []string{env["DNS_node1"] + ":853", env["DNS_node1"] + ":443", env["DNS_node1"] + ":53", env["FREE_node1"] + ":53", env["PROXY_node1"] + ":443"} {
		if !ports[want] {
			t.Errorf("the hub's rounds never dialled %s, so this test no longer covers it: %v", want, dials)
		}
	}

	// What a node sends on its own, by the Node's code: its API and time to the panel (internal/agent, chrony), its probes
	// of the peer (internal/agent/probe: DoT and DoH to DNS_IP, ProxyProbe to PROXY_IP), the PeerNode link (internal/peer,
	// 9444), upstream queries to the lab's authority on the client, and the exit of Xray.
	for _, n := range [][2]string{{roleNode1, roleNode2}, {roleNode2, roleNode1}} {
		x, y := n[0], n[1]
		for _, src := range []netip.Addr{addr("IP_" + x), addr("DNS_" + x)} {
			allowed = append(allowed,
				syn(x+" to the node API", x, src, rolePanel, addr("IP_panel"), 9443),
				syn(x+" to NTS-KE", x, src, rolePanel, addr("IP_panel"), 4460),
				udp(x+" time", x, src, 40000, rolePanel, addr("IP_panel"), 123),
				syn(x+" DoT probe", x, src, y, addr("DNS_"+y), 853),
				syn(x+" DoH probe", x, src, y, addr("DNS_"+y), 443),
				syn(x+" PeerNode", x, src, y, addr("DNS_"+y), 9444),
				syn(x+" proxy probe", x, src, y, addr("PROXY_"+y), 443),
				udp(x+" upstream", x, src, 40000, "client", netip.MustParseAddr("11.78.0.1"), 53),
				syn(x+" upstream over TCP", x, src, "client", netip.MustParseAddr("11.78.0.1"), 53),
				syn(x+" to the exit", x, src, "client", addr("EXIT"), lanPort(t, env["EXIT_PORT"])),
			)
		}
		// The node's Unbound has do-ip6 (the Node's internal/agent/unbound), and the authority answers as root servers on their
		// IPv6 addresses too, over a route through the client: it asks from the node's IPv6 address of the lab.
		root6 := netip.MustParseAddr("2001:500:2::c")
		allowed = append(allowed,
			udp(x+" upstream over IPv6", x, addr("IP6_"+x), 40000, "client", root6, 53),
			syn(x+" upstream over IPv6 and TCP", x, addr("IP6_"+x), "client", root6, 53),
		)
		// Answers to what another machine asked.
		for _, port := range []int{53, 443, 853} {
			allowed = append(allowed, udp(x+" answers over UDP", x, addr("DNS_"+x), port, rolePanel, addr("IP_panel"), 40000))
		}
		allowed = append(allowed,
			udp("time answered", rolePanel, addr("IP_panel"), 123, x, addr("IP_"+x), 40000),
			lanFrame{what: x + " answers the host's ssh", srcMAC: mac(x), dstMAC: gatewayMAC, src: addr("IP_" + x), dst: addr("GW4"),
				proto: "tcp", sport: 22, dport: 40000, syn: true, ack: true, toHost: true},
			lanFrame{what: x + " ARP", srcMAC: mac(x), dstMAC: gatewayMAC, src: addr("IP_" + x), dst: addr("GW4"), proto: "arp", toHost: true},
			lanFrame{what: x + " neighbour discovery", srcMAC: mac(x), dstMAC: gatewayMAC, src: netip.MustParseAddr("fe80::1"),
				dst: addr("GW6"), proto: "icmpv6", icmpType: "nd-neighbor-solicit", toHost: true},
		)
	}
	allowed = append(allowed, host(udp("the panel asks the host's resolver", rolePanel, addr("IP_panel"), 40000, "client", addr("GW4"), 53)))

	forbidden := []lanFrame{
		udp("sec_forbidden: node to node", roleNode1, addr("IP_node1"), 40000, roleNode2, addr("IP_node2"), 9),
		udp("sec_forbidden: panel to node", rolePanel, addr("IP_panel"), 40000, roleNode1, addr("IP_node1"), 9),
		syn("a node to the panel's https", roleNode1, addr("IP_node1"), rolePanel, addr("IP_panel"), 443),
		syn("a node to a peer's Plain DNS", roleNode1, addr("IP_node1"), roleNode2, addr("DNS_node2"), 53),
		syn("the panel to the PeerNode port", rolePanel, addr("IP_panel"), roleNode1, addr("DNS_node1"), 9444),
		syn("a node to an exit that is not the lab's", roleNode1, addr("IP_node1"), "client", netip.MustParseAddr("11.77.0.99"), 443),
	}
	for _, n := range [][2]string{{roleNode1, roleNode2}, {roleNode2, roleNode1}} {
		x, y := n[0], n[1]
		forbidden = append(forbidden,
			udp(x+" to its peer on port 53 over IPv6", x, addr("IP6_"+x), 40000, y, addr("IP6_"+y), 53),
			udp(x+" to the client on another port over IPv6", x, addr("IP6_"+x), 40000, "client", netip.MustParseAddr("2001:500:2::c"), 853),
			syn(x+" to the client on another port over IPv6 and TCP", x, addr("IP6_"+x), "client", netip.MustParseAddr("2001:500:2::c"), 443),
		)
	}
	for _, r := range []string{roleNode1, roleNode2} {
		forbidden = append(forbidden,
			host(udp("sec_forbidden: "+r+" to the gateway", r, addr("IP_"+r), 40000, "client", addr("GW4"), 9)),
			host(udp(r+" asks the host's resolver", r, addr("DNS_"+r), 40000, "client", addr("GW4"), 53)),
			host(syn(r+" asks it over TCP and IPv6", r, netip.MustParseAddr("fd77:7a62:1::11"), "client", addr("GW6"), 53)),
			host(udp(r+" asks it on its link-local address", r, netip.MustParseAddr("fe80::1"), 40000, "client", netip.MustParseAddr("fe80::2"), 53)),
		)
	}

	logs := func(f lanFrame) bool {
		hook := "forward"
		if f.toHost {
			hook = "input"
		}
		return lanLogs(t, chains[hook], f)
	}
	for _, f := range allowed {
		if logs(f) {
			t.Errorf("a flow of the product is logged, so every run would be red: %s (%s to %s port %d)", f.what, f.src, f.dst, f.dport)
		}
	}
	for _, f := range forbidden {
		if !logs(f) {
			t.Errorf("not logged, though 11.5 does not allow it: %s", f.what)
		}
	}
}

func lanPort(t *testing.T, s string) int {
	t.Helper()
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
