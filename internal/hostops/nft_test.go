package hostops

import (
	"net/netip"
	"regexp"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/netclass"
)

func addrs(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

// shapes are the inputs S6 renders: no node file, empty sets, the caps, uplink6 none, router6 and gateway6 on a host
// with two outside interfaces, and a host bridge br-lan that exists.
func shapes() map[string]RenderInput {
	router := HostFile{
		Uplink4:   &Uplink4{Iface: "eth0", Addr: netip.MustParsePrefix("203.0.113.10/24"), Gateway: netip.MustParseAddr("203.0.113.1")},
		Uplink6:   "eth0",
		Router6:   []LinkPair{{netip.MustParseAddr("fe80::1"), "aa:bb:cc:dd:ee:01"}, {netip.MustParseAddr("fe80::2"), "aa:bb:cc:dd:ee:02"}},
		DHCP6:     &LinkPair{netip.MustParseAddr("fe80::3"), "aa:bb:cc:dd:ee:03"},
		Resolvers: addrs("10.0.0.53", "2001:4860:4860::8888"),
	}
	gw := router
	gw.Router6 = nil
	gw.DHCP6 = nil
	gw.Gateway6 = netip.MustParseAddr("2001:db8::1")
	none := router
	none.Uplink6, none.Router6, none.DHCP6 = "", nil, nil
	nodeSets := RenderInput{
		Nodes: addrs("198.51.100.7", "2001:db8:1::7"), Sources9443: addrs("198.51.100.7", "198.51.100.9"),
		Probes: addrs("198.51.100.7"), RoleProbes: addrs("198.51.100.8", "2001:db8:1::8"),
	}
	m := map[string]RenderInput{
		"no node file": {},
		"full":         withHost(nodeSets, router),
		"uplink6 none": withHost(nodeSets, none),
		"gateway6":     withHost(nodeSets, gw),
		"host bridge":  {DockerIfs: []string{"docker0", "br-0123456789ab", "br-lan"}, Host: router},
		"proxy v4":     {Proxy: netip.MustParseAddrPort("10.1.2.3:3128"), Host: router},
		"proxy v6":     {Proxy: netip.MustParseAddrPort("[2001:db8::5]:1080"), Host: router},
	}
	big := RenderInput{Host: router}
	for i := 0; i < 64; i++ {
		big.Nodes = append(big.Nodes, netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}))
	}
	m["caps"] = big
	return m
}

func wordRe(w string) *regexp.Regexp {
	return regexp.MustCompile("\b" + regexp.QuoteMeta(w) + "\b")
}

func withHost(in RenderInput, h HostFile) RenderInput { in.Host = h; return in }

type rule struct{ chain, text string }

// rules splits a render into its rules, by chain.
func rules(t *testing.T, text string) []rule {
	t.Helper()
	var out []rule
	chain := ""
	for _, line := range strings.Split(text, "\n") {
		l := strings.TrimSpace(line)
		switch {
		case l == "" || strings.HasPrefix(l, "#"):
		case strings.HasPrefix(l, "chain "):
			chain = strings.Fields(l)[1]
		case chain != "" && l == "}":
			chain = ""
		case chain != "" && !strings.HasPrefix(l, "type "):
			out = append(out, rule{chain, l})
		}
	}
	return out
}

func TestEveryRenderHasBothChainsAtDropAndAllowsOnlyWhatThe95Names(t *testing.T) {
	for name, in := range shapes() {
		for fileName, text := range map[string]string{"render " + name: Render(in), "fallback": Fallback()} {
			if strings.Count(text, "table inet "+Table+" {") != 1 {
				t.Errorf("%s: not exactly one table", fileName)
			}
			for _, c := range []string{"input", "forward"} {
				if !regexp.MustCompile(`chain ` + c + ` \{\n\t\ttype filter hook ` + c + ` priority -5; policy drop;`).MatchString(text) {
					t.Errorf("%s: chain %s is not a base chain at priority -5 with policy drop", fileName, c)
				}
			}
			byChain := map[string][]rule{}
			for _, r := range rules(t, text) {
				byChain[r.chain] = append(byChain[r.chain], r)
			}
			for _, c := range []string{"input", "forward"} {
				first := byChain[c][0].text
				if first != "ip protocol tcp ip hdrlength != 5 drop" {
					t.Errorf("%s: first rule of %s is %q, want the IP options drop that names no interface", fileName, c, first)
				}
			}
			for _, r := range rules(t, text) {
				checkRule(t, fileName, r)
			}
			for _, bad := range []string{"counter", "meter", "quota", "ct count", "timeout", "*"} {
				if wordRe(bad).MatchString(text) || (bad == "*" && strings.Contains(text, "*")) {
					t.Errorf("%s: holds %q", fileName, bad)
				}
			}
		}
	}
}

var (
	limitWord = regexp.MustCompile(`(^|s)limits`)
	fibRe     = regexp.MustCompile(`fib saddr \. iif oif exists`)
	logLimit  = regexp.MustCompile(`^limit rate (\d+)/minute log prefix "cz-[a-z]+ "$`)
)

// checkRule holds one rule to the shape of 9.5: only the established rule, the drops and the listed accepts, a source accept
// with the fib check, no accept of an inside interface in input beyond the three listed.
func checkRule(t *testing.T, file string, r rule) {
	t.Helper()
	l := r.text
	if m := logLimit.FindStringSubmatch(l); m != nil {
		if m[1] != "10" {
			t.Errorf("%s: log rate %s", file, m[1])
		}
		return
	}
	if limitWord.MatchString(l) {
		t.Errorf("%s: limit outside a log rule: %s", file, l)
	}
	if strings.HasSuffix(l, " drop") {
		return
	}
	if !strings.HasSuffix(l, " accept") {
		t.Errorf("%s: a rule that neither accepts nor drops: %s", file, l)
		return
	}
	if strings.Contains(l, " saddr @") && !fibRe.MatchString(l) {
		t.Errorf("%s: an accept by source address without the fib check: %s", file, l)
	}
	if strings.Contains(l, "udp dport 67") || strings.Contains(l, "udp dport 68") {
		t.Errorf("%s: DHCPv4 is accepted: %s", file, l)
	}
	if r.chain == "input" {
		ok := l == "ct state established,related accept" || l == `iifname "lo" accept` ||
			strings.HasPrefix(l, "iifname != @docker_ifs ") || strings.HasPrefix(l, `iifname "uplink6"`) || strings.HasPrefix(l, `iifname "eth0"`) ||
			strings.HasPrefix(l, `iifname { "br-cz-`) || strings.HasPrefix(l, `iifname "br-cz-egress" ip`) ||
			(file == "fallback" && (strings.HasPrefix(l, "tcp dport 22") || strings.HasPrefix(l, "ip6 hoplimit 255")))
		if !ok {
			t.Errorf("%s: input accept that takes more than an outside interface: %s", file, l)
		}
	}
	if r.chain == "forward" && strings.HasPrefix(l, `iifname "br-cz-`) && !strings.Contains(l, "oifname != @docker_ifs") {
		t.Errorf("%s: an accept from a Docker bridge that does not name an outside oifname: %s", file, l)
	}
	if r.chain == "forward" && strings.Contains(l, "oifname \"br-cz-") && strings.HasPrefix(l, "iifname != @docker_ifs") {
		if !strings.Contains(l, "ct status dnat") || !strings.Contains(l, "tcp dport") {
			t.Errorf("%s: an accept toward a bridge without ct status dnat and the container's port: %s", file, l)
		}
	}
	if strings.Contains(l, "@resolvers_") && !regexp.MustCompile(`(udp|tcp) dport 53 accept$`).MatchString(l) {
		t.Errorf("%s: an accept toward a pinned resolver names a port other than 53: %s", file, l)
	}
	if strings.Contains(l, "nd-router-advert") {
		if !strings.Contains(l, `iifname "eth0"`) || !strings.Contains(l, "ip6 saddr fe80::") || !strings.Contains(l, "ether saddr") || !strings.Contains(l, "hoplimit 255") {
			t.Errorf("%s: a router advertisement accept without its interface, sender pair and hop limit: %s", file, l)
		}
	}
	if strings.Contains(l, "udp sport 547") && (!strings.Contains(l, `iifname "eth0"`) || !strings.Contains(l, "ether saddr")) {
		t.Errorf("%s: a DHCPv6 accept without its interface and sender pair: %s", file, l)
	}
}

func TestHubIngressReachesProbesOnly(t *testing.T) {
	text := Render(shapes()["full"])
	for _, r := range rules(t, text) {
		if !strings.HasPrefix(r.text, `iifname "br-cz-hubin"`) {
			continue
		}
		switch {
		case strings.Contains(r.text, "@probes_") && strings.Contains(r.text, "tcp dport { 53, 443, 853 }"):
		case strings.Contains(r.text, "@role_probes_") && strings.HasSuffix(r.text, "tcp dport 53 accept"):
		default:
			t.Errorf("hub_ingress accept outside the two allowed: %s", r.text)
		}
	}
}

func TestRouterAdvertisementAndDHCPv6OnlyOnUplink6(t *testing.T) {
	has := func(text, sub string) bool { return strings.Contains(text, sub) }
	full := Render(shapes()["full"])
	if !has(full, "nd-router-advert accept") || !has(full, "udp sport 547") {
		t.Fatal("a host with router6 and dhcp6 lines does not accept either")
	}
	if has(Render(shapes()["gateway6"]), "nd-router-advert") {
		t.Error("type 134 is accepted with gateway6")
	}
	none := Render(shapes()["uplink6 none"])
	if has(none, "nd-router-advert") || has(none, "udp sport 547") {
		t.Error("uplink6 none still accepts an advertisement or a DHCPv6 reply")
	}
	noDHCP := shapes()["full"]
	noDHCP.Host.DHCP6 = nil
	if has(Render(noDHCP), "udp sport 547") {
		t.Error("DHCPv6 replies are accepted with dhcp6 none")
	}
}

// Port 9443 is never open to every address (owner decision 9): in every render, each accept of it names one of the two
// source sets, so a host outside them, and every host when the sets are empty, is dropped.
//
// Mutation it catches: the rule that opened 9443 while an enrolment had no address, in either chain.
func TestNoRenderOpens9443ToEveryAddress(t *testing.T) {
	all := shapes()
	all["no sets"] = RenderInput{Host: shapes()["full"].Host}
	for name, in := range all {
		accepts := 0
		for _, r := range rules(t, Render(in)) {
			if !strings.Contains(r.text, "9443") {
				continue
			}
			accepts++
			if !strings.Contains(r.text, "ip saddr @src9443_4 ") && !strings.Contains(r.text, "ip6 saddr @src9443_6 ") {
				t.Errorf("%s: 9443 without a source set: %s", name, r.text)
			}
		}
		if accepts == 0 {
			t.Errorf("%s: no rule of 9443 was read", name)
		}
	}
}

func TestBridgeSetHoldsExactNamesAndAHostBridgeIsOutside(t *testing.T) {
	text := Render(shapes()["host bridge"])
	if strings.Contains(text, `"br-lan"`) {
		t.Error("br-lan is in the set of Docker bridges")
	}
	for _, want := range append(ComposeBridges(), "docker0", "br-0123456789ab") {
		if !strings.Contains(text, strconvQuote(want)) {
			t.Errorf("the set lacks %s", want)
		}
	}
}

func strconvQuote(s string) string { return `"` + s + `"` }

func TestRenderIsDeterministic(t *testing.T) {
	in := shapes()["full"]
	if Render(in) != Render(in) {
		t.Fatal("two renders of one input differ")
	}
}

func TestFallbackHoldsNoDockerBridge(t *testing.T) {
	f := Fallback()
	if strings.Contains(f, "br-cz") || strings.Contains(f, "docker0") {
		t.Fatal("the fallback names a Docker bridge")
	}
	for _, want := range []string{"tcp dport 22 accept", "ct state established,related accept", `iifname "lo" accept`, "delete table inet ctrlz_panel"} {
		if !strings.Contains(f, want) {
			t.Errorf("the fallback lacks %q", want)
		}
	}
}

// TestSpecialSetsCoverNetclass fails when netclass puts an address in a class other than public and the set lacks it.
func TestSpecialSetsCoverNetclass(t *testing.T) {
	v4, v6 := Special()
	in := func(ps []netip.Prefix, a netip.Addr) bool {
		for _, p := range ps {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			for _, c := range []byte{0, 1, 128, 255} {
				addr := netip.AddrFrom4([4]byte{byte(a), byte(b), c, 1})
				if netclass.ClassOf(addr) != netclass.Public && !in(v4, addr) {
					t.Fatalf("%s is class %s and not in special4", addr, netclass.ClassOf(addr))
				}
			}
		}
	}
	for _, s := range []string{"::1", "fe80::1", "fc00::1", "fd12::1", "ff02::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "64:ff9b:1::1", "2002::1", "100::1", "2001:db8::1"} {
		addr := netip.MustParseAddr(s)
		if netclass.ClassOf(addr) != netclass.Public && !in(v6, addr) {
			t.Errorf("%s is class %s and not in special6", s, netclass.ClassOf(addr))
		}
	}
}

// Router solicitations of the containers are dropped quietly: the drop comes before the log rule of the input chain in every render.
func TestRouterSolicitationsAreDroppedBeforeTheLogRule(t *testing.T) {
	for name, in := range shapes() {
		var input []string
		for _, r := range rules(t, Render(in)) {
			if r.chain == "input" {
				input = append(input, r.text)
			}
		}
		drop, logAt := -1, -1
		for i, l := range input {
			switch {
			case l == "icmpv6 type nd-router-solicit drop":
				drop = i
			case strings.Contains(l, "log prefix"):
				logAt = i
			}
		}
		if drop < 0 || logAt < 0 || drop > logAt {
			t.Errorf("%s: the type 133 drop is at %d and the log rule at %d", name, drop, logAt)
		}
	}
}
