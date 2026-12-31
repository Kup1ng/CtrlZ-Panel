package vmlab

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The scenario `secrecy` (p6-ops 11.6.1, rows T-392, T-357 and T-358; scripts/vmlab/steps-secrecy.sh). Unlike the fault
// cases it times almost nothing: it reads what happened and what was found. So its verdict is a table of facts, each with
// the values that pass it, and a fact that is missing, read twice or unread fails like a wrong one. The two other verdicts
// are the table of the bridge (the packets between the machines, 11.5) and, from every run, the outside link.

const (
	fileLan  = "outside/lan.log"
	lanMark  = "VMLAB-LAN"
	stepUp   = "lan-up"
	stepDown = "lan-down"
)

// want is what a fact must read: the rule, and one value on each side of it for the self-test.
type want struct {
	text      string
	ok        func(string) bool
	good, bad string
}

func eq(v string) want {
	return want{"is " + v, func(s string) bool { return s == v }, v, "x" + v}
}

func oneOf(vs ...string) want {
	return want{"is one of " + strings.Join(vs, ", "), func(s string) bool { return slices.Contains(vs, s) }, vs[0], "x" + vs[0]}
}

// between: a number in [lo, hi]. A word ("none", "unread") is no number and fails.
func between(lo, hi int) want {
	return want{fmt.Sprintf("is %d to %d", lo, hi), func(s string) bool {
		n, err := strconv.Atoi(s)
		return err == nil && n >= lo && n <= hi
	}, strconv.Itoa(lo), strconv.Itoa(hi + 1)}
}

const unbounded = 1 << 30

func atLeast(lo int) want {
	w := between(lo, unbounded)
	w.text, w.bad = fmt.Sprintf("is at least %d", lo), strconv.Itoa(lo-1)
	return w
}

// named: an error word that was set.
func named() want {
	return want{"names an error", func(s string) bool { return s != "" && s != "none" && s != "unread" && s != "null" }, "tls_failed", "none"}
}

// earlierAlerts: what may be open before the step `alerts` acts, as KIND=COUNT by commas or "none". The plain table of 11.5
// (judgeAlerts) plus the two that this scenario causes before the step: no backup key is set up yet (one row), and the lab's
// trust anchor makes each node's stored root zone unprovable (one row a node, as in judgeUpgradeAlerts). Any other was raised
// by the cut or by an earlier step, and the step's own "new" facts would never see it.
func earlierAlerts() want {
	ok := func(v string) bool {
		if v == "none" {
			return true
		}
		var rest [][]string
		for _, kv := range strings.Split(v, ",") {
			kind, n, found := strings.Cut(kv, "=")
			switch {
			case !found:
				return false
			case kind == "backup_no_recipient" && n == "1":
			case kind == "root_zone_refused" && (n == "1" || n == "2"):
			case kind == "backup_no_recipient" || kind == "root_zone_refused":
				return false
			default:
				rest = append(rest, []string{kind, n})
			}
		}
		return len(judgeAlerts(rest)) == 0
	}
	return want{"holds only what the plain table and the run before the step explain", ok, "root_zone_refused=2,zone_ca_reissued=1", "failover_withdrawal=1"}
}

// dnsReply: a DNS answer of any of these codes, so the query reached the listener and was judged there.
func dnsReply() want {
	return want{"is a DNS answer", func(s string) bool {
		code, _, _ := strings.Cut(s, "/")
		return slices.Contains([]string{"NOERROR", "REFUSED", "SERVFAIL", "NXDOMAIN"}, code)
	}, "REFUSED/-", "TIMEOUT/-"}
}

type secFact struct {
	Case, Fact string
	Want       want
}

// secServices are the containers of the panel's stack after install (deploy/compose/docker-compose.yml, but the services
// behind a profile), and whether each writes a line by its start. A container whose docker logs fails reads `unread`, and one
// that is gone is never read.
func secServices() map[string]bool {
	return map[string]bool{"caddy": true, "api": true, "admin": true, "worker": true, "hub": true, "postgres": true,
		"caddy-init": false, "migrate": false, "migrate-analytics": false, "web-panel": false, "web-admin": false,
		"clickhouse": false, "valkey-api": false, "valkey-admin": false}
}

// secrecyFacts is the whole verdict of the scenario but for the packets. The addresses are the lab's (lib.sh), and the
// answers those of the authority (faultlib.sh).
func secrecyFacts() []secFact {
	var out []secFact
	add := func(c, f string, w want) { out = append(out, secFact{c, f, w}) }

	// T-392: every transport carried the canaries and was answered as the product answers them: by node1 at the start, and by
	// node2, whose processes are then crashed, a moment before the crash.
	add("canary", "logging", eq("none"))
	for _, n := range [][2]string{{"canary", "10.77.0.111,10.77.0.221"}, {"segv", "10.77.0.112,10.77.0.222"}} {
		c := n[0]
		add(c, "servers", eq(n[1]))
		// A node makes one server half for each source, and the streams come from three: all are searched for, and fewer than
		// two says that a line was lost.
		add(c, "server-cookies", atLeast(2))
		for _, p := range []string{"udp", "tcp", "dot", "doh", "doq", "doh3"} {
			add(c, "e1-answered-"+p, eq("NOERROR/11.78.0.1"))
			add(c, "e1-blocked-"+p, eq("NOERROR/0.0.0.0"))
			add(c, "e1-bogus-"+p, eq("SERVFAIL/-"))
		}
		// A name the authority does not have is NXDOMAIN, so the SERVFAIL above is the validation's and not the authority's.
		add(c, "e1-other-udp", eq("NXDOMAIN/-"))
		add(c, "unid-answered-udp", dnsReply())
		add(c, "unid-answered-tcp", dnsReply())
		for _, p := range []string{"free-udp", "free-tcp"} {
			add(c, "free-answered-"+p, eq("NOERROR/11.78.0.1"))
			add(c, "free-bogus-"+p, eq("SERVFAIL/-"))
		}
	}

	// The limits of Unbound were reached.
	add("limits", "ratelimit-zones", atLeast(1)) // the free Unbound's own list of zones it limits
	add("limits", "burst-sent", atLeast(5000))   // four sources, 90 a second, 20 s
	add("limits", "burst-servfail", atLeast(1))
	add("limits", "e1-maxsent-udp", eq("SERVFAIL/-"))
	// The zone has 40 servers: fewer than 16 questions means Unbound gave up for another reason, 40 that nothing bounded it.
	add("limits", "maxsent-queries", between(16, 39))

	// T-357: the PeerNode link carried a Grant, and only the link did.
	proxies := oneOf("NOERROR/10.77.0.211", "NOERROR/10.77.0.212")
	add("peer", "asked", proxies)
	add("peer", "served", eq("served"))
	add("peer", "asked-cut", proxies)
	add("peer", "served-cut", oneOf("closed", "timeout"))
	add("peer", "cut-dropped", eq("yes"))
	add("peer", "asked-healed", proxies)
	add("peer", "served-healed", eq("served"))
	add("peer", "stranger", oneOf("closed", "timeout"))

	// T-357 and T-358: each of the four probe paths works, or cutting the other one would have withdrawn the node.
	for _, n := range []string{"node1", "node2"} {
		// All four paths over 5 minutes of 5 s rounds, on both ports: handshakes counted on the receiving node (11.5).
		for _, path := range []string{"hub853", "hub443", "peer853", "peer443"} {
			add("probes", n+"-"+path, atLeast(50))
		}
		add("probes", n+"-hub-cut", eq("false"))
		add("probes", n+"-hub-dropped", eq("yes"))
		add("probes", n+"-peer-cut", eq("false"))
		add("probes", n+"-peer-dropped", eq("yes"))
		// The worst case of SC 8a.3: probe-down, the peer's view and the 5 s of row F1 make a decision by 28 s.
		add("probes", n+"-both-cut", between(3, 28))
	}

	// T-358: SMS, ACME and the fetches.
	add("alerts", "before-alerts", earlierAlerts())
	add("alerts", "sms-available", eq("false"))
	add("alerts", "sms-notice", atLeast(1))
	add("alerts", "sms-queued", eq("0"))
	add("alerts", "mirror-set", eq("1"))
	for _, c := range []string{"dnsroot", "unbound"} {
		add("alerts", c+"-failures", atLeast(3))
		add("alerts", c+"-error", named())
	}
	add("alerts", "cert-state", eq("failing"))
	add("alerts", "cert-error", eq("acme_unreachable"))
	add("alerts", "cert-alert-seconds", between(0, 120))
	add("alerts", "new-source-alerts", eq("cert_renew_failed=1,update_failed=2"))
	add("alerts", "new-other-alerts", eq("none"))

	// T-392: no process of a node leaves a core file, and each comes back.
	for _, n := range []string{"agent", "dns", "proxy", "block", "xrayctl", "xray", "unbound", "unbound-free"} {
		// The Go runtime answers a SIGSEGV sent by another process with exit status 2; Unbound ends by the signal. "dumped" is
		// the kernel saying that it wrote a core, which the row forbids.
		add("segv", n+"-exit", oneOf("exited/2", "killed/11"))
		add("segv", n+"-back", between(1, 60))
		add("segv", n+"-limit", eq("0"))
	}
	add("segv", "cores-control", eq("1")) // the planted file was found, so the search can see one
	add("segv", "cores", eq("0"))
	add("segv", "coredump-files", eq("0"))
	add("segv", "journal-cores", eq("0"))

	// The canary that stands for a web visitor over IPv6 reached the panel, or its address is a pattern nothing could hold.
	add("canary", "v6-page", eq("200"))

	// T-392: no canary anywhere, in a search that is shown to read each place.
	for _, r := range []string{rolePanel, roleNode1, roleNode2} {
		// What a machine keeps at rest (the node's /var/lib/ctrlz, the panel's databases) holds the configured names and what
		// identifies an Endpoint by design, so there the search asks for the names that were only ever queried, and leaves the
		// Endpoints' server names out of the secrets.
		sources := []string{"journal", "files", "kernel"}
		if r == rolePanel {
			sources = append(sources, "containers", "postgres", "clickhouse", "valkey")
		} else {
			sources = append(sources, "state")
		}
		// The machine's own secret files gave patterns, and every file of /var/log was read whole. The panel holds 17 passwords
		// and its keys (scripts/gen-secrets.sh), a node its own key.
		keys := 1
		if r == rolePanel {
			keys = 20
		}
		add("search", r+"-secret-files", atLeast(keys))
		if r == rolePanel {
			// The hub wrote the NTS pair at its start, and Caddy serves the three hosts from its private CA.
			add("search", r+"-nts-keys", atLeast(1))
			add("search", r+"-caddy-keys", atLeast(1))
		}
		add("search", r+"-files-failed", eq("0"))
		for _, s := range sources {
			id := r + "-" + s
			add("search", id+"-lines", atLeast(1))
			for _, k := range []string{"names", "addrs", "cookie", "secrets"} {
				add("search", id+"-"+k, eq("0"))
			}
			// The control word was logged to the journal, to a file of /var/log and to the kernel's log, and planted in the
			// node's state; each database is shown to be read by a word it holds by design. The containers are shown to be read by
			// their services' own lines.
			if s != "containers" {
				add("search", id+"-control", atLeast(1))
			}
			// A word logged before the first canary is still there: a log that was rotated or vacuumed since would have lost the
			// canaries with it, and read as clean.
			if s == "journal" || s == "files" || s == "kernel" {
				add("search", id+"-early", atLeast(1))
			}
		}
	}
	for _, svc := range slices.Sorted(maps.Keys(secServices())) {
		lines := 0
		if secServices()[svc] {
			lines = 1
		}
		add("search", rolePanel+"-service-"+svc, atLeast(lines))
	}
	return out
}

func judgeSecrecyFacts(text string) []string {
	facts, p := parseFacts(text)
	out := problems(p)
	for _, f := range secrecyFacts() {
		rs := facts[evidenceKey{f.Case, 1}][f.Fact]
		switch {
		case len(rs) == 0:
			out.add(f.Case, "%s was never read: it must be %s", f.Fact, f.Want.text)
		case len(rs) > 1:
			out.add(f.Case, "%s was read %d times: a step ran twice, or two wrote it", f.Fact, len(rs))
		case !f.Want.ok(rs[0].Value):
			out.add(f.Case, "%s reads %q, and it %s", f.Fact, rs[0].Value, f.Want.text)
		}
	}
	return out
}

// roleGateway is the lab's host as the machines see it: their resolver, and no machine of the product.
const roleGateway = "gateway"

// lanProbes are the packets the script sends on purpose, as source and destination.
func lanProbes() [][2]string {
	return [][2]string{{roleNode1, roleNode2}, {rolePanel, roleNode1}, {roleNode1, roleGateway}, {roleNode2, roleGateway}}
}

// judgeLan judges the table of the bridge. It logs only what 11.5 does not allow, so the only lines of a good run are the
// packets the script sends on purpose: from node1 to node2, from the panel to node1 and from each node to the gateway, once
// when the table is up and once before it goes. All of them in both windows show that both chains and their reader lived
// from one end to the other.
func judgeLan(text string, steps []stepRow, roles map[netip.Addr]string) []string {
	var p problems
	recs, pp := parseDrops(strings.ReplaceAll(text, lanMark, "VMLAB-OUT"))
	p = append(p, pp...)
	up, ok1 := stepByName(steps, stepUp)
	down, ok2 := stepByName(steps, stepDown)
	if !ok1 || !ok2 {
		p.add("lan", "the steps %s and %s are not both there, so nothing says when the table stood", stepUp, stepDown)
		return p
	}
	probes := lanProbes()
	seen := map[string]bool{}
	for _, d := range recs {
		src, dst := roles[d.Src], roles[d.Dst]
		window := ""
		for _, s := range []stepRow{up, down} {
			if d.At >= float64(s.Start-1) && d.At <= float64(s.End+30) {
				window = s.Name
			}
		}
		if window != "" && d.Proto == "udp" && d.Port == 9 && slices.Contains(probes, [2]string{src, dst}) {
			seen[window+" "+src+" "+dst] = true
			continue
		}
		p.add("lan", "a packet between machines that 11.5 does not allow: %s (%s to %s)", d, orUnknown(src), orUnknown(dst))
	}
	for _, s := range []string{stepUp, stepDown} {
		for _, pair := range probes {
			if !seen[s+" "+pair[0]+" "+pair[1]] {
				p.add("lan", "the forbidden packet from %s to %s was not logged at %s: the table or its reader was not running", pair[0], pair[1], s)
			}
		}
	}
	return p
}

func orUnknown(role string) string {
	if role == "" {
		return "no machine of the lab"
	}
	return role
}

func init() {
	s := scenario{
		Word: "secrecy",
		Steps: []string{"boot", "canary-start", "install-panel", "install-nodes", "authority", "tenant", "exit", stepUp,
			"canary-traffic", "unbound-limits", "peernode", "alerts", "probes", "segv", "backup", "search", stepDown, "canary-end"},
		Budget: 180 * time.Minute,
		Nodes:  []string{roleNode1, roleNode2},
		Free:   true,
		Files:  []requiredFile{{Path: fileFacts}, {Path: fileLan}, {Path: filePositive}},
	}
	s.Judge = func(l *labRun) []string {
		roles, _ := l.m.roleAddrs(s.roles()) // judgeRun reports what is wrong with the addresses
		// Without the gateway's addresses its two probes reach no machine of the lab, and are red.
		gw, _ := l.m.addrs("GATEWAY")
		for _, a := range gw {
			roles[a] = roleGateway
		}
		out := judgeSecrecyFacts(l.d.read(fileFacts))
		// The panel works with everything else cut (T-358): the first publish reached each node and both dashboards answer.
		out = append(out, judgeNamedOK("positive", l.d.rows(filePositive), positiveChecks)...)
		return append(out, judgeLan(l.d.read(fileLan), l.steps, roles)...)
	}
	registerScenario(s)
}
