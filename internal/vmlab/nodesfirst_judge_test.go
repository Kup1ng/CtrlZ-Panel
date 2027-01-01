package vmlab

// The judge of the scenario `nodesfirst` (p6-ops 11.6.1): the two nodes go from the live build to the new one while the panel
// stays the owner's old one, node2 first, then node1, with node2 taken back once. steps-nodesfirst.sh writes each case's facts
// and rows under adopt/CASE; each promise of the night that the rows do not keep is one red sentence here. It judges with the
// functions of `adopt` where the promise is the same one (the answers, the analytics, a new rule).

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// nfGap is how long a stream of the node being upgraded or taken back may go without a right answer. The night promises
	// about 10 s (night-runs NR5); 15 s is faultGap, the silence a stream of `faults` is allowed, and one more question of the
	// prober, which asks once a second.
	nfGap = 15.0
	// nfRebootGap is the longest a rebooted node may be silent: a whole boot of a lab machine, which has no promise of its
	// own, so this only says that the node came back by itself while the panel was stopped.
	nfRebootGap = 300.0
	// nfSettled is how long after a node is back every answer of it must be right again.
	nfSettled = 15.0
	// nfSpan is the longest a stream of that node may be without a right answer from the first one it loses to the last,
	// however many right ones come between. A change stops ctrlz-dns at most twice (apply.sh restarts it, and the agent may
	// start it once more with the config it then applies), and each time may take nfGap.
	nfSpan = 2 * nfGap
	// nfHeartbeat is the oldest a node's last Heartbeat may be when the script reads it, in seconds. The old hub writes a
	// node's row at most every 30 s (its BeatEvery), looks every 5 s, and the node reports every 5 s: a healthy node reads up to
	// 40 s old. The rest is the reading itself.
	nfHeartbeat = 45
	// nfFreeBack is how long after the panel has settled a restarted node may still refuse free questions. It asks the hub again
	// at most 30 s after a stream that failed, and a stream opened before the hub was serving gives up after 30 s.
	nfFreeBack = 60.0
	// nfCounted is the free questions the script asks of each node for the counters, beside the prober's (nf_count_queries).
	nfCounted = 10
	// nfPageLimit is how long after an answer the block page may take to show, in ms (NF_PAGE_LIMIT_MS of the script).
	nfPageLimit = 5000
)

// nfCase is one case: which node may lose answers, for how long, and what the script asked in it.
type nfCase struct {
	name string
	down string  // the node that may be silent, or none
	gap  float64 // how long it may be, per stream
	span float64 // and from its first lost answer to its last
	back string  // the fact that says when it was back
	// hubGate: down restarts while the panel is stopped, and its free address refuses until it has heard the hub.
	hubGate bool
	// freeLate: down restarts with the panel up. Its free address may refuse until it has heard the hub, and no longer than
	// nfFreeBack after it is back.
	freeLate bool
	// bare: the nodes hold no catalogue yet, so no name of it is asked.
	bare bool
}

var (
	// node2 as the live nodes are, with Xray installed and no catalogue, Xray config or location: upgraded and taken back.
	nfBareUpgrade  = nfCase{name: "bare-upgrade", down: "node2", gap: nfGap, span: nfSpan, back: "upgrade_done", bare: true}
	nfBareRollback = nfCase{name: "bare-rollback", down: "node2", gap: nfGap, span: nfSpan, back: "upgrade_done", bare: true}
	nfBefore       = nfCase{name: "before"}
	nfUpgrade2     = nfCase{name: "upgrade-2", down: "node2", gap: nfGap, span: nfSpan, back: "upgrade_done"}
	nfMixed        = nfCase{name: "mixed"}
	nfRollback     = nfCase{name: "rollback-2", down: "node2", gap: nfGap, span: nfSpan, back: "upgrade_done"}
	nfRebootBack   = nfCase{name: "reboot-back", down: "node2", gap: nfRebootGap, span: nfRebootGap, back: "node_back", freeLate: true}
	// An upgrade killed in the middle, and the way back from there.
	nfCutUpgrade  = nfCase{name: "cut-upgrade", down: "node2", gap: nfGap, span: nfSpan, back: "upgrade_done"}
	nfCutRollback = nfCase{name: "cut-rollback", down: "node2", gap: nfGap, span: nfSpan, back: "upgrade_done"}
	nfAgain       = nfCase{name: "again-2", down: "node2", gap: nfGap, span: nfSpan, back: "upgrade_done"}
	nfUpgrade1    = nfCase{name: "upgrade-1", down: "node1", gap: nfGap, span: nfSpan, back: "upgrade_done"}
	nfBothNew     = nfCase{name: "both-new"}
	nfReboot      = nfCase{name: "reboot", down: "node2", gap: nfRebootGap, span: nfRebootGap, back: "node_back", hubGate: true}
)

// nfFacts reads adopt/CASE/facts.txt.
func nfFacts(l *labRun, name string) map[string]string {
	facts := map[string]string{}
	for _, line := range strings.Split(l.d.read("adopt/"+name+"/facts.txt"), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			facts[k] = v
		}
	}
	return facts
}

func nfSeconds(p *problems, name string, facts map[string]string, key string) float64 {
	v, err := strconv.ParseFloat(facts[key], 64)
	if err != nil {
		p.add(name, "%s is %q, not a time", key, facts[key])
	}
	return v
}

func nfRight(r []string) bool {
	want := adoptBlocked
	if r[3] == "ok" {
		want = adoptAllowed
	}
	return r[5] == "NOERROR" && r[6] == want
}

// nfStreams are the streams of one node, as "PROTO KIND": the customer's three protocols, each asking a blocked name, an
// allowed one and a name the loaded catalogue blocks, and the free address.
func nfStreams() []string {
	var out []string
	for _, proto := range adoptProtos {
		for _, kind := range []string{"blk", "ok", "cat"} {
			out = append(out, proto+" "+kind)
		}
	}
	return append(out, "free ok")
}

// nfHubGate is what the free address of a node that restarts while the panel is stopped owes: such a node refuses free
// questions until it has heard the hub (the Node's freefacts). It is refused from from until the panel is started at up, and
// answers again at right at the latest; between the two either is its due.
type nfHubGate struct{ from, up, right float64 }

func nfGateOf(p *problems, c nfCase, facts map[string]string, back, to float64) *nfHubGate {
	up, settled := nfSeconds(p, c.name, facts, "hub_up_at"), nfSeconds(p, c.name, facts, "hub_back_at")
	g := &nfHubGate{from: back + nfSettled, up: up, right: settled + nfFreeBack}
	if g.from >= up || settled < up || g.right >= to {
		p.add(c.name, "the panel was started at %.0f and settled at %.0f, the node was back at %.0f and the case ended at %.0f: too close to say what the free address did", up, settled, back, to)
	}
	return g
}

// judgeNFDNS: every stream of questions runs through the case. The node that is not being changed loses no answer at all; the
// one that is, loses none for longer than the case allows, never answers without the customer's policy, and answers every
// question right once it is back.
func judgeNFDNS(p *problems, c nfCase, l *labRun, facts map[string]string) {
	from, to := nfSeconds(p, c.name, facts, "from"), nfSeconds(p, c.name, facts, "to")
	back := 0.0
	if c.down != "" {
		back = nfSeconds(p, c.name, facts, c.back)
		if back <= from || back >= to {
			p.add(c.name, "%s was at %.0f, outside the case from %.0f to %.0f: the answers say nothing about it", c.back, back, from, to)
		}
	}
	rows := l.d.rows("adopt/" + c.name + "/dns.tsv")
	series := map[string][][]string{}
	for _, r := range rows {
		if len(r) != 7 {
			p.add(c.name, "a row of dns.tsv has %d fields", len(r))
			return
		}
		if _, err := strconv.ParseFloat(r[0], 64); err != nil {
			p.add(c.name, "a row of dns.tsv holds no time: %q", r[0])
			return
		}
		series[r[1]+" "+r[2]+" "+r[3]] = append(series[r[1]+" "+r[2]+" "+r[3]], r)
	}
	at := func(r []string) float64 { t, _ := strconv.ParseFloat(r[0], 64); return t }
	for _, node := range adoptNodeNames {
		lost, total, example := 0, 0, ""
		for _, stream := range nfStreams() {
			if c.bare && strings.HasSuffix(stream, " cat") {
				continue
			}
			key := node + " " + stream
			s := series[key]
			slices.SortFunc(s, func(a, b []string) int {
				if at(a) < at(b) {
					return -1
				}
				return 1
			})
			if len(s) == 0 {
				p.add(c.name, "%s was never asked", key)
				continue
			}
			if at(s[0]) > from+adoptSilence || at(s[len(s)-1]) < to-adoptSilence {
				p.add(c.name, "%s was asked from %.0f to %.0f, and the case ran from %.0f to %.0f", key, at(s[0]), at(s[len(s)-1]), from, to)
			}
			lastAsk, lastRight, longest, longestAt := at(s[0]), at(s[0]), 0.0, 0.0
			var hub *nfHubGate
			if c.hubGate && node == c.down && stream == "free ok" {
				hub = nfGateOf(p, c, facts, back, to)
			}
			// A free refusal of the node that came back with the panel up is its due for a while.
			refuseFrom, refuseTo := 0.0, 0.0
			if c.freeLate && node == c.down && stream == "free ok" {
				refuseFrom, refuseTo = nfSeconds(p, c.name, facts, "reboot_at"), back+nfFreeBack
				if to <= refuseTo {
					p.add(c.name, "the node was back at %.0f and the case ended at %.0f: too soon to say its free address answers", back, to)
				}
			}
			refused, answered, early := 0, 0, ""
			wrong, late := "", ""
			firstLost, lastLost := 0.0, 0.0
			for _, r := range s {
				total++
				if at(r)-lastAsk > adoptSilence {
					p.add(c.name, "%s was not asked for %.0f s after %.0f", key, at(r)-lastAsk, lastAsk)
				}
				lastAsk = at(r)
				right := nfRight(r)
				if refuseTo != 0 {
					switch t := at(r); {
					case t > refuseFrom && t <= refuseTo:
						right = right || r[5] == "REFUSED"
					case t > refuseTo && right:
						answered++
					}
				}
				if hub != nil {
					switch t := at(r); {
					case t > hub.from && t < hub.up:
						if right && early == "" {
							early = r[5] + " " + r[6] + " at " + r[0]
						}
						if right = r[5] == "REFUSED"; right {
							refused++
						}
					case t >= hub.up && t <= hub.right:
						right = right || r[5] == "REFUSED"
					case t > hub.right && right:
						answered++
					}
				}
				if right {
					if at(r)-lastRight > longest {
						longest, longestAt = at(r)-lastRight, lastRight
					}
					lastRight = at(r)
					continue
				}
				lost++
				if firstLost == 0 {
					firstLost = at(r)
				}
				lastLost = at(r)
				if example == "" {
					example = key + " at " + r[0] + ": " + r[5] + " " + r[6]
				}
				if (r[5] == "NOERROR" || r[5] == "NXDOMAIN") && !nfRight(r) && wrong == "" {
					wrong = r[5] + " " + r[6] + " at " + r[0]
				}
				if c.down == node && at(r) > back+nfSettled && !nfRight(r) && late == "" {
					late = r[5] + " " + r[6] + " at " + r[0]
				}
			}
			if c.down != node {
				continue
			}
			if to-lastRight > longest {
				longest, longestAt = to-lastRight, lastRight
			}
			if hub != nil {
				if early != "" {
					p.add(c.name, "%s answered a free question while the panel was stopped, %s: a node that has not heard the hub since it started refuses", key, early)
				}
				if refused == 0 {
					p.add(c.name, "%s was never refused between %.0f and %.0f, with the node back and the panel stopped", key, hub.from, hub.up)
				}
				if answered == 0 {
					p.add(c.name, "%s has no right answer after %.0f, long after the panel was back", key, hub.right)
				}
			}
			if refuseTo != 0 && answered == 0 {
				p.add(c.name, "%s has no right answer after %.0f, long after the node was back", key, refuseTo)
			}
			if wrong != "" {
				p.add(c.name, "%s answered without the customer's policy: %s", key, wrong)
			}
			if longest > c.gap {
				p.add(c.name, "%s gave no right answer for %.1f s after %.0f, want at most %.0f s", key, longest, longestAt, c.gap)
			}
			if lastLost-firstLost > c.span {
				p.add(c.name, "%s lost answers for %.0f s, from %.0f to %.0f, want at most %.0f s from the first to the last", key,
					lastLost-firstLost, firstLost, lastLost, c.span)
			}
			if late != "" {
				p.add(c.name, "%s lost an answer after it was back: %s", key, late)
			}
			if lastRight <= back {
				p.add(c.name, "%s never answered right again after %s", key, c.back)
			}
		}
		if c.down != node && lost != 0 {
			p.add(c.name, "%s, which was not being changed, lost or changed %d of %d answers, the first %s", node, lost, total, example)
		}
	}
}

// judgeNFViews: the old panel has each node's Control stream: a fresh Heartbeat, nothing left to apply, no quarantine, and a
// connection to the hub from its own address. The version the panel holds of it is the one its binary says it is in the
// state WHEN of the case, so the agent that runs is the binary that was put there.
func judgeNFViews(p *problems, name string, l *labRun, facts map[string]string, when string) {
	for _, node := range adoptNodeNames {
		if age, err := strconv.Atoi(facts[node+"_hb_age"]); err != nil || age < -nfHeartbeat || age > nfHeartbeat {
			p.add(name, "the panel has no fresh Heartbeat of %s (it is %q s old)", node, facts[node+"_hb_age"])
		}
		if facts[node+"_lag"] != "0" {
			p.add(name, "%s is %q entries behind the panel's log: it does not apply the old panel's changes", node, facts[node+"_lag"])
		}
		if facts[node+"_quarantined"] != "0" || facts[node+"_isolated"] != "false" {
			p.add(name, "%s reports quarantined %q and isolated %q", node, facts[node+"_quarantined"], facts[node+"_isolated"])
		}
		if v, says := facts[node+"_version"], facts[node+"_"+when+"_says"]; says == "" || says == "-" || v != says {
			p.add(name, "the panel holds version %q of %s, whose binary says %q", v, node, says)
		}
		own, _, _ := strings.Cut(l.m["ADDR_"+node], ",")
		if own == "" || !slices.Contains(strings.Fields(facts["peers"]), own) {
			p.add(name, "the hub holds no connection from %s (%q of %q)", node, own, facts["peers"])
		}
	}
}

// nfBuild is what a node holds and says when it runs one release.
type nfBuild struct {
	version string // the bundle number that runs
	sha     string // of ctrlz-node
	verify  string // of ctrlz-verify
	says    string // `ctrlz-node version`, which the node also tells the panel
}

// nfBuildOf is the build the facts WHEN of a node show.
func nfBuildOf(facts map[string]string, node, when string) nfBuild {
	key := node + "_" + when + "_"
	return nfBuild{version: facts[key+"running"], sha: facts[key+"sha"], verify: facts[key+"verify"], says: facts[key+"says"]}
}

// judgeNFState: the facts WHEN of one node say it runs the build want, with every unit of the kit's list active, ended well
// and not restarted by systemd.
func judgeNFState(p *problems, name, node, when string, facts map[string]string, want nfBuild) {
	key := node + "_" + when + "_"
	got := nfBuildOf(facts, node, when)
	if want.version == "" || got.version != want.version {
		p.add(name, "%s runs %q, want %q", node, got.version, want.version)
	}
	if len(want.sha) != 64 || got.sha != want.sha {
		p.add(name, "%s holds the ctrlz-node %q, want %q", node, got.sha, want.sha)
	}
	if len(want.verify) != 64 || got.verify != want.verify {
		p.add(name, "%s holds the ctrlz-verify %q, want %q", node, got.verify, want.verify)
	}
	if want.says == "" || got.says != want.says {
		p.add(name, "the binary of %s says it is %q, want %q", node, got.says, want.says)
	}
	if facts[key+"down"] != "none" {
		p.add(name, "%s has units that are not active: %q", node, facts[key+"down"])
	}
	if facts[key+"restarts"] != "0" {
		p.add(name, "systemd restarted a unit of %s %q times", node, facts[key+"restarts"])
	}
}

// judgeNFFree: free DNS answers on each node's free address. A node of refused was asked after it had restarted with the
// panel stopped: it refuses.
func judgeNFFree(p *problems, name string, l *labRun, refused ...string) {
	got := map[string]bool{}
	for _, r := range l.d.rows("adopt/" + name + "/free.tsv") {
		rcode, answer := "NOERROR", adoptAllowed
		if len(r) == 3 && slices.Contains(refused, r[0]) {
			rcode, answer = "REFUSED", "-"
		}
		if len(r) == 3 && r[1] == rcode && r[2] == answer {
			got[r[0]] = true
		} else if len(r) == 3 {
			p.add(name, "free DNS of %s answered %s %s", r[0], r[1], r[2])
		}
	}
	for _, node := range adoptNodeNames {
		if !got[node] {
			p.add(name, "free DNS of %s gave no right answer", node)
		}
	}
}

// judgeNFLearn: the DoH question of each of the nodes from a new address was answered, and the panel then lists the address.
func judgeNFLearn(p *problems, name string, l *labRun, nodes []string) {
	got := map[string]bool{}
	for _, r := range l.d.rows("adopt/" + name + "/learn.tsv") {
		if len(r) != 5 {
			p.add(name, "a row of learn.tsv has %d fields", len(r))
			continue
		}
		got[r[0]] = true
		if r[2] != "NOERROR" || r[3] != adoptAllowed {
			p.add(name, "the DoH question of %s from %s was answered %s %s", r[0], r[1], r[2], r[3])
		}
		if r[4] != "listed" {
			p.add(name, "the panel never listed %s, which %s answered over DoH: the learned address did not reach it", r[1], r[0])
		}
	}
	for _, node := range nodes {
		if !got[node] {
			p.add(name, "no address was learned by %s", node)
		}
	}
}

// nfTry is one row of `faulttool through`: what one address of an answer did.
type nfTry struct {
	round, rcode, addr string
	listed             int // the place of the address in the answer, 0 for one that was only asked to be tried
	port, result       string
	ms                 int // from the answer to the result
}

// nfTries reads the seven fields of a row of `faulttool through`, behind the script's own.
func nfTries(p *problems, name, file string, f []string) (nfTry, bool) {
	if len(f) == 7 {
		listed, e1 := strconv.Atoi(f[3])
		ms, e2 := strconv.Atoi(f[6])
		if e1 == nil && e2 == nil {
			return nfTry{round: f[0], rcode: f[1], addr: f[2], listed: listed, port: f[4], result: f[5], ms: ms}, true
		}
	}
	p.add(name, "a row of %s is not one of the through tool: %q", file, strings.Join(f, " "))
	return nfTry{}, false
}

// nfProxy is the proxy address of a node: the second of its addresses.
func nfProxy(l *labRun, node string) string {
	addrs := strings.Split(l.m["ADDR_"+node], ",")
	if len(addrs) < 2 {
		return ""
	}
	return addrs[1]
}

// nfLoc is the rows of loc.tsv by the node asked.
func nfLoc(p *problems, name string, l *labRun) map[string][]nfTry {
	got := map[string][]nfTry{}
	for _, r := range l.d.rows("adopt/" + name + "/loc.tsv") {
		if len(r) < 1 {
			p.add(name, "a row of loc.tsv is empty")
			continue
		}
		if t, ok := nfTries(p, name, "loc.tsv", r[1:]); ok {
			got[r[0]] = append(got[r[0]], t)
		}
	}
	return got
}

// judgeNFSite: the redirected name asked from each node is answered with the site's own address and nothing else. This old
// panel can publish no list of the names that may never be proxied, and a node without one treats every name as one (D42): every
// Redirect answers the site, on a new node as on an old one. The owner's nodes hold no catalogue either, so it is what they do
// after the night. A proxy address here would be a location that works where the night promises none.
func judgeNFSite(p *problems, name string, l *labRun, nodes []string) {
	loc := nfLoc(p, name, l)
	for _, node := range nodes {
		t := loc[node]
		if len(t) != 1 || t[0].rcode != "NOERROR" || t[0].listed != 1 || t[0].addr != adoptAllowed {
			p.add(name, "the redirected name asked from %s was answered %v, want the site's %s alone", node, t, adoptAllowed)
		}
	}
}

// judgeNFPeer: from dials to each node of dials and each of those nodes reaches the other's listener.
func judgeNFPeer(p *problems, name string, l *labRun, dials []string) {
	rows := map[string]bool{}
	for _, r := range l.d.rows("adopt/" + name + "/peer.tsv") {
		if len(r) == 3 {
			rows[r[0]+" "+r[1]] = true
		}
	}
	other := map[string]string{"node1": "node2", "node2": "node1"}
	for _, node := range adoptNodeNames {
		if !rows[node+" reach"] {
			p.add(name, "%s does not reach the pair's listener of %s on port 9444", node, other[node])
		}
	}
	for _, node := range dials {
		if !rows[node+" out"] || !rows[other[node]+" in"] {
			p.add(name, "the pair's link from %s to %s is not up", node, other[node])
		}
	}
}

func judgeNFCounters(p *problems, name string, l *labRun) {
	free := map[string]int{}
	for _, r := range l.d.rows("adopt/" + name + "/dns.tsv") {
		if len(r) == 7 && r[2] == "free" && r[5] != "FAIL" {
			free[r[1]]++
		}
	}
	got := map[string]bool{}
	for _, r := range l.d.rows("adopt/" + name + "/counters.tsv") {
		if len(r) != 5 {
			p.add(name, "a row of counters.tsv has %d fields", len(r))
			continue
		}
		got[r[0]] = true
		if !strings.HasPrefix(r[1], "2") || !strings.HasPrefix(r[3], "2") {
			p.add(name, "the old panel answered the free DNS counters of %s with %s and %s", r[0], r[1], r[3])
			continue
		}
		before, e1 := strconv.Atoi(r[2])
		after, e2 := strconv.Atoi(r[4])
		asked := nfCounted + free[r[0]]
		if e1 != nil || e2 != nil || after-before < asked {
			p.add(name, "the free DNS counters of %s did not reach the old panel: %s before, %s after, and at least %d were asked", r[0], r[2], r[4], asked)
		}
	}
	for _, node := range adoptNodeNames {
		if !got[node] {
			p.add(name, "the free DNS counters of %s were not read", node)
		}
	}
}

// judgeNFAnalytics is judgeAdoptAnalytics over the customer's questions asked at or after since: those of the free address
// are of no customer.
func judgeNFAnalytics(p *problems, name string, l *labRun, since float64) {
	var dns [][]string
	for _, r := range l.d.rows("adopt/" + name + "/dns.tsv") {
		if len(r) != 7 || r[2] == "free" {
			continue
		}
		if t, err := strconv.ParseFloat(r[0], 64); err == nil && t >= since {
			dns = append(dns, r)
		}
	}
	judgeAdoptAnalytics(p, adoptCase{name: name}, dns, l.d.rows("adopt/"+name+"/ch.tsv"))
}

func judgeNFPolicy(p *problems, name string, l *labRun) {
	judgeAdoptPolicy(p, adoptCase{name: name}, l.d.rows("adopt/"+name+"/policy.tsv"))
}

// judgeNFUpgrade: the upgrade or the way back of one node ended well, that node runs the build want, the other one was not
// touched, both nodes answered as the case allows, the panel holds both and every answered question, and the node's state
// and the questions asked once are as they must be at every time of asked. env says what the node is held against; oldSHA
// is the binary the nodes started with.
func judgeNFUpgrade(p *problems, c nfCase, l *labRun, exitFact string, want nfBuild, env nfEnvCheck, oldSHA string, asked []string) map[string]string {
	facts := nfFacts(l, c.name)
	if facts[exitFact] != "0" {
		p.add(c.name, "%s is %q: the run of %s on the node failed", exitFact, facts[exitFact], exitFact)
	}
	other := "node1"
	if c.down == "node1" {
		other = "node2"
	}
	judgeNFState(p, c.name, c.down, "after", facts, want)
	judgeNFState(p, c.name, other, "after", facts, nfBuildOf(facts, other, "before"))
	// The kit wants both version files at the new number after an upgrade, and a missing node.running reads as the floor.
	if floor, named := facts[c.down+"_after_floor"], facts[c.down+"_after_named"]; !env.back && (floor != want.version || named != want.version) {
		p.add(c.name, "after the upgrade %s has floor %q and node.running %q, want %q in both", c.down, floor, named, want.version)
	}
	judgeNFDNS(p, c, l, facts)
	judgeNFFree(p, c.name, l)
	judgeNFViews(p, c.name, l, facts, "after")
	judgeNFAnalytics(p, c.name, l, 0)
	judgeNFEnv(p, c.name, c.down, l, env)
	judgeNFAsks(p, c.name, l, facts, oldSHA, asked)
	judgeNFCold(p, c.name, l, asked)
	judgeNFBlock(p, c.name, l, asked)
	return facts
}

// judgeNFBack is judgeNFUpgrade of a way back of node2 to the old build, held against the node as it was before the upgrade,
// which is the case before; and what it then learns and takes, and the floor, which stays at the number that was left.
func judgeNFBack(p *problems, c, before nfCase, l *labRun, old nfBuild, dirs nfDirs, floor string, asked []string) {
	env := nfEnvCheck{base: before.name, dirs: dirs, back: true, journal: true}
	facts := judgeNFUpgrade(p, c, l, "rollback_exit", old, env, old.sha, asked)
	judgeNFLearn(p, c.name, l, []string{"node2"})
	if v := facts["node2_after_floor"]; floor == "" || v != floor {
		p.add(c.name, "the floor of node2 is %q after the way back, want %q as the kit expects", v, floor)
	}
	judgeNFPolicy(p, c.name, l)
}

// judgeNFCutUpgrade: the upgrade that was killed while it started the units left node2 with the new binaries, the old
// version numbers and ctrlz-block down, and the DNS answered all the same. It returns the number that was cut and the floor
// the node had, which the cut did not reach.
func judgeNFCutUpgrade(p *problems, l *labRun, old nfBuild, says string) (version, floor string) {
	c := nfCutUpgrade
	facts := nfFacts(l, c.name)
	if facts["cut"] != "yes" {
		p.add(c.name, "the upgrade was not at the start of its units when it was killed (%q): the way back that follows is not one from a cut", facts["cut"])
	}
	if v := facts["upgrade_exit"]; v == "" || v == "0" {
		p.add(c.name, "upgrade_exit is %q: the upgrade was not cut", v)
	}
	floor = facts["node2_before_floor"]
	if floor == "" || facts["node2_cut_floor"] != floor || facts["node2_cut_running"] != old.version {
		p.add(c.name, "the cut left node2 with floor %q and running %q, want %q and %q: the versions are written last",
			facts["node2_cut_floor"], facts["node2_cut_running"], floor, old.version)
	}
	got := nfBuildOf(facts, "node2", "cut")
	if sha, verify := facts["bundle_sha"], facts["bundle_verify"]; len(sha) != 64 || len(verify) != 64 || got.sha != sha || got.verify != verify || got.says != says {
		p.add(c.name, "the cut left node2 without the new binaries: ctrlz-node %q, ctrlz-verify %q, which says %q", got.sha, got.verify, got.says)
	}
	if v := facts["node2_cut_down"]; v != "ctrlz-block," {
		p.add(c.name, "the units of node2 that are not active after the cut are %q, want ctrlz-block alone", v)
	}
	judgeNFState(p, c.name, "node1", "after", facts, nfBuildOf(facts, "node1", "before"))
	judgeNFDNS(p, c, l, facts)
	judgeNFFree(p, c.name, l)
	judgeNFAnalytics(p, c.name, l, 0)
	return facts["version"], floor
}

func judgeNodesFirst(l *labRun) []string {
	var p problems

	features := nfFacts(l, "features")
	if features["free"] != "on" || features["learning"] != "on" {
		p.add("features", "free DNS (%q) and address learning (%q) were not both turned on in the old panel", features["free"], features["learning"])
	}
	if v := nfFacts(l, "blockpage")["page"]; v != "on" {
		p.add("blockpage", "the old panel did not turn the block page on for both nodes (%q)", v)
	}

	// node2 as the live nodes are, upgraded. The old build is what this case found before it, the new one what it left.
	bare := nfFacts(l, nfBareUpgrade.name)
	old := nfBuild{version: bare["old_version"], sha: bare["node2_before_sha"], verify: bare["node2_before_verify"], says: bare["node2_before_says"]}
	says := bare["node2_after_says"]
	// built is the new build under the number of a case.
	built := func(facts map[string]string) nfBuild {
		return nfBuild{version: facts["version"], sha: facts["bundle_sha"], verify: facts["bundle_verify"], says: says}
	}
	v0 := bare["version"]
	if old.version == "" || v0 == "" || old.version == v0 || bare["bundle_sha"] == old.sha || says == "" || says == old.says {
		p.add(nfBareUpgrade.name, "the release %q does not differ from the old %q in number, binary and the version it says (%q, old %q)",
			v0, old.version, says, old.says)
	}
	for _, node := range adoptNodeNames {
		judgeNFState(&p, nfBareUpgrade.name, node, "before", bare, old)
	}
	judgeNFUpgrade(&p, nfBareUpgrade, l, "upgrade_exit", built(bare),
		nfEnvCheck{base: nfBareUpgrade.name, dirs: nfDirs{added: []string{nfStore(v0), nfUpgradeDir}}, journal: true,
			kept: []string{old.version, v0}}, old.sha, nfWhens)
	judgeNFBack(&p, nfBareRollback, nfBareUpgrade, l, old, nfDirs{added: []string{nfUpgradeDir}}, v0, nfWhens)
	// What the new release's units did since their upgrade, up to the way back: its stop clears the counts.
	judgeNFState(&p, nfBareRollback.name, "node2", "before", nfFacts(l, nfBareRollback.name), built(bare))

	location := nfFacts(l, "location")
	if location["config_stored"] != "yes" || location["exit_probed"] != "yes" {
		p.add("location", "the old panel did not store the location (%q) or no node probed its exit (%q)", location["config_stored"], location["exit_probed"])
	}
	// Before the catalogue: the nodes hold none, as the owner's, and hold the redirect rule, as their answer by the rule added
	// after it says.
	judgeNFPolicy(&p, "location", l)
	judgeNFSite(&p, "location", l, adoptNodeNames)
	if v := nfFacts(l, "catalogue")["loaded"]; v != "yes" {
		p.add("catalogue", "the nodes did not load the lab's catalogue (%q): the new build's limits are not met with one", v)
	}

	// Both nodes old.
	before := nfFacts(l, nfBefore.name)
	judgeNFDNS(&p, nfBefore, l, before)
	judgeNFViews(&p, nfBefore.name, l, before, "before")
	judgeNFFree(&p, nfBefore.name, l)
	judgeNFLearn(&p, nfBefore.name, l, adoptNodeNames)
	judgeNFSite(&p, nfBefore.name, l, adoptNodeNames)
	for _, node := range adoptNodeNames {
		judgeNFState(&p, nfBefore.name, node, "before", before, old)
	}

	// node2 new.
	up2 := nfFacts(l, nfUpgrade2.name)
	v1 := up2["version"]
	if v1 == "" || v1 == v0 {
		p.add(nfUpgrade2.name, "the upgrade used %q, and the floor refuses %q a second time", v1, v0)
	}
	for _, node := range adoptNodeNames {
		judgeNFState(&p, nfUpgrade2.name, node, "before", up2, old)
	}
	judgeNFUpgrade(&p, nfUpgrade2, l, "upgrade_exit", built(up2),
		nfEnvCheck{base: nfUpgrade2.name, dirs: nfDirs{added: []string{nfStore(v1)}}, journal: true,
			kept: []string{old.version, v1}}, old.sha, nfWhens)

	mixed := nfFacts(l, nfMixed.name)
	judgeNFState(&p, nfMixed.name, "node1", "now", mixed, old)
	judgeNFState(&p, nfMixed.name, "node2", "now", mixed, built(up2))
	judgeNFDNS(&p, nfMixed, l, mixed)
	judgeNFViews(&p, nfMixed.name, l, mixed, "now")
	judgeNFPolicy(&p, nfMixed.name, l)
	judgeNFFree(&p, nfMixed.name, l)
	judgeNFCounters(&p, nfMixed.name, l)
	judgeNFLearn(&p, nfMixed.name, l, adoptNodeNames)
	judgeNFAnalytics(&p, nfMixed.name, l, 0)
	// The old node1 refuses a grant the new node2 forwards for the global pair (the kit's README), but with every redirect
	// answering the site there is none to forward: only the dial from node2 to node1 is judged here.
	judgeNFSite(&p, nfMixed.name, l, adoptNodeNames)
	judgeNFPeer(&p, nfMixed.name, l, []string{"node2"})

	// node2 taken back by the new bundle's rollback, and rebooted on the old build.
	judgeNFBack(&p, nfRollback, nfUpgrade2, l, old, nfDirs{}, v1, nfWhens)
	// The same for the mixed pair's hold.
	judgeNFState(&p, nfRollback.name, "node2", "before", nfFacts(l, nfRollback.name), built(up2))
	back := nfFacts(l, nfRebootBack.name)
	judgeNFDNS(&p, nfRebootBack, l, back)
	for _, node := range adoptNodeNames {
		judgeNFState(&p, nfRebootBack.name, node, "after", back, old)
	}
	judgeNFViews(&p, nfRebootBack.name, l, back, "after")
	judgeNFFree(&p, nfRebootBack.name, l)
	judgeNFPolicy(&p, nfRebootBack.name, l)
	// The journal of a boot is not the kit's to judge.
	judgeNFEnv(&p, nfRebootBack.name, "node2", l, nfEnvCheck{base: nfUpgrade2.name, back: true})
	judgeNFAnalytics(&p, nfRebootBack.name, l, nfSeconds(&p, nfRebootBack.name, back, "node_back"))

	// An upgrade cut in the middle, and the way back from there. Nothing was asked of the node between the two: ctrlz-block
	// was down.
	v2, floor := judgeNFCutUpgrade(&p, l, old, says)
	if v2 == v1 || v2 == "" {
		p.add(nfCutUpgrade.name, "the cut upgrade used %q, and the floor refuses %q a second time", v2, v1)
	}
	judgeNFBack(&p, nfCutRollback, nfCutUpgrade, l, old, nfDirs{}, floor, []string{"after"})

	// And upgraded again, with the number the cut upgrade did not get to write.
	again := nfFacts(l, nfAgain.name)
	if again["version"] != v2 {
		p.add(nfAgain.name, "the upgrade after the cut used %q, want the cut one's %q: the cut wrote no floor", again["version"], v2)
	}
	judgeNFUpgrade(&p, nfAgain, l, "upgrade_exit", built(again),
		nfEnvCheck{base: nfAgain.name, dirs: nfDirs{added: []string{nfStore(v2)}}, journal: true,
			kept: []string{old.version, v2}}, old.sha, nfWhens)
	up1 := nfFacts(l, nfUpgrade1.name)
	judgeNFUpgrade(&p, nfUpgrade1, l, "upgrade_exit", built(up1),
		nfEnvCheck{base: nfUpgrade1.name, dirs: nfDirs{added: []string{nfStore(up1["version"]), nfUpgradeDir}}, journal: true,
			kept: []string{old.version, up1["version"]}}, old.sha, nfWhens)

	both := nfFacts(l, nfBothNew.name)
	judgeNFState(&p, nfBothNew.name, "node1", "now", both, built(up1))
	judgeNFState(&p, nfBothNew.name, "node2", "now", both, built(again))
	judgeNFDNS(&p, nfBothNew, l, both)
	judgeNFViews(&p, nfBothNew.name, l, both, "now")
	judgeNFPolicy(&p, nfBothNew.name, l)
	judgeNFFree(&p, nfBothNew.name, l)
	judgeNFCounters(&p, nfBothNew.name, l)
	judgeNFLearn(&p, nfBothNew.name, l, adoptNodeNames)
	judgeNFAnalytics(&p, nfBothNew.name, l, 0)
	judgeNFSite(&p, nfBothNew.name, l, adoptNodeNames)
	judgeNFPeer(&p, nfBothNew.name, l, adoptNodeNames)
	// With both nodes new, a probe of the location is a new release's.
	was, e1 := strconv.Atoi(both["exit_before"])
	is, e2 := strconv.Atoi(both["exit_after"])
	if e1 != nil || e2 != nil || is <= was {
		p.add(nfBothNew.name, "the lab's exit had counted %q probes of port 80 before the case and %q after it: the new release does not probe the location's exit",
			both["exit_before"], both["exit_after"])
	}

	// The reboot with the panel stopped.
	reboot := nfFacts(l, nfReboot.name)
	for _, k := range []string{"hub_down", "hub_down_after"} {
		if reboot[k] != "closed" {
			p.add(nfReboot.name, "%s is %q: the panel was not stopped, so the reboot proves nothing", k, reboot[k])
		}
	}
	judgeNFDNS(&p, nfReboot, l, reboot)
	// And for the hold with both nodes new, which the reboot would otherwise clear from node2's counts.
	judgeNFState(&p, nfReboot.name, "node2", "before", reboot, built(again))
	judgeNFState(&p, nfReboot.name, "node1", "after", reboot, built(up1))
	judgeNFState(&p, nfReboot.name, "node2", "after", reboot, built(again))
	judgeNFSite(&p, nfReboot.name, l, []string{"node2"})
	judgeNFFree(&p, nfReboot.name, l, "node2")
	judgeNFViews(&p, nfReboot.name, l, reboot, "after")
	judgeNFPolicy(&p, nfReboot.name, l)
	// What node2 answered with the panel stopped is on its disk until the panel is back.
	judgeNFAnalytics(&p, nfReboot.name, l, nfSeconds(&p, nfReboot.name, reboot, "node_back"))
	return p
}

// nfFiles are the files the judge reads, each with the function of the script that writes it.
func nfFiles() []requiredFile {
	var out []requiredFile
	add := func(file, by string, cases ...nfCase) {
		for _, c := range cases {
			out = append(out, requiredFile{Path: "adopt/" + c.name + "/" + file, Written: by})
		}
	}
	location := nfCase{name: "location"}
	add("facts.txt", "nf_case", nfCase{name: "features"}, location, nfCase{name: "catalogue"}, nfCase{name: "blockpage"})
	add("loc.tsv", "nf_loc", location)
	add("policy.tsv", "nf_policy", location)
	all := []nfCase{nfBareUpgrade, nfBareRollback, nfBefore, nfUpgrade2, nfMixed, nfRollback, nfRebootBack, nfCutUpgrade,
		nfCutRollback, nfAgain, nfUpgrade1, nfBothNew, nfReboot}
	add("facts.txt", "nf_case", all...)
	add("dns.tsv", "nf_end", all...)
	add("free.tsv", "nf_free", all...)
	add("learn.tsv", "nf_learn", nfBareRollback, nfBefore, nfMixed, nfRollback, nfCutRollback, nfBothNew)
	add("loc.tsv", "nf_loc", nfBefore, nfMixed, nfBothNew, nfReboot)
	add("policy.tsv", "nf_policy", nfBareRollback, nfMixed, nfRollback, nfRebootBack, nfCutRollback, nfBothNew, nfReboot)
	for _, c := range all {
		if c != nfBefore {
			add("ch.tsv", "adopt_analytics", c)
		}
	}
	add("counters.tsv", "nf_counters", nfMixed, nfBothNew)
	add("peer.tsv", "nf_peer", nfMixed, nfBothNew)
	changes := []nfCase{nfBareUpgrade, nfBareRollback, nfUpgrade2, nfRollback, nfCutRollback, nfAgain, nfUpgrade1}
	add("env.tsv", "nf_env", changes...)
	add("env.tsv", "nf_env", nfRebootBack, nfCutUpgrade)
	add("asks.tsv", "nf_ask_names", changes...)
	add("cold.tsv", "nf_ask_proxy", changes...)
	add("bp.tsv", "nf_block", changes...)
	return out
}

func init() {
	registerScenario(scenario{
		Word: "nodesfirst",
		Steps: []string{"boot", "canary-start", "install-panel", "install-nodes", "features", "xray", "blockpage", "bare-upgrade-node2",
			"bare-rollback-node2", "location", "catalogue", "before", "upgrade-node2", "mixed", "rollback-node2", "reboot-rolled-back",
			"cut-upgrade-node2", "cut-rollback-node2", "upgrade-node2-again", "upgrade-node1", "both-new", "reboot-node", "canary-end"},
		Budget:   235 * time.Minute,
		Nodes:    []string{roleNode1, roleNode2},
		Free:     true,
		Files:    nfFiles(),
		Judge:    judgeNodesFirst,
		OldPanel: true,
	})
}
