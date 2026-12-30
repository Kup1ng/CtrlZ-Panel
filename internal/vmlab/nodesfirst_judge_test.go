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
	// nfHeartbeat is the oldest a node's last Heartbeat may be when the script reads it, in seconds.
	nfHeartbeat = 30
)

// nfCase is one case: which node may lose answers, for how long, and what the script asked in it.
type nfCase struct {
	name string
	down string  // the node that may be silent, or none
	gap  float64 // how long it may be, per stream
	back string  // the fact that says when it was back
}

var (
	nfBefore   = nfCase{name: "before"}
	nfUpgrade2 = nfCase{name: "upgrade-2", down: "node2", gap: nfGap, back: "upgrade_done"}
	nfMixed    = nfCase{name: "mixed"}
	nfRollback = nfCase{name: "rollback-2", down: "node2", gap: nfGap, back: "upgrade_done"}
	nfAgain    = nfCase{name: "again-2", down: "node2", gap: nfGap, back: "upgrade_done"}
	nfUpgrade1 = nfCase{name: "upgrade-1", down: "node1", gap: nfGap, back: "upgrade_done"}
	nfBothNew  = nfCase{name: "both-new"}
	nfReboot   = nfCase{name: "reboot", down: "node2", gap: nfRebootGap, back: "node_back"}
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
	want := adoptAllowed
	if r[3] == "blk" {
		want = adoptBlocked
	}
	return r[5] == "NOERROR" && r[6] == want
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
		for _, proto := range adoptProtos {
			for _, kind := range []string{"blk", "ok"} {
				key := node + " " + proto + " " + kind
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
				wrong, late := "", ""
				for _, r := range s {
					total++
					if at(r)-lastAsk > adoptSilence {
						p.add(c.name, "%s was not asked for %.0f s after %.0f", key, at(r)-lastAsk, lastAsk)
					}
					lastAsk = at(r)
					if nfRight(r) {
						if at(r)-lastRight > longest {
							longest, longestAt = at(r)-lastRight, lastRight
						}
						lastRight = at(r)
						continue
					}
					lost++
					if example == "" {
						example = key + " at " + r[0] + ": " + r[5] + " " + r[6]
					}
					if (r[5] == "NOERROR" || r[5] == "NXDOMAIN") && wrong == "" {
						wrong = r[5] + " " + r[6] + " at " + r[0]
					}
					if c.down == node && at(r) > back+nfSettled && late == "" {
						late = r[5] + " " + r[6] + " at " + r[0]
					}
				}
				if c.down != node {
					continue
				}
				if to-lastRight > longest {
					longest, longestAt = to-lastRight, lastRight
				}
				if wrong != "" {
					p.add(c.name, "%s answered without the customer's policy: %s", key, wrong)
				}
				if longest > c.gap {
					p.add(c.name, "%s gave no right answer for %.1f s after %.0f, want at most %.0f s", key, longest, longestAt, c.gap)
				}
				if late != "" {
					p.add(c.name, "%s lost an answer after it was back: %s", key, late)
				}
				if lastRight <= back {
					p.add(c.name, "%s never answered right again after %s", key, c.back)
				}
			}
		}
		if c.down != node && lost != 0 {
			p.add(c.name, "%s, which was not being changed, lost or changed %d of %d answers, the first %s", node, lost, total, example)
		}
	}
}

// judgeNFViews: the old panel has each node's Control stream: a fresh Heartbeat, nothing left to apply, no quarantine, and a
// connection to the hub from its own address.
func judgeNFViews(p *problems, name string, l *labRun, facts map[string]string) {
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
		own, _, _ := strings.Cut(l.m["ADDR_"+node], ",")
		if own == "" || !slices.Contains(strings.Fields(facts["peers"]), own) {
			p.add(name, "the hub holds no connection from %s (%q of %q)", node, own, facts["peers"])
		}
	}
}

// judgeNFState: the facts WHEN of one node say it runs version VERSION with the binary of SHA, with every unit of the kit's
// list active and no restart by systemd.
func judgeNFState(p *problems, name, node, when string, facts map[string]string, version, sha string) {
	key := node + "_" + when + "_"
	if v := facts[key+"running"]; version == "" || v != version {
		p.add(name, "%s runs %q, want %q", node, v, version)
	}
	if v := facts[key+"sha"]; len(sha) != 64 || v != sha {
		p.add(name, "%s holds the ctrlz-node %q, want %q", node, v, sha)
	}
	if facts[key+"down"] != "none" {
		p.add(name, "%s has units that are not active: %q", node, facts[key+"down"])
	}
	if facts[key+"restarts"] != "0" {
		p.add(name, "systemd restarted a unit of %s %q times", node, facts[key+"restarts"])
	}
}

// judgeNFFree: free DNS answers on each node's free address.
func judgeNFFree(p *problems, name string, l *labRun) {
	got := map[string]bool{}
	for _, r := range l.d.rows("adopt/" + name + "/free.tsv") {
		if len(r) == 3 && r[1] == "NOERROR" && r[2] == adoptAllowed {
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

// judgeNFLearn: the DoH question from a new address was answered, and the panel then lists the address.
func judgeNFLearn(p *problems, name string, l *labRun) {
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
	for _, node := range adoptNodeNames {
		if !got[node] {
			p.add(name, "no address was learned by %s", node)
		}
	}
}

// nfLoc is the rows of loc.tsv by "ask connect": rcode, answer and what the proxy of connect did.
func nfLoc(p *problems, name string, l *labRun) map[string][]string {
	got := map[string][]string{}
	for _, r := range l.d.rows("adopt/" + name + "/loc.tsv") {
		if len(r) != 5 {
			p.add(name, "a row of loc.tsv has %d fields", len(r))
			continue
		}
		got[r[0]+" "+r[1]] = r[2:]
	}
	return got
}

// judgeNFThrough: a redirected name asked from ask was answered with a node's proxy and went through the location's exit at
// the proxy of connect.
func judgeNFThrough(p *problems, name string, l *labRun, loc map[string][]string, ask, connect string) {
	v := loc[ask+" "+connect]
	if len(v) != 3 {
		p.add(name, "the location was not asked from %s to %s", ask, connect)
		return
	}
	addrs := strings.Split(l.m["ADDR_node1"]+","+l.m["ADDR_node2"], ",")
	if v[0] != "NOERROR" || !slices.Contains(addrs, v[1]) {
		p.add(name, "the redirected name asked from %s was answered %s %s, not with a node's proxy: the location does not work", ask, v[0], v[1])
		return
	}
	if v[2] != "exit" {
		how := "the redirected name did not go through the location's exit at the proxy of " + connect
		if ask != connect {
			how = "the grant of " + ask + " never reached " + connect + ": the pair's link does not work from " + ask + " to " + connect
		}
		p.add(name, "%s", how)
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
	got := map[string]bool{}
	for _, r := range l.d.rows("adopt/" + name + "/counters.tsv") {
		if len(r) != 3 {
			p.add(name, "a row of counters.tsv has %d fields", len(r))
			continue
		}
		before, e1 := strconv.Atoi(r[1])
		after, e2 := strconv.Atoi(r[2])
		if e1 != nil || e2 != nil || after <= before {
			p.add(name, "the free DNS counters of %s did not reach the old panel: %s before, %s after", r[0], r[1], r[2])
		}
		got[r[0]] = true
	}
	for _, node := range adoptNodeNames {
		if !got[node] {
			p.add(name, "the free DNS counters of %s were not read", node)
		}
	}
}

// judgeNFAnalytics is judgeAdoptAnalytics over the questions asked at or after since.
func judgeNFAnalytics(p *problems, name string, l *labRun, since float64) {
	var dns [][]string
	for _, r := range l.d.rows("adopt/" + name + "/dns.tsv") {
		if len(r) != 7 {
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

// judgeNFUpgrade: the upgrade or the way back of one node ended well, that node runs the wanted build, the other one was not
// touched, and both nodes answered as the case allows.
func judgeNFUpgrade(p *problems, c nfCase, l *labRun, exitFact string, version, sha string) map[string]string {
	facts := nfFacts(l, c.name)
	if facts[exitFact] != "0" {
		p.add(c.name, "%s is %q: the run of %s on the node failed", exitFact, facts[exitFact], exitFact)
	}
	other := "node1"
	if c.down == "node1" {
		other = "node2"
	}
	judgeNFState(p, c.name, c.down, "after", facts, version, sha)
	judgeNFState(p, c.name, other, "after", facts, facts[other+"_before_running"], facts[other+"_before_sha"])
	judgeNFDNS(p, c, l, facts)
	judgeNFFree(p, c.name, l)
	return facts
}

func judgeNodesFirst(l *labRun) []string {
	var p problems

	features := nfFacts(l, "features")
	if features["free"] != "on" || features["learning"] != "on" {
		p.add("features", "free DNS (%q) and address learning (%q) were not both turned on in the old panel", features["free"], features["learning"])
	}
	location := nfFacts(l, "location")
	if location["config_stored"] != "yes" || location["exit_probed"] != "yes" {
		p.add("location", "the old panel did not store the location (%q) or no node probed its exit (%q)", location["config_stored"], location["exit_probed"])
	}

	// Both nodes old.
	before := nfFacts(l, nfBefore.name)
	judgeNFDNS(&p, nfBefore, l, before)
	judgeNFViews(&p, nfBefore.name, l, before)
	judgeNFFree(&p, nfBefore.name, l)
	judgeNFLearn(&p, nfBefore.name, l)
	loc := nfLoc(&p, nfBefore.name, l)
	for _, node := range adoptNodeNames {
		if v := loc[node+" "+node]; len(v) != 3 || v[0] != "NOERROR" || v[1] != adoptAllowed {
			p.add(nfBefore.name, "before the upgrade %s answered the redirected name %v, want the site's %s: without the fault of D199 the after proves nothing", node, v, adoptAllowed)
		}
	}
	for _, node := range adoptNodeNames {
		judgeNFState(&p, nfBefore.name, node, "before", before, before[node+"_before_floor"], before["node1_before_sha"])
	}

	// node2 new. The old build's version and binary are what this case found before it upgraded.
	up2 := nfFacts(l, nfUpgrade2.name)
	oldVersion, v1, newSHA := up2["old_version"], up2["version"], up2["bundle_sha"]
	oldSHA := up2["node2_before_sha"]
	if oldVersion == "" || v1 == "" || oldVersion == v1 || newSHA == oldSHA {
		p.add(nfUpgrade2.name, "the release %q does not differ from the old %q in number and binary", v1, oldVersion)
	}
	judgeNFState(&p, nfUpgrade2.name, "node2", "before", up2, oldVersion, oldSHA)
	judgeNFState(&p, nfUpgrade2.name, "node1", "before", up2, oldVersion, oldSHA)
	judgeNFUpgrade(&p, nfUpgrade2, l, "upgrade_exit", v1, newSHA)

	mixed := nfFacts(l, nfMixed.name)
	judgeNFState(&p, nfMixed.name, "node1", "now", mixed, oldVersion, oldSHA)
	judgeNFState(&p, nfMixed.name, "node2", "now", mixed, v1, newSHA)
	judgeNFDNS(&p, nfMixed, l, mixed)
	judgeNFViews(&p, nfMixed.name, l, mixed)
	judgeNFPolicy(&p, nfMixed.name, l)
	judgeNFFree(&p, nfMixed.name, l)
	judgeNFCounters(&p, nfMixed.name, l)
	judgeNFLearn(&p, nfMixed.name, l)
	judgeNFAnalytics(&p, nfMixed.name, l, 0)
	// The new node serves the location; the old one still answers the site, and it refuses the new one's grant for the global
	// pair (the kit's README), so only the dial from node2 to node1 is judged here.
	judgeNFThrough(&p, nfMixed.name, l, nfLoc(&p, nfMixed.name, l), "node2", "node2")
	judgeNFPeer(&p, nfMixed.name, l, []string{"node2"})

	// node2 taken back by the new bundle's rollback: it runs the old build, and the floor stays at the new number.
	back := judgeNFUpgrade(&p, nfRollback, l, "rollback_exit", oldVersion, oldSHA)
	if back["node2_after_floor"] != v1 {
		p.add(nfRollback.name, "the floor of node2 is %q after the way back, want %q as the kit expects", back["node2_after_floor"], v1)
	}
	judgeNFPolicy(&p, nfRollback.name, l)

	// And upgraded again, with the next number of the same build.
	again := nfFacts(l, nfAgain.name)
	v2, sha2 := again["version"], again["bundle_sha"]
	if v2 == v1 || v2 == "" {
		p.add(nfAgain.name, "the second upgrade used %q, and the floor refuses %q a second time", v2, v1)
	}
	judgeNFUpgrade(&p, nfAgain, l, "upgrade_exit", v2, sha2)
	up1 := nfFacts(l, nfUpgrade1.name)
	judgeNFUpgrade(&p, nfUpgrade1, l, "upgrade_exit", up1["version"], up1["bundle_sha"])

	both := nfFacts(l, nfBothNew.name)
	judgeNFState(&p, nfBothNew.name, "node1", "now", both, up1["version"], up1["bundle_sha"])
	judgeNFState(&p, nfBothNew.name, "node2", "now", both, v2, sha2)
	judgeNFDNS(&p, nfBothNew, l, both)
	judgeNFViews(&p, nfBothNew.name, l, both)
	judgeNFPolicy(&p, nfBothNew.name, l)
	judgeNFFree(&p, nfBothNew.name, l)
	judgeNFCounters(&p, nfBothNew.name, l)
	judgeNFLearn(&p, nfBothNew.name, l)
	judgeNFAnalytics(&p, nfBothNew.name, l, 0)
	bothLoc := nfLoc(&p, nfBothNew.name, l)
	for _, a := range adoptNodeNames {
		for _, b := range adoptNodeNames {
			judgeNFThrough(&p, nfBothNew.name, l, bothLoc, a, b)
		}
	}
	judgeNFPeer(&p, nfBothNew.name, l, adoptNodeNames)

	// The reboot with the panel stopped.
	reboot := nfFacts(l, nfReboot.name)
	for _, k := range []string{"hub_down", "hub_down_after"} {
		if reboot[k] != "closed" {
			p.add(nfReboot.name, "%s is %q: the panel was not stopped, so the reboot proves nothing", k, reboot[k])
		}
	}
	judgeNFDNS(&p, nfReboot, l, reboot)
	judgeNFState(&p, nfReboot.name, "node2", "after", reboot, v2, sha2)
	judgeNFThrough(&p, nfReboot.name, l, nfLoc(&p, nfReboot.name, l), "node2", "node2")
	judgeNFFree(&p, nfReboot.name, l)
	judgeNFViews(&p, nfReboot.name, l, reboot)
	judgeNFPolicy(&p, nfReboot.name, l)
	// What node2 answered with the panel stopped is on its disk until the panel is back.
	judgeNFAnalytics(&p, nfReboot.name, l, nfSeconds(&p, nfReboot.name, reboot, "node_back"))
	return p
}

// nfFiles are the files the judge reads, each with the function of the script that writes it.
func nfFiles() []requiredFile {
	var out []requiredFile
	add := func(name, file, by string) {
		out = append(out, requiredFile{Path: "adopt/" + name + "/" + file, Written: by})
	}
	add("features", "facts.txt", "nf_case")
	add("location", "facts.txt", "nf_case")
	for _, c := range []nfCase{nfBefore, nfUpgrade2, nfMixed, nfRollback, nfAgain, nfUpgrade1, nfBothNew, nfReboot} {
		add(c.name, "facts.txt", "nf_case")
		add(c.name, "dns.tsv", "nf_end")
		add(c.name, "free.tsv", "nf_free")
	}
	for _, c := range []nfCase{nfBefore, nfMixed, nfBothNew} {
		add(c.name, "learn.tsv", "nf_learn")
	}
	for _, c := range []nfCase{nfBefore, nfMixed, nfBothNew, nfReboot} {
		add(c.name, "loc.tsv", "nf_loc")
	}
	for _, c := range []nfCase{nfMixed, nfRollback, nfBothNew, nfReboot} {
		add(c.name, "policy.tsv", "nf_policy")
	}
	for _, c := range []nfCase{nfMixed, nfBothNew, nfReboot} {
		add(c.name, "ch.tsv", "adopt_analytics")
	}
	for _, c := range []nfCase{nfMixed, nfBothNew} {
		add(c.name, "counters.tsv", "nf_counters")
		add(c.name, "peer.tsv", "nf_peer")
	}
	return out
}

func init() {
	registerScenario(scenario{
		Word: "nodesfirst",
		Steps: []string{"boot", "canary-start", "install-panel", "install-nodes", "features", "location", "before", "upgrade-node2",
			"mixed", "rollback-node2", "upgrade-node2-again", "upgrade-node1", "both-new", "reboot-node", "canary-end"},
		Budget:   210 * time.Minute,
		Nodes:    []string{roleNode1, roleNode2},
		Free:     true,
		Files:    nfFiles(),
		Judge:    judgeNodesFirst,
		OldPanel: true,
	})
}
