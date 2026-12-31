package vmlab

// What the judge of the one-time scenario `kitback` (scripts/vmlab/steps-kitback.sh) holds the run to. A case is believed when
// the kit's own rollback-real.sh ended OK for it with no finding of the kit's node check, the node runs bundle 5 again with every
// unit up and not restarted, bundle 6's upgrade units off and nothing of the way back left behind, and the other node lost no
// answer all the while.

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// kbNodeCommit is the public snapshot of the Node commit of the night's bundle (fe66b1e): a run over another build says nothing
// about the night.
const kbNodeCommit = "0067e92251a07d426affc8a0372b9635c9d1c448"

// kbDirsOfTheLab is the one finding the lab itself causes, in a case whose upgrade completes. rollback-real.sh takes its
// baselines with bundle 6 already in the store, while the night takes them before the ship, so the after-upgrade check misses
// that directory among the new ones. The line is compared whole: any other change it lists is a real one.
const kbDirsOfTheLab = "GATE_FAIL E DIRS_DIFF: the changed directories are not the expected ones: > " + nfUpgradeDir + ";"

// kbCase is one run of rollback-real.sh: on node, started by hand or by the timer, after a full or a half-applied upgrade.
type kbCase struct{ node, how, what string }

func (c kbCase) name() string { return c.what + "-" + c.how + "-" + c.node }

// kbCases are the four cases in the order of the run: each node has its half case first, which leaves the floor at 5.
func kbCases() []kbCase {
	return []kbCase{
		{node: "node2", how: "manual", what: "half"},
		{node: "node2", how: "timer", what: "full"},
		{node: "node1", how: "timer", what: "half"},
		{node: "node1", how: "manual", what: "full"},
	}
}

func judgeKitback(l *labRun) []string {
	var p problems
	if got := l.m["NODE_COMMIT"]; got != kbNodeCommit {
		p.add("kitback", "the run is of Node commit %q, the night's bundle is of %s", got, kbNodeCommit)
	}
	for _, c := range kbCases() {
		facts := nfFacts(l, c.name())
		judgeKBOutput(&p, c, l.d.read("adopt/"+c.name()+"/rollback-real.out"), facts)
		judgeKBState(&p, c, facts)
		judgeKBUnits(&p, c, l.d.read("adopt/"+c.name()+"/"+c.node+"-after.txt"))
		judgeKBDNS(&p, c, l.d.rows("adopt/"+c.name()+"/dns.tsv"), facts)
	}
	return p
}

// judgeKBOutput: what rollback-real.sh said. The end line alone would do for the kit; the two lines of the way back's own log
// say that it was started as the case says and that it installed bundle 5 and did not merely find the node on it. A finding of
// the node check is a note to rollback-real.sh, which goes on to its end line, and would be a rollback at night.
func judgeKBOutput(p *problems, c kbCase, out string, facts map[string]string) {
	lines := strings.Split(strings.ReplaceAll(out, "\r", ""), "\n")
	if end := "B6_REAL_ROLLBACK_OK " + c.how + " " + c.what; !slices.Contains(lines, end) {
		p.add(c.name(), "the output has no end line %q", end)
	}
	if facts["real_rc"] != "0" {
		p.add(c.name(), "rollback-real.sh ended with status %q", facts["real_rc"])
	}
	mode := "manual"
	if c.how == "timer" {
		mode = "auto"
	}
	start := "ROLLBACK_START mode=" + mode + " "
	if !slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, start) }) {
		p.add(c.name(), "the log of the way back has no line %q", start)
	}
	if !slices.Contains(lines, "ROLLBACK_APPLIED") {
		p.add(c.name(), "the way back installed nothing: its log has no ROLLBACK_APPLIED")
	}
	for _, line := range lines {
		if strings.HasPrefix(line, "GATE_FAIL ") && !(c.what == "full" && line == kbDirsOfTheLab) {
			p.add(c.name(), "the kit's node check has a finding: %q", line)
		}
	}
}

// judgeKBState: the node before and after, the units of both nodes, and what the kit's way back may leave behind.
func judgeKBState(p *problems, c kbCase, facts map[string]string) {
	before, after := c.node+"_before_", c.node+"_after_"
	// The second case of a node starts on what the first left; kb_fresh takes that away, or the case is not the night's.
	if facts["fresh_left"] != "0" {
		p.add(c.name(), "the case did not start as an untouched node: %q things that bundle 6 adds were there", facts["fresh_left"])
	}
	if facts[before+"floor"] != "5" || facts[before+"running"] != "5" {
		p.add(c.name(), "the case did not start on bundle 5: floor %q, running %q", facts[before+"floor"], facts[before+"running"])
	}
	// A completed upgrade leaves the floor at 6 and node.running says 5; a half-applied one never wrote either.
	floor := "5"
	if c.what == "full" {
		floor = "6"
	}
	if facts[after+"running"] != "5" || facts[after+"floor"] != floor {
		p.add(c.name(), "%s is not on bundle 5 as this case leaves it: running %q (want 5), floor %q (want %s)",
			c.node, facts[after+"running"], facts[after+"floor"], floor)
	}
	for _, k := range []string{"sha", "verify"} {
		if facts[before+k] == "" || facts[after+k] != facts[before+k] {
			p.add(c.name(), "%s of %s is %q after the case and was %q before it", k, c.node, facts[after+k], facts[before+k])
		}
	}
	if facts["bundle_sha"] == "" || facts["bundle_sha"] == facts[before+"sha"] {
		p.add(c.name(), "bundle 6 in the store has no ctrlz-node of its own: %q", facts["bundle_sha"])
	}
	for _, node := range adoptNodeNames {
		if facts[node+"_after_down"] != "none" {
			p.add(c.name(), "a unit of %s is down or ended badly: %q", node, facts[node+"_after_down"])
		}
		// A unit that crashed and was started again reads active and ended well.
		if facts[node+"_after_restarts"] != "0" {
			p.add(c.name(), "systemd restarted a unit of %s %q times", node, facts[node+"_after_restarts"])
		}
		if node != c.node && (facts[node+"_before_sha"] == "" || facts[node+"_after_sha"] != facts[node+"_before_sha"]) {
			p.add(c.name(), "the binary of the other node %s changed: %q, then %q", node, facts[node+"_before_sha"], facts[node+"_after_sha"])
		}
	}
	for _, k := range []string{"left_timers", "left_services", "left_guard_files"} {
		if facts[k] != "0" {
			p.add(c.name(), "the way back left something: %s is %q", k, facts[k])
		}
	}
	if facts["left_guard_armed"] != "no" {
		p.add(c.name(), "the way back left something: the marker of the boot guard is %q", facts["left_guard_armed"])
	}
	if e := facts["left_guard_enabled"]; e == "" || e == "unread" || e == "enabled" {
		p.add(c.name(), "the way back left something: the boot guard's timer is %q", e)
	}
}

// judgeKBUnits: bundle 6's own upgrade units stay installed on a node taken back, where bundle 5's agent can still write the
// request that starts the root one. They are held to the rule of `nodesfirst` on its way back. snapshot is the node's state
// after the case, with a row "upgrade UNIT enabled=X active=Y" for each.
func judgeKBUnits(p *problems, c kbCase, snapshot string) {
	var rows []string
	for _, line := range strings.Split(snapshot, "\n") {
		f := strings.Fields(line)
		if len(f) == 4 && f[0] == "upgrade" {
			// An older systemd says nothing at all of a unit it does not know.
			enabled := cmp.Or(strings.TrimPrefix(f[2], "enabled="), "-")
			active := cmp.Or(strings.TrimPrefix(f[3], "active="), "-")
			rows = append(rows, f[1]+" "+enabled+" "+active)
		}
	}
	judgeNFUpgradeUnits(p, c.name(), c.node, rows, false)
}

// kbStreams are the streams of one node, as "PROTO KIND": those of the plan without a catalogue.
func kbStreams() []string {
	var out []string
	for _, proto := range adoptProtos {
		out = append(out, proto+" blk", proto+" ok")
	}
	return append(out, "free ok")
}

// judgeKBDNS: the other node answers every question of the case right and never falls silent. The node of the case may stand
// still while it is changed (how long is in gaps.txt), but answers no blocked name with its address, and answers right again
// once the case is over.
func judgeKBDNS(p *problems, c kbCase, rows [][]string, facts map[string]string) {
	from, to := nfSeconds(p, c.name(), facts, "from"), nfSeconds(p, c.name(), facts, "to")
	done := nfSeconds(p, c.name(), facts, "done")
	at := func(r []string) float64 { t, _ := strconv.ParseFloat(r[0], 64); return t }
	series := map[string][][]string{}
	for _, r := range rows {
		if len(r) != 7 {
			p.add(c.name(), "a row of dns.tsv has %d fields", len(r))
			return
		}
		series[r[1]+" "+r[2]+" "+r[3]] = append(series[r[1]+" "+r[2]+" "+r[3]], r)
	}
	for _, node := range adoptNodeNames {
		for _, stream := range kbStreams() {
			key := node + " " + stream
			// A question that timed out is written after later ones.
			s := slices.SortedStableFunc(slices.Values(series[key]), func(a, b []string) int { return cmp.Compare(at(a), at(b)) })
			if len(s) == 0 {
				p.add(c.name(), "the prober has no row of %s", key)
				continue
			}
			if node == c.node {
				for _, r := range s {
					if r[3] == "blk" && r[6] == adoptAllowed {
						p.add(c.name(), "%s answered a blocked name without the customer's rule at %s", key, r[0])
						break
					}
				}
				if last := s[len(s)-1]; at(last) < done || !nfRight(last) {
					p.add(c.name(), "%s does not answer right after the case: the last row is at %s, %s %s", key, last[0], last[5], last[6])
				}
				continue
			}
			lost, first, prev, silent := 0, "", from, 0.0
			for _, r := range s {
				t := at(r)
				if t < from || t > to {
					continue
				}
				if !nfRight(r) {
					if lost == 0 {
						first = "at " + r[0] + ": " + r[5] + " " + r[6]
					}
					lost++
				}
				silent, prev = max(silent, t-prev), t
			}
			if lost != 0 {
				p.add(c.name(), "the other node lost an answer: %d of %s, the first %s", lost, key, first)
			}
			if silent = max(silent, to-prev); silent > adoptSilence {
				p.add(c.name(), "the other node lost an answer: %s was silent for %.0f s", key, silent)
			}
		}
	}
}

// kbFiles is the evidence of each case. The judge reads the facts, the output, the prober's rows and the state of the case's
// node after it; the others are for the person who believes it.
func kbFiles() []requiredFile {
	var out []requiredFile
	for _, c := range kbCases() {
		add := func(file, by string) {
			out = append(out, requiredFile{Path: "adopt/" + c.name() + "/" + file, Written: by})
		}
		for _, f := range []string{"facts.txt", "rollback-real.out", "dns.tsv", "gaps.txt", "fresh.txt", "stage-logs.txt"} {
			add(f, f)
		}
		for _, node := range adoptNodeNames {
			add(node+"-before.txt", "/$1-$2.txt")
			add(node+"-after.txt", "/$1-$2.txt")
		}
	}
	return out
}

func init() {
	registerScenario(scenario{
		Word: "kitback",
		Steps: []string{"boot", "canary-start", "install-panel", "install-nodes", "features", "xray", "half-manual-node2",
			"full-timer-node2", "half-timer-node1", "full-manual-node1", "canary-end"},
		Budget: 200 * time.Minute, Nodes: []string{roleNode1, roleNode2}, Free: true, OldPanel: true,
		Files: kbFiles(), Judge: judgeKitback,
	})
}
