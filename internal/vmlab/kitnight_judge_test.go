package vmlab

// What the judge of the scenarios of the bundle 7 night kit holds a run to (scripts/vmlab/kitnightlib.sh and the three
// steps-kitnight*.sh). A night is believed when the kit's own driver and baseline step said their end words, took the time a
// night takes, read whole probes, and the prober saw the node that was left alone lose nothing and the changed node never
// answer without the customer's rules.

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// A run soaks for 620 s, so a shorter one skipped it; the kit's worst way back is decided after 28 min.
	knRunMin = 620
	knRunMax = 1800
	// Step 18 reads 40 lines and the soak 120, one every five seconds and more: a probe read before its end has a shorter span.
	knProbeLines, knProbeSpan = 40, 150
	knSoakLines, knSoakSpan   = 120, 590
	// knUpgradeSilence is the longest the upgraded node may stand still. The live upgrade took 7 s; the lab's way back of
	// bundle 6 left gaps of 5 to 9 s.
	knUpgradeSilence = 20.0
	// The kit's copy: 21 files of the kit and the five helpers of the panel; a bundle with the live packages has 35 files.
	knCopyKit, knCopyPanel, knBundleFiles = "21", "5", "35"
)

// knCase is one run of the way back by rollback-real.sh, from the floor its node is on.
type knCase struct{ node, how, what, floor string }

func (c knCase) name() string { return "back-" + c.what + "-" + c.how + "-" + c.node }

// knCases are the eight cases in the order of the run: node1 as installed (floor 5), node2 after the way back of bundle 6.
func knCases() []knCase {
	var out []knCase
	for _, n := range []struct{ node, floor string }{{"node1", "5"}, {"node2", "6"}} {
		for _, w := range []struct{ what, how string }{{"half", "manual"}, {"half", "timer"}, {"full", "manual"}, {"full", "timer"}} {
			out = append(out, knCase{node: n.node, how: w.how, what: w.what, floor: n.floor})
		}
	}
	return out
}

func knLines(text string) []string { return strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") }

func knHasPrefix(lines []string, prefix string) bool {
	return slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, prefix) })
}

// judgeKNSetup: the machines were what the night finds. Without this a green night says nothing of the live one.
func judgeKNSetup(p *problems, l *labRun) {
	facts := nfFacts(l, "prepare")
	if facts["root_versions"] != "2 2" {
		p.add("prepare", "the nodes do not both hold root version 2: %q", facts["root_versions"])
	}
	for _, node := range adoptNodeNames {
		if facts["signed_"+node] != "ok" {
			p.add("prepare", "%s does not validate the lab's signed names: %q", node, facts["signed_"+node])
		}
	}
	if root := knLines(l.d.read("adopt/prepare/root.txt")); !slices.Contains(root, "ROOT_INSTALL rc=0") &&
		!slices.Contains(root, "ROOT_INSTALL rc=4") {
		p.add("prepare", "root version 2 was not installed on the panel")
	}

	const live = "live-node2"
	facts = nfFacts(l, live)
	if out := knLines(l.d.read("adopt/" + live + "/rollback-real.out")); !slices.Contains(out, "B6_REAL_ROLLBACK_OK manual full") ||
		facts["real_rc"] != "0" {
		p.add(live, "bundle 6 was not taken and given back: status %q", facts["real_rc"])
	}
	if facts["node2_after_floor"] != "6" || facts["node2_after_running"] != "5" || facts["node2_after_sha"] != facts["node2_before_sha"] {
		p.add(live, "node2 is not as the live one: floor %q (want 6), running %q (want 5)", facts["node2_after_floor"], facts["node2_after_running"])
	}
	if facts["node1_after_floor"] != "5" || facts["node1_after_running"] != "5" {
		p.add(live, "node1 is not as the live one: floor %q, running %q", facts["node1_after_floor"], facts["node1_after_running"])
	}

	facts = nfFacts(l, "kit")
	if facts["copy_kit"] != knCopyKit || facts["copy_panel"] != knCopyPanel {
		p.add("kit", "the copy was not held to the kit: %q files of it (want %s) and %q of the panel's helpers (want %s)",
			facts["copy_kit"], knCopyKit, facts["copy_panel"], knCopyPanel)
	}
	if facts["files"] != knBundleFiles {
		p.add("kit", "bundle 7 has %q files, the live one %s", facts["files"], knBundleFiles)
	}
	if facts["node_commit"] != l.m["NODE_COMMIT"] || len(facts["new_sha"]) != 64 {
		p.add("kit", "the kit was pinned to Node commit %q and binary %q, not to the build of this run", facts["node_commit"], facts["new_sha"])
	}
	// The commit hash of a public snapshot is not that of the commit it was made of, so only the tree ties the run to the night.
	if len(facts["node_tree"]) != 64 || facts["node_tree"] != facts["node_tree_want"] {
		p.add("kit", "the lab built another tree than the night's: %q, and the copy of the kit names %q", facts["node_tree"], facts["node_tree_want"])
	}
	sums := knLines(l.d.read("adopt/kit/sums.out"))
	for _, want := range []string{"PINS_B7_WRITTEN ", "B7_CHECK_OK ", "CHECK_OK files="} {
		if !knHasPrefix(sums, want) {
			p.add("kit", "the kit's own pins and checks did not end well: no line %q", want)
		}
	}
}

// judgeKNReadings: the readings of the night before, made by the kit's own scripts, and prep taking them.
func judgeKNReadings(p *problems, l *labRun) {
	for file, word := range map[string]string{"s01.out": "BASELINE_OK", "s02.out": "STATIC_OK", "d01.out": "DOMAIN_SNAP_OK"} {
		if !slices.Contains(knLines(l.d.read("adopt/last-night/"+file)), word) {
			p.add("last-night", "%s does not end in %s", file, word)
		}
	}
	facts := nfFacts(l, "night-prep")
	if !slices.Contains(knLines(l.d.read("adopt/night-prep/out.txt")), "PREP_OK") || facts["rc"] != "0" {
		p.add("night-prep", "b7-baseline.sh prep did not end in PREP_OK: status %q", facts["rc"])
	}
}

// knProbe: the probe file the driver judged has every line, over the time those lines take. A healthy node once went back
// over a file read at 33 of its 40 lines.
func knProbe(p *problems, name, file, text string, lines, span int) {
	n, first, last := 0, -1, 0
	for _, line := range knLines(text) {
		if !strings.Contains(line, " | ") || len(line) < 8 {
			continue
		}
		t, err := time.Parse("15:04:05", line[:8])
		if err != nil {
			continue
		}
		last = t.Hour()*3600 + t.Minute()*60 + t.Second()
		if first < 0 {
			first = last
		}
		n++
	}
	if n != lines {
		p.add(name, "%s has %d lines of the probe, want %d", file, n, lines)
		return
	}
	// The file holds times of day only.
	if got := (last - first + 86400) % 86400; got < span {
		p.add(name, "%s spans %d s, want %d and more", file, got, span)
	}
}

// knSeries are the rows of each stream of a node in time order, as "NODE PROTO KIND".
func knSeries(p *problems, name string, rows [][]string) map[string][][]string {
	series := map[string][][]string{}
	for _, r := range rows {
		if len(r) != 7 {
			p.add(name, "a row of dns.tsv has %d fields", len(r))
			return nil
		}
		series[r[1]+" "+r[2]+" "+r[3]] = append(series[r[1]+" "+r[2]+" "+r[3]], r)
	}
	// A question that timed out is written after later ones.
	for k, s := range series {
		series[k] = slices.SortedStableFunc(slices.Values(s), func(a, b []string) int { return cmp.Compare(knAt(a), knAt(b)) })
	}
	return series
}

func knAt(r []string) float64 { t, _ := strconv.ParseFloat(r[0], 64); return t }

// How long a node that is being changed may go without a right answer, beside knUpgradeSilence for an upgrade or a way back.
const (
	// A half-applied upgrade that waits for its one-minute timer and then goes back: 70 s was measured for bundle 6.
	knTimerSilence = 90.0
	// The node whose ctrlz-dns is killed on purpose. It is killed at most every 20 s and systemd starts it again, so it
	// answers in between; longer than this is not the injected fault.
	knFaultSilence = 90.0
)

// knGap is a time in which a stream had no right answer for longer than it may by itself.
type knGap struct{ from, to float64 }

// knBoth holds the one promise that no bound of a single node can: the two are never away at once, whatever is being done
// to either, because a customer then has no resolver at all.
func knBoth(p *problems, name string, gaps map[string][]knGap) {
	for _, stream := range kbStreams() {
		for _, a := range gaps[adoptNodeNames[0]+" "+stream] {
			for _, b := range gaps[adoptNodeNames[1]+" "+stream] {
				if both := min(a.to, b.to) - max(a.from, b.from); both > adoptSilence {
					p.add(name, "both nodes stood still at once: %s had no right answer from either for %.0f s", stream, both)
					return
				}
			}
		}
	}
}

// knDNS holds each stream of the prober over [from, to]. Neither node may ever answer a blocked name with its address. A node
// named in quiet was left alone: no wrong answer and no longer silence than a stream has by itself. A node with a bound in
// silence may stand still that long between right answers. The two nodes never stand still at once. Every node answers right
// once done has passed.
func knDNS(p *problems, name string, rows [][]string, facts map[string]string, quiet []string, silence map[string]float64) {
	from, to := nfSeconds(p, name, facts, "from"), nfSeconds(p, name, facts, "to")
	done := nfSeconds(p, name, facts, "done")
	series := knSeries(p, name, rows)
	if series == nil {
		return
	}
	gaps := map[string][]knGap{}
	for _, node := range adoptNodeNames {
		for _, stream := range kbStreams() {
			key := node + " " + stream
			s := series[key]
			if len(s) == 0 {
				p.add(name, "the prober has no row of %s", key)
				continue
			}
			lost, first, prev, gap := 0, "", from, 0.0
			for _, r := range s {
				if r[3] == "blk" && r[6] == adoptAllowed {
					p.add(name, "%s answered a blocked name without the customer's rule at %s", key, r[0])
					break
				}
				t := knAt(r)
				if t < from || t > to {
					continue
				}
				if nfRight(r) {
					if t-prev > adoptSilence {
						gaps[key] = append(gaps[key], knGap{prev, t})
					}
					gap, prev = max(gap, t-prev), t
					continue
				}
				if lost == 0 {
					first = "at " + r[0] + ": " + r[5] + " " + r[6]
				}
				lost++
			}
			if to-prev > adoptSilence {
				gaps[key] = append(gaps[key], knGap{prev, to})
			}
			gap = max(gap, to-prev)
			if last := s[len(s)-1]; knAt(last) < done || !nfRight(last) {
				p.add(name, "%s does not answer right after the case: the last row is at %s, %s %s", key, last[0], last[5], last[6])
			}
			if slices.Contains(quiet, node) {
				if lost != 0 {
					p.add(name, "the node left alone lost an answer: %d of %s, the first %s", lost, key, first)
				}
				if gap > adoptSilence {
					p.add(name, "the node left alone lost an answer: %s was silent for %.0f s", key, gap)
				}
				continue
			}
			if bound, ok := silence[node]; ok && gap > bound {
				p.add(name, "%s stood still for %.0f s, more than %.0f", key, gap, bound)
			}
		}
	}
	knBoth(p, name, gaps)
}

// knState wants the facts of a node at one moment: floor, running, no unit down or ended badly, and the binary.
func knState(p *problems, name string, facts map[string]string, node, when, floor, running, sha string) {
	k := node + "_" + when + "_"
	if facts[k+"floor"] != floor || facts[k+"running"] != running {
		p.add(name, "%s %s the case has floor %q and runs %q, want %s and %s", node, when, facts[k+"floor"], facts[k+"running"], floor, running)
	}
	if sha == "" || facts[k+"sha"] != sha {
		p.add(name, "%s %s the case has the ctrlz-node %q, want %q", node, when, facts[k+"sha"], sha)
	}
	if facts[k+"down"] != "none" {
		p.add(name, "a unit of %s is down or ended badly %s the case: %q", node, when, facts[k+"down"])
	}
}

// knRunStart is the machine state a run of the night starts from: run 2 with both on the old binary, run 1 with node2 upgraded.
func knRunStart(p *problems, name string, facts map[string]string, n int, old, built string) {
	if n == 2 {
		knState(p, name, facts, "node2", "before", "6", "5", old)
		knState(p, name, facts, "node1", "before", "5", "5", old)
		return
	}
	knState(p, name, facts, "node1", "before", "5", "5", old)
	knState(p, name, facts, "node2", "before", "7", "7", built)
}

// knOld is the binary both nodes ran before the night.
func knOld(l *labRun) string { return nfFacts(l, "live-node2")["node2_before_sha"] }

// judgeKNRun: `b7-node.sh run N` of a good night.
func judgeKNRun(p *problems, l *labRun, n int) {
	name, node, other := "night-run"+strconv.Itoa(n), "node"+strconv.Itoa(n), "node"+strconv.Itoa(3-n)
	facts := nfFacts(l, name)
	out := knLines(l.d.read("adopt/" + name + "/out.txt"))
	accepted := 0
	for _, line := range out {
		switch {
		case line == "NODE_B7_ACCEPTED":
			accepted++
		case strings.HasPrefix(line, "GATE_FAIL P "), strings.HasPrefix(line, "GATE_FAIL A "), strings.HasPrefix(line, "GATE_FAIL E "):
			p.add(name, "the driver has a finding: %q", line)
		case strings.HasPrefix(line, "PROBE_NOT_ENDED"):
			p.add(name, "the driver read a probe that had not ended: %q", line)
		}
	}
	if accepted != 1 || facts["rc"] != "0" {
		p.add(name, "the run did not end in one NODE_B7_ACCEPTED: %d, status %q", accepted, facts["rc"])
	}
	if !knHasPrefix(out, "UPGRADE_DONE E=") {
		p.add(name, "the driver upgraded nothing: no UPGRADE_DONE")
	}
	// The reads after the soak have no fault to find in a good night, so what shows that they read a real node is their words.
	for word, times := range map[string]int{"UNITS_ACTIVE": 2, "NFT_GUARD_STEADY": 2, "NODE_B7_JOURNAL_OK": 1} {
		got := 0
		for _, line := range out {
			if line == word {
				got++
			}
		}
		if got < times {
			p.add(name, "the reads after the upgrade and after the soak are not all there: %s %d times, want at least %d", word, got, times)
		}
	}
	if s, err := strconv.Atoi(facts["seconds"]); err != nil || s < knRunMin || s > knRunMax {
		p.add(name, "the run took %q s, a night takes %d to %d", facts["seconds"], knRunMin, knRunMax)
	}
	knProbe(p, name, "probe.txt", l.d.read("adopt/"+name+"/probe.txt"), knProbeLines, knProbeSpan)
	knProbe(p, name, "soak.txt", l.d.read("adopt/"+name+"/soak.txt"), knSoakLines, knSoakSpan)

	old, built := knOld(l), nfFacts(l, "kit")["new_sha"]
	knRunStart(p, name, facts, n, old, built)
	knState(p, name, facts, node, "after", "7", "7", built)
	knState(p, name, facts, other, "after", facts[other+"_before_floor"], facts[other+"_before_running"], facts[other+"_before_sha"])
	for _, r := range adoptNodeNames {
		// A unit that crashed and was started again reads active and ended well.
		if facts[r+"_after_restarts"] != "0" {
			p.add(name, "systemd restarted a unit of %s %q times", r, facts[r+"_after_restarts"])
		}
	}
	knDNS(p, name, l.d.rows("adopt/"+name+"/dns.tsv"), facts, []string{other}, map[string]float64{node: knUpgradeSilence})
}

// judgeKNBaseline: the baseline step of node N after its run.
func judgeKNBaseline(p *problems, l *labRun, n int) {
	name := "night-base" + strconv.Itoa(n)
	facts := nfFacts(l, name)
	out := knLines(l.d.read("adopt/" + name + "/out.txt"))
	want := "BASELINE_NODE_OK n" + strconv.Itoa(n) + " release=" + nfFacts(l, "kit")["bv"] + "/7"
	if !slices.Contains(out, want) || facts["rc"] != "0" {
		p.add(name, "the baseline step did not end in %q: status %q", want, facts["rc"])
	}
	for _, line := range out {
		if strings.HasPrefix(line, "BASELINE_UNEXPECTED") || strings.HasPrefix(line, "BASELINE_NOT_ACTED") {
			p.add(name, "the baseline step found a difference: %q", line)
		}
	}
}

func judgeKitNight(l *labRun) []string {
	var p problems
	judgeKNSetup(&p, l)
	judgeKNReadings(&p, l)
	for _, n := range []int{2, 1} {
		judgeKNRun(&p, l, n)
		judgeKNBaseline(&p, l, n)
	}
	return p
}

// judgeKitNightBad: node2 takes bundle 7 as in a good night; node1's ctrlz-dns is killed after its upgrade, and the driver
// takes node1 back and then node2.
func judgeKitNightBad(l *labRun) []string {
	var p problems
	judgeKNSetup(&p, l)
	judgeKNReadings(&p, l)
	judgeKNRun(&p, l, 2)
	judgeKNBaseline(&p, l, 2)

	const name = "night-run1"
	facts := nfFacts(l, name)
	out := knLines(l.d.read("adopt/" + name + "/out.txt"))
	if k, err := strconv.Atoi(facts["kills"]); err != nil || k < 1 {
		p.add(name, "ctrlz-dns was never killed (%q): the run proves nothing", facts["kills"])
	}
	if slices.Contains(out, "NODE_B7_ACCEPTED") {
		p.add(name, "the driver accepted a node whose ctrlz-dns was being killed")
	}
	for _, want := range []string{"GATE_FAIL P ", "ROLLBACK_DONE node1 ", "NODE2_GOES_BACK_TOO ", "ROLLBACK_DONE node2 ", "NODE2_ROLLED_BACK"} {
		if !knHasPrefix(out, want) {
			p.add(name, "the output of run 1 has no line %q", strings.TrimSpace(want))
		}
	}
	old, built := knOld(l), nfFacts(l, "kit")["new_sha"]
	knRunStart(&p, name, facts, 1, old, built)
	for _, node := range adoptNodeNames {
		knState(&p, name, facts, node, "after", "7", "5", old)
	}
	// Both nodes are changed here, so neither is held to silence of its own as a node left alone is.
	knDNS(&p, name, l.d.rows("adopt/"+name+"/dns.tsv"), facts, nil, map[string]float64{"node1": knFaultSilence, "node2": knUpgradeSilence})
	return p
}

// judgeKitNightBack: rollback-real.sh ended OK for each case from the floor of its node, the node runs bundle 5 again, and the
// other node lost no answer.
func judgeKitNightBack(l *labRun) []string {
	var p problems
	judgeKNSetup(&p, l)
	facts := nfFacts(l, "snapshot")
	for _, node := range adoptNodeNames {
		if facts["snapshot_"+node] != "taken" {
			p.add("snapshot", "no snapshot of %s was taken: the cases did not start on fresh nodes", node)
		}
	}
	old := knOld(l)
	for _, c := range knCases() {
		name, other := c.name(), "node1"
		if c.node == other {
			other = "node2"
		}
		facts := nfFacts(l, name)
		out := knLines(l.d.read("adopt/" + name + "/rollback-real.out"))
		mode := "manual"
		if c.how == "timer" {
			mode = "auto"
		}
		for _, want := range []string{
			"STARTING_STATE floor=" + c.floor,
			"ROLLBACK_APPLIED",
			"B7_REAL_ROLLBACK_OK " + c.how + " " + c.what + " floor=" + c.floor,
		} {
			if !slices.Contains(out, want) {
				p.add(name, "the output has no line %q", want)
			}
		}
		if !knHasPrefix(out, "ROLLBACK_START mode="+mode+" ") {
			p.add(name, "the way back was not started by %s", c.how)
		}
		if facts["real_rc"] != "0" {
			p.add(name, "rollback-real.sh ended with status %q", facts["real_rc"])
		}
		for _, line := range out {
			// A finding of the node check is a note to rollback-real.sh, which goes on to its end line, and a way back at night.
			if strings.HasPrefix(line, "GATE_FAIL ") {
				p.add(name, "the kit's node check has a finding: %q", line)
			}
		}
		// A completed upgrade leaves the floor at 7; a half-applied one never wrote it.
		floor := c.floor
		if c.what == "full" {
			floor = "7"
		}
		knState(&p, name, facts, c.node, "before", c.floor, "5", old)
		knState(&p, name, facts, c.node, "after", floor, "5", old)
		if facts["bundle_sha"] == "" || facts["bundle_sha"] != nfFacts(l, "kit")["new_sha"] {
			p.add(name, "the store did not hold the pinned bundle 7: %q", facts["bundle_sha"])
		}
		if facts[other+"_before_sha"] == "" || facts[other+"_after_sha"] != facts[other+"_before_sha"] {
			p.add(name, "the binary of the other node %s changed", other)
		}
		bound := knUpgradeSilence
		if c.how == "timer" && c.what == "half" {
			bound = knTimerSilence
		}
		knDNS(&p, name, l.d.rows("adopt/"+name+"/dns.tsv"), facts, []string{other}, map[string]float64{c.node: bound})
	}
	return p
}

// ---- the evidence and the registrations --------------------------------------------------------------------------------------

func knFile(name, file string) requiredFile {
	return requiredFile{Path: "adopt/" + name + "/" + file, Written: file}
}

func knSetupFiles() []requiredFile {
	return []requiredFile{
		knFile("prepare", "facts.txt"), knFile("prepare", "root.txt"),
		knFile("live-node2", "facts.txt"), knFile("live-node2", "rollback-real.out"),
		knFile("kit", "facts.txt"), knFile("kit", "sums.out"),
	}
}

func knReadingFiles() []requiredFile {
	out := []requiredFile{knFile("last-night", "s01.out"), knFile("last-night", "s02.out"), knFile("last-night", "d01.out"),
		knFile("night-prep", "facts.txt"), knFile("night-prep", "out.txt")}
	for _, f := range []string{"facts.txt", "out.txt", "probe.txt", "soak.txt", "dns.tsv", "gaps.txt"} {
		out = append(out, knFile("night-run2", f))
	}
	return append(out, knFile("night-base2", "facts.txt"), knFile("night-base2", "out.txt"))
}

func knNightFiles() []requiredFile {
	out := append(knSetupFiles(), knReadingFiles()...)
	for _, f := range []string{"facts.txt", "out.txt", "probe.txt", "soak.txt", "dns.tsv", "gaps.txt"} {
		out = append(out, knFile("night-run1", f))
	}
	return append(out, knFile("night-base1", "facts.txt"), knFile("night-base1", "out.txt"))
}

// A run that goes back may end before any probe is read.
func knBadFiles() []requiredFile {
	out := append(knSetupFiles(), knReadingFiles()...)
	for _, f := range []string{"facts.txt", "out.txt", "dns.tsv", "gaps.txt"} {
		out = append(out, knFile("night-run1", f))
	}
	return out
}

func knBackFiles() []requiredFile {
	out := append(knSetupFiles(), knFile("snapshot", "facts.txt"))
	for _, c := range knCases() {
		for _, f := range []string{"facts.txt", "rollback-real.out", "dns.tsv", "gaps.txt", "stage-logs.txt"} {
			out = append(out, knFile(c.name(), f))
		}
	}
	return out
}

func knSteps(after ...string) []string {
	steps := []string{"boot", "canary-start", "install-panel", "install-nodes", "features", "xray", "prepare", "live-node2", "kit"}
	return append(append(steps, after...), "canary-end")
}

func init() {
	register := func(word string, steps []string, files []requiredFile, judge func(*labRun) []string) {
		registerScenario(scenario{
			Word: word, Steps: steps, Budget: 240 * time.Minute, Nodes: []string{roleNode1, roleNode2}, Free: true, OldPanel: true,
			Files: files, Judge: judge,
		})
	}
	register("kitnight", knSteps("last-night", "night-prep", "night-run2", "night-base2", "night-run1", "night-base1"),
		knNightFiles(), judgeKitNight)
	register("kitnightbad", knSteps("last-night", "night-prep", "night-run2", "night-base2", "night-run1"),
		knBadFiles(), judgeKitNightBad)
	back := []string{"snapshot"}
	for _, c := range knCases() {
		back = append(back, c.what+"-"+c.how+"-"+c.node)
	}
	register("kitnightback", knSteps(back...), knBackFiles(), judgeKitNightBack)
}
