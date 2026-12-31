package vmlab

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The judge of the scenario `osupgrade` (p6-ops 11.6.1; T-360). The Debian packages of a running installation are updated offline
// with the product's own commands: a good set on both nodes, the fallback first, and on the panel host, where it moves Docker; then
// a set whose postinst fails; then the power cut while dpkg holds a package, on a node and on the panel host. A client asks both
// nodes and the panel all the way through (scripts/vmlab/steps-osupgrade.sh).

const (
	dirOS        = "osupgrade/"
	fileOSRuns   = dirOS + "runs.tsv"
	fileOSPkgs   = dirOS + "packages.tsv"
	fileOSAudit  = dirOS + "audit.tsv"
	fileOSMarks  = dirOS + "marks.tsv"
	fileOSDocker = dirOS + "docker.tsv"
	fileOSDNS    = dirOS + "dns.tsv"
	fileOSPanel  = dirOS + "panel-probe.tsv"
	fileOSClock  = dirOS + "clock.tsv"
	fileOSEnd    = dirOS + "end.tsv"
)

// The bounds. No machine has measured them: the first green run confirms or replaces them.
const (
	osProbeGap   = 10.0  // s between two rows of a probe; a probe that stopped proves nothing about that time
	osBothSilent = 5.0   // s with no right answer from either node
	osNodeSilent = 10.0  // s with no right answer from a node that a case does not cut
	osNodeLost   = 5     // questions such a node may leave without a right answer in one case
	osNodeBack   = 300.0 // s from the start of a cut node's machine to its first right answer
	osPanelAway  = 300.0 // s the panel may be away while Docker moves
	osPanelBack  = 600.0 // s from the start of the cut panel host to an answer of the panel
)

// osSets are the three sets, in the order of their versions.
var osSets = []string{"good", "bad", "cut"}

// osRun is one command an operator typed in the run, and what must have come of it.
type osRun struct {
	Case, Run, Machine, Set string
	Exit                    int      // -1: any but 0
	Words                   []string // what the operator must have read; {v} is the number of the run's set
}

func (r osRun) name() string { return r.Case + " " + r.Machine + " " + r.Run }
func (r osRun) said() string {
	return fmt.Sprintf("%ssaid-%s-%s-%s.txt", dirOS, r.Case, r.Machine, r.Run)
}

const (
	osPostinstSaid  = "ctrlzlab: the postinst of less fails while /etc/ctrlzlab-ready is missing"
	osScriptFailed  = "the postinst script of less failed"
	osSetUnrecorded = "a maintainer script failed; the set is not recorded as installed"
	osInterrupted   = "dpkg was interrupted before this run; nothing was installed. Run the commands above"
	osRepairSaid    = "repair: finishing what dpkg left (dpkg --configure -a)"
	osApplied       = "os packages applied"
	osPanelDone     = "os upgrade: version {v} installed"
	osDockerSaid    = "os upgrade: this set updates Docker"
	osStackSaid     = "the update restarts the Docker daemon, which stops the panel"
	// The command the product prints when it leaves the panel down (hostops sayPanelDown).
	osPanelDownSaid = "the panel is not running"
	osRestartSaid   = "sudo systemctl restart ctrlz-panel.service"
)

// osNodeRepair is the command a node's sentence gives back, and osPanelRepair the panel's, with the file the step typed.
func osNodeRepair(flags string) string { return "sudo ctrlz-node upgrade os {v}" + flags + " --repair" }
func osPanelRepair(set string) string {
	return "sudo ctrlz os upgrade /var/tmp/vmlab/os-" + set + ".ctrlz --repair"
}

// osRuns is every command of the run, in the order of the steps.
func osRuns() []osRun {
	return []osRun{
		{"os-nodes", "first", roleNode2, "good", 0, []string{osApplied}},
		{"os-nodes", "refused", roleNode1, "good", -1, []string{"this node is the advertised node of a pair", "upgrade the fallback first", "or pass --serving"}},
		{"os-nodes", "first", roleNode1, "good", 0, []string{osApplied}},
		{"os-panel", "first", rolePanel, "good", 0, []string{osDockerSaid, osStackSaid, osPanelDone}},
		{"os-fail-node", "first", roleNode1, "bad", 14, []string{osPostinstSaid, osScriptFailed, osSetUnrecorded, osNodeRepair(" --serving")}},
		{"os-fail-node", "again", roleNode1, "bad", 10, []string{osInterrupted, osNodeRepair(" --serving")}},
		{"os-fail-node", "repair", roleNode1, "bad", 0, []string{osRepairSaid}},
		{"os-fail-panel", "first", rolePanel, "bad", 14, []string{osPostinstSaid, osScriptFailed, osSetUnrecorded, osPanelRepair("bad")}},
		{"os-fail-panel", "again", rolePanel, "bad", 10, []string{osInterrupted, osPanelRepair("bad")}},
		{"os-fail-panel", "repair", rolePanel, "bad", 0, []string{osRepairSaid, osPanelDone}},
		{"os-cut-node", "first", roleNode2, "cut", 10, []string{osInterrupted, osNodeRepair("")}},
		{"os-cut-node", "repair", roleNode2, "cut", 0, []string{osRepairSaid}},
		{"os-cut-panel", "first", rolePanel, "cut", 10, []string{osInterrupted, osPanelRepair("cut")}},
		{"os-cut-panel", "repair", rolePanel, "cut", 0, []string{osRepairSaid, osPanelDone}},
	}
}

// osCase is one of the six cases: the machine it cuts, and the package dpkg holds when it does.
type osCase struct{ Name, Cut, Held string }

func osCases() []osCase {
	return []osCase{
		{Name: "os-nodes"}, {Name: "os-panel"}, {Name: "os-fail-node"}, {Name: "os-fail-panel"},
		{"os-cut-node", roleNode2, "less"}, {"os-cut-panel", rolePanel, "containerd.io"},
	}
}

func init() {
	files := []requiredFile{{Path: fileOSRuns}, {Path: fileOSPkgs}, {Path: fileOSAudit}, {Path: fileOSMarks}, {Path: fileOSDocker},
		{Path: fileOSDNS}, {Path: fileOSPanel}, {Path: fileOSClock}, {Path: fileOSEnd}}
	for _, r := range osRuns() {
		files = append(files, requiredFile{Path: r.said(), Written: "osupgrade/said-"})
	}
	registerScenario(scenario{
		Word: "osupgrade",
		Steps: []string{"boot", "canary-start", "install-panel", "install-nodes", "authority", "os-ready", "os-nodes", "os-panel",
			"os-fail-node", "os-fail-panel", "os-cut-node", "os-cut-panel", "os-end", "canary-end"},
		Budget: 150 * time.Minute,
		Nodes:  []string{roleNode1, roleNode2},
		Files:  files,
		Judge:  judgeOSUpgrade,
	})
}

// osData is the evidence of a run, parsed once for every verdict.
type osData struct {
	p        problems
	runs     map[string]osRunRow // case machine run
	versions map[string]uint64   // set
	pkgs     map[string]map[string]osPkg
	audit    map[string]osAuditRow // case machine moment
	marks    map[string]osMark     // case mark
	said     map[string]string     // case machine run
	docks    map[string]osDock     // case moment
}

type osRunRow struct {
	Exit                  int
	Start, End            float64
	Version, Before, Post uint64
}

type osPkg struct {
	Version, State string
	GE             bool // dpkg orders it at the set's version or above
}

type osAuditRow struct {
	Lines              int
	Unfinished, Mended string
}

type osMark struct {
	At   float64
	Boot string
}

// osDock is a reading of the Docker daemon's run, the panel's unit and whether the panel answered.
type osDock struct{ Invocation, Unit, Healthy string }

func osKey(parts ...string) string { return strings.Join(parts, " ") }

// cells returns the rows of rel that have n fields; another row is a problem.
func (o *osData) cells(l *labRun, rel string, n int) [][]string {
	var out [][]string
	for _, r := range l.d.rows(rel) {
		if len(r) != n {
			o.p.add("osupgrade", "a row of %s has %d fields, want %d", rel, len(r), n)
			continue
		}
		out = append(out, r)
	}
	return out
}

func (o *osData) float(rel, v string) float64 {
	f, ok := parseTime(v)
	if !ok {
		o.p.add("osupgrade", "%s holds %q where a time or a number stands", rel, v)
	}
	return f
}

func (o *osData) uint(rel, v string) uint64 {
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		o.p.add("osupgrade", "%s holds %q where a number stands", rel, v)
	}
	return n
}

func (o *osData) parse(l *labRun) {
	o.runs, o.versions, o.pkgs = map[string]osRunRow{}, map[string]uint64{}, map[string]map[string]osPkg{}
	o.audit, o.marks, o.said = map[string]osAuditRow{}, map[string]osMark{}, map[string]string{}
	for _, r := range o.cells(l, fileOSRuns, 9) {
		k := osKey(r[0], r[2], r[1])
		if _, dup := o.runs[k]; dup {
			o.p.add("osupgrade", "%s is in %s twice", k, fileOSRuns)
		}
		code, err := strconv.Atoi(r[3])
		if err != nil {
			o.p.add("osupgrade", "%s holds %q where an exit status stands", fileOSRuns, r[3])
			code = -1000
		}
		o.runs[k] = osRunRow{Exit: code, Start: o.float(fileOSRuns, r[4]), End: o.float(fileOSRuns, r[5]),
			Version: o.uint(fileOSRuns, r[6]), Before: o.uint(fileOSRuns, r[7]), Post: o.uint(fileOSRuns, r[8])}
	}
	for _, r := range o.cells(l, fileOSPkgs, 8) {
		k := osKey(r[0], r[2], r[1])
		if o.pkgs[k] == nil {
			o.pkgs[k] = map[string]osPkg{}
		}
		o.pkgs[k][r[3]] = osPkg{Version: r[4], State: r[5], GE: r[7] == "1"}
	}
	for _, r := range o.cells(l, fileOSAudit, 6) {
		n, err := strconv.Atoi(r[3])
		if err != nil {
			o.p.add("osupgrade", "%s holds %q where a count stands", fileOSAudit, r[3])
			n = -1
		}
		o.audit[osKey(r[0], r[2], r[1])] = osAuditRow{Lines: n, Unfinished: r[4], Mended: r[5]}
	}
	for _, r := range o.cells(l, fileOSMarks, 5) {
		k := osKey(r[0], r[1])
		if _, dup := o.marks[k]; dup {
			o.p.add("osupgrade", "the mark %s is written twice", k)
		}
		o.marks[k] = osMark{At: o.float(fileOSMarks, r[3]), Boot: r[4]}
	}
	o.docks = map[string]osDock{}
	for _, r := range o.cells(l, fileOSDocker, 5) {
		o.docks[osKey(r[0], r[1])] = osDock{r[2], r[3], r[4]}
	}
	for _, w := range osRuns() {
		o.said[osKey(w.Case, w.Machine, w.Run)] = l.d.read(w.said())
	}
}

// succeeded says whether a command did its work. Its exit status is 0, with one case the product makes on purpose: a repair on a
// panel host whose panel did not come back after the cut cannot write its audit note through the panel, and exits 4 with the set
// installed (hostcli `os upgrade`).
func (o *osData) succeeded(w osRun, r osRunRow) bool {
	panelDown := o.docks[osKey("os-cut-panel", "boot")].Healthy == "0"
	return r.Exit == 0 || r.Exit == 4 && panelDown && w.Case == "os-cut-panel" && w.Run == "repair"
}

// commands holds every command to its exit status, to the words the operator read, and to the installed number it left.
func (o *osData) commands() {
	want := map[string]bool{}
	for _, w := range osRuns() {
		k := osKey(w.Case, w.Machine, w.Run)
		want[k] = true
		r, ok := o.runs[k]
		if !ok {
			o.p.add("osupgrade", "%s never ran", w.name())
			continue
		}
		if v, seen := o.versions[w.Set]; !seen {
			o.versions[w.Set] = r.Version
		} else if v != r.Version {
			o.p.add("osupgrade", "%s was asked for version %d of the %s set, another command for %d", w.name(), r.Version, w.Set, v)
		}
		switch {
		case w.Exit < 0 && r.Exit == 0:
			o.p.add("osupgrade", "%s ended with 0: it was to be refused", w.name())
		case w.Exit >= 0 && r.Exit != w.Exit && !(w.Exit == 0 && o.succeeded(w, r)):
			o.p.add("osupgrade", "%s ended with %d, want %d", w.name(), r.Exit, w.Exit)
		}
		said := o.said[k]
		for _, words := range w.Words {
			words = strings.ReplaceAll(words, "{v}", strconv.FormatUint(r.Version, 10))
			if !strings.Contains(said, words) {
				o.p.add("osupgrade", "%s did not tell the operator %q", w.name(), words)
			}
		}
		if o.succeeded(w, r) {
			if r.Post != r.Version || r.Before >= r.Version {
				o.p.add("osupgrade", "%s ended well and the installed number went from %d to %d, want %d", w.name(), r.Before, r.Post, r.Version)
			}
		} else if r.Post != r.Before {
			o.p.add("osupgrade", "%s failed and the installed number went from %d to %d", w.name(), r.Before, r.Post)
		}
		// A set without Docker must not move it or the panel.
		if w.Case == "os-fail-panel" && strings.Contains(said, osDockerSaid) {
			o.p.add("osupgrade", "%s announced a Docker update, and the set holds no Docker package", w.name())
		}
	}
	for _, k := range sortedKeys(o.runs) {
		if !want[k] {
			o.p.add("osupgrade", "%s ran a command the scenario does not have: %s", fileOSRuns, k)
		}
	}
	for i := 1; i < len(osSets); i++ {
		a, b := o.versions[osSets[i-1]], o.versions[osSets[i]]
		if a == 0 || b <= a {
			o.p.add("osupgrade", "the %s set is version %d and the %s set %d: each set must be above the one before", osSets[i-1], a, osSets[i], b)
		}
	}
	first, second := o.runs[osKey("os-nodes", roleNode2, "first")], o.runs[osKey("os-nodes", roleNode1, "first")]
	if first.End > second.Start {
		o.p.add("osupgrade", "node1 was upgraded before node2, the fallback, had ended")
	}
}

// reading is the packages and the audit of a case's machine at a moment.
func (o *osData) reading(c, machine, moment string) (map[string]osPkg, bool) {
	k := osKey(c, machine, moment)
	p, ok := o.pkgs[k]
	_, audited := o.audit[k]
	if !ok || !audited {
		o.p.add("osupgrade", "%s has no reading of %s at the moment %q", c, machine, moment)
		return nil, false
	}
	return p, true
}

// same says whether two readings hold the same packages at the same versions and states.
func (o *osData) same(c, machine, a, b, claim string) {
	x, okA := o.reading(c, machine, a)
	y, okB := o.reading(c, machine, b)
	if !okA || !okB {
		return
	}
	if len(x) != len(y) {
		o.p.add("osupgrade", "%s: %s holds %d packages %s and %d %s: %s", c, machine, len(x), a, len(y), b, claim)
	}
	for _, n := range sortedKeys(x) {
		if x[n] != y[n] {
			o.p.add("osupgrade", "%s: %s on %s was %s %s %s and %s %s %s: %s", c, n, machine, x[n].Version, x[n].State, a, y[n].Version, y[n].State, b, claim)
		}
	}
}

// packages holds the versions and dpkg's audit to each command: what a run must move, what it must leave and what it must not add.
func (o *osData) packages() {
	befores := map[string]map[string]osPkg{} // case machine; nil when the reading is missing, which is reported once
	for _, w := range osRuns() {
		k := osKey(w.Case, w.Machine)
		before, seen := befores[k]
		if !seen {
			if got, ok := o.reading(w.Case, w.Machine, "before"); ok {
				before = got
				o.movable(w, before)
			}
			befores[k] = before
		}
		after, ok := o.reading(w.Case, w.Machine, "after-"+w.Run)
		if !ok {
			continue
		}
		for _, n := range []string{"less", "nano"} {
			if _, has := after[n]; !has {
				o.p.add("osupgrade", "%s: %s is not on %s after the command", w.name(), n, w.Machine)
			}
		}
		for _, n := range sortedKeys(after) {
			if _, was := before[n]; before != nil && !was {
				o.p.add("osupgrade", "%s: %s appeared on %s: `upgrade os` installs no new package", w.name(), n, w.Machine)
			}
		}
		if r, ran := o.runs[osKey(w.Case, w.Machine, w.Run)]; ran && o.succeeded(w, r) {
			for _, n := range sortedKeys(after) {
				if p := after[n]; p.State != "installed" || !p.GE {
					o.p.add("osupgrade", "%s ended well and %s on %s is %s %s", w.name(), n, w.Machine, p.Version, p.State)
				}
			}
			if a := o.audit[osKey(w.Case, w.Machine, "after-"+w.Run)]; a.Lines != 0 || a.Unfinished != "-" {
				o.p.add("osupgrade", "%s ended well and dpkg --audit on %s has %d lines (unfinished: %s)", w.name(), w.Machine, a.Lines, a.Unfinished)
			}
		}
	}
	for _, k := range sortedKeys(o.audit) {
		if strings.HasSuffix(k, " before") && o.audit[k].Mended != "0" {
			o.p.add("osupgrade", "the start of %q had to be mended: an earlier step or repair left the machine broken", strings.TrimSuffix(k, " before"))
		}
	}
	// What a refused command and one that stops on an unfinished dpkg leave.
	o.same("os-nodes", roleNode1, "before", "after-refused", "a refused command changes nothing")
	for _, c := range []struct{ name, machine string }{{"os-fail-node", roleNode1}, {"os-fail-panel", rolePanel}} {
		o.same(c.name, c.machine, "after-first", "after-again", "a run over an unfinished dpkg changes nothing")
		if after, ok := o.reading(c.name, c.machine, "after-first"); ok {
			if after["less"].State != "half-configured" {
				o.p.add("osupgrade", "%s: less is %q after the failed postinst, want half-configured: the case proves nothing", c.name, after["less"].State)
			}
			if after["nano"].State == "installed" && after["nano"].GE {
				o.p.add("osupgrade", "%s: nano, which needs the new less, is installed at the set's version beside a failed less", c.name)
			}
		}
	}
	for _, c := range osCases() {
		if c.Cut == "" {
			continue
		}
		o.same(c.Name, c.Cut, "boot", "after-first", "the plain command after the cut changes nothing")
		if held, ok := o.reading(c.Name, c.Cut, "held"); ok && held[c.Held].State != "half-configured" {
			o.p.add("osupgrade", "%s: %s was %q at the cut, want half-configured: the power was not cut while dpkg worked", c.Name, c.Held, held[c.Held].State)
		}
		if boot, ok := o.reading(c.Name, c.Cut, "boot"); ok {
			unfinished := o.audit[osKey(c.Name, c.Cut, "boot")].Unfinished
			if boot[c.Held].State == "installed" || !slices.Contains(strings.Split(unfinished, ","), c.Held) {
				o.p.add("osupgrade", "%s: after the boot %s is %q and dpkg's unfinished list is %q: the cut left nothing to repair", c.Name, c.Held, boot[c.Held].State, unfinished)
			}
		}
	}
}

// movable says that the case's set really moves what it claims to move.
func (o *osData) movable(w osRun, before map[string]osPkg) {
	moved := []string{"less", "nano"}
	// The panel host's sets with Docker in them: the good one and the one the power is cut in.
	if w.Machine == rolePanel && w.Set != "bad" {
		moved = append(moved, "docker-ce", "containerd.io")
	}
	for _, n := range moved {
		if p, has := before[n]; !has || p.GE {
			o.p.add("osupgrade", "%s: %s on %s is %q before the command, not under the set's version: the run proves nothing", w.name(), n, w.Machine, p.Version)
		}
	}
}

// order holds the marks: every one there, in the order of the steps, and every command inside its case.
func (o *osData) order() {
	at := func(c, mark string) (float64, bool) {
		m, ok := o.marks[osKey(c, mark)]
		if !ok {
			o.p.add("osupgrade", "the mark %q of %s is missing", mark, c)
		}
		return m.At, ok
	}
	var names []string
	var times []float64
	push := func(c, mark string) {
		if t, ok := at(c, mark); ok {
			names, times = append(names, c+" "+mark), append(times, t)
		}
	}
	push("os-ready", "ready")
	for _, c := range osCases() {
		push(c.Name, "start")
		if c.Cut != "" {
			push(c.Name, "held")
			push(c.Name, "cut")
			push(c.Name, "boot")
		}
		push(c.Name, "end")
	}
	push("os-end", "end")
	for i := 1; i < len(times); i++ {
		if times[i] < times[i-1] {
			o.p.add("osupgrade", "the mark %s is before the mark %s", names[i], names[i-1])
		}
	}
	for _, c := range osCases() {
		if c.Cut == "" {
			continue
		}
		held, boot := o.marks[osKey(c.Name, "held")], o.marks[osKey(c.Name, "boot")]
		if held.Boot == "-" || boot.Boot == "-" || held.Boot == boot.Boot {
			o.p.add("osupgrade", "%s: the boot id before the cut is %q and after it %q: the machine was not cut", c.Name, held.Boot, boot.Boot)
		}
	}
	for _, w := range osRuns() {
		r, ran := o.runs[osKey(w.Case, w.Machine, w.Run)]
		start, okS := o.marks[osKey(w.Case, "start")]
		end, okE := o.marks[osKey(w.Case, "end")]
		// A run's times are whole seconds and a mark's are not.
		if ran && okS && okE && (r.Start < start.At-1 || r.End > end.At+1) {
			o.p.add("osupgrade", "%s ran outside its case", w.name())
		}
	}
}

func (o *osData) clock(l *labRun) {
	n := 0
	for _, r := range o.cells(l, fileOSClock, 3) {
		v, err := strconv.ParseFloat(r[2], 64)
		if err != nil || !(math.Abs(v) <= maxClockOffset.Seconds()) {
			o.p.add("osupgrade", "the clock of %s was %q seconds from the host's, the limit is %.1f: the probes cannot be laid on the marks", r[1], r[2], maxClockOffset.Seconds())
			continue
		}
		n++
	}
	if n < 2 {
		o.p.add("osupgrade", "%s has %d good readings, want one before the cases and one after", fileOSClock, n)
	}
}

// window is the times from a to b of the given marks, and whether both are there. A missing mark is reported by order.
func (o *osData) window(a, b [2]string) (from, to float64, ok bool) {
	x, okA := o.marks[osKey(a[0], a[1])]
	y, okB := o.marks[osKey(b[0], b[1])]
	return x.At, y.At, okA && okB
}

func inside(times []float64, from, to float64) []float64 {
	var out []float64
	for _, t := range times {
		if t >= from && t <= to {
			out = append(out, t)
		}
	}
	return out
}

// dns holds what the two nodes answered to the client, over the whole run and in each case.
func (o *osData) dns(l *labRun) {
	qs, p := parseSeries("osupgrade", l.d.read(fileOSDNS))
	o.p = append(o.p, p...)
	all, right := map[string][]float64{}, map[string][]float64{}
	wrong := map[string][]float64{}
	var either []float64
	for _, q := range qs {
		for _, n := range []string{roleNode1, roleNode2} {
			if q.Server != l.m["DNS_IP_"+n] {
				continue
			}
			all[n] = append(all[n], q.At)
			if q.Outcome == "NOERROR" && q.Answer == faultAnswer {
				right[n] = append(right[n], q.At)
				either = append(either, q.At)
			} else {
				wrong[n] = append(wrong[n], q.At)
			}
		}
	}
	for _, m := range []map[string][]float64{all, right, wrong} {
		for _, n := range sortedKeys(m) {
			slices.Sort(m[n])
		}
	}
	slices.Sort(either)
	from, to, ok := o.window([2]string{"os-ready", "ready"}, [2]string{"os-end", "end"})
	if !ok {
		return
	}
	for _, n := range []string{roleNode1, roleNode2} {
		if g := silence(inside(all[n], from, to), from, to); g > osProbeGap {
			o.p.add("osupgrade", "the DNS probe did not ask %s for %s: it proves nothing about that time", n, seconds(g))
		}
	}
	if g := silence(inside(either, from, to), from, to); g > osBothSilent {
		o.p.add("osupgrade", "neither node answered right for %s, the bound is %s", seconds(g), seconds(osBothSilent))
	}
	for _, c := range osCases() {
		from, to, ok := o.window([2]string{c.Name, "start"}, [2]string{c.Name, "end"})
		if !ok {
			continue
		}
		for _, n := range []string{roleNode1, roleNode2} {
			start := from
			if c.Cut == n {
				boot, ok := o.marks[osKey(c.Name, "boot")]
				if !ok {
					continue
				}
				back := inside(right[n], boot.At, to)
				switch {
				case len(back) == 0:
					o.p.add("osupgrade", "%s: %s gave no right answer after the start of its machine", c.Name, n)
					continue
				case back[0]-boot.At > osNodeBack:
					o.p.add("osupgrade", "%s: %s took %s from the start of its machine to a right answer, the bound is %s", c.Name, n, seconds(back[0]-boot.At), seconds(osNodeBack))
				}
				// From its first right answer on it is held to the bounds of the others.
				start = back[0]
			}
			if lost := len(inside(wrong[n], start, to)); lost > osNodeLost {
				o.p.add("osupgrade", "%s: %s left %d questions without a right answer, the bound is %d", c.Name, n, lost, osNodeLost)
			}
			if g := silence(inside(right[n], start, to), start, to); g > osNodeSilent {
				o.p.add("osupgrade", "%s: %s gave no right answer for %s, the bound is %s", c.Name, n, seconds(g), seconds(osNodeSilent))
			}
		}
	}
}

// panel holds what the client saw of the panel: how long it was away, and that it came back.
func (o *osData) panel(l *labRun) {
	var all, right, wrong []float64
	code := map[float64]string{}
	for _, r := range o.cells(l, fileOSPanel, 2) {
		t := o.float(fileOSPanel, r[0])
		all, code[t] = append(all, t), r[1]
		if r[1] == "200" {
			right = append(right, t)
		} else {
			wrong = append(wrong, t)
		}
	}
	slices.Sort(all)
	slices.Sort(right)
	slices.Sort(wrong)
	from, to, ok := o.window([2]string{"os-ready", "ready"}, [2]string{"os-end", "end"})
	if !ok {
		return
	}
	if g := silence(inside(all, from, to), from, to); g > osProbeGap {
		o.p.add("osupgrade", "the panel probe did not ask for %s: it proves nothing about that time", seconds(g))
	}
	// back holds the longest time without an answer between from and to, and that the panel answered at the end of it.
	back := func(c string, from, to float64) {
		if g := silence(inside(right, from, to), from, to); g > osPanelAway {
			o.p.add("osupgrade", "%s: the panel was away %s, the bound is %s", c, seconds(g), seconds(osPanelAway))
		}
		if in := inside(all, from, to); len(in) == 0 || code[in[len(in)-1]] != "200" {
			o.p.add("osupgrade", "%s: the panel did not answer at the end", c)
		}
	}
	if from, to, ok := o.window([2]string{"os-panel", "start"}, [2]string{"os-panel", "end"}); ok {
		back("os-panel", from, to)
	}
	if from, to, ok := o.window([2]string{"os-fail-panel", "start"}, [2]string{"os-fail-panel", "end"}); ok {
		if n := len(inside(wrong, from, to)); n > 1 {
			o.p.add("osupgrade", "os-fail-panel: the panel did not answer %d times while a set without Docker failed", n)
		}
	}
	boot, okBoot := o.marks[osKey("os-cut-panel", "boot")]
	end, okEnd := o.marks[osKey("os-cut-panel", "end")]
	if !okBoot || !okEnd {
		return
	}
	repair, ran := o.runs[osKey("os-cut-panel", rolePanel, "repair")]
	if ran {
		back("os-cut-panel repair", repair.Start, end.At)
	}
	up := inside(right, boot.At, end.At)
	if len(up) > 0 && up[0]-boot.At <= osPanelBack {
		return
	}
	// The panel did not come back with its host: the operator must have been told what to type, and it must have worked.
	said := o.said[osKey("os-cut-panel", rolePanel, "repair")]
	if !strings.Contains(said, osPanelDownSaid) || !strings.Contains(said, osRestartSaid) {
		o.p.add("osupgrade", "os-cut-panel: the panel did not answer within %s of the start of its host, and the repair did not name the command that starts it", seconds(osPanelBack))
	}
}

// docker holds what happened to the Docker daemon and the panel's unit on the panel host.
func (o *osData) docker() {
	need := func(c, moment string) (osDock, bool) {
		v, ok := o.docks[osKey(c, moment)]
		if !ok {
			o.p.add("osupgrade", "%s has no reading of Docker at the moment %q", c, moment)
		}
		return v, ok
	}
	if a, ok := need("os-panel", "before"); ok {
		if b, ok := need("os-panel", "after-first"); ok && (a.Invocation == "" || b.Invocation == "" || a.Invocation == b.Invocation) {
			o.p.add("osupgrade", "os-panel: the Docker daemon is the run %q before the upgrade and %q after it: it was not restarted, so the case proves nothing", a.Invocation, b.Invocation)
		}
	}
	if a, ok := need("os-fail-panel", "before"); ok {
		for _, m := range []string{"after-first", "after-again", "after-repair", "end"} {
			if b, ok := need("os-fail-panel", m); ok && (a.Invocation == "" || a.Invocation != b.Invocation) {
				o.p.add("osupgrade", "os-fail-panel: the Docker daemon was restarted (%s) by a set without Docker", m)
			}
		}
	}
	need("os-cut-panel", "boot")
	for _, c := range []string{"os-panel", "os-fail-panel", "os-cut-panel"} {
		if v, ok := need(c, "end"); ok && (v.Unit != "active" || v.Healthy != "1") {
			o.p.add("osupgrade", "%s: at its end the panel's unit is %q and healthy is %q", c, v.Unit, v.Healthy)
		}
	}
	if v, ok := o.docks[osKey("os-cut-panel", "restarted")]; ok && v.Healthy != "1" {
		o.p.add("osupgrade", "os-cut-panel: the command the repair named did not bring the panel back")
	}
}

// end holds the machines at the end: dpkg has nothing open, the units run, the panel answers.
func (o *osData) end(l *labRun) {
	type row struct {
		lines, unfinished, healthy string
		failed                     []string
		states                     map[string]string
	}
	rows := map[string]row{}
	for _, r := range o.cells(l, fileOSEnd, 7) {
		v := row{lines: r[2], unfinished: r[3], healthy: r[6], states: map[string]string{}}
		if r[4] != "-" {
			v.failed = strings.Split(r[4], ",")
		}
		for _, s := range strings.Split(r[5], ",") {
			u, state, _ := strings.Cut(s, "=")
			v.states[u] = state
		}
		rows[osKey(r[0], r[1])] = v
	}
	need := map[string][]string{
		rolePanel: {"docker", "containerd", "ctrlz-panel"},
		roleNode1: {"ctrlz-agent", "ctrlz-dns", "ctrlz-proxy", "ctrlz-block", "ctrlz-xrayctl", "ctrlz-unbound", "chrony"},
	}
	need[roleNode2] = need[roleNode1]
	for _, m := range []string{rolePanel, roleNode1, roleNode2} {
		ready, okReady := rows[osKey("ready", m)]
		v, ok := rows[osKey("end", m)]
		if !ok || !okReady {
			o.p.add("osupgrade", "%s has no reading of %s before the cases and at the end", fileOSEnd, m)
			continue
		}
		if v.lines != "0" || v.unfinished != "-" {
			o.p.add("osupgrade", "at the end dpkg --audit on %s has %s lines (unfinished: %s)", m, v.lines, v.unfinished)
		}
		for _, u := range need[m] {
			if v.states[u] != "active" {
				o.p.add("osupgrade", "at the end the unit %s on %s is %q", u, m, v.states[u])
			}
		}
		// A unit of Ubuntu that had failed before the first command is not this run's; one of the product or of what it stands on is.
		for _, u := range v.failed {
			ours := strings.HasPrefix(u, "ctrlz") || strings.HasPrefix(u, "docker") || strings.HasPrefix(u, "containerd") || strings.HasPrefix(u, "chrony")
			if ours || !slices.Contains(ready.failed, u) {
				o.p.add("osupgrade", "at the end the unit %s on %s has failed", u, m)
			}
		}
		if m == rolePanel && v.healthy != "1" {
			o.p.add("osupgrade", "at the end the panel does not answer")
		}
	}
}

func judgeOSUpgrade(l *labRun) []string {
	o := &osData{}
	o.parse(l)
	o.commands()
	o.packages()
	o.order()
	o.clock(l)
	o.dns(l)
	o.panel(l)
	o.docker()
	o.end(l)
	return o.p
}
