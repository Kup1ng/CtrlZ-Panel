package vmlab

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The self-tests of the judge of `osupgrade` and of the parts of its step file that a lab run would otherwise be the first to
// try. writeOSUpgradeLab writes the evidence of a run that behaved; each break below is one fault the judge must see.

const (
	osT0      = float64(demoStart + 500) // the mark os-ready
	osCaseLen = 900.0
	// The offsets inside a case that cuts: the reading at which dpkg holds the package, the cut and the start of the machine.
	osHeldAt, osCutAt, osBootAt = 20.0, 22.0, 40.0
)

// osCaseStart is the start mark of the case of index i, in the order of osCases.
func osCaseStart(i int) float64 { return osT0 + 100 + float64(i)*1000 }

var osEndAt = osCaseStart(len(osCases())) + 50

// osFakeVersions are the numbers of the three sets.
var osFakeVersions = map[string]uint64{"good": 202612310001, "bad": 202612310002, "cut": 202612310003}

// osSetPkgs are the packages of each set, with the level of the lab's repack; 0 is the version the machine had.
var osSetPkgs = map[string]map[string]int{
	"good": {"bash": 0, "containerd.io": 1, "docker-ce": 1, "less": 1, "nano": 1},
	"bad":  {"less": 2, "nano": 2},
	"cut":  {"containerd.io": 3, "docker-ce": 3, "less": 3, "nano": 3},
}

type osSimPkg struct {
	level int
	state string
}

// osSim is the packages of the three servers as the run goes.
type osSim map[string]map[string]osSimPkg

func newOSSim() osSim {
	s := osSim{}
	for _, m := range []string{rolePanel, roleNode1, roleNode2} {
		s[m] = map[string]osSimPkg{"bash": {0, "installed"}, "less": {0, "installed"}, "nano": {0, "installed"}}
	}
	s[rolePanel]["docker-ce"], s[rolePanel]["containerd.io"] = osSimPkg{0, "installed"}, osSimPkg{0, "installed"}
	return s
}

func (s osSim) apply(machine, set, state string, names ...string) {
	for n, level := range osSetPkgs[set] {
		if _, has := s[machine][n]; has && (len(names) == 0 || slices.Contains(names, n)) && level > 0 {
			s[machine][n] = osSimPkg{level, state}
		}
	}
}

// reading is the rows of one reading of the set's packages, and its audit row.
func (s osSim) reading(c, moment, machine, set string) (pkgs, audit string) {
	var p strings.Builder
	var broken []string
	for _, n := range sortedKeys(osSetPkgs[set]) {
		have, ok := s[machine][n]
		if !ok {
			continue
		}
		want := osSetPkgs[set][n]
		ge := 0
		if have.level >= want {
			ge = 1
		}
		fmt.Fprintf(&p, "%s\t%s\t%s\t%s\t1.0+ctrlzlab%d\t%s\t1.0+ctrlzlab%d\t%d\n", c, moment, machine, n, have.level, have.state, want, ge)
	}
	for _, n := range sortedKeys(s[machine]) {
		if s[machine][n].state != "installed" {
			broken = append(broken, n)
		}
	}
	list := "-"
	if len(broken) > 0 {
		list = strings.Join(broken, ",")
	}
	return p.String(), fmt.Sprintf("%s\t%s\t%s\t%d\t%s\t0\n", c, moment, machine, 3*len(broken), list)
}

func writeOSUpgradeLab(t *testing.T) string {
	t.Helper()
	s := scenarios["osupgrade"]
	dir := writeScenarioLab(t, s)
	put := func(rel, text string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var runs, pkgs, audit, marks, docker strings.Builder
	sim := newOSSim()
	read := func(c, moment, machine, set string) {
		p, a := sim.reading(c, moment, machine, set)
		pkgs.WriteString(p)
		audit.WriteString(a)
	}
	mark := func(c, m, machine string, at float64, boot string) {
		fmt.Fprintf(&marks, "%s\t%s\t%s\t%.3f\t%s\n", c, m, machine, at, boot)
	}
	installed := map[string]uint64{}
	mark("os-ready", "ready", rolePanel, osT0, "boot-1")
	all := osRuns()
	for i, c := range osCases() {
		start := osCaseStart(i)
		var own []osRun
		for _, r := range all {
			if r.Case == c.Name {
				own = append(own, r)
			}
		}
		mark(c.Name, "start", own[0].Machine, start, "boot-1")
		seen := map[string]bool{}
		for _, r := range own {
			if !seen[r.Machine] {
				seen[r.Machine] = true
				read(c.Name, "before", r.Machine, r.Set)
			}
		}
		if c.Cut != "" {
			// What the cut finds: dpkg holds the package, and whatever it had unpacked behind it.
			sim.apply(c.Cut, own[0].Set, "unpacked")
			sim.apply(c.Cut, own[0].Set, "half-configured", c.Held)
			read(c.Name, "held", c.Cut, own[0].Set)
			mark(c.Name, "held", c.Cut, start+osHeldAt, "boot-1")
			mark(c.Name, "cut", c.Cut, start+osCutAt, "-")
			mark(c.Name, "boot", c.Cut, start+osBootAt, "boot-2")
			read(c.Name, "boot", c.Cut, own[0].Set)
		}
		for k, r := range own {
			before := installed[r.Machine]
			after := before
			switch {
			case r.Exit == 0:
				sim.apply(r.Machine, r.Set, "installed")
				after = osFakeVersions[r.Set]
				installed[r.Machine] = after
			case r.Exit == 14:
				sim.apply(r.Machine, r.Set, "unpacked")
				sim.apply(r.Machine, r.Set, "half-configured", "less")
			}
			code := r.Exit
			if code < 0 {
				code = 1
			}
			at := start + 100 + 100*float64(k)
			fmt.Fprintf(&runs, "%s\t%s\t%s\t%d\t%.0f\t%.0f\t%d\t%d\t%d\n", r.Case, r.Run, r.Machine, code, at, at+50, osFakeVersions[r.Set], before, after)
			said := "ctrlz-install: a line of the run\n"
			for _, w := range r.Words {
				said += strings.ReplaceAll(w, "{v}", strconv.FormatUint(osFakeVersions[r.Set], 10)) + "\n"
			}
			put(r.said(), said)
			read(c.Name, "after-"+r.Run, r.Machine, r.Set)
		}
		mark(c.Name, "end", own[len(own)-1].Machine, start+osCaseLen, "boot-1")
	}
	mark("os-end", "end", rolePanel, osEndAt, "boot-1")
	for _, d := range [][3]string{
		{"os-panel", "before", "run-a"}, {"os-panel", "after-first", "run-b"}, {"os-panel", "end", "run-b"},
		{"os-fail-panel", "before", "run-b"}, {"os-fail-panel", "after-first", "run-b"}, {"os-fail-panel", "after-again", "run-b"},
		{"os-fail-panel", "after-repair", "run-b"}, {"os-fail-panel", "end", "run-b"},
		{"os-cut-panel", "before", "run-b"}, {"os-cut-panel", "boot", "run-c"}, {"os-cut-panel", "after-first", "run-c"},
		{"os-cut-panel", "after-repair", "run-d"}, {"os-cut-panel", "end", "run-d"},
	} {
		fmt.Fprintf(&docker, "%s\t%s\t%s\tactive\t1\n", d[0], d[1], d[2])
	}
	put(fileOSRuns, runs.String())
	put(fileOSPkgs, pkgs.String())
	put(fileOSAudit, audit.String())
	put(fileOSMarks, marks.String())
	put(fileOSDocker, docker.String())

	// The probes, every 2 s. node2 is silent while its machine is cut and for a minute after its start; the panel is away
	// while Docker restarts and while its host is cut.
	var dns, panel strings.Builder
	nodeCut, panelCut := osCaseStart(4), osCaseStart(5)
	between := func(t, a, b float64) bool { return t >= a && t < b }
	for at := osT0; at <= osEndAt; at += 2 {
		for i, ip := range []string{"10.77.0.111", "10.77.0.112"} {
			outcome, answer := "NOERROR", faultAnswer
			if i == 1 && between(at, nodeCut+osCutAt, nodeCut+osBootAt+60) {
				outcome, answer = "TIMEOUT", "-"
			}
			fmt.Fprintf(&dns, "%.3f\te1\tudp\t%s\tfresh\t%s\t%s\t1\n", at, ip, outcome, answer)
		}
		code := "200"
		switch {
		case between(at, osCaseStart(1)+120, osCaseStart(1)+150), between(at, panelCut+osCutAt, panelCut+osBootAt+60):
			code = "000"
		case between(at, panelCut+220, panelCut+240):
			code = "502"
		}
		fmt.Fprintf(&panel, "%.3f\t%s\n", at, code)
	}
	put(fileOSDNS, dns.String())
	put(fileOSPanel, panel.String())
	put(fileOSClock, fmt.Sprintf("%.3f\tclient\t0.010\n%.3f\tclient\t-0.020\n", osT0, osEndAt))
	units := "ctrlz-agent=active,ctrlz-dns=active,ctrlz-proxy=active,ctrlz-block=active,ctrlz-xrayctl=active,ctrlz-unbound=active,chrony=active"
	var end strings.Builder
	for _, m := range []string{"ready", "end"} {
		// A unit of Ubuntu that had failed before the first command stays failed: that is not the run's.
		fmt.Fprintf(&end, "%s\tpanel\t0\t-\tfwupd.service\tdocker=active,containerd=active,ctrlz-panel=active\t1\n", m)
		fmt.Fprintf(&end, "%s\tnode1\t0\t-\t-\t%s\t-\n%s\tnode2\t0\t-\t-\t%s\t-\n", m, units, m, units)
	}
	put(fileOSEnd, end.String())
	return dir
}

// osRows rewrites the rows of a file: f returns a row changed, or nil to drop it.
func osRows(t *testing.T, dir, rel string, f func(c []string) []string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	changed := false
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		c := strings.Split(l, "\t")
		was := slices.Clone(c)
		n := f(c)
		if n == nil || !slices.Equal(was, n) {
			changed = true
		}
		if n != nil {
			out = append(out, strings.Join(n, "\t"))
		}
	}
	if !changed {
		t.Fatalf("the break of %s changes nothing", rel)
	}
	if err := os.WriteFile(p, []byte(strings.Join(out, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// osSet sets column col of every row whose first columns are key.
func osSet(t *testing.T, dir, rel string, key []string, col int, v string) {
	t.Helper()
	osRows(t, dir, rel, func(c []string) []string {
		if slices.Equal(c[:len(key)], key) {
			c[col] = v
		}
		return c
	})
}

// The keys of the rows: case, run, machine of runs.tsv; case, moment, machine of the others.
func osRunKey(c, run, machine string) []string { return []string{c, run, machine} }
func osAt(c, moment, machine string) []string  { return []string{c, moment, machine} }
func osPkgKey(c, moment, m, p string) []string { return []string{c, moment, m, p} }
func osSaidPath(c, machine, run string) string {
	return osRun{Case: c, Machine: machine, Run: run}.said()
}

// osSilence makes the answers of a server, or of both for "", wrong between a and b.
func osSilence(t *testing.T, dir, server string, a, b float64) {
	t.Helper()
	osRows(t, dir, fileOSDNS, func(c []string) []string {
		at, _ := strconv.ParseFloat(c[0], 64)
		if (server == "" || c[3] == server) && at >= a && at <= b {
			c[5], c[6] = "TIMEOUT", "-"
		}
		return c
	})
}

// osPanelSays sets what the panel probe saw between a and b.
func osPanelSays(t *testing.T, dir, code string, a, b float64) {
	t.Helper()
	osRows(t, dir, fileOSPanel, func(c []string) []string {
		at, _ := strconv.ParseFloat(c[0], 64)
		if at >= a && at <= b {
			c[1] = code
		}
		return c
	})
}

func osJudged(dir string) string {
	return strings.Join(judgeScenario(dir, "osupgrade", []string{"a-secret-of-the-run"}), "\n")
}

// Catches: a judge that refuses a run that behaved, and a list of required files that is not what the judge reads.
func TestJudgeOSUpgradeAcceptsAGoodRun(t *testing.T) {
	s := scenarios["osupgrade"]
	dir := writeOSUpgradeLab(t)
	d := &labDir{root: dir}
	if p := judgeRun(d, s, []string{"a-secret-of-the-run"}); len(p) != 0 {
		t.Fatalf("a run that behaved was refused:\n%s", strings.Join(p, "\n"))
	}
	listed := map[string]bool{}
	for _, f := range s.files() {
		listed[f.Path] = true
	}
	if !maps.Equal(listed, d.reads) {
		t.Errorf("required %v\nread %v", sortedKeys(listed), sortedKeys(d.reads))
	}
}

// Each break is a fault of the product or of the run that must turn the run red.
func TestJudgeOSUpgradeRefusesEachBreak(t *testing.T) {
	nodes, panel, failNode, failPanel := osCaseStart(0), osCaseStart(1), osCaseStart(2), osCaseStart(3)
	cutNode, cutPanel := osCaseStart(4), osCaseStart(5)
	v := func(set string) string { return strconv.FormatUint(osFakeVersions[set], 10) }
	said := func(c, m, run, old, neu string) func(*testing.T, string) {
		return func(t *testing.T, dir string) { editFile(t, dir, osSaidPath(c, m, run), old, neu) }
	}
	set := func(rel string, key []string, col int, val string) func(*testing.T, string) {
		return func(t *testing.T, dir string) { osSet(t, dir, rel, key, col, val) }
	}
	silent := func(server string, a, b float64) func(*testing.T, string) {
		return func(t *testing.T, dir string) { osSilence(t, dir, server, a, b) }
	}
	away := func(code string, a, b float64) func(*testing.T, string) {
		return func(t *testing.T, dir string) { osPanelSays(t, dir, code, a, b) }
	}
	for _, tc := range []struct {
		name   string
		break_ func(*testing.T, string)
		want   string
	}{
		{"a node's upgrade fails", set(fileOSRuns, osRunKey("os-nodes", "first", "node2"), 3, "1"), "os-nodes node2 first ended with 1, want 0"},
		{"the advertised node is upgraded without --serving", set(fileOSRuns, osRunKey("os-nodes", "refused", "node1"), 3, "0"), "os-nodes node1 refused ended with 0: it was to be refused"},
		{"the refusal does not name --serving", said("os-nodes", "node1", "refused", "or pass --serving", ""), `did not tell the operator "or pass --serving"`},
		{"the refused command moves a package", set(fileOSPkgs, osPkgKey("os-nodes", "after-refused", "node1", "less"), 4, "1.0+ctrlzlab1"), "a refused command changes nothing"},
		{"node1 before the fallback has ended", set(fileOSRuns, osRunKey("os-nodes", "first", "node1"), 4, fmt.Sprintf("%.0f", nodes+101)), "node1 was upgraded before node2"},
		{"the set with the failing postinst installs", set(fileOSRuns, osRunKey("os-fail-node", "first", "node1"), 3, "0"), "os-fail-node node1 first ended with 0, want 14"},
		{"the failure does not give the repair command", said("os-fail-node", "node1", "first", "upgrade os "+v("bad")+" --serving --repair", "upgrade os"), `did not tell the operator "sudo ctrlz-node upgrade os ` + v("bad") + ` --serving --repair"`},
		{"the script's own message is not shown", said("os-fail-panel", "panel", "first", osPostinstSaid, ""), `did not tell the operator "ctrlzlab:`},
		{"the second run does not say dpkg is unfinished", said("os-fail-node", "node1", "again", osInterrupted, ""), "os-fail-node node1 again did not tell the operator"},
		{"the second run changes the host", set(fileOSPkgs, osPkgKey("os-fail-node", "after-again", "node1", "less"), 5, "installed"), "a run over an unfinished dpkg changes nothing"},
		{"the repair fails", set(fileOSRuns, osRunKey("os-fail-panel", "repair", "panel"), 3, "15"), "os-fail-panel panel repair ended with 15, want 0"},
		{"a repair ends partial with the panel up", set(fileOSRuns, osRunKey("os-cut-panel", "repair", "panel"), 3, "4"), "os-cut-panel panel repair ended with 4, want 0"},
		{"the number is not recorded after a repair", set(fileOSRuns, osRunKey("os-cut-node", "repair", "node2"), 8, v("good")), "the installed number went from"},
		{"a failed run is recorded as installed", set(fileOSRuns, osRunKey("os-fail-node", "first", "node1"), 8, v("bad")), "failed and the installed number went"},
		{"the failed postinst leaves nothing unfinished", func(t *testing.T, dir string) {
			osSet(t, dir, fileOSPkgs, osPkgKey("os-fail-node", "after-first", "node1", "less"), 5, "installed")
		}, "want half-configured: the case proves nothing"},
		{"a package does not move", set(fileOSPkgs, osPkgKey("os-nodes", "after-first", "node2", "less"), 7, "0"), "os-nodes node2 first ended well and less on node2"},
		{"the set holds nothing new for Docker", set(fileOSPkgs, osPkgKey("os-panel", "before", "panel", "docker-ce"), 7, "1"), "not under the set's version: the run proves nothing"},
		{"a package stays unpacked after success", set(fileOSPkgs, osPkgKey("os-cut-node", "after-repair", "node2", "nano"), 5, "unpacked"), "os-cut-node node2 repair ended well and nano"},
		{"upgrade os installs a new package", func(t *testing.T, dir string) {
			editFile(t, dir, fileOSPkgs, "", "os-nodes\tafter-first\tnode2\tvim\t9.1\tinstalled\t9.1\t1\n")
		}, "installs no new package"},
		{"dpkg --audit is not empty after success", set(fileOSAudit, osAt("os-panel", "after-first", "panel"), 3, "2"), "os-panel panel first ended well and dpkg --audit"},
		{"a case starts on a broken machine", set(fileOSAudit, osAt("os-cut-node", "before", "node2"), 5, "1"), "had to be mended"},
		{"the power is cut after dpkg is done", set(fileOSPkgs, osPkgKey("os-cut-node", "held", "node2", "less"), 5, "installed"), "the power was not cut while dpkg worked"},
		{"the machine was not cut", set(fileOSMarks, []string{"os-cut-panel", "boot"}, 4, "boot-1"), "the machine was not cut"},
		{"the cut leaves nothing to repair", set(fileOSAudit, osAt("os-cut-panel", "boot", "panel"), 4, "-"), "the cut left nothing to repair"},
		{"the plain run after the cut is not refused", set(fileOSRuns, osRunKey("os-cut-node", "first", "node2"), 3, "0"), "os-cut-node node2 first ended with 0, want 10"},
		{"the plain run after the cut changes the host", set(fileOSPkgs, osPkgKey("os-cut-panel", "after-first", "panel", "containerd.io"), 5, "installed"), "the plain command after the cut changes nothing"},
		{"neither node answers for 6 s", silent("", panel+10, panel+14), "neither node answered right"},
		{"six questions lost, never two in a row", func(t *testing.T, dir string) {
			for i := range 6 {
				osSilence(t, dir, "10.77.0.111", nodes+10+float64(4*i), nodes+10+float64(4*i))
			}
		}, "os-nodes: node1 left 6 questions without a right answer"},
		{"a node is silent for 12 s", silent("10.77.0.111", failNode+10, failNode+18), "os-fail-node: node1 gave no right answer for 12.0 s"},
		{"the cut node does not come back in its case", silent("10.77.0.112", cutNode+osCutAt, cutNode+osCaseLen), "node2 gave no right answer after the start of its machine"},
		{"the cut node takes 302 s to answer", silent("10.77.0.112", cutNode+osCutAt, cutNode+osBootAt+301), "from the start of its machine to a right answer"},
		{"the DNS probe stops", func(t *testing.T, dir string) {
			osRows(t, dir, fileOSDNS, func(c []string) []string {
				if at, _ := strconv.ParseFloat(c[0], 64); c[3] == "10.77.0.111" && at > failPanel && at < failPanel+30 {
					return nil
				}
				return c
			})
		}, "the DNS probe did not ask node1"},
		{"the panel is away over 300 s while Docker moves", away("000", panel+120, panel+440), "os-panel: the panel was away"},
		{"the panel does not come back after the upgrade", away("000", panel+120, panel+osCaseLen), "os-panel: the panel did not answer at the end"},
		{"Docker is not restarted", set(fileOSDocker, []string{"os-panel", "after-first"}, 2, "run-a"), "it was not restarted, so the case proves nothing"},
		{"a set without Docker restarts it", set(fileOSDocker, []string{"os-fail-panel", "after-first"}, 2, "run-x"), "was restarted (after-first)"},
		{"a set without Docker announces Docker", func(t *testing.T, dir string) {
			editFile(t, dir, osSaidPath("os-fail-panel", "panel", "first"), "", osDockerSaid+":\n")
		}, "announced a Docker update"},
		{"the panel drops while a set without Docker fails", away("000", failPanel+100, failPanel+103), "the panel did not answer 2 times"},
		{"the panel does not come back and the repair says nothing", func(t *testing.T, dir string) {
			osPanelSays(t, dir, "000", cutPanel+osCutAt, cutPanel+760)
			osSet(t, dir, fileOSRuns, osRunKey("os-cut-panel", "repair", "panel"), 4, fmt.Sprintf("%.0f", cutPanel+700))
			osSet(t, dir, fileOSRuns, osRunKey("os-cut-panel", "repair", "panel"), 5, fmt.Sprintf("%.0f", cutPanel+750))
		}, "the repair did not name the command that starts it"},
		{"the named command does not bring the panel back", func(t *testing.T, dir string) {
			editFile(t, dir, fileOSDocker, "", "os-cut-panel\trestarted\trun-d\tfailed\t0\n")
		}, "did not bring the panel back"},
		{"the panel's unit is not active after a case", set(fileOSDocker, []string{"os-panel", "end"}, 3, "failed"), `at its end the panel's unit is "failed"`},
		{"a unit of the product has failed at the end", set(fileOSEnd, []string{"end", "panel"}, 4, "fwupd.service,ctrlz-backup-wal.service"), "the unit ctrlz-backup-wal.service on panel has failed"},
		{"a unit of Ubuntu newly fails", set(fileOSEnd, []string{"end", "node1"}, 4, "cloud-final.service"), "the unit cloud-final.service on node1 has failed"},
		{"a node's unit is not active at the end", func(t *testing.T, dir string) {
			editFile(t, dir, fileOSEnd, "end\tnode1\t0\t-\t-\tctrlz-agent=active,ctrlz-dns=active", "end\tnode1\t0\t-\t-\tctrlz-agent=active,ctrlz-dns=failed")
		}, `the unit ctrlz-dns on node1 is "failed"`},
		{"the panel does not answer at the end", set(fileOSEnd, []string{"end", "panel"}, 6, "0"), "at the end the panel does not answer"},
		{"dpkg --audit is not empty at the end", set(fileOSEnd, []string{"end", "node2"}, 2, "3"), "at the end dpkg --audit on node2"},
		{"the client's clock is off", func(t *testing.T, dir string) {
			editFile(t, dir, fileOSClock, "\t0.010", "\t0.900")
		}, "the clock of client"},
		{"a command never runs", func(t *testing.T, dir string) {
			osRows(t, dir, fileOSRuns, func(c []string) []string {
				if c[0] == "os-cut-panel" && c[1] == "repair" {
					return nil
				}
				return c
			})
		}, "os-cut-panel panel repair never ran"},
		{"two sets with one number", func(t *testing.T, dir string) {
			osRows(t, dir, fileOSRuns, func(c []string) []string {
				if c[6] == v("bad") {
					c[6] = v("good")
				}
				return c
			})
		}, "each set must be above the one before"},
		{"a case that never ended", func(t *testing.T, dir string) {
			osRows(t, dir, fileOSMarks, func(c []string) []string {
				if c[0] == "os-fail-node" && c[1] == "end" {
					return nil
				}
				return c
			})
		}, `the mark "end" of os-fail-node is missing`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeOSUpgradeLab(t)
			tc.break_(t, dir)
			if got := osJudged(dir); !strings.Contains(got, tc.want) {
				t.Errorf("want %q in:\n%s", tc.want, got)
			}
		})
	}
}

// A panel that does not come back with its host is not a red run when the repair says what to type and that works (7.3). Such a
// repair cannot write its audit note through the panel and exits 4 with the set installed.
//
// Catches: a judge that wants the panel back by itself, or that wants status 0 of a repair that could not write its note, and so
// fails the behaviour the product describes.
func TestJudgeOSUpgradeAcceptsAPanelTheOperatorStarts(t *testing.T) {
	dir := writeOSUpgradeLab(t)
	cut := osCaseStart(5)
	osPanelSays(t, dir, "000", cut+osCutAt, cut+760)
	osSet(t, dir, fileOSRuns, osRunKey("os-cut-panel", "repair", "panel"), 4, fmt.Sprintf("%.0f", cut+700))
	osSet(t, dir, fileOSRuns, osRunKey("os-cut-panel", "repair", "panel"), 5, fmt.Sprintf("%.0f", cut+750))
	editFile(t, dir, osSaidPath("os-cut-panel", "panel", "repair"), "",
		"os upgrade: the panel is not running, and this command did not start it: if it should run, run `sudo systemctl restart ctrlz-panel.service`, then `sudo ctrlz doctor`\n")
	editFile(t, dir, fileOSDocker, "", "os-cut-panel\trestarted\trun-d\tactive\t1\n")
	osSet(t, dir, fileOSDocker, []string{"os-cut-panel", "boot"}, 4, "0")
	osSet(t, dir, fileOSRuns, osRunKey("os-cut-panel", "repair", "panel"), 3, "4")
	if got := osJudged(dir); got != "" {
		t.Errorf("refused:\n%s", got)
	}
}

// ---- the parts of the step file a first lab run would otherwise be the first to try ------------------------------------------

const osPrelude = stepsPrelude + `. "$LABDIR/steps-osupgrade.sh"
`

// osStubs stand in for a server: vms runs the remote script here, and dpkg's two tools answer from $WORK/pkgs ("name state
// version" per line). `dpkg --compare-versions` compares the last number of the two versions, which is all the lab's repack
// changes.
const osStubs = `
RD="$WORK/rd"; mkdir -p "$RD"
log() { echo "$*" >>"$WORK/said"; }
vms() { local r=$1; shift; bash -s -- "$@"; }
dpkg-query() {
  local f name=""
  for f in "$@"; do case $f in -*) ;; *) name=$f ;; esac; done
  case "$*" in
    *'${Package}'*) awk '{ print $2, $1 }' "$WORK/pkgs" ;;
    *'${Version}'*) awk -v p="$name" '$1 == p { printf "%s %s", $2, $3; f = 1 } END { exit !f }' "$WORK/pkgs" ;;
    *) if [ -n "$name" ]; then awk -v p="$name" '$1 == p { printf "%s", $2; f = 1 } END { exit !f }' "$WORK/pkgs"; else awk '{ print $2 }' "$WORK/pkgs"; fi ;;
  esac
}
dpkg() {
  case $1 in
    --compare-versions) [ "${2##*lab}" -ge "${4##*lab}" ] ;;
    --audit) awk '$2 != "installed" && $2 != "config-files" { print "unfinished: " $1 }' "$WORK/pkgs" ;;
    *) echo "$*" >>"$WORK/dpkg-ran"; sed -i 's/ half-configured / installed /; s/ unpacked / installed /' "$WORK/pkgs" ;;
  esac
}
export -f dpkg-query dpkg
export WORK
`

// The writers of the step file and the judge agree on the columns of every file: a run would otherwise be the first to find a
// swapped or a missing one.
//
// Mutations caught: a column left out of or added to a row of os_reading, os_mark_at, os_docker, os_state or os_clock; a
// package that is not on the machine written as a row; dpkg's unfinished list left out of the audit row.
func TestOSUpgradeWritersMatchTheJudge(t *testing.T) {
	_, _, outDir := runBash(t, osPrelude+osStubs+`
printf '%s\n' 'less half-configured 590-1+ctrlzlab1' 'nano installed 7.2+ctrlzlab2' 'gone config-files 1' >"$WORK/pkgs"
printf '%s\n' 'less 590-1+ctrlzlab2' 'nano 7.2+ctrlzlab2' 'absent 1+ctrlzlab1' 'gone 1+ctrlzlab1' >"$RD/os-bad.list"
os_reading os-fail-node after-first node1 bad 0
os_mark_at os-cut-node boot node2 1800000000.5 abc
systemctl() { case "$*" in *InvocationID*) echo run-a ;; *'is-active ctrlz-dns'*) echo failed ;; *is-active*) echo active ;; *list-units*) printf '%s\n' 'x.service loaded failed failed x' ;; esac; }
export -f systemctl
os_docker os-panel before 1
OS_NODE_UNITS="ctrlz-agent ctrlz-dns"
os_state end node1
CLOCK_OFF=; clock_measure() { CLOCK_OFF=0.004; }
os_clock
`)
	read := func(rel string) string {
		b, err := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for rel, want := range map[string]string{
		fileOSPkgs: "os-fail-node\tafter-first\tnode1\tless\t590-1+ctrlzlab1\thalf-configured\t590-1+ctrlzlab2\t0\n" +
			"os-fail-node\tafter-first\tnode1\tnano\t7.2+ctrlzlab2\tinstalled\t7.2+ctrlzlab2\t1\n",
		fileOSAudit:  "os-fail-node\tafter-first\tnode1\t1\tless\t0\n",
		fileOSMarks:  "os-cut-node\tboot\tnode2\t1800000000.5\tabc\n",
		fileOSDocker: "os-panel\tbefore\trun-a\tactive\t1\n",
		fileOSEnd:    "end\tnode1\t1\tless\tx.service\tctrlz-agent=active,ctrlz-dns=failed\t-\n",
	} {
		if got := read(rel); got != want {
			t.Errorf("%s is %q, want %q", rel, got, want)
		}
	}
	clock := tsvRows(read(fileOSClock))
	if len(clock) != 1 || len(clock[0]) != 3 || clock[0][1] != "client" || clock[0][2] != "0.004" {
		t.Errorf("clock.tsv is %v", clock)
	}
}

// A run's row holds the command's exit status and the installed number before and after, and the operator's words are kept
// without a secret of the run.
//
// Mutations caught: the status of the script lost behind `||`; the columns of runs.tsv swapped; the words kept as they came.
func TestOSUpgradeARunIsWrittenWithItsStatusAndWords(t *testing.T) {
	_, _, outDir := runBash(t, osPrelude+osStubs+`
secret_add a-secret-of-the-run
printf '%s\n' 'less installed 590-1+ctrlzlab0' >"$WORK/pkgs"
printf '%s\n' 'less 590-1+ctrlzlab2' >"$RD/os-bad.list"
os_version() { echo 7; }
os_installed() { echo 5; }
vms() { local r=$1; shift; case $1 in 7) echo "what the operator read"; echo "a token a-secret-of-the-run"; return 14 ;; esac; bash -s -- "$@"; }
os_node_run os-fail-node first node1 bad --serving
`)
	runs, err := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(fileOSRuns)))
	if err != nil {
		t.Fatal(err)
	}
	r := tsvRows(string(runs))
	if len(r) != 1 || len(r[0]) != 9 || r[0][0] != "os-fail-node" || r[0][1] != "first" || r[0][2] != "node1" || r[0][3] != "14" ||
		r[0][6] != "7" || r[0][7] != "5" || r[0][8] != "5" {
		t.Errorf("runs.tsv is %q", runs)
	}
	words, err := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(osSaidPath("os-fail-node", "node1", "first"))))
	if err != nil {
		t.Fatal(err)
	}
	if string(words) != "what the operator read\n" {
		t.Errorf("the words kept are %q", words)
	}
}

// A machine left unfinished by an earlier step is made whole before the next case, and that is said.
//
// Mutations caught: no `dpkg --configure -a`; a mend not reported; a clean machine reported as mended; the file a failing
// postinst asks for not made; a hold of an earlier cut left behind.
func TestOSUpgradeAMachineIsMadeWholeBeforeACase(t *testing.T) {
	out, work, _ := runBash(t, osPrelude+osStubs+`
OS_ETC="$WORK/etc"; OS_RUN="$WORK/run"; mkdir -p "$OS_ETC" "$OS_RUN"
vm() { :; }
printf '%s\n' 'less installed 1' >"$WORK/pkgs"
echo "clean $(os_whole node1)"
printf '%s\n' 'less half-configured 1' >"$WORK/pkgs"
: >"$OS_RUN/ctrlzlab-hold.less"
echo "broken $(os_whole node1)"
`)
	for _, want := range []string{"clean 0", "broken 1"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in %q", want, out)
		}
	}
	ran, err := os.ReadFile(filepath.Join(work, "dpkg-ran"))
	if err != nil || strings.Count(string(ran), "--configure -a") != 1 {
		t.Errorf("dpkg ran %q (%v), want one --configure -a", ran, err)
	}
	if _, err := os.Stat(filepath.Join(work, "etc", "ctrlzlab-ready")); err != nil {
		t.Error("the file the lab's postinst asks for was not made")
	}
	if _, err := os.Stat(filepath.Join(work, "run", "ctrlzlab-hold.less")); err == nil {
		t.Error("the hold of an earlier cut is still there")
	}
}

// osCutStubs: the command of the cut is a stand-in session, and the machine moves on at every sleep of the wait: dpkg's state at
// HALF sleeps, the postinst's marker at MARK sleeps, the end of the command at ENDS sleeps.
const osCutStubs = `
OS_RUN="$WORK/run"; mkdir -p "$OS_RUN"
echo 0 >"$WORK/clock"
now() { cat "$WORK/clock"; }
sleep() {
  local n=$(( $(cat "$WORK/clock") + 1 )); echo "$n" >"$WORK/clock"
  [ "$n" -ne "$HALF" ] || printf '%s\n' 'less half-configured 1' >"$WORK/pkgs"
  [ "$n" -ne "$MARK" ] || : >"$OS_RUN/ctrlzlab-held.less"
}
printf '%s\n' 'less installed 1' >"$WORK/pkgs"
step() { echo "$*" >>"$WORK/steps"; }
secret_add a-secret-of-the-run
os_cut_start() { step session "$1"; echo session-words >"$WORK/os-cut.out"; command sleep 30 & OS_SSH=$!; }
os_session_alive() { [ "$(cat "$WORK/clock")" -lt "$ENDS" ]; }
os_reading() { step reading "$2"; }
os_mark() { step mark "$2"; }
os_mark_at() { step mark "$2"; }
os_boot_id() { echo id; }
vm_kill() { step kill "$(awk '{ print $2 }' "$WORK/pkgs") $([ -e "$OS_RUN/ctrlzlab-held.less" ] && echo marked || echo unmarked)"; }
vm_start() { step start "$1"; }
wait_ssh() { step ssh "$1"; }
`

// The power is cut when dpkg holds the package and its postinst waits, and not before; the machine is read after its boot before
// anything is typed.
//
// Mutations caught: cut on the marker alone or on dpkg's state alone; cut by a clock; read the machine after the boot only after
// a command; cut although the command had ended.
func TestOSUpgradeThePowerIsCutWhileDpkgHoldsThePackage(t *testing.T) {
	want := "session node2\nreading held\nmark held\nkill half-configured marked\nmark cut\nstart node2\nssh node2\nmark boot\nreading boot\n"
	for _, tc := range []struct{ name, half, mark string }{
		{"the state first", "2", "5"},
		{"the marker first", "5", "2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, work, outDir := runBash(t, osPrelude+osStubs+osCutStubs+"HALF="+tc.half+" MARK="+tc.mark+" ENDS=99\nos_cut os-cut-node node2 less cut\n")
			if got := osSessionWords(t, outDir); got != "session-words\n" {
				t.Errorf("the words of the cut session kept: %q", got)
			}
			steps, err := os.ReadFile(filepath.Join(work, "steps"))
			if err != nil || string(steps) != want {
				t.Errorf("steps %q (%v), want %q", steps, err, want)
			}
			if n, _ := os.ReadFile(filepath.Join(work, "clock")); strings.TrimSpace(string(n)) != "5" {
				t.Errorf("the power was cut after %s waits, want 5: when both hold", strings.TrimSpace(string(n)))
			}
		})
	}
	t.Run("the command ends first", func(t *testing.T) {
		out, work, outDir := runBash(t, osPrelude+osStubs+osCutStubs+"HALF=99 MARK=99 ENDS=3\nif os_cut os-cut-node node2 less cut; then echo CUT; else echo refused; fi\n")
		steps, _ := os.ReadFile(filepath.Join(work, "steps"))
		if !strings.Contains(out, "refused") || strings.Contains(string(steps), "kill") {
			t.Errorf("out %q, steps %q: a command that ended must not be cut", out, steps)
		}
		// Mutation: keep the words only after a cut that happened.
		if got := osSessionWords(t, outDir); got != "session-words\n" {
			t.Errorf("the words of the command that ended are not kept: %q", got)
		}
	})
}

func osSessionWords(t *testing.T, outDir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(outDir, "osupgrade", "said-os-cut-node-node2-cut.txt"))
	if err != nil {
		return err.Error()
	}
	return string(b)
}

// The order of the commands on the nodes: the fallback first, the advertised node without --serving and then with it; the failing
// set twice and then its repair, with the file it asks for made only before the repair.
//
// Mutations caught: the nodes in the other order; --serving or --repair left out; the file made before the first run.
func TestOSUpgradeTheCommandsOfTheNodes(t *testing.T) {
	_, work, _ := runBash(t, osPrelude+osStubs+`
OS_ETC="$WORK/etc"; mkdir -p "$OS_ETC"; : >"$OS_ETC/ctrlzlab-ready"
admin_relogin() { :; }
os_begin() { echo "begin $*" >>"$WORK/steps"; }
os_offer() { echo "offer $*" >>"$WORK/steps"; }
os_mark() { :; }
os_node_run() { echo "run $* ready=$([ -e "$OS_ETC/ctrlzlab-ready" ] && echo 1 || echo 0)" >>"$WORK/steps"; }
step_os_nodes
step_os_fail_node
`)
	got, err := os.ReadFile(filepath.Join(work, "steps"))
	if err != nil {
		t.Fatal(err)
	}
	want := `begin os-nodes good node2 node1
offer good node2 node1
run os-nodes first node2 good ready=1
run os-nodes refused node1 good ready=1
run os-nodes first node1 good --serving ready=1
begin os-fail-node bad node1
offer bad node1
run os-fail-node first node1 bad --serving ready=0
run os-fail-node again node1 bad --serving ready=0
run os-fail-node repair node1 bad --serving --repair ready=1
`
	if string(got) != want {
		t.Errorf("the steps:\n%s\nwant:\n%s", got, want)
	}
}

// The cut of a node types the command without --serving on node2, so it starts from node1 advertised and node2 the fallback,
// whatever an earlier case left. Here node2 is the advertised one, and the two agents write their new answer one after the other.
//
// Mutations caught: the cut typed on a node that may be serving (no wait at the start of the case); only node1's answer waited for,
// or only node2's; no F6 asked; the command typed although the pair never came home.
func TestOSUpgradeTheCutOfANodeStartsFromHome(t *testing.T) {
	// The second of a stubbed clock at which each node's file reads as at home; 9999 is never.
	for _, tc := range []struct {
		name, one, two, want string
	}{
		{"node1 first", "200", "400", "force node1\nforce node2\ncut at 400\n"},
		{"node2 first", "400", "200", "force node1\nforce node2\ncut at 400\n"},
		{"node1 never", "9999", "200", "force node1\nforce node2\nfailed\n"},
		{"node2 never", "200", "9999", "force node1\nforce node2\nfailed\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, work, _ := runBash(t, osPrelude+osStubs+"ONE="+tc.one+" TWO="+tc.two+`
echo 0 >"$WORK/clock"
now() { cat "$WORK/clock"; }
# Twenty times the pause asked for, so that the 600 s bound is a few turns and not a hundred.
sleep() { echo $(( $(cat "$WORK/clock") + 20 * $1 )) >"$WORK/clock"; }
vm() {
  case $2 in *'cat /var/lib/ctrlz/serving'*) ;; *) return 1 ;; esac
  if [ "$1" = node1 ]; then [ "$(now)" -ge "$ONE" ] && echo 1 || echo 0; else [ "$(now)" -ge "$TWO" ] && echo 0 || echo 1; fi
}
fault_force_back() { echo "force $1" >>"$WORK/steps"; }
admin_relogin() { :; }
os_begin() { :; }
os_offer() { :; }
os_mark() { :; }
os_version() { echo 7; }
os_cut() { echo "cut at $(now)" >>"$WORK/steps"; }
os_node_run() { :; }
set +e
( set -e; step_os_cut_node )
rc=$?
set -e
[ "$rc" = 0 ] || echo failed >>"$WORK/steps"
`)
			got, err := os.ReadFile(filepath.Join(work, "steps"))
			if err != nil || string(got) != tc.want {
				t.Errorf("steps %q (%v), want %q", got, err, tc.want)
			}
		})
	}
}
