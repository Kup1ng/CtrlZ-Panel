package vmlab

import (
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The scenarios of the lab (p6-ops 11.6.1). One run cannot hold every fault: the timers of the product are real minutes and a
// job ends. So each scenario is one run of vmlab.sh from empty disks, with its own machines, steps, time budget, list of
// required evidence and judge. Its judge file (WORD_judge_test.go) registers it here, and its step file
// (scripts/vmlab/steps-WORD.sh; steps.sh for `base`) holds the same steps: script_test.go holds the two to each other.
//
// What holds for every run is judged here, so no scenario can forget it: the log is of this scenario and of a named Node
// commit, every step ran, in order, ok and inside the budget, every required file is there and holds something, nothing left
// the lab (11.5) with both canaries seen, and no secret is in a log. A scenario whose step did not run is therefore red.

// scenarioBase is the run of 11.6 and the word of a run with none.
const scenarioBase = "base"

// maxScenarioBudget is what a scenario's steps must stay under: a job ends at 360 minutes, and the release is built before the
// lab starts.
const maxScenarioBudget = 300 * time.Minute

// requiredFile is a file of the log directory that a run of a scenario proves nothing without.
type requiredFile struct {
	Path string
	// Written is the text by which the script writes the file, when it builds the name from a variable and not as Path.
	Written string
}

// scenario is what one judge file registers.
type scenario struct {
	Word   string
	Steps  []string
	Budget time.Duration
	Nodes  []string // node1 and node2, and node3 for a case that needs it
	Free   bool     // the nodes are enrolled with a FREE_IP (SC 5.2b)
	// OldPanel: the run installs the hand-made panel and converts it (scenario `adopt`), not the release of this tree.
	OldPanel bool
	// PanelOnly: the run has no node and no client (scenario `standard`). The panel sends the canaries, and there are no nodes,
	// so no root hints and no glue.
	PanelOnly bool
	// SkipBelowMiB is what a host must have available for the machine of the run, and 0 for a scenario that may not skip. A run
	// on a smaller host writes not-run.tsv and no step; it is judged as NOT RUN and proves nothing (notRunWord).
	SkipBelowMiB int
	Files        []requiredFile
	Cases        []evidenceCase // the clause table of the fault cases (evidence_test.go)
	Judge        func(l *labRun) []string
}

// roles are the machines of a run of the scenario.
func (s scenario) roles() []string {
	if s.PanelOnly {
		return []string{rolePanel}
	}
	return append(append([]string{rolePanel}, s.Nodes...), roleClient)
}

// canaryRole is the machine that sends the canaries of the run.
func (s scenario) canaryRole() string {
	if s.PanelOnly {
		return rolePanel
	}
	return roleClient
}

// files are all the files a run of the scenario must have: those of every run, the scenario's own and its evidence.
func (s scenario) files() []requiredFile {
	out := []requiredFile{
		{Path: fileMeta},
		{Path: fileSteps},
		{Path: fileDrops},
		{Path: fileAllow},
	}
	if !s.PanelOnly {
		out = append(out, requiredFile{Path: fileRootHints}, requiredFile{Path: fileGlue})
	}
	out = append(out, s.Files...)
	return append(out, evidenceFiles(s.Cases)...)
}

var scenarios = map[string]scenario{}

func registerScenario(s scenario) {
	if _, dup := scenarios[s.Word]; dup {
		panic("vmlab: the scenario " + s.Word + " is registered twice")
	}
	scenarios[s.Word] = s
}

var (
	reScenarioWord = regexp.MustCompile(`^[a-z][a-z0-9]{2,15}$`)
	reCommit       = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// labRun is what a scenario's own judge gets: the directory, its meta.env and the steps.
type labRun struct {
	d     *labDir
	m     meta
	steps []stepRow
}

// labDir reads files of a log directory; a missing or unreadable one is a problem, never a pass.
type labDir struct {
	root  string
	p     problems
	reads map[string]bool // every file a verdict asked for, so a test can hold the required list to it
}

func (d *labDir) read(rel string) string {
	if d.reads == nil {
		d.reads = map[string]bool{}
	}
	d.reads[rel] = true
	b, err := os.ReadFile(filepath.Join(d.root, filepath.FromSlash(rel)))
	if err != nil {
		d.p.add("files", "%s cannot be read (the script did not write it)", rel)
		return ""
	}
	return string(b)
}

func (d *labDir) rows(rel string) [][]string { return tsvRows(d.read(rel)) }

// judgeScenario runs every verdict of a scenario over a log directory and returns all that it found, so one red run shows
// every break.
func judgeScenario(dir, word string, secrets []string) []string {
	s, ok := scenarios[word]
	if !ok {
		return []string{fmt.Sprintf("scenario: no judge is registered for %q, there are: %s", word, strings.Join(sortedKeys(scenarios), ", "))}
	}
	return judgeRun(&labDir{root: dir}, s, secrets)
}

// judgeLab is the judge of the run of 11.6.
func judgeLab(dir string, secrets []string) []string {
	return judgeScenario(dir, scenarioBase, secrets)
}

func judgeRun(d *labDir, s scenario, secrets []string) []string {
	var out []string
	add := func(p []string) { out = append(out, p...) }

	if _, skipped := notRunWord(d.root, s); skipped {
		return judgeNotRun(d, s)
	}
	m, mp := parseMeta(d.read(fileMeta))
	add(mp)
	add(judgeScenarioMeta(m, s))
	steps, sp := parseSteps(d.read(fileSteps))
	add(sp)
	add(judgeSteps(steps, s.Steps, int64(s.Budget/time.Second)))
	add(judgeRequiredFiles(d.root, s.files()))

	// 11.5: the outside link.
	roles, rp := m.roleAddrs(s.roles())
	add(rp)
	recs, dp := parseDrops(d.read(fileDrops))
	add(dp)
	allow, ap := parseAllow(d.read(fileAllow))
	add(ap)
	var roots, glue []netip.Addr
	if !s.PanelOnly {
		var hp, gp []string
		roots, hp = parseRootHints(d.read(fileRootHints))
		add(hp)
		glue, gp = parseGlue(d.read(fileGlue))
		add(gp)
	}
	if b, ok := stepByName(steps, "boot"); ok {
		if last := lastEnd(steps); last > 0 {
			add(judgeNoEgress(recs, roles, allow, roots, glue, float64(b.End), float64(last), s.canaryRole()))
		}
	}
	add(judgeCanaries(recs, steps, roles, s.canaryRole()))

	if len(s.Cases) > 0 {
		add(judgeEvidence(d.read, s.Cases))
	}
	if s.Judge != nil {
		add(s.Judge(&labRun{d: d, m: m, steps: steps}))
	}

	// Last: every collected file, for a secret.
	files := map[string]string{}
	_ = filepath.WalkDir(d.root, func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return nil
		}
		if info, ierr := e.Info(); ierr == nil && info.Size() < 64<<20 {
			if b, rerr := os.ReadFile(path); rerr == nil {
				rel, _ := filepath.Rel(d.root, path)
				files[filepath.ToSlash(rel)] = string(b)
			}
		}
		return nil
	})
	add(judgeNoSecrets(files, secrets))
	// A file the script did not write is a finding of its own. These lines were collected by read and never returned, so a verdict
	// that accepts an empty file (the alerts, say) passed a lab whose file was missing.
	add(d.p)
	return out
}

// fileNotRun is what the script writes instead of a run on a host too small for the machine (infra.sh, not_run).
const fileNotRun = "not-run.tsv"

// notRunWord says whether a log directory is that of a run which did not start, and the reason in words for the test log. Only a
// scenario that may skip has one; any other is judged as a run, and misses everything.
func notRunWord(dir string, s scenario) (string, bool) {
	if s.SkipBelowMiB == 0 {
		return "", false
	}
	b, err := os.ReadFile(filepath.Join(dir, fileNotRun))
	if err != nil {
		return "", false
	}
	v := map[string]string{}
	for _, r := range tsvRows(string(b)) {
		if len(r) == 2 {
			v[r[0]] = r[1]
		}
	}
	return fmt.Sprintf("the scenario %s did not run: %s, %s MiB available and %s MiB needed; nothing of it is proven",
		s.Word, v["reason"], v["available_mib"], v["needed_mib"]), true
}

// judgeNotRun holds a run that did not start to its reason: it is of this scenario, the two numbers show a shortage of exactly
// the memory the scenario needs, and no step ran. Anything else beside that is a run that failed and hid it.
func judgeNotRun(d *labDir, s scenario) []string {
	m, p := parseMeta(d.read(fileMeta))
	var out problems
	out = append(out, p...)
	out = append(out, judgeScenarioMeta(m, s)...)
	v := map[string]string{}
	for _, r := range d.rows(fileNotRun) {
		if len(r) != 2 || v[r[0]] != "" {
			out.add("not-run", "a row is not a name and a value, or is given twice: %q", r)
			continue
		}
		v[r[0]] = r[1]
	}
	if v["reason"] != "runner-too-small" {
		out.add("not-run", "the reason is %q, and the only one there is is runner-too-small", v["reason"])
	}
	have, e1 := strconv.Atoi(v["available_mib"])
	need, e2 := strconv.Atoi(v["needed_mib"])
	switch {
	case e1 != nil || e2 != nil:
		out.add("not-run", "the memory is not two numbers: %q available, %q needed", v["available_mib"], v["needed_mib"])
	case need != s.SkipBelowMiB:
		out.add("not-run", "the script needed %d MiB and the scenario %s needs %d", need, s.Word, s.SkipBelowMiB)
	case have >= need:
		out.add("not-run", "the host had %d MiB available, which holds the %d the scenario needs: nothing kept it from running", have, need)
	}
	if steps := d.read(fileSteps); strings.TrimSpace(steps) != "" {
		out.add("not-run", "a step ran in a run that says it did not start")
	}
	out = append(out, d.p...)
	return out
}

// judgeScenarioMeta holds meta.env to the scenario: the run was of this word, on the machines the word registers, and built
// from a Node commit it can name.
func judgeScenarioMeta(m meta, s scenario) []string {
	var p problems
	if m["RUNNER_KVM"] != "1" {
		p.add("meta", "RUNNER_KVM is not 1, so this directory is not the log of a lab run")
	}
	if m["SCENARIO"] != s.Word {
		p.add("meta", "SCENARIO is %q and the judge is that of %q: the log of one scenario proves nothing about another", m["SCENARIO"], s.Word)
	}
	if !reCommit.MatchString(m["NODE_COMMIT"]) {
		p.add("meta", "NODE_COMMIT is %q, not 40 hex digits: the run cannot say which Node it judged", m["NODE_COMMIT"])
	}
	for _, n := range []string{roleNode1, roleNode2, roleNode3} {
		in := slices.Contains(s.Nodes, n)
		if !in && m["ADDR_"+n] != "" {
			p.add("meta", "ADDR_%s is set, and the scenario %s has no such machine", n, s.Word)
		}
		if in && m["DNS_IP_"+n] == "" {
			p.add("meta", "DNS_IP_%s is not set", n)
		}
		if free := m["FREE_IP_"+n] != ""; free != (in && s.Free) {
			p.add("meta", "FREE_IP_%s is %q: the scenario %s has a FREE_IP on its nodes: %v", n, m["FREE_IP_"+n], s.Word, s.Free)
		}
	}
	return p
}

// judgeRequiredFiles wants every required file of the run to be there and to hold something: a step that did not run, or that
// wrote nothing, is no evidence.
func judgeRequiredFiles(root string, files []requiredFile) []string {
	var p problems
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f.Path)))
		if err != nil || strings.TrimSpace(string(b)) == "" {
			p.add("files", "%s is absent or empty", f.Path)
		}
	}
	return p
}

func lastEnd(steps []stepRow) int64 {
	var e int64
	for _, s := range steps {
		e = max(e, s.End)
	}
	return e
}
