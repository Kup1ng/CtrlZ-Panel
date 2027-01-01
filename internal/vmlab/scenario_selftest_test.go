package vmlab

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// What every scenario is held to, proved on a made-up one with three nodes and FREE_IPs and on the registered ones, without a
// machine.

// demoScenario is a further scenario as a judge file would register it. It is not registered: it has no step file.
func demoScenario() scenario {
	return scenario{
		Word:   "demo",
		Steps:  []string{"boot", "canary-start", "install-panel", "install-nodes", "kill-primary", "canary-end"},
		Budget: 100 * time.Minute,
		Nodes:  []string{roleNode1, roleNode2, roleNode3},
		Free:   true,
		Files:  []requiredFile{{Path: "fault/rate.tsv"}},
		Cases:  sampleCases(),
	}
}

const demoStart = int64(1_800_000_000)

// writeScenarioLab writes the log directory of a run of s that behaved, as far as every run goes: what a scenario's own judge
// reads is that judge's.
func writeScenarioLab(t *testing.T, s scenario) string {
	t.Helper()
	dir := t.TempDir()
	put := func(rel, text string) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	meta := []string{"FORMAT=1", "RUNNER_KVM=1", "SCENARIO=" + s.Word, "NODE_COMMIT=" + strings.Repeat("9c", 20)}
	for i, r := range s.roles() {
		meta = append(meta, fmt.Sprintf("ADDR_%s=10.77.0.%d", r, 10+i))
	}
	for i, n := range s.Nodes {
		meta = append(meta, fmt.Sprintf("DNS_IP_%s=10.77.0.%d", n, 111+i))
		if s.Free {
			meta = append(meta, fmt.Sprintf("FREE_IP_%s=10.77.0.%d", n, 221+i))
		}
	}
	meta = append(meta, "GATEWAY=10.77.0.1,fd77:7a62:1::1") // as write_meta of infra.sh
	put(fileMeta, strings.Join(meta, "\n")+"\n")
	var steps, drops strings.Builder
	client := fmt.Sprintf("10.77.0.%d", 10+len(s.roles())-1)
	for i, n := range s.Steps {
		at := demoStart + int64(i)*100
		fmt.Fprintf(&steps, "%s\tok\t%d\t%d\n", n, at, at+100)
		switch n {
		case "canary-start":
			drops.WriteString(dropLine(float64(at+5), client, "192.0.2.1", "UDP", 9))
		case "canary-end":
			drops.WriteString(dropLine(float64(at+5), client, "192.0.2.1", "UDP", 10))
		}
	}
	put(fileSteps, steps.String())
	put(fileDrops, drops.String())
	put(fileAllow, "# role\tproto\tport\taddress\n")
	var hints strings.Builder
	for i := 1; i <= 13; i++ {
		fmt.Fprintf(&hints, "%c.ROOT-SERVERS.NET.\t3600000\tA\t198.51.100.%d\n", 'A'+i-1, i)
	}
	put(fileRootHints, hints.String())
	put(fileGlue, "192.0.2.53\n")
	for _, f := range s.Files {
		put(f.Path, "something\n")
	}
	evidence := evidenceFile{}
	for _, c := range s.Cases { // of one clause each (splitCases)
		synthesize(evidence, c, brkNone)
	}
	for name, b := range evidence {
		put(name, b.String())
	}
	return dir
}

// splitCases makes the table writeScenarioLab can write evidence for: one case for each clause, under a name of its own, so
// that the marks of two clauses do not meet.
func splitCases(s scenario) scenario {
	var out []evidenceCase
	walkClauses(s.Cases, func(c evidenceCase) {
		c.Name = c.Name + "-" + c.Clauses[0].Name
		out = append(out, c)
	})
	s.Cases = out
	return s
}

func judgeDemo(dir string, s scenario) string {
	return strings.Join(judgeRun(&labDir{root: dir}, s, []string{"a-secret-of-the-run"}), "\n")
}

func editFile(t *testing.T, dir, rel, old, neu string) {
	t.Helper()
	mutation{rel, old, neu}.apply(t, dir)
}

// Catches: a step that did not run and a green all the same, for a scenario that is not `base`.
func TestAScenarioIsRedWhenAStepDidNotRun(t *testing.T) {
	s := splitCases(demoScenario())
	if got := judgeDemo(writeScenarioLab(t, s), s); got != "" {
		t.Fatalf("a run that behaved was refused:\n%s", got)
	}
	for i, name := range s.Steps {
		line := fmt.Sprintf("%s\tok\t%d\t%d\n", name, demoStart+int64(i)*100, demoStart+int64(i)*100+100)
		for what, neu := range map[string]string{
			"was never run":    "",
			`ended "fail"`:     strings.Replace(line, "\tok\t", "\tfail\t", 1),
			`ended "skip"`:     strings.Replace(line, "\tok\t", "\tskip\t", 1),
			"ends before it s": fmt.Sprintf("%s\tok\t%d\t%d\n", name, demoStart+int64(i)*100+50, demoStart+int64(i)*100),
		} {
			dir := writeScenarioLab(t, s)
			editFile(t, dir, fileSteps, line, neu)
			if got := judgeDemo(dir, s); !strings.Contains(got, "the step "+name+" "+what) && !strings.Contains(got, name+" "+what) {
				t.Errorf("%s %s: %q", name, what, got)
			}
		}
	}
	short := s
	short.Budget = time.Duration(len(s.Steps)*100-1) * time.Second
	if got := judgeDemo(writeScenarioLab(t, s), short); !strings.Contains(got, "the budget is") {
		t.Errorf("a run over its budget: %q", got)
	}
}

// Catches: a required file that is absent, or that a step made and wrote nothing into.
func TestAScenarioIsRedWithoutEachRequiredFile(t *testing.T) {
	s := splitCases(demoScenario())
	files := s.files()
	if len(files) < 10 {
		t.Fatalf("the demo scenario requires only %v", files)
	}
	for _, f := range files {
		for _, content := range []*string{nil, new(string), ptr("\n \n")} {
			dir := writeScenarioLab(t, s)
			p := filepath.Join(dir, filepath.FromSlash(f.Path))
			var err error
			if content == nil {
				err = os.Remove(p)
			} else {
				err = os.WriteFile(p, []byte(*content), 0o644)
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := judgeDemo(dir, s); !strings.Contains(got, f.Path+" is absent or empty") {
				t.Errorf("without %s: %q", f.Path, got)
			}
		}
	}
}

func ptr(s string) *string { return &s }

// Catches: the logs of one scenario passed by the judge of another, a run that cannot name its Node commit, and machines that
// are not the registered ones.
func TestAScenarioIsHeldToItsOwnLog(t *testing.T) {
	s := splitCases(demoScenario())
	commit := "NODE_COMMIT=" + strings.Repeat("9c", 20)
	for _, tc := range []struct{ name, old, neu, want string }{
		{"the log of another scenario", "SCENARIO=demo", "SCENARIO=base", `SCENARIO is "base"`},
		{"a log that names none", "SCENARIO=demo\n", "", `SCENARIO is ""`},
		{"no Node commit", commit + "\n", "", `NODE_COMMIT is ""`},
		{"a commit the script could not read", commit, "NODE_COMMIT=unknown", `NODE_COMMIT is "unknown"`},
		{"a short commit", commit, "NODE_COMMIT=9c9c9c9c9c9c", "not 40 hex digits"},
		{"not a lab run", "RUNNER_KVM=1", "RUNNER_KVM=0", "RUNNER_KVM"},
		{"no third node", "ADDR_node3=10.77.0.13\n", "", "ADDR_node3"},
		{"a third node with no DNS_IP", "DNS_IP_node3=10.77.0.113\n", "", "DNS_IP_node3"},
		{"a node with no FREE_IP", "FREE_IP_node2=10.77.0.222\n", "", "FREE_IP_node2"},
	} {
		dir := writeScenarioLab(t, s)
		editFile(t, dir, fileMeta, tc.old, tc.neu)
		if got := judgeDemo(dir, s); !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q", tc.name, got)
		}
	}
	two := s
	two.Nodes, two.Free = []string{roleNode1, roleNode2}, false
	got := judgeDemo(writeScenarioLab(t, s), two)
	for _, want := range []string{"ADDR_node3 is set", `FREE_IP_node1 is "10.77.0.221"`} {
		if !strings.Contains(got, want) {
			t.Errorf("a run of three nodes with FREE_IPs, judged as one of two without: no %q in %q", want, got)
		}
	}
	dir, secrets := writeGoodLab(t)
	if got := strings.Join(judgeRun(&labDir{root: dir}, s, secrets), "\n"); !strings.Contains(got, `SCENARIO is "base"`) {
		t.Errorf("the good log of base passed another scenario's judge: %q", got)
	}
	if got := strings.Join(judgeScenario(dir, "demo", secrets), "\n"); !strings.Contains(got, `no judge is registered for "demo"`) {
		t.Errorf("an unregistered word: %q", got)
	}
}

// The checks of 11.5 hold for every scenario, the third node's included.
func TestAScenarioKeepsTheChecksOfEveryRun(t *testing.T) {
	s := splitCases(demoScenario())
	inWindow := float64(demoStart + 405)
	for _, tc := range []struct{ name, file, line, want string }{
		{"the third node asks a root server", fileDrops, dropLine(inWindow, "10.77.0.13", "198.51.100.1", "UDP", 53), ""},
		{"the third node sends elsewhere", fileDrops, dropLine(inWindow, "10.77.0.13", "1.1.1.1", "UDP", 53), "the node3 sent a packet outside"},
		{"the third node's configured upstream", fileAllow, "node3\ttcp\t853\t203.0.113.53\n", ""},
		{"a secret in a log", "steps/kill-primary.log", "a-secret-of-the-run\n", "holds a secret value"},
	} {
		dir := writeScenarioLab(t, s)
		if tc.file == "steps/kill-primary.log" {
			if err := os.MkdirAll(filepath.Join(dir, "steps"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "steps", "kill-primary.log"), []byte(tc.line), 0o644); err != nil {
				t.Fatal(err)
			}
		} else {
			editFile(t, dir, tc.file, "", tc.line)
		}
		got := judgeDemo(dir, s)
		if (tc.want == "" && got != "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q", tc.name, got)
		}
	}
	dir := writeScenarioLab(t, s)
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(fileDrops)))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(b), "\n")
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(fileDrops)), []byte(lines[0]), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := judgeDemo(dir, s); !strings.Contains(got, "never reached the log") {
		t.Errorf("a run with no canary at its end: %q", got)
	}
}

// Every registered scenario has the shape the seam relies on.
func TestEveryRegisteredScenarioIsSound(t *testing.T) {
	if _, ok := scenarios[scenarioBase]; !ok {
		t.Fatal("base is not registered")
	}
	for w, s := range scenarios {
		if w != s.Word || !reScenarioWord.MatchString(w) {
			t.Errorf("%q is not a scenario word", w)
		}
		if s.Budget <= 0 || s.Budget >= maxScenarioBudget {
			t.Errorf("%s: a budget of %v; a job ends at 360 minutes and builds the release first, so under %v", w, s.Budget, maxScenarioBudget)
		}
		steps := []string{"boot", "canary-start", "install-panel", "canary-end"}
		switch {
		case s.PanelOnly:
			if len(s.Nodes) != 0 {
				t.Errorf("%s: a run of the panel alone has the nodes %v", w, s.Nodes)
			}
		case !slices.Equal(s.Nodes, []string{roleNode1, roleNode2}) && !slices.Equal(s.Nodes, []string{roleNode1, roleNode2, roleNode3}):
			t.Errorf("%s: the nodes %v, want node1 and node2 with or without node3", w, s.Nodes)
		default:
			steps = append(steps, "install-nodes")
		}
		for _, step := range steps {
			if !slices.Contains(s.Steps, step) {
				t.Errorf("%s: no step %s", w, step)
			}
		}
		for _, p := range checkCases(s.Cases) {
			t.Errorf("%s: %s", w, p)
		}
	}
}

// The list of required files is the list of what the judge of base reads: a file read and not listed could be empty and pass,
// and one listed and not read is evidence of nothing.
func TestBaseRequiresExactlyTheFilesItsJudgeReads(t *testing.T) {
	dir, secrets := writeGoodLab(t)
	d := &labDir{root: dir}
	if p := judgeRun(d, scenarios[scenarioBase], secrets); len(p) != 0 {
		t.Fatalf("a lab that behaved was refused:\n%s", strings.Join(p, "\n"))
	}
	listed := map[string]bool{}
	for _, f := range scenarios[scenarioBase].files() {
		if listed[f.Path] {
			t.Errorf("%s is listed twice", f.Path)
		}
		listed[f.Path] = true
		if !d.reads[f.Path] {
			t.Errorf("%s is required and no verdict reads it", f.Path)
		}
	}
	for f := range d.reads {
		if !listed[f] {
			t.Errorf("%s is read by a verdict and not required", f)
		}
	}
	for f := range listed {
		e, secrets := writeGoodLab(t)
		if err := os.WriteFile(filepath.Join(e, filepath.FromSlash(f)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(judgeLab(e, secrets), "\n"); !strings.Contains(got, f+" is absent or empty") {
			t.Errorf("an empty %s: %q", f, got)
		}
	}
}
