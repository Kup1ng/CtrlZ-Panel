package main

// Tests of the partition proof. Everything the README says about "nothing was left out" rests
// on prove() noticing a plan that dropped something, so each way of dropping something is built
// here on a small synthetic module, planned, proven, and then damaged one step at a time.
//
// This file stands beside plan/main.go in the overlay and is published with it, but the Panel's ./...
// never sees a dot directory: .github/ci/helpers.sh copies both into a scratch module (which needs only
// gopkg.in/yaml.v3) and runs them, as the job "helpers" of ci.yml. It follows the Panel's lint rules
// anyway (no package-level mutable state, no goroutines), so it can be dropped into the Panel
// tree for a check.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const modFile = "module example.test/panel\n\ngo 1.27.4\n"

func write(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// tree builds the synthetic module. internal/api has a plain test, two tests that reach an
// oracle entry (one through a helper chain) and one in timing_test.go.
func tree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write(t, root, "go.mod", modFile)
	write(t, root, "internal/api/api.go", "package api\n")
	write(t, root, "internal/api/a_test.go", `package api

import "testing"

func newOracleWorld() int { return 1 }

func viaHelper() int { return newOracleWorld() }

func TestPlain(t *testing.T) {}

func TestOracleDirect(t *testing.T) { _ = newOracleWorld() }

func TestOracleThroughHelper(t *testing.T) { _ = viaHelper() }
`)
	write(t, root, "internal/api/timing_test.go", "package api\n\nimport \"testing\"\n\nfunc TestTiming(t *testing.T) {}\n")
	write(t, root, "internal/other/o.go", "package other\n")
	write(t, root, "internal/other/o_test.go", "package other\n\nimport \"testing\"\n\nfunc TestO(t *testing.T) {}\n")
	write(t, root, "internal/third/t.go", "package third\n")
	write(t, root, "internal/third/t_test.go", "package third\n\nimport \"testing\"\n\nfunc TestT(t *testing.T) {}\n")
	write(t, root, "mutants.yaml", `mutants:
  - id: m-other
    must_fail:
      - pkg: ./internal/other
        tests: [TestO]
  - id: m-api
    must_fail:
      - pkg: ./internal/api
        tests: [TestPlain]
  - id: m-third
    must_fail:
      - pkg: ./internal/third
        tests: [TestT]
  - id: m-workspace
    workspace: true
    must_fail:
      - pkg: ./internal/other
        tests: [TestO]
`)
	return root
}

// copyPlan is a deep copy through JSON, which is also how the plan travels to prove in CI.
func copyPlan(t *testing.T, p *Plan) *Plan {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var q Plan
	if err := json.Unmarshal(b, &q); err != nil {
		t.Fatal(err)
	}
	return &q
}

func has(problems []string, sub string) bool {
	for _, p := range problems {
		if strings.Contains(p, sub) {
			return true
		}
	}
	return false
}

func TestDurationTestsAreFoundThroughCallsAndByFile(t *testing.T) {
	root := tree(t)
	got, err := detectDurationTests(filepath.Join(root, "internal", "api"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"TestOracleDirect", "TestOracleThroughHelper", "TestTiming"} {
		if _, ok := got[want]; !ok {
			t.Errorf("%s is not detected as a duration test: %v", want, got)
		}
	}
	if _, ok := got["TestPlain"]; ok {
		t.Errorf("TestPlain was detected as a duration test: %v", got)
	}
}

func TestAPlanOfTheTreeIsProven(t *testing.T) {
	root := tree(t)
	p := buildPlan(root)
	if got := strings.Join(p.API.Split, ","); got != "TestOracleDirect,TestOracleThroughHelper,TestTiming" {
		t.Fatalf("split tests: %s", got)
	}
	if got := strings.Join(p.API.RestTests, ","); got != "TestPlain" {
		t.Fatalf("rest tests: %s", got)
	}
	if got := strings.Join(p.LocalMutants, ","); got != "m-workspace" {
		t.Fatalf("local mutants: %s", got)
	}
	if bad := prove(root, p); len(bad) != 0 {
		t.Fatalf("a plan made from this tree is not proven: %v", bad)
	}
}

// damage applies one change to a copy of the plan and says what prove must answer.
func TestProofRefusesADamagedPlan(t *testing.T) {
	root := tree(t)
	good := buildPlan(root)
	var packagesShard int
	for i, s := range good.TestShards {
		if s.Kind == "packages" {
			packagesShard = i
		}
	}
	cases := []struct {
		name   string
		damage func(p *Plan)
		want   string
	}{
		{"a package dropped from every shard", func(p *Plan) {
			s := &p.TestShards[packagesShard]
			s.Packages = s.Packages[1:]
		}, "is in no test shard"},
		{"a package listed in two shards", func(p *Plan) {
			dup := p.TestShards[packagesShard].Packages[0]
			for i := range p.TestShards {
				if p.TestShards[i].Kind == "packages" && i != packagesShard {
					p.TestShards[i].Packages = append(p.TestShards[i].Packages, dup)
					return
				}
			}
			p.TestShards[packagesShard].Packages = append(p.TestShards[packagesShard].Packages, dup)
		}, "test shards"},
		{"a package that does not exist", func(p *Plan) {
			p.TestShards[packagesShard].Packages = append(p.TestShards[packagesShard].Packages, "./ghost")
		}, "is not a package of go list"},
		{"the cut package also in a package shard", func(p *Plan) {
			p.TestShards[packagesShard].Packages = append(p.TestShards[packagesShard].Packages, "./internal/api")
		}, "is cut by test, but it is also in a package shard"},
		{"a misspelt split test name", func(p *Plan) {
			p.API.Split[0] = p.API.Split[0] + "x"
		}, "misspelt name"},
		{"an empty list of rest tests", func(p *Plan) {
			for i := range p.TestShards {
				if p.TestShards[i].Kind == "api-rest" {
					p.TestShards[i].Tests = nil
				}
			}
		}, "shardrun would not judge"},
		{"a duration test left in the rest shard", func(p *Plan) {
			p.API.Split = p.API.Split[1:]
			p.API.SplitWhy = p.API.SplitWhy[1:]
		}, "must have a machine of its own"},
		{"a mutant id dropped from its shard", func(p *Plan) {
			s := &p.MutantShards[0]
			s.IDs = s.IDs[1:]
			if len(s.IDs) == 0 {
				s.IDs = append(s.IDs, "m-other")
			}
		}, "is in no shard"},
		{"a mutant in two shards", func(p *Plan) {
			p.MutantShards = append(p.MutantShards, MutantShard{ID: "extra", IDs: []string{p.MutantShards[0].IDs[0]}})
		}, "is in 2 shards"},
		{"a workspace mutant put in a shard", func(p *Plan) {
			p.MutantShards[0].IDs = append(p.MutantShards[0].IDs, "m-workspace")
		}, "workspace mutant m-workspace is in a shard"},
		{"a workspace mutant that is no longer left to the local run", func(p *Plan) {
			p.LocalMutants = nil
		}, "leaves 0 mutants to the local run"},
		{"a packages shard with a -run that selects nothing", func(p *Plan) {
			p.TestShards[packagesShard].Run = "^NoSuchTestAnywhere$"
		}, "carries a -run, a -skip or a list of tests"},
		{"a packages shard with a -skip", func(p *Plan) {
			p.TestShards[packagesShard].Skip = "^Test"
		}, "carries a -run, a -skip or a list of tests"},
		{"a packages shard with a list of tests", func(p *Plan) {
			p.TestShards[packagesShard].Tests = []string{"TestAnything"}
		}, "carries a -run, a -skip or a list of tests"},
		{"a shard of a kind nobody reads", func(p *Plan) {
			p.TestShards[packagesShard].Kind = "pakages"
		}, "has the unknown kind"},
		{"a plan of another module", func(p *Plan) {
			p.Module = "example.test/elsewhere"
		}, "the plan is for module"},
		{"a -skip pattern that no longer matches the split", func(p *Plan) {
			p.API.RestSkip = "^(TestPlain)$"
		}, "-skip pattern of the rest shard"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := copyPlan(t, good)
			c.damage(p)
			bad := prove(root, p)
			if len(bad) == 0 {
				t.Fatalf("prove accepted a plan with %s", c.name)
			}
			if !has(bad, c.want) {
				t.Fatalf("prove refused, but not for the expected reason %q:\n%s", c.want, strings.Join(bad, "\n"))
			}
		})
	}
}

// A new oracle test added to the tree after the plan was made must be noticed: the plan was
// computed from the old tree, and a run of it would put the new test beside the others.
func TestProofSeesATestAddedAfterThePlan(t *testing.T) {
	root := tree(t)
	p := buildPlan(root)
	write(t, root, "internal/api/b_test.go", "package api\n\nimport \"testing\"\n\nfunc TestOracleLate(t *testing.T) { _ = newOracleWorld() }\n")
	if bad := prove(root, p); len(bad) == 0 {
		t.Fatal("prove accepted a plan that predates a new oracle test")
	}
}

// A package added after the plan was made is in no shard.
func TestProofSeesAPackageAddedAfterThePlan(t *testing.T) {
	root := tree(t)
	p := buildPlan(root)
	write(t, root, "internal/late/l.go", "package late\n")
	if bad := prove(root, p); !has(bad, "internal/late is in no test shard") {
		t.Fatalf("a package added after the plan was not noticed: %v", bad)
	}
}

func TestEveryWorkspaceMutantIsReportedByLocalMutants(t *testing.T) {
	root := tree(t)
	got := 0
	for _, m := range loadMutants(root) {
		if m.Workspace {
			got++
		}
	}
	if got != 1 {
		t.Fatalf("loadMutants found %d workspace mutants, the file has 1", got)
	}
}

func TestAnchoredAlternationMatchesNothingWhenEmpty(t *testing.T) {
	if got := anchoredAlternation(nil); got != "" {
		t.Fatalf("an empty list gave %q, which would be a pattern", got)
	}
	if got := anchoredAlternation([]string{"TestB", "TestA"}); got != "^(TestA|TestB)$" {
		t.Fatalf("got %q", got)
	}
}

// A test file that go does not build on this machine runs in no shard and shows in no list, so
// prove must name it (CI review round 3, ci-r3-1). Two ways to be left out: a GOOS suffix (plan9
// is never the host of this test, which runs on Windows and on Linux) and a build tag nobody sets.
func TestProofRefusesATestFileGoDoesNotBuild(t *testing.T) {
	for name, body := range map[string]string{
		"internal/other/clock_plan9_test.go": "package other\n\nimport \"testing\"\n\nfunc TestClock(t *testing.T) {}\n",
		"internal/other/tagged_test.go":      "//go:build neverset\n\npackage other\n\nimport \"testing\"\n\nfunc TestTagged(t *testing.T) {}\n",
		// go drops a file whose name starts with _ or . without a word (it is not in IgnoredGoFiles),
		// and a directory that starts with _ or . is never read: the list of what exists comes from
		// the file system, so these are refused too (ci-r9-4).
		"internal/other/_hidden_test.go": "package other\n\nimport \"testing\"\n\nfunc TestHidden(t *testing.T) { t.Fatal(\"never runs\") }\n",
		"internal/other/.dot_test.go":    "package other\n\nimport \"testing\"\n\nfunc TestDot(t *testing.T) { t.Fatal(\"never runs\") }\n",
		"internal/_under/u_test.go":      "package under\n\nimport \"testing\"\n\nfunc TestU(t *testing.T) { t.Fatal(\"never runs\") }\n",
		".hidden/h_test.go":              "package hidden\n\nimport \"testing\"\n\nfunc TestH(t *testing.T) { t.Fatal(\"never runs\") }\n",
	} {
		root := tree(t)
		p := buildPlan(root)
		if bad := prove(root, p); len(bad) != 0 {
			t.Fatalf("the plan of the clean tree is not proven: %v", bad)
		}
		write(t, root, name, body)
		if bad := prove(root, p); !has(bad, name+" is a test file that go does not build") {
			t.Errorf("%s: a test file that go leaves out was not named: %v", name, bad)
		}
	}
}

// The named exceptions are the only ones: the Panel's timing probes sit behind a build tag.
func TestProofAcceptsTheNamedIgnoredTestFiles(t *testing.T) {
	root := tree(t)
	p := buildPlan(root)
	write(t, root, "internal/api/timing_test.go", "//go:build timing\n\npackage api\n\nimport \"testing\"\n\nfunc TestTiming(t *testing.T) {}\n")
	write(t, root, ".github/ci/timing.sh", "rules=\"TestTiming:500\"\n")
	p = buildPlan(root)
	if bad := prove(root, p); len(bad) != 0 {
		t.Fatalf("the allowed build-tagged timing_test.go was refused: %v", bad)
	}
}

// ignoredTestFileReasons accepts timing_test.go by file, so a test added to it is accepted by every other check and
// would run nowhere. The nightly job runs what the tag adds, and prove fails unless timing.sh names each of those tests
// (CI review round 22, ci-r22-1).
func TestProofRefusesATimingOnlyTestThatTimingShDoesNotName(t *testing.T) {
	root := tree(t)
	write(t, root, "internal/api/timing_test.go", "//go:build timing\n\npackage api\n\nimport \"testing\"\n\nfunc TestTiming(t *testing.T) {}\n\nfunc TestTimingOnEveryRoute(t *testing.T) {}\n")
	p := buildPlan(root)
	// A script that names one of the two, one that names both, and a name that only has the other's name as a prefix:
	// the shorter name must not vouch for the longer one, and a mention in a comment is not a rule.
	for _, c := range []struct {
		script string
		missed []string // the tests prove must name as not run
	}{
		{"", []string{"TestTiming", "TestTimingOnEveryRoute"}},
		{"rules=\"TestTiming:500\"\n", []string{"TestTimingOnEveryRoute"}},
		{"rules=\"TestTimingOnEveryRoute:100\"\n", []string{"TestTiming"}},
		{"rules=\"TestTiming:500 TestTimingOnEveryRoute:100\"\n", nil},
		{"# TestTiming and TestTimingOnEveryRoute are mentioned in a comment\n", []string{"TestTiming", "TestTimingOnEveryRoute"}},
		// A comment that holds the exact Name:digits is no rule either: only the quoted value of rules= is read (ci-r23-1).
		{"# TestTiming:500 and TestTimingOnEveryRoute:100 are not named in rules, only in this comment\nrules=\"\"\n", []string{"TestTiming", "TestTimingOnEveryRoute"}},
		{"# rules=\"TestTiming:500 TestTimingOnEveryRoute:100\"\n", []string{"TestTiming", "TestTimingOnEveryRoute"}},
		// A word is exactly Name:digits, in the quoted value of rules= and of no other variable; the shell splits words on any space.
		{"rules=\"TestTiming:5x TestTimingOnEveryRoute:\"\n", []string{"TestTiming", "TestTimingOnEveryRoute"}},
		{"x=\"TestTiming:500 TestTimingOnEveryRoute:100\"\n", []string{"TestTiming", "TestTimingOnEveryRoute"}},
		{"rules=\"TestTiming:500\n\tTestTimingOnEveryRoute:100\"\n", nil},
	} {
		if c.script != "" {
			write(t, root, ".github/ci/timing.sh", c.script)
		}
		bad := prove(root, p)
		for _, name := range []string{"TestTiming", "TestTimingOnEveryRoute"} {
			want := false
			for _, m := range c.missed {
				want = want || m == name
			}
			if got := has(bad, name+" is built only with the tag timing"); got != want {
				t.Errorf("script %q: %s named as not run = %v, want %v (%v)", c.script, name, got, want, bad)
			}
		}
	}
}

// A directory whose Go files are ALL left out on this machine is not in `go list ./...` at all,
// so the check of the listed packages never sees it and its tests never run (CI review round 4,
// ci-r4-1). prove walks the tree for such directories. plan9 stands for a GOOS the host is not
// (the test runs on Windows and on Linux).
func TestProofRefusesADirectoryWithNoBuildableGoFile(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"all files behind a GOOS suffix": {
			"internal/gone/g_plan9.go":      "package gone\n",
			"internal/gone/g_plan9_test.go": "package gone\n\nimport \"testing\"\n\nfunc TestG(t *testing.T) {}\n",
		},
		"only tests behind a build tag": {
			"internal/tagged/t_test.go": "//go:build neverset\n\npackage tagged\n\nimport \"testing\"\n\nfunc TestT(t *testing.T) {}\n",
		},
	} {
		root := tree(t)
		p := buildPlan(root)
		if bad := prove(root, p); len(bad) != 0 {
			t.Fatalf("the plan of the clean tree is not proven: %v", bad)
		}
		var dir string
		for rel, body := range files {
			write(t, root, rel, body)
			dir = rel[:strings.LastIndex(rel, "/")]
		}
		if bad := prove(root, p); !has(bad, dir+" holds Go files but is not a package of go list") {
			t.Errorf("%s: a directory that go list drops was not named: %v", name, bad)
		}
	}
}

// What `./...` skips, and the shared module, must not be reported: they were never packages of
// this module, and a false alarm here would be switched off by the next hurried edit.
func TestProofIgnoresWhatGoListSkipsOnPurpose(t *testing.T) {
	root := tree(t)
	p := buildPlan(root)
	for rel, body := range map[string]string{
		"internal/other/testdata/x/x_plan9.go": "package x\n",
		"internal/_scratch/s_plan9.go":         "package s\n",
		"internal/.hidden/h_plan9.go":          "package h\n",
		"web/node_modules/p/p_plan9.go":        "package p\n",
		"shared/go.mod":                        "module example.test/shared\n\ngo 1.27.4\n",
		"shared/s_plan9.go":                    "package shared\n",
		"web/node_modules/m/go.mod":            "module example.test/m\n\ngo 1.27.4\n",
		"internal/x/testdata/m/go.mod":         "module example.test/m\n\ngo 1.27.4\n",
	} {
		write(t, root, rel, body)
	}
	if bad := prove(root, p); len(bad) != 0 {
		t.Fatalf("a directory that go list skips on purpose was reported: %v", bad)
	}
}

// ci-r8-2: a Go module other than the root and shared/ is in no `go list ./...`, so its tests run
// in no job. The proof names it by path, wherever it is, and does not skip it.
func TestProofRefusesAModuleThatNoJobRuns(t *testing.T) {
	for _, rel := range []string{"tools/gen/go.mod", "internal/x/go.mod", ".hidden/go.mod", "shared/sub/go.mod"} {
		root := tree(t)
		p := buildPlan(root)
		write(t, root, rel, "module example.test/extra\n\ngo 1.27.4\n")
		write(t, root, strings.TrimSuffix(rel, "go.mod")+"x_test.go", "package x\n\nimport \"testing\"\n\nfunc TestX(t *testing.T) { t.Fatal(\"never runs\") }\n")
		if bad := prove(root, p); !has(bad, rel+" is a Go module that no job runs") {
			t.Errorf("%s: a module of its own was not named: %v", rel, bad)
		}
	}
}

// The jobs run the matrices that emitOutputs writes to GITHUB_OUTPUT, not plan.json, so prove
// -outputs reads that file back and compares it with the plan (CI review round 6, ci-r6-2). Each
// way of losing a shard between the plan and the matrix is built by damaging the written file.
func TestProofReadsTheMatricesTheJobsRun(t *testing.T) {
	root := tree(t)
	p := buildPlan(root)
	out := filepath.Join(t.TempDir(), "output")
	t.Setenv("GITHUB_OUTPUT", out)
	emitOutputs(p)
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	good := string(b)
	if bad := proveOutputs(p, out); len(bad) != 0 {
		t.Fatalf("the outputs the planner wrote are not proven: %v", bad)
	}
	if len(p.TestShards) < 3 || len(p.MutantShards) < 1 {
		t.Fatalf("the synthetic tree must make several shards for this test to mean anything: %d test, %d mutant", len(p.TestShards), len(p.MutantShards))
	}

	// line returns the value of one output of the good file, and with replaces it.
	line := func(name string) string {
		for _, l := range strings.Split(good, "\n") {
			if strings.HasPrefix(l, name+"=") {
				return l
			}
		}
		t.Fatalf("no %s line", name)
		return ""
	}
	matrixOf := func(name string) (all []map[string]any) {
		var m struct {
			Include []map[string]any `json:"include"`
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line(name), name+"=")), &m); err != nil {
			t.Fatal(err)
		}
		return m.Include
	}
	rewrite := func(name string, include []map[string]any) string {
		b, _ := json.Marshal(map[string]any{"include": include})
		return strings.Replace(good, line(name), name+"="+string(b), 1)
	}

	tm := matrixOf("test_matrix")
	mm := matrixOf("mutant_matrix")
	cases := map[string]struct{ file, want string }{
		"a test shard dropped from the matrix": {rewrite("test_matrix", tm[1:]), "output test_matrix has"},
		"a mutant shard dropped":               {rewrite("mutant_matrix", mm[1:]), "output mutant_matrix"},
		"the placeholder while shards exist":   {rewrite("test_matrix", []map[string]any{{"id": "none", "timeout": 1, "shard": map[string]any{}}}), "output test_matrix has 1 entries"},
		"two ids swapped":                      {rewrite("test_matrix", append([]map[string]any{tm[1], tm[0]}, tm[2:]...)), "output test_matrix entry 0"},
		"a shard attached to another id": {rewrite("test_matrix", func() []map[string]any {
			c := append([]map[string]any{}, tm...)
			e := map[string]any{"id": tm[0]["id"], "timeout": tm[0]["timeout"], "shard": tm[1]["shard"]}
			c[0] = e
			return c
		}()), "carries a shard that differs from the plan's shard of that id"},
		"a shard that lost its packages": {rewrite("test_matrix", func() []map[string]any {
			c := append([]map[string]any{}, tm...)
			sh := map[string]any{}
			for k, v := range tm[0]["shard"].(map[string]any) {
				sh[k] = v
			}
			sh["packages"] = []string{}
			c[0] = map[string]any{"id": tm[0]["id"], "timeout": tm[0]["timeout"], "shard": sh}
			return c
		}()), "carries a shard that differs"},
		"a wrong shard count":    {strings.Replace(good, line("test_shards"), "test_shards=1", 1), "output test_shards is"},
		"a repeated output name": {good + line("test_matrix") + "\n", "2 lines named test_matrix"},
		"a missing output":       {strings.Replace(good, line("mutant_matrix")+"\n", "", 1), "0 lines named mutant_matrix"},
	}
	for name, c := range cases {
		f := filepath.Join(t.TempDir(), "output")
		if err := os.WriteFile(f, []byte(c.file), 0o644); err != nil {
			t.Fatal(err)
		}
		if bad := proveOutputs(p, f); !has(bad, c.want) {
			t.Errorf("%s: want a problem containing %q, got %v", name, c.want, bad)
		}
	}
	if bad := proveOutputs(p, filepath.Join(t.TempDir(), "absent")); len(bad) == 0 {
		t.Error("a missing step-output file was accepted")
	}
}

// A tree whose plan has no mutant shard (every mutant is a workspace one) writes the placeholder
// for the matrix, and only then is the placeholder right.
func TestProofAcceptsThePlaceholderOnlyForAnEmptyPlan(t *testing.T) {
	root := tree(t)
	p := buildPlan(root)
	p.MutantShards = nil
	p.AllMutants = p.LocalMutants
	out := filepath.Join(t.TempDir(), "output")
	t.Setenv("GITHUB_OUTPUT", out)
	emitOutputs(p)
	if bad := proveOutputs(p, out); len(bad) != 0 {
		t.Fatalf("the placeholder of an empty plan was refused: %v", bad)
	}
}

// A measured cost for one mutant replaces the class default for that mutant, and for no other (CI review round 13,
// ci-r13-7): the Valkey sweep mutants take minutes where a plain one takes seconds, and the packer must see it.
func TestAMeasuredMutantCostIsWhatThePlannerWeighs(t *testing.T) {
	one := func(id string) mutantEntry {
		e := mutantEntry{ID: id}
		e.MustFail = append(e.MustFail, struct {
			Pkg   string   `yaml:"pkg"`
			Tests []string `yaml:"tests"`
		}{Pkg: "./internal/" + id, Tests: []string{"TestX"}})
		return e
	}
	total := func(w Weights) int {
		n := 0
		for _, s := range planMutants([]mutantEntry{one("slow"), one("fast")}, w) {
			n += s.Weight
		}
		return n
	}
	base := defaultWeights()
	measured := defaultWeights()
	measured.MutantSeconds = map[string]int{"slow": 300, "gone": 900}
	if got, want := total(measured), total(base)+300-base.Mutant.PlainRun; got != want {
		t.Fatalf("with one measured mutant the plan weighs %d, want %d (an id that is not in the registry must be ignored)", got, want)
	}
}

// The job bound of a shard follows the measured wall time (CI review round 16, ci-r16-1): the factor times the wall time of
// the kind as a percent of the shard's estimate, with a floor, and not the serial estimate plus half an hour. A hung shard
// must be found in a few times its usual run time.
func TestTheJobBoundIsAFactorOfTheMeasuredWallTime(t *testing.T) {
	w := defaultWeights()
	w.TimeoutFactor, w.TimeoutFloorMinutes = 3, 20
	w.WallPercent = map[string]int{"packages": 58, "mutants": 34, "api-split": 196}
	for _, c := range []struct {
		kind string
		secs int
		want int
	}{
		{"packages", 811, 24},  // 3 x 58% x 811 s = 1411 s
		{"mutants", 4417, 76},  // 3 x 34% x 4417 s = 4505 s, rounded up
		{"api-split", 112, 20}, // 3 x 196% x 112 s = 658 s, under the floor
		{"packages", 0, 20},
		{"unknown kind", 5000, 20}, // no measurement: the floor, not a panic
	} {
		if got := w.timeoutMinutes(c.kind, c.secs); got != c.want {
			t.Errorf("timeoutMinutes(%q, %d) = %d, want %d", c.kind, c.secs, got, c.want)
		}
	}
}

// The plan carries those bounds, and weights.json replaces them kind by kind.
func TestWeightsFileSetsTheBoundsAndTheShardsCarryThem(t *testing.T) {
	root := tree(t)
	write(t, root, ".github/ci/weights.json", `{"timeout_factor": 2, "timeout_floor_minutes": 7, "wall_percent": {"packages": 10}}`)
	w := loadWeights(root)
	if w.TimeoutFactor != 2 || w.TimeoutFloorMinutes != 7 || w.WallPercent["packages"] != 10 || w.WallPercent["mutants"] != defaultWeights().WallPercent["mutants"] {
		t.Fatalf("weights.json did not replace the bounds kind by kind: %+v", w)
	}
	p := buildPlan(root)
	for _, s := range p.TestShards {
		if want := w.timeoutMinutes(s.Kind, s.Weight); s.TimeoutMinutes != want {
			t.Errorf("shard %s carries a bound of %d minutes, the weights say %d", s.ID, s.TimeoutMinutes, want)
		}
		if s.TimeoutMinutes < 7 {
			t.Errorf("shard %s is bounded under the floor: %d", s.ID, s.TimeoutMinutes)
		}
	}
}

// A file accepted as a test of the lab build must be one that go builds with the tag ctrlz_lab, or lab.sh, which tests
// the packages whose file lists differ under that tag, does not run it either (check 0c, lane LABCAT).
func TestLabProblemsRefuseAFileTheLabBuildDoesNotBuild(t *testing.T) {
	root := tree(t)
	write(t, root, "internal/lab/lab.go", "package lab\n")
	write(t, root, "internal/lab/lab_test.go", "//go:build ctrlz_lab\n\npackage lab\n\nimport \"testing\"\n\nfunc TestLab(t *testing.T) {}\n")
	write(t, root, "internal/lab/x_test.go", "//go:build ctrlz_lab\n\npackage lab_test\n\nimport \"testing\"\n\nfunc TestLabX(t *testing.T) {}\n")
	write(t, root, "internal/lab/twotags_test.go", "//go:build ctrlz_lab && ctrlz_nosuchtag\n\npackage lab\n\nimport \"testing\"\n\nfunc TestNever(t *testing.T) {}\n")
	write(t, root, "internal/lab/misspelt_test.go", "//go:build ctrlz_labb\n\npackage lab\n\nimport \"testing\"\n\nfunc TestMisspelt(t *testing.T) {}\n")
	known := map[string]string{
		"internal/lab/lab_test.go":       labReason + " the in-package test",
		"internal/lab/x_test.go":         labReason + " the external test package",
		"internal/lab/twotags_test.go":   labReason + " a second tag nobody sets",
		"internal/lab/misspelt_test.go":  labReason + " a misspelt tag",
		"internal/lab/elsewhere_test.go": "another reason: check 0c does not ask about it",
		"internal/gone/lab_test.go":      labReason + " a file of a lane this branch does not have: not in the tree, not asked",
	}
	bad := labProblems(root, known)
	if len(bad) != 2 || !strings.Contains(bad[0], "internal/lab/misspelt_test.go") || !strings.Contains(bad[1], "internal/lab/twotags_test.go") {
		t.Fatalf("labProblems = %v, want exactly the misspelt and the two-tag file refused", bad)
	}
	for _, b := range bad {
		if !strings.Contains(b, "does not build it with the tag ctrlz_lab") {
			t.Errorf("the refusal does not say why: %s", b)
		}
	}
	if bad := labProblems(root, map[string]string{}); len(bad) != 0 {
		t.Errorf("no accepted file, no question: %v", bad)
	}
}

// The real list: every entry with the lab reason really is a test file, and the reason names the job that runs it.
func TestIgnoredTestFileReasonsLabEntriesNameTheirJob(t *testing.T) {
	n := 0
	for f, why := range ignoredTestFileReasons() {
		if !strings.HasPrefix(why, labReason) {
			continue
		}
		n++
		if !strings.HasSuffix(f, "_test.go") || !strings.Contains(why, ".github/ci/lab.sh") {
			t.Errorf("%s: a lab entry must be a _test.go file whose reason names .github/ci/lab.sh: %q", f, why)
		}
	}
	if n == 0 {
		t.Error("no entry has the lab reason, so check 0c asks nothing")
	}
}

// timing.sh runs the tests of internal/api only. A second package whose tagged test file is accepted by
// ignoredTestFileReasons would be covered by neither prove nor the job, so it is refused by name (ci-r23-1).
func TestTimingProblemsRefuseATaggedTestOfAnotherPackage(t *testing.T) {
	root := tree(t)
	write(t, root, ".github/ci/timing.sh", "rules=\"TestOther:100\"\n")
	write(t, root, "internal/other/timing_test.go", "//go:build timing\n\npackage other\n\nimport \"testing\"\n\nfunc TestOther(t *testing.T) {}\n")
	known := map[string]string{"internal/other/timing_test.go": "the file of another package"}
	bad := timingProblems(root, known)
	if len(bad) != 1 || !strings.Contains(bad[0], "TestOther of internal/other is built only with the tag timing") {
		t.Errorf("a tagged test of a package that timing.sh does not run was not refused (a rule for its name does not help): %v", bad)
	}
	if bad := timingProblems(root, map[string]string{}); len(bad) != 0 {
		t.Errorf("no accepted file, no question: %v", bad)
	}
}

// The overlay's own two programs carry test files under .github/ci. go list never lists a dot directory, so check 0 would
// refuse them on the first snapshot that publishes them; they are run by the job helpers instead (CJ2-r3-1). The exception
// is by exact path and is backed by the script and the workflow that run them.
func writeHelpersJob(t *testing.T, root string) {
	t.Helper()
	write(t, root, ".github/ci/helpers.sh", "#!/bin/sh\n# for d in ${CTRLZ_HELPERS:-plan shardrun}; do (a comment names nothing)\n  for d in ${CTRLZ_HELPERS:-plan shardrun}; do\n    :\n  done\n")
	write(t, root, ".github/workflows/ci.yml", "jobs:\n  helpers:\n    steps:\n      - name: Tests of the plan and shardrun helpers\n        run: sh .github/ci/helpers.sh run\n")
}

func writeHelperTests(t *testing.T, root string) {
	t.Helper()
	body := "package main\n\nimport \"testing\"\n\nfunc TestX(t *testing.T) {}\n"
	write(t, root, ".github/ci/plan/main_test.go", body)
	write(t, root, ".github/ci/shardrun/main_test.go", body)
}

func TestProofAcceptsTheHelperTestsOfTheOverlay(t *testing.T) {
	root := tree(t)
	p := buildPlan(root)
	writeHelpersJob(t, root)
	writeHelperTests(t, root)
	if bad := prove(root, p); len(bad) != 0 {
		t.Fatalf("the overlay's own test files were refused: %v", bad)
	}
}

// The exception must not widen: another test file under .github, or another file of the two helper directories, is still a
// test that runs nowhere.
func TestProofStillRefusesOtherTestFilesUnderDotGithub(t *testing.T) {
	for _, name := range []string{".github/ci/x_test.go", ".github/ci/plan/other_test.go", ".github/ci/shardrun/extra_test.go", ".github/ci/lab/main_test.go"} {
		root := tree(t)
		p := buildPlan(root)
		writeHelpersJob(t, root)
		writeHelperTests(t, root)
		write(t, root, name, "package main\n\nimport \"testing\"\n\nfunc TestNever(t *testing.T) { t.Fatal(\"never runs\") }\n")
		bad := prove(root, p)
		if !has(bad, name+" is a test file that go does not build") {
			t.Errorf("%s: a test file the helpers job does not run was accepted: %v", name, bad)
		}
		if len(bad) != 1 {
			t.Errorf("%s: only that file may be named: %v", name, bad)
		}
	}
}

// The helper tests are accepted only while something runs them.
func TestProofRefusesTheHelperTestsWhenNoJobRunsThem(t *testing.T) {
	for name, damage := range map[string]func(t *testing.T, root string){
		"no script": func(t *testing.T, root string) { os.Remove(filepath.Join(root, ".github/ci/helpers.sh")) },
		"loop commented": func(t *testing.T, root string) {
			write(t, root, ".github/ci/helpers.sh", "# for d in ${CTRLZ_HELPERS:-plan shardrun}; do\n")
		},
		"one program": func(t *testing.T, root string) {
			write(t, root, ".github/ci/helpers.sh", "for d in ${CTRLZ_HELPERS:-plan}; do\n")
		},
		"no workflow": func(t *testing.T, root string) { os.Remove(filepath.Join(root, ".github/workflows/ci.yml")) },
		"step commented": func(t *testing.T, root string) {
			write(t, root, ".github/workflows/ci.yml", "jobs:\n  helpers:\n    steps:\n      # run: sh .github/ci/helpers.sh run\n      - run: true\n")
		},
	} {
		root := tree(t)
		p := buildPlan(root)
		writeHelpersJob(t, root)
		writeHelperTests(t, root)
		damage(t, root)
		if bad := prove(root, p); !has(bad, ".github/ci/plan/main_test.go") {
			t.Errorf("%s: helper tests that nothing runs were accepted: %v", name, bad)
		}
	}
}
