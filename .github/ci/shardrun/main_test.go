package main

// Tests of the judging in shardrun. A shard is green only when everything it was given has a
// result of the right kind, so each way a shard can be quietly wrong is built here on a small
// synthetic module and must come back as a problem; the right shape must come back clean.
//
// This file stands beside shardrun/main.go in the Panel's overlay only (the Node publishes the program, and the same copy of it,
// but not these tests): .github/ci/helpers.sh copies both into a scratch module and runs them, as the job "helpers" of ci.yml.
// It follows the Panel's lint rules (no package-level mutable state, no goroutines).

import (
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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

// module makes a Go module whose packages are given as name -> body of its one test file.
func module(t *testing.T, pkgs map[string]string) string {
	return moduleAt(t, "example.test/m", pkgs)
}

// moduleAt is module with the import path of the module chosen, and with a package name that may
// be a nested directory ("internal/lint"): the import path of the package is what the by-design
// skips are scoped by.
func moduleAt(t *testing.T, modPath string, pkgs map[string]string) string {
	t.Helper()
	root := t.TempDir()
	write(t, root, "go.mod", "module "+modPath+"\n\ngo 1.27.4\n")
	for name, body := range pkgs {
		pkg := path.Base(name)
		write(t, root, name+"/x.go", "package "+pkg+"\n")
		write(t, root, name+"/x_test.go", "package "+pkg+"\n\nimport \"testing\"\n\n"+body)
	}
	t.Setenv("GITHUB_STEP_SUMMARY", "")
	return root
}

func has(problems []string, sub string) bool {
	for _, p := range problems {
		if strings.Contains(p, sub) {
			return true
		}
	}
	return false
}

func moduleShard(dir string) Shard { return Shard{ID: "module-test", Kind: "module", Dir: dir} }

func TestAModuleThatPassesIsClean(t *testing.T) {
	root := module(t, map[string]string{"a": "func TestA(t *testing.T) {}\n"})
	if p := runTests(moduleShard(root)); len(p) != 0 {
		t.Fatalf("problems: %v", p)
	}
}

func TestAFailingPackageIsAProblem(t *testing.T) {
	root := module(t, map[string]string{"a": "func TestA(t *testing.T) { t.Fatal(\"no\") }\n", "b": "func TestB(t *testing.T) {}\n"})
	p := runTests(moduleShard(root))
	if !has(p, "failed") {
		t.Fatalf("a failing package was not reported: %v", p)
	}
}

func TestAnUnexpectedSkipFails(t *testing.T) {
	root := module(t, map[string]string{"a": "func TestA(t *testing.T) { t.Skip(\"the host lacks something\") }\n"})
	if p := runTests(moduleShard(root)); !has(p, "not an expected skip") {
		t.Fatalf("an unexpected skip passed: %v", p)
	}
}

// What a by-design skip of a rule looks like in a synthetic module: a test the rule names, with a
// message that has nothing in common with the real one (the rule is by test name, so a rewritten
// message must not matter), or, for the rule that names a document, a message that names it.
func skipBodies(rule skipRule) map[string]string {
	if len(rule.cases) > 0 {
		byTop := map[string][]string{}
		for _, c := range rule.cases {
			top, rest, _ := strings.Cut(c, "/")
			byTop[top] = append(byTop[top], rest)
		}
		out := map[string]string{}
		for top, subs := range byTop {
			out[top] = caseBody(top, subs, rule.reason)
		}
		return out
	}
	if len(rule.tests) == 0 {
		return map[string]string{"TestA": "func TestA(t *testing.T) { t.Skip(\"no workspace around this repository, so docs/specs/p1-auth.md is not available\") }\n"}
	}
	out := map[string]string{}
	for _, name := range rule.tests {
		out[name] = "func " + name + "(t *testing.T) { t.Skip(\"worded some other way than it is today\") }\n"
	}
	return out
}

// A package that a rule names, as a directory of a module whose import path ends the way the rule
// says. A rule that names "CtrlZ-Shared/blob" needs a module called ".../CtrlZ-Shared".
func inRulePackage(t *testing.T, pkg, body string) string {
	t.Helper()
	if i := strings.Index(pkg, "/"); strings.HasPrefix(pkg, "CtrlZ-Shared/") && i > 0 {
		return moduleAt(t, "example.test/CtrlZ-Shared", map[string]string{pkg[i+1:]: body})
	}
	return module(t, map[string]string{pkg: body})
}

func TestEveryExpectedSkipPasses(t *testing.T) {
	for _, rule := range expectedSkips() {
		if len(rule.pkgs) == 0 || (len(rule.tests) == 0 && rule.re == nil && len(rule.cases) == 0) {
			t.Errorf("the skip rule %+v names no package or nothing to look for, so it would accept nothing or everything", rule)
		}
		// A rule by cases names the reason they print; its build is lab, release, or empty for both (the Xray corpus
		// rule: CTRLZ_XRAY_BIN is unset in every shard of either build). The rule came on 2026-12-04, after D69 had
		// stopped the local runs of these helper tests, so this check refused it unseen until wave 20 ran it again.
		if len(rule.cases) > 0 && (rule.reason == "" || (rule.build != "" && rule.build != "lab" && rule.build != "release")) {
			t.Errorf("the skip rule %+v names cases without the reason they print, or with a build that is not lab, release or both", rule)
		}
		for _, pkg := range rule.pkgs {
			inBuild(t, rule)
			for name, body := range skipBodies(rule) {
				root := inRulePackage(t, pkg, body)
				if p := runTests(moduleShard(root)); len(p) != 0 {
					t.Errorf("the expected skip of %s in %s failed the shard: %v", name, pkg, p)
				}
			}
		}
	}
}

// The same skip in a package that the rule does not name is an unexpected skip (ci-r7-4): the
// workspace reason is owed to the local run of internal/lint, and a test elsewhere that copied it
// would run on no machine.
func TestAnExpectedSkipInAnotherPackageFails(t *testing.T) {
	for _, rule := range expectedSkips() {
		inBuild(t, rule)
		for name, body := range skipBodies(rule) {
			for _, pkg := range []string{"internal/api", "a", "internal/lintx", "xinternal/lint"} {
				root := module(t, map[string]string{pkg: body})
				if p := runTests(moduleShard(root)); !has(p, "not an expected skip") {
					t.Errorf("the skip of %s was accepted in the package %s: %v", name, pkg, p)
				}
			}
		}
	}
}

// A rule that names a test accepts that test and no other of the package, and a skip of a subtest
// follows its top-level test (ci-r9-3).
func TestARuleByTestNameJudgesTheTest(t *testing.T) {
	other := "func TestSomethingElse(t *testing.T) { t.Skip(\"worded some other way than it is today\") }\n"
	root := module(t, map[string]string{"internal/store/catalogtest": other})
	if p := runTests(moduleShard(root)); !has(p, "not an expected skip") {
		t.Fatalf("another test of the package was accepted: %v", p)
	}
	sub := "func TestOpenCatalogGolden(t *testing.T) { t.Run(\"s\", func(t *testing.T) { t.Skip(\"x\") }) }\n"
	root = module(t, map[string]string{"internal/store/catalogtest": sub})
	if p := runTests(moduleShard(root)); len(p) != 0 {
		t.Fatalf("a subtest of the named test failed the shard: %v", p)
	}
}

func TestTheWorkspaceReasonInAnotherPackageOfAShardFails(t *testing.T) {
	root := module(t, map[string]string{"internal/lint": "func TestA(t *testing.T) {}\n", "internal/api": "func TestB(t *testing.T) { t.Skip(\"no workspace around this repository, so docs/specs/p1-auth.md is not available\") }\n"})
	if p := runTests(moduleShard(root)); !has(p, "not an expected skip") {
		t.Fatalf("the workspace skip of internal/api passed beside a clean internal/lint: %v", p)
	}
}

func TestANoiseSkipThatNeverMeasuresFails(t *testing.T) {
	root := module(t, map[string]string{"a": "func TestA(t *testing.T) { t.Skip(\"control noise, so the timing is noise here and proves nothing\") }\n"})
	if p := runTests(moduleShard(root)); !has(p, "too noisy to measure") {
		t.Fatalf("a guard that never measured passed: %v", p)
	}
}

func TestANoiseSkipThatMeasuresOnARepeatPasses(t *testing.T) {
	counter := filepath.Join(t.TempDir(), "count")
	t.Setenv("SHARDTEST_COUNTER", counter)
	root := module(t, map[string]string{"a": `func TestA(t *testing.T) {
	path := os.Getenv("SHARDTEST_COUNTER")
	b, _ := os.ReadFile(path)
	n := len(b) + 1
	_ = os.WriteFile(path, make([]byte, n), 0o644)
	if n < 2 {
		t.Skip("control noise, so the timing is noise here and proves nothing")
	}
}
`})
	// the file needs the os import
	write(t, root, "a/x_test.go", "package a\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\n"+`func TestA(t *testing.T) {
	path := os.Getenv("SHARDTEST_COUNTER")
	b, _ := os.ReadFile(path)
	n := len(b) + 1
	_ = os.WriteFile(path, make([]byte, n), 0o644)
	if n < 2 {
		t.Skip("control noise, so the timing is noise here and proves nothing")
	}
}
`)
	if p := runTests(moduleShard(root)); len(p) != 0 {
		t.Fatalf("a noise skip that measured on the second attempt failed the shard: %v", p)
	}
}

func TestAPackageThatReportsNothingIsAProblem(t *testing.T) {
	root := module(t, map[string]string{"a": "func TestA(t *testing.T) {}\n"})
	sh := Shard{ID: "p", Kind: "packages", Dir: root, Packages: []string{"./a", "./missing"}}
	if p := runTests(sh); !has(p, "./missing reported no result") {
		t.Fatalf("a package with no result was not reported: %v", p)
	}
}

func TestANamedTestThatDidNotRunIsAProblem(t *testing.T) {
	root := module(t, map[string]string{"a": "func TestA(t *testing.T) {}\n"})
	sh := Shard{ID: "p", Kind: "api-split", Dir: root, Packages: []string{"./a"}, Run: "^TestGhost$", Tests: []string{"TestGhost"}}
	p := runTests(sh)
	if !has(p, "test TestGhost did not run") {
		t.Fatalf("a -run that selects nothing was not reported: %v", p)
	}
}

func TestATestThatRanAndWasNotNamedIsAProblem(t *testing.T) {
	root := module(t, map[string]string{"a": "func TestA(t *testing.T) {}\n\nfunc TestB(t *testing.T) {}\n"})
	sh := Shard{ID: "p", Kind: "api-rest", Dir: root, Packages: []string{"./a"}, Tests: []string{"TestA"}}
	if p := runTests(sh); !has(p, "TestB (pass) ran in this shard and is not one of its tests") {
		t.Fatalf("a test outside the shard's list was not reported: %v", p)
	}
}

func TestANamedShardThatPassesIsClean(t *testing.T) {
	root := module(t, map[string]string{"a": "func TestA(t *testing.T) {}\n\nfunc TestB(t *testing.T) {}\n"})
	sh := Shard{ID: "p", Kind: "api-rest", Dir: root, Packages: []string{"./a"}, Skip: "^(TestB)$", Tests: []string{"TestA"}}
	if p := runTests(sh); len(p) != 0 {
		t.Fatalf("problems: %v", p)
	}
}

func TestAnAPIShardWithNoNamedTestsIsRefused(t *testing.T) {
	for _, kind := range []string{"api-rest", "api-split"} {
		if p := runTests(Shard{ID: "x", Kind: kind, Packages: []string{"./a"}}); !has(p, "names no tests") {
			t.Errorf("%s with no tests was accepted: %v", kind, p)
		}
	}
}

// ci-r8-1: a packages shard with a pattern runs fewer tests than its packages hold, and go test
// calls a package whose tests were all filtered out "ok [no tests to run]". The shape is refused
// before anything runs; the package here would fail if it ran at all.
func TestAShardOfAnotherShapeIsRefusedBeforeItRuns(t *testing.T) {
	root := module(t, map[string]string{"a": "func TestA(t *testing.T) { t.Fatal(\"must not run\") }\n"})
	for name, sh := range map[string]Shard{
		"packages with -run":     {ID: "p", Kind: "packages", Dir: root, Packages: []string{"./a"}, Run: "^NoSuchTestAnywhere$"},
		"packages with -skip":    {ID: "p", Kind: "packages", Dir: root, Packages: []string{"./a"}, Skip: "^Test"},
		"packages with tests":    {ID: "p", Kind: "packages", Dir: root, Packages: []string{"./a"}, Tests: []string{"TestA"}},
		"module with -run":       {ID: "p", Kind: "module", Dir: root, Run: "^NoSuchTestAnywhere$"},
		"api-split without -run": {ID: "p", Kind: "api-split", Dir: root, Packages: []string{"./a"}, Tests: []string{"TestA"}},
		"api-split with -skip":   {ID: "p", Kind: "api-split", Dir: root, Packages: []string{"./a"}, Run: "^TestA$", Skip: "x", Tests: []string{"TestA"}},
		"api-rest with -run":     {ID: "p", Kind: "api-rest", Dir: root, Packages: []string{"./a"}, Run: "^TestA$", Tests: []string{"TestA"}},
		"an unknown kind":        {ID: "p", Kind: "pakages", Dir: root, Packages: []string{"./a"}},
		"no kind":                {ID: "p", Dir: root, Packages: []string{"./a"}},
	} {
		p := runTests(sh)
		if len(p) != 1 || has(p, "must not run") || has(p, "go test") {
			t.Errorf("%s: want one refusal of the shape before go test ran, got %v", name, p)
		}
	}
}

// ci-r10-1: a package line and an exit status are not a verdict on its tests. A TestMain that does
// not hand back m.Run's code makes go test print "ok" for a package whose tests failed or never
// ran, so the judge reads the test events and the test files.
func testMainPackage(t *testing.T, mainBody, tests string) string {
	t.Helper()
	root := module(t, map[string]string{"a": "func TestA(t *testing.T) {}\n"})
	write(t, root, "a/x_test.go", "package a\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestMain(m *testing.M) {\n\t"+mainBody+"\n}\n\n"+tests)
	return root
}

func TestATestMainThatDropsTheExitCodeHidesAFailure(t *testing.T) {
	root := testMainPackage(t, "m.Run()\n\tos.Exit(0)", "func TestA(t *testing.T) { t.Fatal(\"no\") }\n")
	for _, sh := range []Shard{moduleShard(root), {ID: "p", Kind: "packages", Dir: root, Packages: []string{"./a"}}} {
		if p := runTests(sh); !has(p, "reported fail") {
			t.Errorf("%s: a failed test behind os.Exit(0) passed: %v", sh.Kind, p)
		}
	}
}

func TestATestMainThatExitsBeforeRunningHidesEveryTest(t *testing.T) {
	root := testMainPackage(t, "_ = m\n\tos.Exit(0)", "func TestA(t *testing.T) { t.Fatal(\"no\") }\n\nfunc FuzzB(f *testing.F) { f.Fatal(\"no\") }\n")
	for _, sh := range []Shard{moduleShard(root), {ID: "p", Kind: "packages", Dir: root, Packages: []string{"./a"}}} {
		if p := runTests(sh); !has(p, "2 of its 2 declared tests have no result") {
			t.Errorf("%s: tests that never ran passed: %v", sh.Kind, p)
		}
	}
}

// The same judge accepts the right shapes: a TestMain that hands back the code, a package whose
// test files declare no test (helpers only), and tests in the external test package.
func TestTheRightShapesOfTestMainAndHelperOnlyPackagesAreClean(t *testing.T) {
	root := testMainPackage(t, "os.Exit(m.Run())", "func TestA(t *testing.T) {}\n")
	write(t, root, "h/x.go", "package h\n")
	write(t, root, "h/export_test.go", "package h\n\nfunc helper() {}\n")
	write(t, root, "ext/x.go", "package ext\n")
	write(t, root, "ext/x_test.go", "package ext_test\n\nimport \"testing\"\n\nfunc TestExt(t *testing.T) {}\n\nfunc testHelperIsNotATest(t *testing.T) {}\n")
	for _, sh := range []Shard{moduleShard(root), {ID: "p", Kind: "packages", Dir: root, Packages: []string{"./a", "./h", "./ext"}}} {
		if p := runTests(sh); len(p) != 0 {
			t.Errorf("%s: problems: %v", sh.Kind, p)
		}
	}
}

func TestIsTestNameFollowsGo(t *testing.T) {
	for name, want := range map[string]bool{"TestA": true, "Test": true, "Test_x": true, "FuzzA": true, "TestMain": false, "Testa": false, "Fuzzy": false, "TestingHelper": false, "helperTest": false, "BenchmarkA": false} {
		if got := isTestName(name); got != want {
			t.Errorf("isTestName(%q) = %v, want %v", name, got, want)
		}
	}
}

// ---- mutants ------------------------------------------------------------------------

// toolModule makes a module with a fake tools/mutants that prints out.txt, and moves into it:
// runMutants runs `go run ./tools/mutants` in the working directory.
func toolModule(t *testing.T, out string) {
	t.Helper()
	root := t.TempDir()
	write(t, root, "go.mod", "module example.test/m\n\ngo 1.27.4\n")
	write(t, root, "tools/mutants/main.go", "package main\n\nimport (\n\t\"fmt\"\n\t\"os\"\n)\n\nfunc main() {\n\tb, _ := os.ReadFile(\"out.txt\")\n\tfmt.Print(string(b))\n}\n")
	write(t, root, "out.txt", out)
	t.Chdir(root)
	t.Setenv("GITHUB_STEP_SUMMARY", "")
}

func mutantShard(ids ...string) Shard { return Shard{ID: "mutants-1", IDs: ids, Jobs: 2} }

func TestMutantsAllKilledIsClean(t *testing.T) {
	toolModule(t, "mutant a killed TestX\nmutant b killed TestY\nmutants: 2 killed, 0 skipped, 2 total\n")
	if p := runMutants(mutantShard("a", "b")); len(p) != 0 {
		t.Fatalf("problems: %v", p)
	}
}

func TestMutantsASurvivorIsAProblem(t *testing.T) {
	toolModule(t, "mutant a killed TestX\nmutant b SURVIVED TestY passed\nmutants: 1 killed, 0 skipped, 2 total\n")
	p := runMutants(mutantShard("a", "b"))
	if !has(p, "mutant b is SURVIVED") {
		t.Fatalf("a survivor was not reported: %v", p)
	}
}

func TestMutantsAnInvalidOneIsAProblem(t *testing.T) {
	toolModule(t, "mutant a INVALID baseline failed\nmutants: 0 killed, 0 skipped, 1 total\n")
	if p := runMutants(mutantShard("a")); !has(p, "mutant a is INVALID") {
		t.Fatalf("an invalid mutant was not reported: %v", p)
	}
}

func TestMutantsAnIdTheToolIgnoredIsAProblem(t *testing.T) {
	// -only drops a name it does not know without a word: the count and the missing line say so.
	toolModule(t, "mutant a killed TestX\nmutants: 1 killed, 0 skipped, 1 total\n")
	p := runMutants(mutantShard("a", "typo"))
	if !has(p, "mutant typo has no result line") || !has(p, "the shard was given 2 ids") {
		t.Fatalf("an ignored id was not reported: %v", p)
	}
}

func TestMutantsAResultForAnIdNotGivenIsAProblem(t *testing.T) {
	toolModule(t, "mutant a killed TestX\nmutant z killed TestZ\nmutants: 2 killed, 0 skipped, 2 total\n")
	if p := runMutants(mutantShard("a")); !has(p, "mutant z ran and is not one of this shard's ids") {
		t.Fatalf("an extra mutant was not reported: %v", p)
	}
}

func TestMutantsADoubleResultIsAProblem(t *testing.T) {
	toolModule(t, "mutant a killed TestX\nmutant a killed TestX\nmutants: 1 killed, 0 skipped, 1 total\n")
	if p := runMutants(mutantShard("a")); !has(p, "mutant a has 2 result lines") {
		t.Fatalf("a double result was not reported: %v", p)
	}
}

func TestMutantsNoSummaryLineIsAProblem(t *testing.T) {
	toolModule(t, "mutant a killed TestX\n")
	if p := runMutants(mutantShard("a")); !has(p, "printed no summary line") {
		t.Fatalf("a missing summary was not reported: %v", p)
	}
}

func TestMutantsAShardWithNoIdsIsRefused(t *testing.T) {
	toolModule(t, "")
	if p := runMutants(mutantShard()); !has(p, "no mutant ids") {
		t.Fatalf("an empty shard was accepted: %v", p)
	}
}

// ci-r16-1: a tools/mutants that hangs (a container that never starts) ends with the shard's own message after the bound,
// and not at the bound of the job. The fake tool prints one result and then waits, a few seconds past the limit of the test:
// a child of go run is not stopped by killing go, so it must end by itself or it holds the output of go test open.
func TestMutantsAHungToolIsStoppedAtTheLimit(t *testing.T) {
	toolModule(t, "")
	write(t, ".", "tools/mutants/main.go", `package main

import (
	"fmt"
	"os"
	"time"
)

func main() {
	fmt.Println("mutant a killed TestX")
	// The mark that the tool ran at all: the cleanup below waits for the end mark only when this one exists.
	_ = os.WriteFile("started.txt", nil, 0o644)
	time.Sleep(12 * time.Second)
	// The mark that the test below waits for before it lets go of the directory (a sleep of the test itself, outside a loop,
	// is refused by the Panel lint, which reads this file once it is in the published tree).
	_ = os.WriteFile("ended.txt", nil, 0o644)
}
`)
	// The fake tool is still running when the test ends (killing go does not stop it), and on Windows it holds its directory.
	// The cleanup waits for the mark the tool writes as its last act, in a loop that asks the question and pauses between asks:
	// a bare time.Sleep for the length of the tool is a sleep that stands for a condition, which internal/lint of the Panel
	// refuses in a _test.go file of the published tree (this one is part of it, under .github/ci, and that lint reads it). The
	// wait is bounded and fails nothing at its end. A tool that never started (go run was stopped at the limit while it still
	// compiled, which happens on a cold runner) wrote no start mark and has nothing to wait for, so the cleanup returns at once
	// and does not hold the helpers job idle for the whole bound (CJ3-r2-3); a directory that cannot be removed says so itself.
	// The bound is a little over the tool's sleep of 12 s, which is the longest a started tool can take to leave its mark.
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { waitForToolEnd(root, 20*time.Second) })
	began := time.Now()
	p := runMutantsWithin(mutantShard("a", "b"), 3*time.Second)
	if !has(p, "did not finish within 3s") {
		t.Fatalf("a hung tool was not reported as stopped: %v", p)
	}
	if time.Since(began) > 10*time.Second {
		t.Fatalf("the shard was not stopped at its limit: it took %s", time.Since(began))
	}
}

// waitForToolEnd waits until the fake tool of dir has written its end mark, but only when it wrote its start mark:
// a tool that never ran (go run was stopped while it compiled) has no end to wait for. The wait is bounded and fails nothing.
func waitForToolEnd(dir string, bound time.Duration) {
	if _, err := os.Stat(filepath.Join(dir, "started.txt")); err != nil {
		return
	}
	for end := time.Now().Add(bound); time.Now().Before(end); {
		if _, err := os.Stat(filepath.Join(dir, "ended.txt")); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// CJ3-r2-3: the cleanup of the hung-tool test must not idle for its whole bound when the tool never started. Without the start
// mark every such run (a cold runner where go run is still compiling at the limit) held the helpers job for the full bound.
func TestWaitForToolEndReturnsAtOnceWhenTheToolNeverStarted(t *testing.T) {
	dir := t.TempDir()
	began := time.Now()
	waitForToolEnd(dir, 5*time.Second)
	if d := time.Since(began); d > time.Second {
		t.Fatalf("waited %s for a tool that never started", d)
	}
}

func TestWaitForToolEndWaitsForAToolThatStartedAndEndsAtItsMark(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "started.txt", "")
	began := time.Now()
	waitForToolEnd(dir, 600*time.Millisecond)
	if d := time.Since(began); d < 500*time.Millisecond {
		t.Fatalf("did not wait for a started tool: %s", d)
	}
	write(t, dir, "ended.txt", "")
	began = time.Now()
	waitForToolEnd(dir, 5*time.Second)
	if d := time.Since(began); d > time.Second {
		t.Fatalf("waited %s though the tool had ended", d)
	}
}

func TestTheInnerBoundIsTheJobBoundLessFiveMinutes(t *testing.T) {
	for _, c := range []struct{ job, unset, want int }{{0, 20, 20}, {0, 0, 0}, {20, 20, 15}, {75, 20, 70}, {9, 20, 5}, {5, 0, 5}} {
		if got := innerMinutes(c.job, c.unset); got != c.want {
			t.Errorf("innerMinutes(%d, %d) = %d, want %d", c.job, c.unset, got, c.want)
		}
	}
}

func TestSkipReasonKeepsWhatTheTestPrinted(t *testing.T) {
	got := skipReason("=== RUN   TestA\n    a_test.go:12: the host is slow\n--- SKIP: TestA (0.00s)\n")
	if got != "the host is slow" {
		t.Fatalf("got %q", got)
	}
}

// A named test that skips for a reason on the expected list is fine, as it is in an unnamed
// shard; a named test that skips for any other reason still fails (CI review round 3, ci-r3-3).
func TestANamedTestWithAnExpectedSkipIsClean(t *testing.T) {
	root := module(t, map[string]string{"internal/lint": "func TestA(t *testing.T) { t.Skip(\"no workspace around this repository, so docs/specs/p1-auth.md is not available\") }\n\nfunc TestB(t *testing.T) {}\n"})
	sh := Shard{ID: "p", Kind: "api-rest", Dir: root, Packages: []string{"./internal/lint"}, Tests: []string{"TestA", "TestB"}}
	if p := runTests(sh); len(p) != 0 {
		t.Fatalf("a named test with an expected skip failed the shard: %v", p)
	}
}

func TestANamedTestWithAnUnexpectedSkipFails(t *testing.T) {
	root := module(t, map[string]string{"a": "func TestA(t *testing.T) { t.Skip(\"the host lacks something\") }\n"})
	sh := Shard{ID: "p", Kind: "api-rest", Dir: root, Packages: []string{"./a"}, Tests: []string{"TestA"}}
	p := runTests(sh)
	if !has(p, "test TestA did not pass: skip") || !has(p, "not an expected skip") {
		t.Fatalf("an unexpected skip of a named test passed: %v", p)
	}
}

// caseBody is the test that a case rule names, printing the reason: the test alone when subs is [""],
// or its subtests, whose names are paths (a group and an id), nested the way t.Run nests them.
func caseBody(top string, subs []string, reason string) string {
	type node struct {
		kids  []string
		child map[string]*node
	}
	root := &node{child: map[string]*node{}}
	for _, sub := range subs {
		at := root
		for _, name := range strings.Split(sub, "/") {
			if name == "" {
				continue
			}
			k := at.child[name]
			if k == nil {
				k = &node{child: map[string]*node{}}
				at.child[name] = k
				at.kids = append(at.kids, name)
			}
			at = k
		}
	}
	var emit func(n *node, indent string) string
	emit = func(n *node, indent string) string {
		if len(n.kids) == 0 {
			return indent + "t.Skip(\"" + reason + "\")\n"
		}
		var b strings.Builder
		for _, name := range n.kids {
			b.WriteString(indent + "t.Run(\"" + name + "\", func(t *testing.T) {\n" + emit(n.child[name], indent+"\t") + indent + "})\n")
		}
		return b.String()
	}
	return "func " + top + "(t *testing.T) {\n" + emit(root, "\t") + "}\n"
}

// inBuild makes the run of a rule's own build: a lab rule is judged in a lab run, any other in a
// release run, and a rule that is off while a variable has a value is judged with it unset.
func inBuild(t *testing.T, rule skipRule) {
	t.Helper()
	inBuildOf(t, rule.build == "lab")
	if name, _, ok := strings.Cut(rule.unless, "="); ok {
		t.Setenv(name, "")
	}
}

func inBuildOf(t *testing.T, lab bool) {
	t.Helper()
	flags := strings.TrimSpace(strings.ReplaceAll(os.Getenv("GOFLAGS"), "-tags="+labTag, ""))
	if lab {
		flags += " -tags=" + labTag
	}
	t.Setenv("GOFLAGS", strings.TrimSpace(flags))
}

// The lab cases of the pair-table vectors skip in a release build and run in the lab job; the
// release cases skip there. Each is a by-design skip of its own build only, for the cases that are
// named, with the reason they print.
func pairCaseModule(t *testing.T, pkg, top, reason string, ids ...string) string {
	t.Helper()
	var subs []string
	for _, id := range ids {
		subs = append(subs, "pair-table-validate/"+id)
	}
	return module(t, map[string]string{pkg: caseBody(top, subs, reason)})
}

const labReason = "a lab case, and this is not a lab build"
const releaseReason = "a release case, and this is not a release build"

func TestTheLabCasesSkipInAReleaseBuildAndOnlyThose(t *testing.T) {
	inBuildOf(t, false)
	root := pairCaseModule(t, "internal/policy", "TestGoldenVectors", labReason, "ptv-050", "ptv-052", "ptv-053")
	if p := runTests(moduleShard(root)); len(p) != 0 {
		t.Fatalf("the three lab cases skipping in a release build failed the shard: %v", p)
	}
	for what, body := range map[string]string{
		"a lab case that is not named":      pairCaseModule(t, "internal/policy", "TestGoldenVectors", labReason, "ptv-099"),
		"a named case with another reason":  pairCaseModule(t, "internal/policy", "TestGoldenVectors", "the host lacks something", "ptv-050"),
		"a named case of another test":      pairCaseModule(t, "internal/policy", "TestSomethingElse", labReason, "ptv-050"),
		"a named case in another package":   pairCaseModule(t, "internal/store", "TestGoldenVectors", labReason, "ptv-050"),
		"a release case in a release build": pairCaseModule(t, "internal/policy", "TestGoldenVectors", releaseReason, "ptv-049"),
	} {
		if p := runTests(moduleShard(body)); !has(p, "not an expected skip") {
			t.Errorf("%s was accepted: %v", what, p)
		}
	}
}

func TestTheReleaseCasesAndTheReleaseTestsSkipInALabBuildAndOnlyThere(t *testing.T) {
	inBuildOf(t, true)
	for _, root := range []string{
		pairCaseModule(t, "internal/dns", "TestGoldenVectorsThroughTheGlue", releaseReason, "ptv-049", "ptv-051"),
		module(t, map[string]string{"internal/labroot": caseBody("TestCheckEachPlace", []string{""}, "lab build accepts the lab root")}),
		module(t, map[string]string{"internal/agent": caseBody("TestBootRefusesTheLabRootInAReleaseBuild", []string{""}, "a lab build accepts the lab root")}),
	} {
		if p := runTests(moduleShard(root)); len(p) != 0 {
			t.Errorf("a by-design skip of a lab build failed the shard: %v", p)
		}
	}
	// A lab case must run in a lab build: it skipping there is a defect.
	root := pairCaseModule(t, "internal/policy", "TestGoldenVectors", labReason, "ptv-050")
	if p := runTests(moduleShard(root)); !has(p, "not an expected skip") {
		t.Errorf("a lab case that skipped in a lab build was accepted: %v", p)
	}
	// And the same skips are not by design in a release build, where those tests run.
	inBuildOf(t, false)
	for _, root := range []string{
		pairCaseModule(t, "internal/policy", "TestGoldenVectors", releaseReason, "ptv-049"),
		module(t, map[string]string{"internal/labroot": caseBody("TestCheckEachPlace", []string{""}, "lab build accepts the lab root")}),
	} {
		if p := runTests(moduleShard(root)); !has(p, "not an expected skip") {
			t.Errorf("a lab-build skip was accepted in a release build: %v", p)
		}
	}
}

func TestTheInstallTestMaySkipOnlyWhileTheSwitchIsOff(t *testing.T) {
	inBuildOf(t, false)
	skip := "func TestInstallInContainer(t *testing.T) { t.Skip(\"set CTRLZ_INSTALL_TEST=1 to run the container install test\") }\n"
	t.Setenv("CTRLZ_INSTALL_TEST", "")
	if p := runTests(moduleShard(module(t, map[string]string{"internal/installtest": skip}))); len(p) != 0 {
		t.Fatalf("the install test skipping with the switch off failed the shard: %v", p)
	}
	other := "func TestSomethingElse(t *testing.T) { t.Skip(\"x\") }\n"
	if p := runTests(moduleShard(module(t, map[string]string{"internal/installtest": other}))); !has(p, "not an expected skip") {
		t.Fatalf("another test of installtest was accepted: %v", p)
	}
	// The job that sets the switch runs the test: a skip there (no Docker, no image) is its failure.
	t.Setenv("CTRLZ_INSTALL_TEST", "1")
	if p := runTests(moduleShard(module(t, map[string]string{"internal/installtest": skip}))); !has(p, "not an expected skip") {
		t.Fatalf("the install test skipped with the switch on and the shard passed: %v", p)
	}
	noDocker := "func TestInstallInContainer(t *testing.T) { t.Skip(\"no docker\") }\n"
	if p := runTests(moduleShard(module(t, map[string]string{"internal/installtest": noDocker}))); !has(p, "not an expected skip") {
		t.Fatalf("the install test skipped for want of docker and the shard passed: %v", p)
	}
}

// The distribution test of the Linux client script skips in a shard while its switch is off, and only that test of
// internal/clientdistro; with CTRLZ_DISTRO_TEST=1 (the distro job) a skip of it is a failure, as with the install test.
func TestTheDistroTestMaySkipOnlyWhileTheSwitchIsOff(t *testing.T) {
	inBuildOf(t, false)
	skip := "func TestLinuxScriptOnADistribution(t *testing.T) { t.Skip(\"set CTRLZ_DISTRO_TEST=1 to run the distribution test\") }\n"
	t.Setenv("CTRLZ_DISTRO_TEST", "")
	if p := runTests(moduleShard(module(t, map[string]string{"internal/clientdistro": skip}))); len(p) != 0 {
		t.Fatalf("the distro test skipping with the switch off failed the shard: %v", p)
	}
	other := "func TestSomethingElse(t *testing.T) { t.Skip(\"x\") }\n"
	if p := runTests(moduleShard(module(t, map[string]string{"internal/clientdistro": other}))); !has(p, "not an expected skip") {
		t.Fatalf("another test of clientdistro was accepted: %v", p)
	}
	elsewhere := map[string]string{"internal/installtest": skip}
	if p := runTests(moduleShard(module(t, elsewhere))); !has(p, "not an expected skip") {
		t.Fatalf("the distro test was accepted outside its package: %v", p)
	}
	t.Setenv("CTRLZ_DISTRO_TEST", "1")
	if p := runTests(moduleShard(module(t, map[string]string{"internal/clientdistro": skip}))); !has(p, "not an expected skip") {
		t.Fatalf("the distro test skipped with the switch on and the shard passed: %v", p)
	}
}

// The vmlab test of P6 O15 skips in a shard while CTRLZ_VMLAB is off, and only TestVMLab of internal/vmlab; a skip of
// one of its pure judge tests, or of TestVMLab with the switch on (the vmlab job), fails the shard.
func TestTheVMLabTestMaySkipOnlyWhileTheSwitchIsOff(t *testing.T) {
	inBuildOf(t, false)
	skip := "func TestVMLab(t *testing.T) { t.Skip(\"set CTRLZ_VMLAB=1 and the log directory to judge a vmlab run\") }\n"
	t.Setenv("CTRLZ_VMLAB", "")
	if p := runTests(moduleShard(module(t, map[string]string{"internal/vmlab": skip}))); len(p) != 0 {
		t.Fatalf("the vmlab test skipping with the switch off failed the shard: %v", p)
	}
	judge := "func TestNoEgressJudge(t *testing.T) { t.Skip(\"x\") }\n"
	if p := runTests(moduleShard(module(t, map[string]string{"internal/vmlab": judge}))); !has(p, "not an expected skip") {
		t.Fatalf("a skipping judge test of vmlab was accepted: %v", p)
	}
	t.Setenv("CTRLZ_VMLAB", "1")
	if p := runTests(moduleShard(module(t, map[string]string{"internal/vmlab": skip}))); !has(p, "not an expected skip") {
		t.Fatalf("the vmlab test skipped with the switch on and the shard passed: %v", p)
	}
}

// The Xray corpus test skips in a shard for want of a binary, and only that test, only in its package, only with that
// reason: the job "xray corpus" is where it runs, and a different skip of it (or of a neighbour) is a defect.
func TestTheXrayCorpusTestMaySkipOnlyForWantOfItsBinary(t *testing.T) {
	inBuildOf(t, false)
	const reason = "CTRLZ_XRAY_BIN names no Xray binary"
	body := caseBody("TestAcceptedCorpusPassesXrayRunTest", []string{""}, reason)
	if p := runTests(moduleShard(module(t, map[string]string{"internal/xraycorpus": body}))); len(p) != 0 {
		t.Fatalf("the corpus test skipping for want of a binary failed the shard: %v", p)
	}
	for what, root := range map[string]string{
		"another reason":     module(t, map[string]string{"internal/xraycorpus": caseBody("TestAcceptedCorpusPassesXrayRunTest", []string{""}, "xray crashed")}),
		"another test":       module(t, map[string]string{"internal/xraycorpus": caseBody("TestSomethingElse", []string{""}, reason)}),
		"another package":    module(t, map[string]string{"internal/xraycheck": body}),
		"a subtest skipping": module(t, map[string]string{"internal/xraycorpus": caseBody("TestAcceptedCorpusPassesXrayRunTest", []string{"case/one"}, reason)}),
	} {
		if p := runTests(moduleShard(root)); !has(p, "not an expected skip") {
			t.Errorf("%s was accepted: %v", what, p)
		}
	}
}

func TestLabBuildReadsTheTagsOfGoflags(t *testing.T) {
	for flags, want := range map[string]bool{
		"":                                false,
		"-tags=ctrlz_lab":                 true,
		"-mod=readonly -tags=a,ctrlz_lab": true,
		"-tags=ctrlz_labx":                false,
		"-tags=other":                     false,
		"-mod=readonly":                   false,
	} {
		t.Setenv("GOFLAGS", flags)
		if got := labBuild("."); got != want {
			t.Errorf("labBuild with GOFLAGS=%q is %v, want %v", flags, got, want)
		}
	}
}

// TestAdoptLab of internal/adoptlab skips in a shard while CTRLZ_ADOPTLAB is off; a skip of a test of the judge itself, or of
// TestAdoptLab with the switch on, fails the shard.
func TestTheAdoptLabSkipIsExpectedOnlyInAShard(t *testing.T) {
	skip := "func TestAdoptLab(t *testing.T) { t.Skip(\"CTRLZ_ADOPTLAB is not 1\") }\n"
	t.Setenv("CTRLZ_ADOPTLAB", "")
	if p := runTests(moduleShard(module(t, map[string]string{"internal/adoptlab": skip}))); len(p) != 0 {
		t.Fatalf("the lab test skipping with the switch off failed the shard: %v", p)
	}
	judge := "func TestJudge(t *testing.T) { t.Skip(\"CTRLZ_ADOPTLAB is not 1\") }\n"
	if p := runTests(moduleShard(module(t, map[string]string{"internal/adoptlab": judge}))); !has(p, "not an expected skip") {
		t.Fatalf("a skipping judge test was accepted: %v", p)
	}
	t.Setenv("CTRLZ_ADOPTLAB", "1")
	if p := runTests(moduleShard(module(t, map[string]string{"internal/adoptlab": skip}))); !has(p, "not an expected skip") {
		t.Fatalf("the lab test skipping with the switch on was accepted: %v", p)
	}
}
