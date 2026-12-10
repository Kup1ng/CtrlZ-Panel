package growth_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// docs/growth-path.md is a claim about the code, and a claim about code goes stale quietly. This test reads it: every
// setting it names exists in the Compose file, a profile or the Go sources, every test and file it names exists, and
// every stage still says what moves, which settings move it and what the schema gives. It needs no container, but the package's TestMain starts one unless -short is given, so run it with -short.

var (
	settingRe = regexp.MustCompile("`(CTRLZ_[A-Z0-9_]+)`")
	testRe    = regexp.MustCompile("`(Test[A-Za-z0-9_]+)`")
	pathRe    = regexp.MustCompile("`((?:deploy|internal|migrations|scripts)/[A-Za-z0-9_./-]+)`")
)

// repoRoot is the module root, two levels above this package.
func repoRoot(t testing.TB) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// corpus is the text of the places a setting or a test name can live: Go files (tests included), the Compose files,
// the profiles and the scripts.
func corpus(t testing.TB, root string) string {
	t.Helper()
	var b strings.Builder
	for _, dir := range []string{"internal", "cmd", "deploy", "scripts"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			switch filepath.Ext(p) {
			case ".go", ".yml", ".env", ".sh", ".sql", ".xml":
				// This file holds every name in quotation marks; reading it would let a stale
				// name vouch for itself.
				if strings.HasSuffix(filepath.ToSlash(p), "internal/store/growth/doc_test.go") {
					return nil
				}
				body, err := os.ReadFile(p)
				if err != nil {
					return err
				}
				b.Write(body)
				b.WriteByte('\n')
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return b.String()
}

// docProblems judges the text of the document against the corpus and the file tree.
func docProblems(doc, corpus string, exists func(rel string) bool) []string {
	var out []string
	for _, m := range settingRe.FindAllStringSubmatch(doc, -1) {
		if !strings.Contains(corpus, m[1]) {
			out = append(out, "the setting "+m[1]+" is named but no code, Compose file or profile has it")
		}
	}
	for _, m := range testRe.FindAllStringSubmatch(doc, -1) {
		if !strings.Contains(corpus, "func "+m[1]+"(") {
			out = append(out, "the test "+m[1]+" is named but does not exist")
		}
	}
	for _, m := range pathRe.FindAllStringSubmatch(doc, -1) {
		if !exists(strings.TrimRight(m[1], "/.")) {
			out = append(out, "the path "+m[1]+" is named but does not exist")
		}
	}
	for _, stage := range []string{"## Stage 1", "## Stage 2", "## Stage 3"} {
		i := strings.Index(doc, stage)
		if i < 0 {
			out = append(out, stage+" is missing")
			continue
		}
		rest := doc[i+len(stage):]
		if j := strings.Index(rest, "\n## "); j >= 0 {
			rest = rest[:j]
		}
		for _, part := range []string{"**What moves", "**Settings", "**What the schema gives"} {
			if !strings.Contains(rest, part) {
				out = append(out, stage+" has no "+strings.TrimLeft(part, "*"))
			}
		}
	}
	// The line the Plan and P5 5.3 ask the document to carry for stage 3: the log and the dedupe belong to one hub.
	if low := strings.ToLower(doc); !strings.Contains(low, "write-ahead log") || !strings.Contains(low, "dedupe") {
		out = append(out, "stage 3 does not say that the write-ahead log and the dedupe are per hub")
	}
	return out
}

func TestGrowthPathNamesRealSettings(t *testing.T) {
	root := repoRoot(t)
	b, err := os.ReadFile(filepath.Join(root, "docs", "growth-path.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc, c := string(b), corpus(t, root)
	exists := func(rel string) bool {
		_, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
		return err == nil
	}
	for _, p := range docProblems(doc, c, exists) {
		t.Error(p)
	}
	if len(settingRe.FindAllString(doc, -1)) < 10 || len(testRe.FindAllString(doc, -1)) < 4 {
		t.Error("the document names too few settings or tests for this check to mean anything")
	}

	// The check fails when the document rots: each of these damages it one way and must be found.
	for name, damaged := range map[string]string{
		"a setting that does not exist": doc + "\n`CTRLZ_NO_SUCH_SETTING_ANYWHERE`\n",
		"a test that does not exist":    doc + "\n`TestNoSuchGrowthTest`\n",
		"a path that does not exist":    doc + "\n`internal/nowhere/file.go`\n",
		"stage 2 without its settings":  strings.Replace(doc, "**Settings.**\n\n- Postgres address", "**Other.**\n\n- Postgres address", 1),
		"no stage 3":                    strings.Replace(doc, "## Stage 3", "## Stage three", 1),
	} {
		if damaged == doc {
			t.Errorf("%s: the damage did not change the document, so the check below proves nothing", name)
			continue
		}
		if len(docProblems(damaged, c, exists)) == 0 {
			t.Errorf("the check does not notice %s", name)
		}
	}
}
