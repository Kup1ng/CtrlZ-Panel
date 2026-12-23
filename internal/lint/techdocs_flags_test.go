package lint_test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The technical pages (content/en/tech and its Persian twin, spec p7-admin-ops 11.1, T-453) quote flags of our own tools. A page that names a flag
// the code no longer has sends an operator to a refusal at a bad hour, so every `--flag` of a page must be one the code defines. The code is read
// as text: a flag is a name given to the flag package (`fs.String("name", ...)`) in the host tool, the admin tool and the offline root tool, or a
// word of the option parsing of the shell scripts the pages call. The check is one way: a flag that the code has and the pages leave out (restore
// `--clickhouse`, until the restore pages are final) is fine.
//
// What a page may say that is not ours: the flags of the tools it calls (docker). A flag of a command that is not built yet is still defined in the
// code (it answers exit 3), so the pages may name it as "not yet available" and this test still holds them to the name.

// otherToolFlags are the flags the pages give to programs that are not ours: `docker run` in the compromise and key rotation pages.
func isOtherToolFlag(name string) bool {
	switch name {
	case "pull", "network", "read-only", "cap-drop":
		return true
	}
	return false
}

var (
	goFlagDefinition = regexp.MustCompile(`\.(?:String|Bool|Int|Int64|Duration|Float64|Func|BoolFunc|Var|StringVar|BoolVar|IntVar)\((?:[^,"()]+,\s*)?"([a-z0-9-]+)"`)
	shellFlagWord    = regexp.MustCompile(`--([a-z][a-z0-9-]+)`)
	pageFlag         = regexp.MustCompile(`(?:^|[^\w-])--([a-z][a-z0-9-]*)`)
)

func codeFlags(t *testing.T, root string) map[string]bool {
	t.Helper()
	flags := map[string]bool{}
	for _, dir := range []string{"internal/hostcli", "internal/admincli", "internal/rootcmd", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(dir)), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			b, rerr := os.ReadFile(path)
			if rerr != nil {
				return rerr
			}
			for _, m := range goFlagDefinition.FindAllStringSubmatch(string(b), -1) {
				flags[m[1]] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, script := range []string{"scripts/install/server.sh", "scripts/domain-apply.sh", "scripts/host-compose.sh", "scripts/rotate-spool-key.sh"} {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(script)))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range shellFlagWord.FindAllStringSubmatch(string(b), -1) {
			flags[m[1]] = true
		}
	}
	return flags
}

func TestTechDocsNameOnlyFlagsTheCodeHas(t *testing.T) {
	root := repoRoot(t)
	have := codeFlags(t, root)
	// A guard against a scan that finds nothing: these flags are in every page that tells how to install and restore.
	for _, must := range []string{"root-hash", "hub-host", "out-file", "verify-key", "identity"} {
		if !have[must] {
			t.Fatalf("the scan of the code did not find the flag --%s: the pattern no longer reads the flag definitions", must)
		}
	}
	var wrong []string
	for _, lang := range []string{"en", "fa"} {
		pages, err := filepath.Glob(filepath.Join(root, "content", lang, "tech", "*.mdx"))
		if err != nil || len(pages) == 0 {
			t.Fatalf("no technical pages found for %s: %v", lang, err)
		}
		for _, page := range pages {
			b, rerr := os.ReadFile(page)
			if rerr != nil {
				t.Fatal(rerr)
			}
			for n, line := range strings.Split(string(b), "\n") {
				for _, m := range pageFlag.FindAllStringSubmatch(line, -1) {
					if !have[m[1]] && !isOtherToolFlag(m[1]) {
						wrong = append(wrong, filepath.ToSlash(strings.TrimPrefix(page, root))+":"+strconv.Itoa(n+1)+": --"+m[1])
					}
				}
			}
		}
	}
	sort.Strings(wrong)
	if len(wrong) > 0 {
		t.Errorf("a technical page names a flag that no tool of ours defines (an addition to isOtherToolFlag is for a program that is not ours):\n%s", strings.Join(wrong, "\n"))
	}
}
