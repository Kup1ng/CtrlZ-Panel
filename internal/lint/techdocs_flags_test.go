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

// otherToolFlags are the flags the pages give to programs that are not ours: `docker run` in the compromise and key rotation pages,
// and curl's --connect-to in the page that adds a node.
func isOtherToolFlag(name string) bool {
	switch name {
	case "pull", "network", "read-only", "cap-drop", "connect-to", "update", "reference", // docker's, curl's, `cp --update=none` of the restore guide, `chown --reference` of the backups page
		"build-arg", "secret", // `docker build` of the images on the release page
		"frozen-lockfile", "ignore-scripts", "prod": // pnpm, which lists the licences for THIRD_PARTY_NOTICES on the release page
		return true
	}
	return false
}

// isNodeBundleFlag names the flags of `ctrlz-bundle`, the builder of the node and Xray bundles, and `--serving` of
// `ctrlz-node upgrade unbound`, whose code is in the node
// repository and not here. Only the page that builds a release runs it.
func isNodeBundleFlag(page, name string) bool {
	if !strings.HasSuffix(page, "build-release.mdx") {
		return false
	}
	switch name {
	case "out", "version", "min-version", "created", "expires", "tag", "packaging", "node-bin", "verify-bin", "debs", "xray-bin", "licence", "notice", "serving":
		return true
	}
	return false
}

var (
	goFlagDefinition = regexp.MustCompile(`\.(?:String|Bool|Int|Int64|Uint64|Duration|Float64|Func|BoolFunc|Var|StringVar|BoolVar|IntVar|Uint64Var)\((?:[^,"()]+,\s*)?"([a-z0-9-]+)"`)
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
	for _, script := range []string{"scripts/install/server.sh", "scripts/domain-apply.sh", "scripts/host-compose.sh", "scripts/rotate-spool-key.sh", "scripts/release-debs.sh"} {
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
	for _, must := range []string{"root-hash", "hub-host", "out-file", "username", "verify-key", "identity"} {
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
					if !have[m[1]] && !isOtherToolFlag(m[1]) && !isNodeBundleFlag(page, m[1]) {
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

// Step 7 makes the first admin (p7-admin-ops 10.10.1). Until ADMINVERBS the pages said it always failed; a page that still says so, or a
// step 7 that no longer runs the verb the pages describe, sends the operator to a hand-made admin the install no longer expects.
func TestTechDocsStep7MakesTheFirstAdmin(t *testing.T) {
	root := repoRoot(t)
	install := slurp(t, filepath.Join(root, "internal", "hostops", "install.go"))
	if !strings.Contains(install, `"admin-otp", "bootstrap", tmp, s.cfg.AdminUsername)`) {
		t.Error("install.go no longer runs `host-compose.sh admin-otp bootstrap` with the name of --admin-username")
	}
	script := slurp(t, filepath.Join(root, "scripts", "host-compose.sh"))
	if n := strings.Count(script, `ctrlz-admin "$cmd"`); n != 1 {
		t.Errorf("host-compose.sh has %d lines that run ctrlz-admin \"$cmd\", want the one of admin-otp", n)
	}
	flagSrc := slurp(t, filepath.Join(root, "internal", "hostcli", "ops.go"))
	if !strings.Contains(flagSrc, `"admin-username"`) {
		t.Fatal("the install has no --admin-username flag")
	}
	stale := []string{"always fails", "همیشه شکست می‌خورد", "no input", "بدون ورودی", "no way to ask", "make the first admin by hand", "ادمین اول را دستی بسازید"}
	for _, lang := range []string{"en", "fa"} {
		for _, name := range []string{"install.mdx", "first-login.mdx"} {
			page := slurp(t, filepath.Join(root, "content", lang, "tech", name))
			for _, s := range stale {
				if strings.Contains(page, s) {
					t.Errorf("content/%s/tech/%s still says %q", lang, name, s)
				}
			}
		}
		for _, name := range []string{"install.mdx", "first-login.mdx"} {
			if !strings.Contains(slurp(t, filepath.Join(root, "content", lang, "tech", name)), "--admin-username") {
				t.Errorf("content/%s/tech/%s does not name --admin-username", lang, name)
			}
		}
	}
}

// The pages name the host form of the four commands, and the flags they give are the ones admin.go parses.
func TestTechDocsTieAdminCommandsToTheHostForm(t *testing.T) {
	root := repoRoot(t)
	admin := slurp(t, filepath.Join(root, "internal", "hostcli", "admin.go"))
	for _, c := range []string{`"reset-password"`, `"reset-totp"`, `"unlock"`, `"sms"`, `fs.String("user"`} {
		if !strings.Contains(admin, c) {
			t.Fatalf("admin.go no longer has %s", c)
		}
	}
	for _, lang := range []string{"en", "fa"} {
		page := slurp(t, filepath.Join(root, "content", lang, "tech", "first-login.mdx"))
		for _, want := range []string{"sudo ctrlz admin reset-password --user", "sudo ctrlz admin reset-totp --user", "sudo ctrlz admin unlock --user"} {
			if !strings.Contains(page, want) {
				t.Errorf("content/%s/tech/first-login.mdx lacks %q", lang, want)
			}
		}
		sms := slurp(t, filepath.Join(root, "content", lang, "tech", "sms-gateways.mdx"))
		for _, want := range []string{"sudo ctrlz admin sms pending", "sudo ctrlz admin sms confirm", "sudo ctrlz admin sms discard"} {
			if !strings.Contains(sms, want) {
				t.Errorf("content/%s/tech/sms-gateways.mdx lacks %q", lang, want)
			}
		}
	}
}
