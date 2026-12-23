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

// adminVerbFlags are the flags the admin tool defines for one verb: the names given to the flag set that `newFlags(env, "<verb>")` makes, up to the next
// flag set of the file. The verbs that take their name from a variable (reset-password and reset-totp share one function) are not read by this, which is why
// the tie below is made for `bootstrap`, whose name is a literal.
func adminVerbFlags(t *testing.T, root, verb string) map[string]bool {
	t.Helper()
	flags := map[string]bool{}
	opener := `newFlags(env, "` + verb + `")`
	files, err := filepath.Glob(filepath.Join(root, "internal", "admincli", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		b, rerr := os.ReadFile(file)
		if rerr != nil {
			t.Fatal(rerr)
		}
		text := string(b)
		at := strings.Index(text, opener)
		if at < 0 {
			continue
		}
		body := text[at+len(opener):]
		if next := strings.Index(body, "newFlags("); next >= 0 {
			body = body[:next]
		}
		for _, m := range goFlagDefinition.FindAllStringSubmatch(body, -1) {
			flags[m[1]] = true
		}
	}
	return flags
}

// TestTechDocsTieBootstrapFlagsToTheCommand (T-458): the first admin is made by hand, with the command `ctrlz-admin bootstrap --username NAME --out-file PATH`
// of the first-login page. The test above lets a flag stand if any tool defines it, so `--username` moved to another verb, or dropped from the page, would pass
// it. Here the page must show both flags on the line of the command, and the flag set of the `bootstrap` verb must define each of them.
func TestTechDocsTieBootstrapFlagsToTheCommand(t *testing.T) {
	root := repoRoot(t)
	defined := adminVerbFlags(t, root, "bootstrap")
	for _, must := range []string{"username", "out-file"} {
		if !defined[must] {
			t.Fatalf("the bootstrap verb of internal/admincli no longer defines --%s (or the scan no longer finds it): the page must change with it", must)
		}
	}
	for _, lang := range []string{"en", "fa"} {
		b, err := os.ReadFile(filepath.Join(root, "content", lang, "tech", "first-login.mdx"))
		if err != nil {
			t.Fatal(err)
		}
		var command string
		for _, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, "ctrlz-admin bootstrap") && strings.HasPrefix(strings.TrimSpace(line), "ctrlz-admin bootstrap") {
				command = line
				break
			}
		}
		if command == "" {
			t.Fatalf("content/%s/tech/first-login.mdx shows no line that starts with the command ctrlz-admin bootstrap", lang)
		}
		shown := map[string]bool{}
		for _, m := range pageFlag.FindAllStringSubmatch(command, -1) {
			shown[m[1]] = true
			if !defined[m[1]] {
				t.Errorf("content/%s/tech/first-login.mdx: the bootstrap command shows --%s, which the bootstrap verb does not define", lang, m[1])
			}
		}
		for _, must := range []string{"username", "out-file"} {
			if !shown[must] {
				t.Errorf("content/%s/tech/first-login.mdx: the bootstrap command does not show --%s", lang, must)
			}
		}
	}
}

// TestTechDocsStep7ClaimFollowsTheBootstrapSeam (T-458): the install and first-login pages say that step 7 of the install fails, because
// `host-compose.sh admin-bootstrap` runs `ctrlz-admin bootstrap` with no `--username` and nothing on the command's standard input, so the command cannot
// ask for a name. That is a fact about two places, and a page that states it goes wrong the day either changes, with no test red. This test watches both:
//
//   - the one line of scripts/host-compose.sh that runs the command. It is compared whole, so a `--username`, a `<` or `<<<` redirect, a `printf ... |`
//     prefix, or any other word added before or after it fails the test. `-T` only turns the pseudo-terminal off: the standard input is whatever the script
//     inherited, so the line alone cannot say "no stdin".
//   - the Go side that runs the script: `hostexec.Runner.Run` is `RunStdin` with a nil stdin, and `Compose.Do` (what `hostops` calls for `admin-bootstrap`)
//     goes through `Run`. A change that passes a stdin through in Go closes the seam with the script unchanged byte for byte, so that file is read too.
//
// While both are as the pages describe, the pages must say what each is held to: install.mdx says the step always fails and why (no username); first-login.mdx
// says why (no username, no input) and is not held to the verdict, because its by-hand procedure is the answer to the failure and not a statement of it.
// When either place changes, the test fails and asks for the pages to be rewritten, which is the revert of the by-hand procedure of first-login. The fixed
// lines are not a claim that the seam stays open: they are how this test recognises that it has closed.
//
// Mutations caught: `--username`, a redirect or a pipe added to the bootstrap line of scripts/host-compose.sh (or a pipe or a continuation on the line before
// it) while the pages still say the step always fails; `Runner.Run` passing a reader, `Compose.Do` using `RunStdin`, or `os.Stdin` in hostexec.go or
// install.go; and, the other way, a page that drops the sentence while the seam is still open.
func TestTechDocsStep7ClaimFollowsTheBootstrapSeam(t *testing.T) {
	root := repoRoot(t)
	script, err := os.ReadFile(filepath.Join(root, "scripts", "host-compose.sh"))
	if err != nil {
		t.Fatal(err)
	}
	scriptLines := strings.Split(string(script), "\n")
	var lines []string
	at := -1
	for i, line := range scriptLines {
		if strings.Contains(line, "ctrlz-admin bootstrap") && strings.Contains(line, "docker compose") {
			lines = append(lines, strings.TrimSpace(line))
			at = i
		}
	}
	if len(lines) != 1 {
		t.Fatalf("scripts/host-compose.sh has %d lines that run the ctrlz-admin bootstrap command in a container, want 1: the pages of T-458 describe that one line", len(lines))
	}
	const known = `docker compose -f docker-compose.yml -f release.yml --env-file "$envfile" run --rm --no-deps -T -v "$tmp:/out" admin ctrlz-admin bootstrap --out-file /out/otp >&2 2>"$errf" || rc=$?`
	const rewrite = "Rewrite content/{en,fa}/tech/install.mdx (the intro, the steps 5 and 7 and the summary) and first-login.mdx (the intro and the by-hand procedure) to say what the " +
		"install does now, and then change the constants of this test."
	if lines[0] != known {
		t.Fatalf("the bootstrap line of scripts/host-compose.sh changed (T-458): %q\nIt is no longer %q, so step 7 may no longer fail for want of a username. %s", lines[0], known, rewrite)
	}
	// A pipe or a continuation on the line before would put an input in front of the command without changing the command's own line.
	if at > 0 {
		before := strings.TrimSpace(scriptLines[at-1])
		if strings.HasSuffix(before, "|") || strings.HasSuffix(before, `\`) {
			t.Fatalf("the line before the bootstrap command of scripts/host-compose.sh ends with a pipe or a continuation (T-458): %q may feed the command an input. %s", before, rewrite)
		}
	}
	// The Go side: the script is run with no standard input.
	hostexec, err := os.ReadFile(filepath.Join(root, "internal", "hostexec", "hostexec.go"))
	if err != nil {
		t.Fatal(err)
	}
	run := regexp.MustCompile(`(?s)func \(r Runner\) Run\(ctx context\.Context, name string, args \.\.\.string\) \(\[\]byte, error\) \{\s*return r\.RunStdin\(ctx, nil, name, args\.\.\.\)\s*\}`)
	if !run.Match(hostexec) {
		t.Fatalf("internal/hostexec/hostexec.go: Runner.Run is no longer `return r.RunStdin(ctx, nil, name, args...)` (T-458): the install may now give the bootstrap command an input. %s", rewrite)
	}
	do := regexp.MustCompile(`(?s)func \(c Compose\) Do\(ctx context\.Context, verb string, args \.\.\.string\) \(\[\]byte, error\) \{\s*return c\.Run\.Run\(ctx, "sh", append\(\[\]string\{c\.script\(\), verb\}, args\.\.\.\)\.\.\.\)\s*\}`)
	if !do.Match(hostexec) {
		t.Fatalf("internal/hostexec/hostexec.go: Compose.Do no longer runs the script through Run with no stdin (T-458): the install may now give the bootstrap command an input. %s", rewrite)
	}
	install, err := os.ReadFile(filepath.Join(root, "internal", "hostops", "install.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(install), `env.Compose.Do(ctx, "admin-bootstrap", tmp)`) {
		t.Fatalf("internal/hostops/install.go no longer runs the admin-bootstrap verb with env.Compose.Do (T-458). %s", rewrite)
	}
	for name, b := range map[string][]byte{"internal/hostexec/hostexec.go": hostexec, "internal/hostops/install.go": install} {
		if strings.Contains(string(b), "os.Stdin") {
			t.Fatalf("%s names os.Stdin (T-458): the install may now give the bootstrap command an input. %s", name, rewrite)
		}
	}
	// install.mdx holds the verdict and the cause; first-login.mdx holds the cause only: it is the by-hand answer to the verdict.
	claims := map[string][]string{
		"content/en/tech/install.mdx":     {"always fails", "no username"},
		"content/fa/tech/install.mdx":     {"همیشه شکست می‌خورد", "بدون نام کاربری"},
		"content/en/tech/first-login.mdx": {"no username", "no input"},
		"content/fa/tech/first-login.mdx": {"بدون نام کاربری", "بدون ورودی"},
	}
	for page, words := range claims {
		b, rerr := os.ReadFile(filepath.Join(root, filepath.FromSlash(page)))
		if rerr != nil {
			t.Fatal(rerr)
		}
		for _, word := range words {
			if !strings.Contains(string(b), word) {
				t.Errorf("%s no longer says %q, and the bootstrap seam is still open (no --username, no stdin): the page must keep saying that step 7 fails", page, word)
			}
		}
	}
}
