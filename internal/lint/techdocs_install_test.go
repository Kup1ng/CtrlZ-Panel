package lint_test

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The install and first sign-in pages copy facts from the program: the codes `panel install` ends with, the wait of step 5, its
// flags, the default names and the headings the admin sees. Comparing the two languages with each other cannot notice that the
// program moved, so these tests read the facts from the code and hold both pages to them (T-458).

// pageSection is the text under the second-level heading with the id, up to the next one.
func pageSection(t *testing.T, lang, page, id string) string {
	t.Helper()
	text := strings.ReplaceAll(slurp(t, filepath.Join(repoRoot(t), "content", lang, "tech", page+".mdx")), "\r\n", "\n")
	for _, part := range strings.Split(text, "\n## ") {
		heading, body, _ := strings.Cut(part, "\n")
		if strings.HasSuffix(heading, `\{#`+id+`\}`) {
			return body
		}
	}
	t.Fatalf("content/%s/tech/%s.mdx has no section with the id %q", lang, page, id)
	return ""
}

// tableRows are the cells of the rows of the first table of a section, without its header and its rule.
func tableRows(t *testing.T, section string) [][]string {
	t.Helper()
	var rows [][]string
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "|") {
			if rows != nil {
				break
			}
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		rows = append(rows, cells)
	}
	if len(rows) < 3 {
		t.Fatalf("no table with rows in:\n%s", section)
	}
	return rows[2:]
}

func parsedSource(t *testing.T, file string) *ast.File {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(repoRoot(t), filepath.FromSlash(file)), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// funcsOf are the declarations of the named functions and methods of one Go file; a name that is not there is a failure, so a
// renamed function cannot leave a test with nothing to read.
func funcsOf(t *testing.T, file string, names ...string) []*ast.FuncDecl {
	t.Helper()
	f := parsedSource(t, file)
	var out []*ast.FuncDecl
	for _, name := range names {
		n := len(out)
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == name {
				out = append(out, fn)
			}
		}
		if len(out) == n {
			t.Fatalf("%s has no function %s", file, name)
		}
	}
	return out
}

// intConsts are the integer literal constants of Go files, by name.
func intConsts(t *testing.T, files ...string) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, file := range files {
		ast.Inspect(parsedSource(t, file), func(n ast.Node) bool {
			spec, ok := n.(*ast.ValueSpec)
			if !ok {
				return true
			}
			for i, name := range spec.Names {
				if i >= len(spec.Values) {
					break
				}
				if lit, ok := spec.Values[i].(*ast.BasicLit); ok && lit.Kind == token.INT {
					if v, err := strconv.Atoi(lit.Value); err == nil {
						out[name.Name] = v
					}
				}
			}
			return true
		})
	}
	return out
}

var codeName = regexp.MustCompile(`^(Code|Install|Exit)[A-Z]`)

// standsAlone reports whether the number is in the text as a number of its own, whatever punctuation follows it.
func standsAlone(text, number string) bool {
	return regexp.MustCompile(`(^|[^0-9.])` + number + `($|[^0-9])`).MatchString(text)
}

// installCodes are the codes, other than 0, that the functions on the way of `panel install` name. A code a new refusal adds is
// picked up here by itself, and the page then fails until it has a row.
func installCodes(t *testing.T) []int {
	t.Helper()
	consts := intConsts(t, "internal/hostcheck/hostcheck.go", "internal/hostcheck/install.go", "internal/hostops/install.go", "internal/hostcli/hostcli.go")
	var fns []*ast.FuncDecl
	fns = append(fns, funcsOf(t, "internal/hostcheck/hostcheck.go", "Basic")...)
	fns = append(fns, funcsOf(t, "internal/hostcheck/install.go", "Install")...)
	fns = append(fns, funcsOf(t, "internal/hostops/install.go", "Install", "run", "step6", "Run")...)
	fns = append(fns, funcsOf(t, "internal/hostcli/ops.go", "runInstall")...)
	fns = append(fns, funcsOf(t, "internal/hostcli/hostcli.go", "usage", "guarded")...)
	fns = append(fns, funcsOf(t, "internal/hostcli/installname.go", "adminUsername")...)
	// InstallNotBuilt is left out: it is the answer of a tool with no importer, and the real one always sets it (checked here).
	if !strings.Contains(slurp(t, filepath.Join(repoRoot(t), "internal", "hostcli", "ops.go")), "o.ImportBundle = bundleImpSeam(o)") {
		t.Error("the tool no longer always sets an importer: InstallNotBuilt can be reached, and the page needs its code")
	}
	seen := map[int]bool{}
	for _, fn := range fns {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			// Only the names of codes: the same functions read limits (MinFreeDiskGB) that are no exit code.
			if id, ok := n.(*ast.Ident); ok && id.Name != "InstallNotBuilt" && codeName.MatchString(id.Name) {
				if v, ok := consts[id.Name]; ok && v != 0 {
					seen[v] = true
				}
			}
			return true
		})
	}
	var out []int
	for v := range seen {
		out = append(out, v)
	}
	slices.Sort(out)
	// A guard against a walk that reads nothing: a code of each of the four packages and of the two refusals of a wrapper.
	for _, must := range []int{1, 2, 20, 24, 30, 36} {
		if !seen[must] {
			t.Fatalf("the walk of the code did not find the exit code %d: %v", must, out)
		}
	}
	return out
}

// Mutations caught: a new refusal or a renumbered code with no row for it; a row for a code nothing ends with; the rows of 20 to
// 22 losing what server.sh does to them; server.sh no longer ending its own refusals with 1.
func TestTechDocsInstallExitCodeTableIsTheCode(t *testing.T) {
	want := installCodes(t)
	script := strings.ReplaceAll(slurp(t, filepath.Join(repoRoot(t), "scripts", "install", "server.sh")), "\r\n", "\n")
	if !regexp.MustCompile(`(?m)^die\(\) \{\n\s*warn "\$\*"\n\s*exit 1\n\}`).MatchString(script) {
		t.Error("die() of server.sh no longer exits 1: the rows of 1 and of 20 to 22 say it does")
	}
	host := regexp.MustCompile(`(?ms)^require_host\(\) \{\n(.*?)^\}`).FindStringSubmatch(script)
	if host == nil || strings.Count(host[1], "|| die ") != 3 {
		t.Error("require_host of server.sh no longer ends its three refusals through die: see the row of 20 to 22")
	}
	for _, lang := range []string{"en", "fa"} {
		var got []int
		for _, row := range tableRows(t, pageSection(t, lang, "install", "refusals")) {
			var codes []int
			for _, part := range strings.FieldsFunc(row[0], func(r rune) bool { return r == ',' || r == '،' || r == ' ' }) {
				v, err := strconv.Atoi(part)
				if err != nil {
					t.Fatalf("%s: a code cell that is not numbers: %q", lang, row[0])
				}
				codes = append(codes, v)
			}
			got = append(got, codes...)
			if slices.Contains(codes, 1) && !strings.Contains(row[1], "`server.sh`") {
				t.Errorf("%s: the row of code 1 does not say that server.sh ends with it: %q", lang, row[1])
			}
			// Through server.sh these three never arrive: a reader who looks up what he saw must be sent to 1.
			if slices.Contains(codes, 20) && (!strings.Contains(row[1], "`server.sh`") || !standsAlone(row[1], "1")) {
				t.Errorf("%s: the row of code 20 does not say that server.sh turns it into 1: %q", lang, row[1])
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: the table has the codes %v, the program ends with %v", lang, got, want)
		}
	}
}

// Mutation caught: the wait of step 5 is changed in the call and the page keeps the old number.
func TestTechDocsInstallWaitIsTheCode(t *testing.T) {
	wait := ""
	ast.Inspect(funcsOf(t, "internal/hostops/install.go", "step5")[0].Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && len(call.Args) == 3 {
			if verb, ok := call.Args[1].(*ast.BasicLit); ok && verb.Value == `"up"` {
				if arg, ok := call.Args[2].(*ast.BasicLit); ok {
					wait, _ = strconv.Unquote(arg.Value)
				}
			}
		}
		return true
	})
	if wait == "" {
		t.Fatal(`step 5 no longer calls Compose.Do(ctx, "up", "<seconds>")`)
	}
	for lang, unit := range map[string]string{"en": "seconds", "fa": "ثانیه"} {
		steps := pageSection(t, lang, "install", "steps")
		if line := regexp.MustCompile(`(?m)^5\. .*$`).FindString(steps); !strings.Contains(line, " "+wait+" "+unit) {
			t.Errorf("%s: step 5 does not say %s %s: %q", lang, wait, unit, line)
		}
	}
}

// installFlags are the names runInstall defines on its flag set.
func installFlags(t *testing.T) []string {
	t.Helper()
	var flags []string
	ast.Inspect(funcsOf(t, "internal/hostcli/ops.go", "runInstall")[0].Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) < 2 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !strings.HasSuffix(sel.Sel.Name, "Var") {
			return true
		}
		if set, ok := sel.X.(*ast.Ident); !ok || set.Name != "fs" {
			return true
		}
		lit, ok := call.Args[1].(*ast.BasicLit)
		if !ok {
			t.Fatal("a flag of the install whose name is not a literal")
		}
		name, err := strconv.Unquote(lit.Value)
		if err != nil {
			t.Fatal(err)
		}
		flags = append(flags, "--"+name)
		return true
	})
	return flags
}

// Mutations caught: a flag added to or dropped from the install without the table; the default names of a new server changed.
func TestTechDocsInstallFlagTableIsTheCode(t *testing.T) {
	flags := installFlags(t)
	// The two modes are not settings of an install: each has a section of its own instead of a row.
	modes := map[string]string{"--check": "check", "--restore": "restore-server"}
	want := slices.DeleteFunc(slices.Clone(flags), func(f string) bool { return modes[f] != "" })
	slices.Sort(want)
	if len(want) < 8 {
		t.Fatalf("the walk of runInstall found too few flags: %v", flags)
	}
	example := slurp(t, filepath.Join(repoRoot(t), "deploy", "compose", ".env.example"))
	var names []string
	for _, key := range []string{"CTRLZ_PANEL_HOST", "CTRLZ_ADMIN_HOST"} {
		m := regexp.MustCompile(`(?m)^` + key + `=([^\s]+)`).FindStringSubmatch(example)
		if m == nil {
			t.Fatalf(".env.example has no %s", key)
		}
		names = append(names, "`"+m[1]+"`")
	}
	word := regexp.MustCompile(`--[a-z][a-z-]*`)
	for _, lang := range []string{"en", "fa"} {
		var got []string
		for _, row := range tableRows(t, pageSection(t, lang, "install", "install-run")) {
			first := word.FindAllString(row[0], -1)
			got = append(got, first...)
			if slices.Contains(first, "--panel-host") {
				for _, n := range names {
					if !strings.Contains(row[1], n) {
						t.Errorf("%s: the row of --panel-host does not name the default %s of a new server", lang, n)
					}
				}
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: the table has %v, the install takes %v", lang, got, want)
		}
		for flag, id := range modes {
			if !slices.Contains(flags, flag) || !strings.Contains(pageSection(t, lang, "install", id), flag) {
				t.Errorf("%s: the section %q does not show %s, or the install no longer has it", lang, id, flag)
			}
		}
	}
}

// Mutations caught: a message of the setup or of the certificate card is reworded and the page keeps the old one; the setup card
// is headed by another message; the certificate card of a web host goes back to saying another state than the page does; the page
// loses what a panel with no node bundle means for the first admin, or the number of it.
func TestTechDocsFirstLoginNamesWhatTheAdminSees(t *testing.T) {
	flow := slurp(t, filepath.Join(repoRoot(t), "packages", "ui", "src", "admin", "auth", "SetupFlow.tsx"))
	if !strings.Contains(flow, "<AuthCard title={t(`setup.${step}.title`)}") {
		t.Fatal("SetupFlow.tsx no longer heads the card of a step with setup.<step>.title: read what it shows and fix the pages")
	}
	// A card of the panel or admin host never says "private CA": the page must quote what that card says instead.
	card := slurp(t, filepath.Join(repoRoot(t), "packages", "ui", "src", "admin", "certificates", "CertCard.tsx"))
	if !strings.Contains(card, `webKind && state === "private_ca" ? "none" : state`) {
		t.Fatal("CertCard.tsx no longer shows the state none for a web host with no certificate: read what it shows and fix the pages")
	}
	noNode := strconv.Itoa(intConsts(t, "internal/hostops/install.go")["InstallNoNode"])
	for _, lang := range []string{"en", "fa"} {
		message := func(file string, path ...string) string {
			t.Helper()
			var doc any
			if err := json.Unmarshal([]byte(slurp(t, filepath.Join(repoRoot(t), "packages", "i18n", "messages", lang, file))), &doc); err != nil {
				t.Fatal(err)
			}
			for _, key := range path {
				m, ok := doc.(map[string]any)
				if !ok {
					t.Fatalf("%s/%s has no %v", lang, file, path)
				}
				doc = m[key]
			}
			s, ok := doc.(string)
			if !ok || s == "" {
				t.Fatalf("%s/%s has no %v", lang, file, path)
			}
			return s
		}
		signIn := pageSection(t, lang, "first-login", "first-sign-in")
		for _, path := range [][]string{
			{"login", "submit"}, {"setup", "password", "title"}, {"setup", "password", "submit"}, {"setup", "totp", "title"}, {"setup", "totp", "submit"},
			{"setup", "done", "title"}, {"setup", "done", "go"},
		} {
			if m := message("admin.json", path...); !strings.Contains(signIn, m) {
				t.Errorf("%s: the sign-in steps do not say %q (%v)", lang, m, path)
			}
		}
		before := pageSection(t, lang, "first-login", "before-sign-in")
		for _, path := range [][]string{{"certs", "cards", "admin", "title"}, {"certs", "state", "none"}} {
			if m := message("ops.json", path...); !strings.Contains(before, m) {
				t.Errorf("%s: the warning section does not say %q (%v)", lang, m, path)
			}
		}
		// The issuer the page tells the owner to look for is the one of Caddy's own authority, which deploy's
		// TestCaddyFirstVisitCertificate reads off a running edge; --admin-host is what the address is checked against.
		for _, must := range []string{"Caddy Local Authority", "`--admin-host`", "openssl s_client -connect 127.0.0.1:443 -servername "} {
			if !strings.Contains(before, must) {
				t.Errorf("%s: the warning section does not have %q", lang, must)
			}
		}
		if bootstrap := pageSection(t, lang, "first-login", "bootstrap"); !standsAlone(bootstrap, noNode) {
			t.Errorf("%s: the first admin section does not say what exit code %s means for the admin", lang, noNode)
		}
	}
}
