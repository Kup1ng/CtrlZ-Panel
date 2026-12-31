package lint_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The host tool never holds a one-time password (p7-admin-ops 10.10.4 item 6). The password is written by a one-off container and copied
// by the release's script to a root-only file; the code around it must not be able to read that file or to pass a value on. The canary of
// the hostcli tests covers behaviour on the paths they run; this reads the source, so a new read on a path no test runs is refused too.
// The capability lists do not cover it: internal/hostcli may open and read files for its other commands.
//
// The syntax tree and not the text is judged, because `os.OpenRoot` contains `os.Open`.

// secretFreeFiles are the files that handle the places of a password, with the members of os each may name. step is the one function
// judged in a file that does much else (install step 7), and empty for a whole file.
var secretFreeFiles = []struct {
	path, step string
	os         []string
}{
	// The Lstat of FILE after a failure, and nothing else that names a file.
	{"internal/hostcli/admin.go", "", []string{"Lstat"}},
	// The check of the drop directory, the two sweeps and the counts.
	{"internal/hostops/adminotp.go", "", []string{"ErrNotExist", "FileInfo", "Lstat", "MkdirAll", "ModeSymlink", "OpenRoot", "ReadDir", "RemoveAll"}},
	// Step 7 moves the files the script wrote and never looks inside one.
	{"internal/hostops/install.go", "step7", []string{"Lstat", "Remove", "Rename"}},
}

// refusedImports give a way to a file's content, to another program's environment, or to a secret.
var refusedImports = []string{
	"bufio", "io/ioutil", "io/fs", "os/exec", "syscall",
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret", "github.com/Kup1ng/CtrlZ-Panel/internal/auth/password",
}

// secretSourceProblems judges one file. step limits it to one function ("" is the whole file); the imports are judged only for a whole file.
func secretSourceProblems(path, src, step string, osAllowed []string) []string {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		return []string{path + ": does not parse"}
	}
	var out []string
	say := func(at token.Pos, what string) {
		out = append(out, path+":"+strconv.Itoa(fset.Position(at).Line)+": "+what)
	}
	osName := ""
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		name := p[strings.LastIndex(p, "/")+1:]
		if im.Name != nil {
			name = im.Name.Name
		}
		if name == "." {
			say(im.Pos(), "a dot import hides what the file calls")
		}
		if p == "os" {
			osName = name
		}
		if step == "" && slices.Contains(refusedImports, p) {
			say(im.Pos(), "imports "+p)
		}
	}
	var body ast.Node = f
	if step != "" {
		body = nil
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == step {
				body = fn.Body
			}
		}
		if body == nil {
			return []string{path + ": has no function " + step}
		}
	}

	// The values that reach into the drop directory: the root of os.OpenRoot, and the directory opened through it to be listed.
	roots, dirs := map[string]bool{}, map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 {
			return true
		}
		id, isID := as.Lhs[0].(*ast.Ident)
		call, isCall := as.Rhs[0].(*ast.CallExpr)
		if !isID || !isCall {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if x, ok := sel.X.(*ast.Ident); ok {
				switch {
				case x.Name == osName && sel.Sel.Name == "OpenRoot":
					roots[id.Name] = true
				case roots[x.Name] && sel.Sel.Name == "Open":
					dirs[id.Name] = true
				}
			}
		}
		return true
	})

	ast.Inspect(body, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.AssignStmt:
			for _, l := range v.Lhs {
				if sel, ok := l.(*ast.SelectorExpr); ok && sel.Sel.Name == "Env" {
					say(l.Pos(), "sets the environment of a program")
				}
			}
		case *ast.KeyValueExpr:
			if k, ok := v.Key.(*ast.Ident); ok && k.Name == "Env" {
				say(v.Pos(), "sets the environment of a program")
			}
		case *ast.CallExpr:
			sel, ok := v.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); ok && roots[x.Name] && sel.Sel.Name == "Open" {
				if lit, ok := v.Args[0].(*ast.BasicLit); !ok || lit.Value != `"."` {
					say(v.Pos(), "opens an entry of the drop directory; only the directory itself is opened, to list it")
				}
			}
		case *ast.SelectorExpr:
			if v.Sel.Name == "RunStdin" || v.Sel.Name == "RunStdinLimit" {
				say(v.Pos(), "gives a program a standard input")
			}
			x, ok := v.X.(*ast.Ident)
			switch {
			case !ok:
			case x.Name == osName && osName != "" && !slices.Contains(osAllowed, v.Sel.Name):
				say(v.Pos(), "names os."+v.Sel.Name)
			case roots[x.Name] && !slices.Contains([]string{"Open", "Lstat", "Remove", "Close"}, v.Sel.Name):
				say(v.Pos(), "calls "+v.Sel.Name+" on the root of the drop directory")
			case dirs[x.Name] && v.Sel.Name != "ReadDir" && v.Sel.Name != "Close":
				say(v.Pos(), "calls "+v.Sel.Name+" on the opened drop directory")
			}
		}
		return true
	})
	sort.Strings(out)
	return out
}

func TestAdminPasswordPlacesAreNeverReadByTheHostTool(t *testing.T) {
	root := repoRoot(t)
	for _, f := range secretFreeFiles {
		src := slurp(t, filepath.Join(root, filepath.FromSlash(f.path)))
		for _, p := range secretSourceProblems(f.path, src, f.step, f.os) {
			t.Error(p)
		}
	}
}

// The check above fails: each thing it refuses, written the way it would be written, is found.
func TestAdminPasswordSourceCheckRefusesEachWay(t *testing.T) {
	allowed := secretFreeFiles[1].os
	for _, c := range []struct{ name, imports, body, want string }{
		{"os.Open", `"os"`, `os.Open("f")`, "names os.Open"},
		{"os.OpenFile", `"os"`, `os.OpenFile("f", 0, 0)`, "names os.OpenFile"},
		{"os.ReadFile", `"os"`, `os.ReadFile("f")`, "names os.ReadFile"},
		{"os.ReadFile as a value", `"os"`, `read := os.ReadFile; _ = read`, "names os.ReadFile"},
		{"os under another name", `o "os"`, `o.ReadFile("f")`, "names os.ReadFile"},
		{"os.Setenv", `"os"`, `os.Setenv("A", "b")`, "names os.Setenv"},
		{"a command's environment", `"os"`, `var cmd struct{ Env []string }; cmd.Env = nil`, "sets the environment"},
		{"an environment in a literal", `"os"`, `_ = struct{ Env []string }{Env: nil}`, "sets the environment"},
		{"RunStdin", `"os"`, `var r runner; r.RunStdin(nil, nil, "sh")`, "gives a program a standard input"},
		{"a file through the root", `"os"`, `root, _ := os.OpenRoot("d"); root.Open("otp")`, "opens an entry of the drop directory"},
		{"a read through the root", `"os"`, `root, _ := os.OpenRoot("d"); root.ReadFile("otp")`, "calls ReadFile on the root"},
		{"a read of the opened directory", `"os"`, `root, _ := os.OpenRoot("d"); dir, _ := root.Open("."); dir.Read(nil)`, "calls Read on the opened drop directory"},
		{"the secret package", `"github.com/Kup1ng/CtrlZ-Panel/internal/secret"`, ``, "imports github.com/Kup1ng/CtrlZ-Panel/internal/secret"},
		{"the password package", `"github.com/Kup1ng/CtrlZ-Panel/internal/auth/password"`, ``, "imports github.com/Kup1ng/CtrlZ-Panel/internal/auth/password"},
		{"a dot import", `. "os"`, ``, "a dot import"},
	} {
		src := "package x\nimport " + c.imports + "\nfunc f() {\n" + c.body + "\n}\n"
		got := strings.Join(secretSourceProblems("x.go", src, "", allowed), "\n")
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: want a finding with %q, got %q", c.name, c.want, got)
		}
	}
	// What adminotp.go does is taken, so the cases above are not refused by a check that refuses everything.
	ok := "package x\nimport \"os\"\nfunc f() {\nroot, _ := os.OpenRoot(\"d\")\ndefer root.Close()\ndir, _ := root.Open(\".\")\ndir.ReadDir(-1)\nroot.Lstat(\"a\")\nroot.Remove(\"a\")\nos.Lstat(\"a\")\n}\n"
	if got := secretSourceProblems("x.go", ok, "", allowed); len(got) != 0 {
		t.Errorf("the calls of the sweep are refused: %v", got)
	}
	// One function of a file: the rest of the file is not judged, and a file without the function is a finding.
	two := "package x\nimport \"os\"\nfunc other() { os.ReadFile(\"a\") }\nfunc step7() { os.Rename(\"a\", \"b\") }\n"
	if got := secretSourceProblems("x.go", two, "step7", secretFreeFiles[2].os); len(got) != 0 {
		t.Errorf("another function was judged: %v", got)
	}
	if got := secretSourceProblems("x.go", "package x\n", "step7", nil); len(got) != 1 {
		t.Errorf("a file without the step: %v", got)
	}
}
