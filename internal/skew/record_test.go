package skew_test

// The recorder, and the extractors it shares with the tests. Each extractor takes a file system, so the record is made from the previous
// release's files (read from git) by the same code that reads this tree when the test runs.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing/fstest"

	"gopkg.in/yaml.v3"

	"github.com/Kup1ng/CtrlZ-Panel/internal/schemacompat"
	"github.com/Kup1ng/CtrlZ-Panel/internal/toolcmd"
)

var (
	// sqlDirs hold the statements the services of a release send to PostgreSQL. ClickHouse statements (internal/analytics, the worker's
	// analytics jobs) are another dialect and another schema, and the host tool's own statements belong to the newer tool.
	sqlDirs = []string{"internal/store", "internal/riverpoll"}
	// limitDirs are the packages of shared whose numbers bound what a reader of the other release accepts.
	limitDirs = []string{"shared/wire", "shared/blob", "shared/gtable", "shared/spool", "shared/manifest"}
	// toolScripts are the scripts of a release that the host tool of a newer release drives after a rollback (p7-admin-ops 10.9 item 6).
	toolScripts = []string{"host-compose.sh", "host-backup.sh"}
)

const composeFile = "deploy/compose/docker-compose.yml"

// written are the JSON documents that code of release N-1 writes and the host tool of N reads.
var written = []struct{ name, dir, typ string }{
	{"admin nodes", "internal/admincli", "nodeState"},
	{"admin node-target", "internal/admincli", "nodeTargetResult"},
	{"admin bundles", "internal/admincli", "bundleRow"},
	{"admin trust", "internal/trust", "NodeRoot"},
	{"release.json", "internal/release", "ReleaseInfo"},
	{"upgrade.json", "internal/hostops", "UpgradeState"},
	{"versions.json", "internal/trust", "Versions"},
}

// gitFiles reads the files directly inside each of dirs at commit into memory.
func gitFiles(commit string, dirs ...string) (fstest.MapFS, error) {
	show := func(spec string) ([]byte, error) {
		b, err := toolcmd.Git(context.Background(), repoRoot, nil, "show", spec).Output()
		if err != nil {
			return nil, fmt.Errorf("git show %s: %w", spec, err)
		}
		return b, nil
	}
	out := fstest.MapFS{}
	for _, dir := range dirs {
		listing, err := show(commit + ":" + dir)
		if err != nil {
			return nil, err
		}
		// "tree <spec>", an empty line, then one name per line; a directory ends in a slash.
		lines := strings.Split(strings.ReplaceAll(string(listing), "\r\n", "\n"), "\n")
		if len(lines) < 3 || !strings.HasPrefix(lines[0], "tree ") {
			return nil, fmt.Errorf("git show %s:%s did not list a directory", commit, dir)
		}
		for _, name := range lines[2:] {
			if name == "" || strings.HasSuffix(name, "/") {
				continue
			}
			b, err := show(commit + ":" + dir + "/" + name)
			if err != nil {
				return nil, err
			}
			out[dir+"/"+name] = &fstest.MapFile{Data: b}
		}
	}
	return out, nil
}

// readText is a file with its line ends made LF, so a checkout that converted them reads as the blob does.
func readText(fsys fs.FS, name string) ([]byte, error) {
	b, err := fs.ReadFile(fsys, name)
	return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")), err
}

// goFiles parses the non-test Go files of one directory.
func goFiles(fsys fs.FS, dir string) (*token.FileSet, []*ast.File, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, nil, err
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		src, err := readText(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return nil, nil, err
		}
		f, err := parser.ParseFile(fset, path.Join(dir, e.Name()), src, 0)
		if err != nil {
			return nil, nil, err
		}
		files = append(files, f)
	}
	if len(files) == 0 {
		return nil, nil, fmt.Errorf("%s holds no Go file", dir)
	}
	return fset, files, nil
}

// emptyImporter gives every import as an empty package: the constants asked for here are built from constants of their own package.
type emptyImporter struct{}

func (emptyImporter) Import(p string) (*types.Package, error) {
	pkg := types.NewPackage(p, path.Base(p))
	pkg.MarkComplete()
	return pkg, nil
}

func constantsInfo(fsys fs.FS, dir string) (*types.Package, *types.Info, []*ast.File, error) {
	fset, files, err := goFiles(fsys, dir)
	if err != nil {
		return nil, nil, nil, err
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Uses: map[*ast.Ident]types.Object{}, Defs: map[*ast.Ident]types.Object{}}
	conf := types.Config{Importer: emptyImporter{}, Error: func(error) {}}
	// The errors that the empty imports cause are expected; what is left unresolved has no constant value.
	pkg, _ := conf.Check(dir, fset, files, info)
	return pkg, info, files, nil
}

var sqlStart = regexp.MustCompile(`^\s*(?:--[^\n]*\n\s*)*(?:SELECT|INSERT INTO|UPDATE|DELETE FROM|WITH)\s`)

// sqlStatements is every constant text of sqlDirs that begins like a statement. A constant that is only an operand of a longer text is
// left out and the longer one is read instead, so a column list is not taken for a statement.
func sqlStatements(fsys fs.FS) ([]string, error) {
	found := map[string]bool{}
	for _, dir := range sqlDirs {
		_, info, files, err := constantsInfo(fsys, dir)
		if err != nil {
			return nil, err
		}
		operands := map[types.Object]bool{}
		for _, f := range files {
			ast.Inspect(f, func(n ast.Node) bool {
				if be, ok := n.(*ast.BinaryExpr); ok && be.Op == token.ADD {
					for _, side := range []ast.Expr{be.X, be.Y} {
						if id, ok := side.(*ast.Ident); ok && info.Uses[id] != nil {
							operands[info.Uses[id]] = true
						}
					}
				}
				return true
			})
		}
		for _, f := range files {
			ast.Inspect(f, func(n ast.Node) bool {
				if spec, ok := n.(*ast.ValueSpec); ok && len(spec.Names) == 1 && operands[info.Defs[spec.Names[0]]] {
					return false
				}
				e, ok := n.(ast.Expr)
				if !ok {
					return true
				}
				tv, ok := info.Types[e]
				if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
					return true
				}
				if s := constant.StringVal(tv.Value); sqlStart.MatchString(s) {
					found[s] = true
				}
				return false
			})
		}
	}
	return sortedKeys(found), nil
}

// limits is every exported numeric constant of limitDirs, as "package.Name" to its value.
func limits(fsys fs.FS) (map[string]string, error) {
	out := map[string]string{}
	for _, dir := range limitDirs {
		pkg, _, _, err := constantsInfo(fsys, dir)
		if err != nil {
			return nil, err
		}
		for _, name := range pkg.Scope().Names() {
			c, ok := pkg.Scope().Lookup(name).(*types.Const)
			if !ok || !c.Exported() || (c.Val().Kind() != constant.Int && c.Val().Kind() != constant.Float) {
				continue
			}
			out[path.Base(dir)+"."+name] = c.Val().ExactString()
		}
	}
	return out, nil
}

// vectorCases is one line for each golden vector case and fixture: a short hash of its bytes, then its name. The hash comes first so that
// no line reads as a name followed by a secret.
func vectorCases(fsys fs.FS) ([]string, error) {
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:8]) }
	var out []string
	names, err := fs.Glob(fsys, "shared/vectors/*.json")
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		b, err := readText(fsys, name)
		if err != nil {
			return nil, err
		}
		var g struct {
			Cases []json.RawMessage `json:"cases"`
		}
		if err := json.Unmarshal(b, &g); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		for _, raw := range g.Cases {
			var c struct {
				ID string `json:"id"`
			}
			var compact bytes.Buffer
			if err := json.Unmarshal(raw, &c); err != nil || c.ID == "" {
				return nil, fmt.Errorf("%s: a case with no id", name)
			}
			if err := json.Compact(&compact, raw); err != nil {
				return nil, err
			}
			out = append(out, sum(compact.Bytes())+" "+path.Base(name)+"/"+c.ID)
		}
	}
	fixtures, err := fs.Glob(fsys, "shared/vectors/fixtures/*.json")
	if err != nil {
		return nil, err
	}
	for _, name := range fixtures {
		b, err := readText(fsys, name)
		if err != nil {
			return nil, err
		}
		out = append(out, sum(b)+" fixtures/"+path.Base(name))
	}
	sort.Strings(out)
	return out, nil
}

// hostSurface is what a release offers the host tool.
type hostSurface struct {
	// Verbs are "script verb", and "script verb sub" for a verb that takes a closed list.
	Verbs []string `json:"verbs"`
	// Compose maps a service of the Compose file to the paths something is mounted on.
	Compose map[string][]string `json:"compose"`
	// Written maps a document of written to its JSON fields.
	Written map[string]map[string]*shape `json:"written"`
}

var (
	verbLine = regexp.MustCompile(`^  ([a-z][a-z0-9-]*(?:\|[a-z][a-z0-9-]*)*)\)`)
	subLine  = regexp.MustCompile(`case "\$\{1:-\}" in ([a-z0-9|-]+)\) ;; \*\)`)
)

// scriptVerbs reads the case labels of the toolScripts, and the closed list a verb asks of its first argument.
func scriptVerbs(fsys fs.FS) ([]string, error) {
	verbs := map[string]bool{}
	for _, script := range toolScripts {
		b, err := readText(fsys, "scripts/"+script)
		if err != nil {
			return nil, err
		}
		verb, found := "", 0
		for _, line := range strings.Split(string(b), "\n") {
			if m := verbLine.FindStringSubmatch(line); m != nil {
				for _, v := range strings.Split(m[1], "|") {
					verbs[script+" "+v] = true
					verb, found = v, found+1
				}
			}
			if m := subLine.FindStringSubmatch(line); m != nil && verb != "" {
				for _, v := range strings.Split(m[1], "|") {
					verbs[script+" "+verb+" "+v] = true
				}
			}
		}
		if found == 0 {
			return nil, fmt.Errorf("scripts/%s: no verb was read", script)
		}
	}
	return sortedKeys(verbs), nil
}

// composeServices reads the services of the Compose file and where each one mounts something.
func composeServices(fsys fs.FS) (map[string][]string, error) {
	b, err := readText(fsys, composeFile)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Services map[string]struct {
			Volumes []yaml.Node `yaml:"volumes"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for name, s := range doc.Services {
		targets := []string{}
		for _, v := range s.Volumes {
			var short string
			var long struct {
				Target string `yaml:"target"`
			}
			if v.Decode(&short) == nil {
				// A source may be ${NAME:-default}, which holds colons, so the target is read from the end: a mode word is no path.
				if p := strings.Split(short, ":"); len(p) > 1 {
					target := p[len(p)-1]
					if !strings.HasPrefix(target, "/") {
						target = p[len(p)-2]
					}
					targets = append(targets, target)
				}
			} else if v.Decode(&long) == nil && long.Target != "" {
				targets = append(targets, long.Target)
			}
		}
		sort.Strings(targets)
		out[name] = targets
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no service was read", composeFile)
	}
	return out, nil
}

// shape is the JSON form of one field: its kind, and the fields of an object or of an array's objects.
type shape struct {
	Kind   string            `json:"k"`
	Fields map[string]*shape `json:"f,omitempty"`
}

var basicKinds = map[string]string{
	"string": "string", "bool": "bool", "int": "number", "int8": "number", "int16": "number", "int32": "number", "int64": "number",
	"uint": "number", "uint8": "number", "uint16": "number", "uint32": "number", "uint64": "number", "float32": "number", "float64": "number",
}

// sourceShape reads the JSON fields of a struct type from the source of its directory.
func sourceShape(fsys fs.FS, dir, typ string) (map[string]*shape, error) {
	_, files, err := goFiles(fsys, dir)
	if err != nil {
		return nil, err
	}
	decls := map[string]ast.Expr{}
	for _, f := range files {
		for _, d := range f.Decls {
			if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.TYPE {
				for _, s := range gd.Specs {
					ts := s.(*ast.TypeSpec)
					decls[ts.Name.Name] = ts.Type
				}
			}
		}
	}
	var of func(e ast.Expr, depth int) *shape
	of = func(e ast.Expr, depth int) *shape {
		if depth > 4 {
			return &shape{Kind: "any"}
		}
		switch x := e.(type) {
		case *ast.Ident:
			if k, ok := basicKinds[x.Name]; ok {
				return &shape{Kind: k}
			}
			if d, ok := decls[x.Name]; ok {
				return of(d, depth+1)
			}
		case *ast.StarExpr:
			return of(x.X, depth)
		case *ast.SelectorExpr:
			if x.Sel.Name == "Time" || x.Sel.Name == "UUID" {
				return &shape{Kind: "string"}
			}
		case *ast.ArrayType:
			if id, ok := x.Elt.(*ast.Ident); ok && (id.Name == "byte" || id.Name == "uint8") {
				return &shape{Kind: "string"}
			}
			return &shape{Kind: "array", Fields: of(x.Elt, depth+1).Fields}
		case *ast.MapType:
			return &shape{Kind: "object"}
		case *ast.StructType:
			fields := map[string]*shape{}
			for _, f := range x.Fields.List {
				tag := ""
				if f.Tag != nil {
					raw, _ := strconv.Unquote(f.Tag.Value)
					tag, _, _ = strings.Cut(reflect.StructTag(raw).Get("json"), ",")
				}
				for _, n := range f.Names {
					name := tag
					if name == "" {
						name = n.Name
					}
					if name != "-" && n.IsExported() {
						fields[name] = of(f.Type, depth+1)
					}
				}
			}
			return &shape{Kind: "object", Fields: fields}
		}
		return &shape{Kind: "any"}
	}
	d, ok := decls[typ]
	if !ok {
		return nil, fmt.Errorf("%s: no type %s", dir, typ)
	}
	s := of(d, 0)
	if len(s.Fields) == 0 {
		return nil, fmt.Errorf("%s.%s: no JSON field was read", dir, typ)
	}
	return s.Fields, nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// record writes testdata/previous from commit.
func record(commit string) error {
	ctx := context.Background()
	full, err := toolcmd.Git(ctx, repoRoot, nil, "rev-parse", "--verify", commit+"^{commit}").Output()
	if err != nil {
		return fmt.Errorf("%q is not a commit", commit)
	}
	commit = strings.TrimSpace(string(full))
	if _, err := toolcmd.Git(ctx, repoRoot, nil, "diff", "--quiet", commit, "shared").Output(); err != nil {
		return fmt.Errorf("shared/ of the working tree is not the one of %s: record on a checkout of that commit", commit)
	}
	dirs := slices.Concat(sqlDirs, limitDirs, []string{"internal/admincli", "internal/hostops", "internal/release", "internal/trust",
		"scripts", path.Dir(composeFile), "shared/vectors", "shared/vectors/fixtures", "migrations/postgres"})
	slices.Sort(dirs)
	old, err := gitFiles(commit, slices.Compact(dirs)...)
	if err != nil {
		return err
	}

	migrations, err := fs.Sub(old, "migrations/postgres")
	if err != nil {
		return err
	}
	code, err := schemacompat.CodeOf(migrations)
	if err != nil || code == 0 {
		return fmt.Errorf("no migration was read: %v", err)
	}
	sql, err := sqlStatements(old)
	if err != nil {
		return err
	}
	host := hostSurface{Written: map[string]map[string]*shape{}}
	if host.Verbs, err = scriptVerbs(old); err != nil {
		return err
	}
	if host.Compose, err = composeServices(old); err != nil {
		return err
	}
	for _, w := range written {
		if host.Written[w.name], err = sourceShape(old, w.dir, w.typ); err != nil {
			return err
		}
	}
	wireRec := wireRecord{Schema: wireSchema()}
	if wireRec.Limits, err = limits(old); err != nil {
		return err
	}
	if wireRec.Vectors, err = vectorCases(old); err != nil {
		return err
	}
	if wireRec.Messages, err = judgeSeeds(); err != nil {
		return err
	}

	if err := os.MkdirAll(previousDir, 0o755); err != nil {
		return err
	}
	for name, v := range map[string]any{
		"meta.json": metaRecord{Commit: commit, Code: code}, "sql.json": sql, "host.json": host, "wire.json": wireRec,
	} {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", " ")
		if err := enc.Encode(v); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(previousDir, name), b.Bytes(), 0o644); err != nil {
			return err
		}
	}
	return nil
}
