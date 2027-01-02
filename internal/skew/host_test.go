package skew_test

// The host tool of release N with release N-1. A rollback keeps the newer tool (p7-admin-ops 13.5, 10.9 item 6), so everything the tool asks
// of the release in use has to be there in the one before: the verbs of its scripts, the services and mounts that the tool's own upgrade
// script names, and the fields of the JSON the tool reads.

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/upgradescript"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

func previousHost(t *testing.T) hostSurface {
	t.Helper()
	var prev hostSurface
	loadPrevious(t, "host.json", &prev)
	if len(prev.Verbs) < 30 || len(prev.Compose) < 10 || len(prev.Written) != len(written) {
		t.Fatalf("the record holds %d verbs, %d services and %d documents", len(prev.Verbs), len(prev.Compose), len(prev.Written))
	}
	return prev
}

// toolLiterals is every string literal of the host tool's own packages.
func toolLiterals(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, root := range []string{"internal/hostops", "internal/hostcli"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, root), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if l, ok := n.(*ast.BasicLit); ok && l.Kind == token.STRING {
					if s, err := strconv.Unquote(l.Value); err == nil {
						out[s] = true
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// Catches: a release that adds a verb to host-compose.sh or host-backup.sh (or to the closed list of one) and calls it from the host tool.
// After a rollback the tool runs the scripts of release N-1, which answer "usage" and exit 2. A new verb that the tool only ever runs from
// a staged release of its own line is declared.
func TestHostToolAsksThePreviousReleaseOnlyForVerbsItHas(t *testing.T) {
	prev := previousHost(t)
	now, err := scriptVerbs(os.DirFS(repoRoot))
	if err != nil {
		t.Fatal(err)
	}
	literals := toolLiterals(t)
	// The scan has to see the calls, or a new verb would never be found among them.
	for _, v := range []string{"admin", "nodes", "node-target", "psql", "basebackup"} {
		if !literals[v] {
			t.Fatalf("the host tool's literals do not hold %q: the scan reads the wrong place", v)
		}
	}
	found := map[string]string{}
	for _, v := range now {
		words := strings.Fields(v)
		if !slices.Contains(prev.Verbs, v) && literals[words[len(words)-1]] {
			found[v] = "release N-1 has no such verb, and the host tool names it"
		}
	}
	judge(t, "verb", found)
}

// Catches: host-upgrade.sh, which the newer tool writes and runs on the older release, naming a service, a mounted script or a mount point
// that release N-1's Compose file does not have.
func TestUpgradeScriptFitsThePreviousComposeStack(t *testing.T) {
	prev := previousHost(t)
	current, err := composeServices(os.DirFS(repoRoot))
	if err != nil {
		t.Fatal(err)
	}
	under := func(mounts []string, p string) bool {
		return slices.ContainsFunc(mounts, func(m string) bool { return p == m || strings.HasPrefix(p, m+"/") })
	}
	named := map[string]bool{}
	found := map[string]string{}
	for _, line := range strings.Split(strings.ReplaceAll(string(upgradescript.Text()), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		if _, after, ok := strings.Cut(line, `.Destination "`); ok {
			dest, _, _ := strings.Cut(after, `"`)
			named["destination "+dest] = true
			if !under(prev.Compose["admin"], dest) {
				found["mount admin "+dest] = "release N-1 mounts nothing there"
			}
		}
		if !strings.Contains(line, "compose ") {
			continue
		}
		var services, paths []string
		for _, w := range strings.Fields(line) {
			w = strings.Trim(w, `"')`)
			if _, ok := current[w]; ok {
				services = append(services, w)
				named["service "+w] = true
			}
			if strings.HasPrefix(w, "/ctrlz-") {
				paths = append(paths, w)
				named["path "+w] = true
			}
		}
		for _, s := range services {
			if _, ok := prev.Compose[s]; !ok {
				found["service "+s] = "release N-1 has no such service"
			}
		}
		for _, p := range paths {
			if !slices.ContainsFunc(services, func(s string) bool { return under(prev.Compose[s], p) }) {
				found["path "+p] = "release N-1 mounts it into no service of that line"
			}
		}
	}
	// Eight services and their two paths are what the verbs name today; a parser that reads none would pass anything.
	if len(named) < 10 {
		t.Fatalf("only %d names were read from host-upgrade.sh: %v", len(named), sortedKeys(named))
	}
	judge(t, "compose", found)
}

// typeShape is sourceShape for a type that this test can name.
func typeShape(rt reflect.Type, depth int) *shape {
	for rt.Kind() == reflect.Pointer {
		rt = rt.Elem()
	}
	if rt == reflect.TypeOf(time.Time{}) {
		return &shape{Kind: "string"}
	}
	if k, ok := basicKinds[rt.Kind().String()]; ok {
		return &shape{Kind: k}
	}
	switch rt.Kind() {
	case reflect.Slice, reflect.Array:
		if rt.Elem().Kind() == reflect.Uint8 {
			return &shape{Kind: "string"}
		}
		return &shape{Kind: "array", Fields: typeShape(rt.Elem(), depth+1).Fields}
	case reflect.Map:
		return &shape{Kind: "object"}
	case reflect.Struct:
		fields := map[string]*shape{}
		for i := range rt.NumField() {
			f := rt.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "" {
				name = f.Name
			}
			if name != "-" && f.IsExported() && depth < 4 {
				fields[name] = typeShape(f.Type, depth+1)
			}
		}
		return &shape{Kind: "object", Fields: fields}
	}
	return &shape{Kind: "any"}
}

// sample is a document with every field of a shape set.
func sample(fields map[string]*shape) map[string]any {
	out := map[string]any{}
	for name, s := range fields {
		switch s.Kind {
		case "string":
			out[name] = "sample"
		case "number":
			out[name] = 7
		case "bool":
			out[name] = true
		case "array":
			out[name] = []any{sample(s.Fields)}
		default:
			out[name] = sample(s.Fields)
		}
	}
	return out
}

type previousAdmin struct{ answers map[string][]byte }

func (p previousAdmin) Do(_ context.Context, _ string, args ...string) ([]byte, error) {
	return p.answers[args[0]], nil
}

// Catches: the newer tool reading a field that release N-1 does not write (it reads as zero: a node with no applied_seq, a release with no
// node version) or reading it as another type, and the one strict reader (versions.json) no longer knowing a field N-1 wrote.
func TestHostToolReadsWhatThePreviousReleaseWrites(t *testing.T) {
	prev := previousHost(t)
	readers := map[string]any{
		"admin nodes": hostops.NodeInfo{},
		// SetTarget reads into a struct of its own; the call below holds it to the answer.
		"admin node-target": struct {
			Outcome string `json:"outcome"`
		}{},
		"admin bundles": hostops.BundleRow{},
		"admin trust":   trust.NodeRoot{},
		"release.json":  release.ReleaseInfo{},
		"upgrade.json":  hostops.UpgradeState{},
		"versions.json": trust.Versions{},
	}
	found := map[string]string{}
	var compare func(doc string, want, have map[string]*shape)
	compare = func(doc string, want, have map[string]*shape) {
		for name, w := range want {
			h := have[name]
			switch {
			case h == nil:
				found[doc+"."+name] = "the host tool reads it and release N-1 does not write it"
			case h.Kind != w.Kind && h.Kind != "any":
				found[doc+"."+name] = "release N-1 writes a " + h.Kind + " and the host tool reads a " + w.Kind
			case w.Fields != nil && h.Fields != nil:
				compare(doc+"."+name, w.Fields, h.Fields)
			}
		}
	}
	for _, w := range written {
		reader := readers[w.name]
		if reader == nil {
			t.Fatalf("%s has no reader here", w.name)
		}
		compare(w.name, typeShape(reflect.TypeOf(reader), 0).Fields, prev.Written[w.name])
	}
	// trust.ReadVersions refuses a field it does not know, so there the reader has to hold every field N-1 writes.
	versions := typeShape(reflect.TypeOf(trust.Versions{}), 0).Fields
	for name := range prev.Written["versions.json"] {
		if versions[name] == nil {
			found["versions.json."+name] = "release N-1 writes it and ReadVersions refuses a field it does not know"
		}
	}
	judge(t, "json", found)

	// The listing and the answer of a raise, as release N-1 words them, through the code of the rolling upgrade.
	nodes, err := json.Marshal([]any{sample(prev.Written["admin nodes"])})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := json.Marshal(sample(prev.Written["admin node-target"]))
	if err != nil {
		t.Fatal(err)
	}
	admin := hostops.ComposeNodeAdmin{Compose: previousAdmin{answers: map[string][]byte{"nodes": nodes, "node-target": answer}}}
	ns, err := admin.Nodes(context.Background())
	if err != nil || len(ns) != 1 || ns[0].AppliedSeq != 7 || ns[0].RunningVersion == nil || ns[0].Resolves != nil {
		t.Errorf("the listing of release N-1 is not read: %v", err)
	}
	if word, err := admin.SetTarget(context.Background(), "node", 7); err != nil || word != "sample" {
		t.Errorf("the answer of release N-1's node-target is not read: %q, %v", word, err)
	}
}
