package updates_test

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"slices"
	"strconv"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/acme"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// The console has a list of the codes a class row can hold and a sentence for each, and a code it does not list reads as "something went
// wrong". So the lists are held equal to the server's closed lists, read from the constants themselves, so that a code added on one side
// alone is seen (p6-ops 6.7). `no_source` and `intake_key_missing` are the two that were missing.
//
// Mutations: a code added to the server and not to opsTypes.ts; a code listed there that no server constant has; a code with no sentence
// in one of the two languages.
func TestTheConsoleHasAWordForEveryCodeOfAClassRow(t *testing.T) {
	// The two ACME codes that are only params of an alert and are never stored in an order, an account or the class row (types.go).
	alertOnly := []string{string(acme.CodeTermsChanged), string(acme.CodeAccountDeactivate)}

	server := func(file string) (out []string) {
		t.Helper()
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			spec, ok := n.(*ast.ValueSpec)
			if !ok {
				return true
			}
			if id, ok := spec.Type.(*ast.Ident); !ok || id.Name != "Code" {
				return true
			}
			for _, v := range spec.Values {
				lit, ok := v.(*ast.BasicLit)
				if !ok {
					continue
				}
				s, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, s)
			}
			return false
		})
		slices.Sort(out)
		return out
	}
	types, err := os.ReadFile("../../packages/api-client/src/admin/hooks/opsTypes.ts")
	if err != nil {
		t.Fatal(err)
	}
	console := func(name string) (out []string) {
		t.Helper()
		block := regexp.MustCompile(`(?s)export const ` + name + ` = \[(.*?)\] as const;`).FindSubmatch(types)
		if block == nil {
			t.Fatalf("opsTypes.ts has no list %s", name)
		}
		for _, m := range regexp.MustCompile(`"([a-z_]+)"`).FindAllSubmatch(block[1], -1) {
			out = append(out, string(m[1]))
		}
		slices.Sort(out)
		return out
	}

	update := server("result.go")
	acmeCodes := slices.DeleteFunc(server("../acme/types.go"), func(c string) bool { return slices.Contains(alertOnly, c) })
	for _, c := range update {
		if !updates.Code(c).Valid() {
			t.Errorf("the update code %s is a constant and not Valid", c)
		}
	}
	for _, c := range acmeCodes {
		if !acme.Code(c).Valid() {
			t.Errorf("the ACME code %s is a constant and not Valid", c)
		}
	}
	if got := console("UPDATE_ERROR_CODES"); !slices.Equal(got, update) {
		t.Errorf("UPDATE_ERROR_CODES is %v, the server's codes are %v", got, update)
	}
	if got := console("ACME_ERROR_CODES"); !slices.Equal(got, acmeCodes) {
		t.Errorf("ACME_ERROR_CODES is %v, the server's codes are %v", got, acmeCodes)
	}

	for _, lang := range []string{"en", "fa"} {
		raw, err := os.ReadFile("../../packages/i18n/messages/" + lang + "/ops.json")
		if err != nil {
			t.Fatal(err)
		}
		var words struct {
			LastError map[string]string `json:"lastError"`
			ACMEError map[string]string `json:"acmeError"`
		}
		if err := json.Unmarshal(raw, &words); err != nil {
			t.Fatal(err)
		}
		for _, c := range update {
			if words.LastError[c] == "" {
				t.Errorf("%s: no lastError.%s", lang, c)
			}
		}
		for _, c := range acmeCodes {
			if words.ACMEError[c] == "" {
				t.Errorf("%s: no acmeError.%s", lang, c)
			}
		}
	}
}
