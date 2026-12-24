package store_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/rules"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The save path counts the wildcards of a suffix in SQL, on the text of rule_key; the builder indexes them by
// Pattern.LiteralSuffix of the wire form. Where the two cut differently, a profile is saved that cannot be compiled.
//
// Mutant: the SQL cuts after the last star label, or keeps the labels left of the star.
func TestWildcardSuffixSQLMatchesLiteralSuffix(t *testing.T) {
	f := newFixture(t)
	data, err := os.ReadFile("../../shared/vectors/tokens.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct{ Op, Input string }
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	inputs := []string{"*.example.com", "a.*.b.example.com", "x*.a.b.c.example.com", "a.b-*-c.example.org", "مثال.a*.مثال.ir"}
	for _, c := range file.Cases {
		if c.Op == "rules_parse" {
			inputs = append(inputs, c.Input)
		}
	}
	compared := map[rules.Kind]int{}
	for _, in := range inputs {
		p, err := rules.Parse(in)
		if err != nil || !p.Kind.IsWildcard() {
			continue
		}
		var labels []string
		for w := p.LiteralSuffix(); len(w) > 1; w = w[1+int(w[0]):] {
			labels = append(labels, string(w[1:1+int(w[0])]))
		}
		var got string
		err = f.db.Scan(f.ctx, `SELECT `+store.WildcardSuffixOfKeyForTest+` FROM (SELECT $1::text AS rule_key) r`, []any{p.Key()}, &got)
		if err != nil {
			t.Fatalf("%q: %v", p.Key(), err)
		}
		if want := strings.Join(labels, "."); got != want {
			t.Errorf("%q: the SQL cuts %q, the builder indexes %q", p.Key(), got, want)
		}
		compared[p.Kind]++
	}
	if compared[rules.KindSubdomains] == 0 || compared[rules.KindGlob] < 3 {
		t.Fatalf("too few wildcards were compared: %v", compared)
	}
}
