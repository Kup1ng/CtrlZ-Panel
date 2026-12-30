package storedrule

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/rules"
)

// Pattern stands in for rules.Parse on a saved key, so the two must agree on every key a save can produce.
//
// Mutants: a suffix cut at the wrong label, a star label read as a literal one, a byte count that includes the star (it orders
// wildcards), a subdomains rule compiled as a glob.
func TestPatternMatchesParse(t *testing.T) {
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
	inputs := []string{"a*.b.example.co.uk", "*.a.b.c.example.com", "x_y.example.ir", "*.مثال.ir", "مثال.a*.مثال.ir", "a.b-*-c.example.org"}
	for _, c := range file.Cases {
		if c.Op == "rules_parse" {
			inputs = append(inputs, c.Input)
		}
	}
	compared := map[rules.Kind]int{}
	for _, in := range inputs {
		want, err := rules.Parse(in)
		if err != nil {
			continue
		}
		got, err := Pattern(want.Key())
		if err != nil {
			t.Errorf("%q: %v", want.Key(), err)
			continue
		}
		parsed, err := rules.Parse(want.Key())
		if err != nil {
			t.Errorf("%q: the key does not parse: %v", want.Key(), err)
			continue
		}
		if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", parsed) {
			t.Errorf("%q:\nstored %+v\nparsed %+v", want.Key(), got, parsed)
		}
		compared[got.Kind]++
	}
	for _, k := range []rules.Kind{rules.KindDomain, rules.KindSubdomains, rules.KindGlob, rules.KindDestCC, rules.KindDestAS, rules.KindSrcCC} {
		if compared[k] == 0 {
			t.Errorf("no %s key was compared", k)
		}
	}
}

// A key that passed the lists of its day is compiled by its labels. "example.notasuffix*" shapes are refused only because they
// are not canonical text, never by the public suffix list.
func TestPatternDoesNotAskThePublicSuffixList(t *testing.T) {
	// Mutant: Pattern calls rules.Parse, which refuses a star with no registrable domain to its right.
	p, err := Pattern("*.co.uk")
	if err != nil || p.Kind != rules.KindSubdomains || p.LitLabels != 2 {
		t.Fatalf("%+v %v", p, err)
	}
	for _, bad := range []string{"", "a..b", "a.b.", "A.example.org", "a b.org", `a\046b.org`, "a.*", "*", "a*b*.org", "*.*.org"} {
		if p, err := Pattern(bad); err == nil {
			t.Errorf("%q read as %+v", bad, p)
		}
	}
}

// The keys of this kind that matter most: Iranian names a later list refuses to read. A check of names that are never proxied
// that used rules.Parse would answer an error, or pass them over.
//
// Mutant: the key read by rules.Parse again.
func TestPatternReadsAnIranianKeyParseRefuses(t *testing.T) {
	// The samples the tests of the save path plant (internal/api TestASavedKeyParseRefusesIsStillJudged): a star directly over a
	// public suffix.
	for _, key := range []string{"*.co.ir", "*.ac.ir", "*.co.uk"} {
		if _, err := rules.Parse(key); err == nil {
			t.Fatalf("rules.Parse accepts %s; a test that plants it proves nothing", key)
		}
		p, err := Pattern(key)
		if err != nil || p.Kind != rules.KindSubdomains || p.LitLabels != 2 || p.Key() != key {
			t.Fatalf("%s: %+v %v", key, p, err)
		}
	}
}
