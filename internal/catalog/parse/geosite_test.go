package parse

import (
	"context"
	"errors"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

func geoSpec() Spec {
	return Spec{Format: source.FormatGeositePlan, MaxBytes: 1 << 20, MaxEntries: 1000}
}

func cut(t *testing.T, text, list string) ([]string, *Stats, error) {
	t.Helper()
	var got []string
	st, err := Cut(context.Background(), strings.NewReader(text), geoSpec(), geoSpec(), list, func(e *Entry) error {
		s := e.Name.String()
		if e.Exact {
			s = "=" + s
		}
		got = append(got, s)
		return nil
	})
	sort.Strings(got)
	return got, st, err
}

func TestGeositeCutRules(t *testing.T) {
	got, st, err := cut(t, fixture(t, "geosite.yml"), "category-fixture")
	if err != nil {
		t.Fatal(err)
	}
	// domain: is a suffix entry, full: an exact one; ads, keyword, regexp and a one-label name are dropped and counted.
	same(t, got, []string{"=www.example.org", "cn.example.com", "example.com"})
	if st.Lines != 7 || st.Entries != 3 || st.Bad != 0 || st.Lists != 3 ||
		st.Drops[DropAds] != 1 || st.Drops[DropKeyword] != 1 || st.Drops[DropRegexp] != 1 || st.Drops[DropShort] != 1 {
		t.Fatalf("stats %+v", st)
	}
	got, st, err = cut(t, fixture(t, "geosite.yml"), "empty-list")
	if err != nil || len(got) != 0 || st.Lines != 0 {
		t.Fatalf("an empty list is not a missing one: %v %v %+v", got, err, st)
	}
	if _, _, err = cut(t, fixture(t, "geosite.yml"), "no-such-list"); CodeOf(err) != CodeListMissing {
		t.Fatalf("missing list: %v", err)
	}
}

func TestGeositeAttributesAreReadInEveryForm(t *testing.T) {
	text := "lists:\n  - name: x\n    length: 4\n    rules:\n" +
		"      - domain:a.example:@cn:@ads\n" +
		"      - domain:b.example:@cn,@ads\n" +
		"      - domain:c.example @cn\n" +
		"      - full:d.example:@!cn\n"
	var got []string
	_, err := Geosite(context.Background(), strings.NewReader(text), geoSpec(), func(l string, r *GeoRule) error {
		if r != nil {
			got = append(got, r.Name.String()+"/"+strings.Join(r.Attrs, "+"))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	same(t, got, []string{"a.example/cn+ads", "b.example/cn+ads", "c.example/cn", "d.example/!cn"})
	got, st, err := cut(t, text, "x")
	if err != nil {
		t.Fatal(err)
	}
	same(t, got, []string{"=d.example", "c.example"})
	if st.Drops[DropAds] != 2 {
		t.Fatalf("%+v", st)
	}
}

func TestGeositeShapeIsStrict(t *testing.T) {
	good := "lists:\n  - name: x\n    length: 1\n    rules:\n      - domain:a.example\n"
	if _, _, err := cut(t, good, "x"); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		"empty":                 "",
		"no lists key":          "  - name: x\n",
		"wrong first line":      "list:\n",
		"no list":               "lists:\n",
		"rule count differs":    strings.Replace(good, "length: 1", "length: 2", 1),
		"too many rules":        strings.Replace(good, "length: 1", "length: 0", 1),
		"length without name":   "lists:\n    length: 1\n",
		"rules before length":   "lists:\n  - name: x\n    rules:\n",
		"name without length":   "lists:\n  - name: x\n  - name: y\n    length: 0\n    rules: []\n",
		"truncated header":      "lists:\n  - name: x\n",
		"rule outside rules":    "lists:\n  - name: x\n    length: 1\n      - domain:a.example\n",
		"unknown kind":          strings.Replace(good, "domain:a.example", "include:other", 1),
		"no kind":               strings.Replace(good, "domain:a.example", "a.example", 1),
		"empty value":           strings.Replace(good, "domain:a.example", "domain:", 1),
		"bad attribute":         strings.Replace(good, "domain:a.example", "domain:a.example:@A B", 1),
		"attribute without @":   strings.Replace(good, "domain:a.example", "domain:a.example:@", 1),
		"duplicate list":        good + "  - name: x\n    length: 0\n    rules: []\n",
		"bad list name":         strings.Replace(good, "name: x", "name: X y", 1),
		"negative length":       strings.Replace(good, "length: 1", "length: -1", 1),
		"huge length":           strings.Replace(good, "length: 1", "length: 99999999999", 1),
		"wrong indent":          strings.Replace(good, "      - domain", "     - domain", 1),
		"tab":                   strings.Replace(good, "    rules:", "\trules:", 1),
		"non ASCII byte":        strings.Replace(good, "a.example", "a.examplé", 1),
		"NUL in a regexp":       strings.Replace(good, "domain:a.example", "regexp:a\x00b", 1),
		"carriage return":       strings.Replace(good, "length: 1", "length: 1\r", 1),
		"trailing garbage line": good + "garbage\n",
		"line too long":         strings.Replace(good, "a.example", strings.Repeat("a", 1100), 1),
	}
	for name, text := range bad {
		if _, _, err := cut(t, text, "x"); CodeOf(err) != CodeShape {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A comment line before lists: is allowed, as a header of the export may carry one.
	if _, _, err := cut(t, "# fixture\n"+good, "x"); err != nil {
		t.Fatal(err)
	}
}

func TestGeositeBadNamesAreCountedPerList(t *testing.T) {
	text := "lists:\n  - name: a\n    length: 2\n    rules:\n      - domain:bad name.example\n      - domain:ok.example\n" +
		"  - name: b\n    length: 1\n    rules:\n      - domain:another bad.example\n"
	got, st, err := cut(t, text, "a")
	if err != nil {
		t.Fatal(err)
	}
	same(t, got, []string{"ok.example"})
	if st.Bad != 1 || st.Lines != 2 {
		t.Fatalf("the cut counts its own list only: %+v", st)
	}
	whole, err := Geosite(context.Background(), strings.NewReader(text), geoSpec(), func(string, *GeoRule) error { return nil })
	if err != nil || whole.Bad != 2 || whole.Lines != 3 {
		t.Fatalf("%+v %v", whole, err)
	}
}

func TestGeositeLimitsAndStops(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("lists:\n  - name: x\n    length: 50\n    rules:\n")
	for i := 0; i < 50; i++ {
		sb.WriteString("      - domain:a" + strings.Repeat("b", i%5) + ".example\n")
	}
	spec := geoSpec()
	spec.MaxEntries = 49
	if _, err := Geosite(context.Background(), strings.NewReader(sb.String()), spec, func(string, *GeoRule) error { return nil }); CodeOf(err) != CodeTooLarge {
		t.Fatalf("rules: %v", err)
	}
	spec.MaxEntries, spec.MaxBytes = 0, int64(sb.Len()-1)
	if _, err := Geosite(context.Background(), strings.NewReader(sb.String()), spec, func(string, *GeoRule) error { return nil }); CodeOf(err) != CodeTooLarge {
		t.Fatalf("bytes: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Geosite(ctx, strings.NewReader(sb.String()), geoSpec(), func(string, *GeoRule) error { return nil }); CodeOf(err) != CodeTimeout {
		t.Fatalf("ctx: %v", err)
	}
	boom := errors.New("boom")
	if _, err := Geosite(context.Background(), strings.NewReader(sb.String()), geoSpec(), func(string, *GeoRule) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("visit error: %v", err)
	}
	// AnySuffixOK keeps a one-label name.
	spec = geoSpec()
	spec.AnySuffixOK = true
	var n int
	text := "lists:\n  - name: x\n    length: 1\n    rules:\n      - domain:com\n"
	if _, err := Cut(context.Background(), strings.NewReader(text), geoSpec(), spec, "x", func(*Entry) error { n++; return nil }); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
}

func FuzzGeosite(f *testing.F) {
	f.Add([]byte(fixtureBytes("geosite.yml")))
	f.Add([]byte("lists:\n  - name: x\n    length: 1\n    rules:\n      - regexp:^a:@b\n"))
	f.Add([]byte("lists:\n  - name: \n    length:\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		spec := geoSpec()
		_, _ = Cut(context.Background(), strings.NewReader(string(data)), spec, spec, "x", func(e *Entry) error { return nil })
	})
}

func fixtureBytes(name string) string {
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// Cut bounds the whole export by the export's Spec and reads the list's own flags and entry limit from the cut's Spec
// (S1-r1-5). A cut-sized Spec for the export would fail every cut once the export holds more rules than one list may.
func TestCutTakesTheExportsLimitsAndTheCutsFlags(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("lists:\n  - name: big\n    length: 20\n    rules:\n")
	for i := 0; i < 20; i++ {
		sb.WriteString("      - domain:b" + strings.Repeat("c", i) + ".example\n")
	}
	sb.WriteString("  - name: x\n    length: 3\n    rules:\n      - domain:a.example\n      - domain:b.example\n      - domain:com\n")
	text := sb.String()
	export := geoSpec() // 1000 rules: the whole file fits
	cutSpec := Spec{Format: source.FormatGeositePlan, MaxBytes: 1 << 20, MaxEntries: 3, AnySuffixOK: true}
	n := 0
	if _, err := Cut(context.Background(), strings.NewReader(text), export, cutSpec, "x", func(*Entry) error { n++; return nil }); err != nil || n != 3 {
		t.Fatalf("the cut with its own flags: %d entries, %v", n, err)
	}
	// The export holds 23 rules, more than the cut's 3: the cut's Spec as the export's limit fails, which is why Cut takes two.
	if _, err := Cut(context.Background(), strings.NewReader(text), cutSpec, cutSpec, "x", func(*Entry) error { return nil }); CodeOf(err) != CodeTooLarge {
		t.Fatalf("a cut-sized export spec: %v", err)
	}
	// The cut's own entry limit.
	cutSpec.MaxEntries = 2
	if _, err := Cut(context.Background(), strings.NewReader(text), export, cutSpec, "x", func(*Entry) error { return nil }); CodeOf(err) != CodeTooLarge {
		t.Fatalf("a list over its own limit: %v", err)
	}
	// Without AnySuffixOK the one-label rule is dropped, not emitted.
	cutSpec.MaxEntries, cutSpec.AnySuffixOK = 3, false
	n = 0
	if _, err := Cut(context.Background(), strings.NewReader(text), export, cutSpec, "x", func(*Entry) error { n++; return nil }); err != nil || n != 2 {
		t.Fatalf("without AnySuffixOK: %d entries, %v", n, err)
	}
}
