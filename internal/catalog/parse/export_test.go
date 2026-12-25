package parse

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// datdump writes lists as the project's exporter does (v2fly domain-list-community, cmd/datdump): every name and every rule
// with %q.
func datdump(lists ...[]string) string {
	var sb strings.Builder
	sb.WriteString("lists:\n")
	for _, l := range lists {
		fmt.Fprintf(&sb, "  - name: %q\n    length: %d\n    rules:\n", l[0], len(l)-1)
		for _, r := range l[1:] {
			fmt.Fprintf(&sb, "      - %q\n", r)
		}
	}
	return sb.String()
}

// The export as its exporter writes it: quoted names, among them one YAML would read as a number, quoted rules, attributes after
// a colon and a comma, and regexps whose backslashes are escaped. Catches: a parser that reads only the unquoted form, which
// refused the whole export at its second line, and one that keeps the escapes in a rule's text.
func TestGeositeReadsTheExportersQuoting(t *testing.T) {
	text := datdump(
		[]string{"9a9", "domain:a.example:@ads,@cn", "full:b.example:@cn", "regexp:^ad[0-9]+\\.example\\.com$", "keyword:say \"x\""},
		[]string{"category-x", "domain:c.example", "domain:d.example:@!cn"},
	)
	if !strings.Contains(text, `  - name: "9a9"`) || !strings.Contains(text, `      - "regexp:^ad[0-9]+\\.example\\.com$"`) {
		t.Fatalf("the fixture is not the exporter's form:\n%s", text)
	}
	var got []string
	st, err := Geosite(context.Background(), strings.NewReader(text), geoSpec(), func(l string, r *GeoRule) error {
		switch {
		case r == nil:
			got = append(got, l)
		case r.Kind == GeoRegexp || r.Kind == GeoKeyword:
			got = append(got, string(r.Kind)+" "+r.Raw)
		default:
			got = append(got, string(r.Kind)+" "+r.Name.String()+" "+strings.Join(r.Attrs, "+"))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"9a9", "domain a.example ads+cn", "full b.example cn", `regexp ^ad[0-9]+\.example\.com$`, `keyword say "x"`,
		"category-x", "domain c.example ", "domain d.example !cn"}
	if !slices.Equal(got, want) || st.Lists != 2 || st.Lines != 6 || st.Bad != 0 {
		t.Fatalf("got %q, %+v", got, st)
	}
	names, cst, err := cut(t, text, "9a9")
	if err != nil || !slices.Equal(names, []string{"=b.example"}) || cst.Drops[DropAds] != 1 || cst.Drops[DropRegexp] != 1 {
		t.Fatalf("%v %v %+v", names, err, cst)
	}
}

// Quoting is read in the exporter's form and no other. Catches: a quote left open or inside, an escape the exporter cannot write,
// and an escape in a name.
func TestGeositeQuotingIsStrict(t *testing.T) {
	good := "lists:\n  - name: \"x\"\n    length: 1\n    rules:\n      - \"domain:a.example\"\n"
	if _, _, err := cut(t, good, "x"); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string][2]string{
		"a rule left open":           {`"domain:a.example"`, `"domain:a.example`},
		"a rule of one quote":        {`"domain:a.example"`, `"`},
		"a quote inside a rule":      {`"domain:a.example"`, `"domain:a"b.example"`},
		"an escaped quote in a name": {`"domain:a.example"`, `"domain:a\"b.example"`},
		"a backslash in a name":      {`"domain:a.example"`, `"full:a\\b.example"`},
		"another escape in a regexp": {`"domain:a.example"`, `"regexp:a\nb"`},
		"a lone backslash":           {`"domain:a.example"`, `"regexp:a\"`},
		"after the quote":            {`"domain:a.example"`, `"domain:a.example" x`},
		"single quotes":              {`"domain:a.example"`, `'domain:a.example'`},
		"a list name left open":      {`name: "x"`, `name: "x`},
		"an escape in a list name":   {`name: "x"`, `name: "x\\"`},
		"an empty list name":         {`name: "x"`, `name: ""`},
		"a list name with a space":   {`name: "x"`, `name: "x y"`},
	} {
		text := strings.Replace(good, c[0], c[1], 1)
		if _, _, err := cut(t, text, "x"); CodeOf(err) != CodeShape {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// With a listener the whole export is read and every line that does not fit is told; the error is the first one's, so the source
// is refused all the same. Without one the parse stops there. Catches: a report that shows one form a run, and a misfit that
// makes misfits of the lines after it.
func TestGeositeTellsEveryMisfit(t *testing.T) {
	text := "lists:\n" +
		"  - name: \"a\"\n" + // 2
		"    length: 3\n" + // 3
		"    rules:\n" + // 4
		"      - \"include:other\"\n" + // 5
		"      - \"domain:a.example:@A B\"\n" + // 6
		"      - \"domain:ok.example\"\n" + // 7
		"  - name: {b}\n" + // 8
		"    length: many\n" + // 9
		"    rules:\n" + // 10
		"      - \"domain:b.example\"\n" + // 11
		"  extra: true\n" + // 12
		"  - name: \"c\"\n" + // 13
		"    length: 2\n" + // 14
		"    rules:\n" + // 15
		"      - \"domain:c.example\"\n" // 16
	var told []string
	spec := geoSpec()
	spec.Note = func(n Note) { told = append(told, fmt.Sprintf("%d %s", n.Line, n.Why)) }
	visit := func(string, *GeoRule) error { return nil }
	st, err := Geosite(context.Background(), strings.NewReader(text), spec, visit)
	var pe *Error
	if !errors.As(err, &pe) || pe.Code != CodeShape || pe.Line != 5 {
		t.Fatalf("the first misfit: %v", err)
	}
	want := []string{"5 rule_kind", "6 rule_attribute", "8 list_name", "9 list_length", "12 shape", "16 rule_count"}
	if !slices.Equal(told, want) || st.Lists != 3 || st.Lines != 5 {
		t.Fatalf("told %q, %+v", told, st)
	}
	st, err = Geosite(context.Background(), strings.NewReader(text), geoSpec(), visit)
	if CodeOf(err) != CodeShape || st.Lines != 1 {
		t.Fatalf("without a listener: %v %+v", err, st)
	}
	// A first line that is not lists: is told and read on as a line of the export.
	told = nil
	if _, err := Geosite(context.Background(), strings.NewReader("  - name: \"a\"\n    length: 0\n    rules:\n"), spec, visit); CodeOf(err) != CodeShape ||
		!slices.Equal(told, []string{"1 export_start"}) {
		t.Fatalf("%v %q", err, told)
	}
}
