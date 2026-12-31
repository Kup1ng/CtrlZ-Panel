package lint_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The marks of cut days explain the holes of the rollups of raw rows too, and a change figure is made against a period only when no
// mark touches it (P5 5.6, 6.5). So a mark is read, and kept, for as long as those rollups live. The number is in places that cannot
// share a constant: a view of ClickHouse, two statements of the store and a policy of Postgres. The policy is also written out in the
// catalog's list and in the hub role's golden, which only a test on Postgres compares with a database, so they are held here too.
//
// Mutations: any of the reader, the sweep or the policy, in the migration or in either written copy, at the 35 days of the raw log; a
// read bounded to fewer rows than two reasons for each day.
func TestTheCutMarksAreReadAndKeptAsLongAsTheRollupsTheyExplain(t *testing.T) {
	root := repoRoot(t)
	read := func(path string) string {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	numbers := func(what, src, pattern string) []int {
		var out []int
		for _, m := range regexp.MustCompile(pattern).FindAllStringSubmatch(src, -1) {
			n, err := strconv.Atoi(m[1])
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, n)
		}
		if len(out) == 0 {
			t.Fatalf("%s holds no %s", what, pattern)
		}
		return out
	}
	// The views as the last migration leaves each, not one file: a later one may make them again.
	var views strings.Builder
	for _, ddl := range loadCHSchema(t).defs {
		views.WriteString(ddl + "\n")
	}
	lives := numbers("the rollup views", views.String(), `least\((\d+), 30 \*`)
	days := slices.Max(lives)
	if days != slices.Min(lives) {
		t.Errorf("the rollup views keep rows for %v days, not all the same", lives)
	}
	reader := numbers("the reader", read("internal/store/analytics_read.go"), `qAnalyticsCuts = [^\n]*?CURRENT_DATE - (\d+)`)
	for what, got := range map[string][]int{
		"the reader":             reader,
		"the sweep":              numbers("the sweep", read("internal/store/hubingest.go"), `ctrlz\.analytics_log_cuts WHERE day < CURRENT_DATE - (\d+)`),
		"migration 0215":         numbers("migration 0215", read("migrations/postgres/0215_p8_log_rows_cap.sql"), `CURRENT_DATE - (\d+)`),
		"the catalog's policies": numbers("the catalog's policies", read("migrations/catalog/policies.yaml"), `hub_cuts_sweep_age[^\n]*CURRENT_DATE - (\d+)`),
		"the hub's golden": numbers("the hub's golden", read("internal/store/catalogtest/testdata/ctrlz_hub_grants.golden"),
			`hub_cuts_sweep_age[^\n]*CURRENT_DATE - (\d+)`),
	} {
		for _, n := range got {
			if n != days {
				t.Errorf("%s holds a mark for %d days, and a rollup of raw rows lives %d", what, n, days)
			}
		}
	}
	if n := numbers("the reader", read("internal/store/analytics_read.go"), `qAnalyticsCuts = [^\n]*?LIMIT (\d+)`)[0]; n < 2*(days+1) {
		t.Errorf("the reader takes at most %d marks, and %d days hold two reasons each", n, days+1)
	}
}

// The status route lists the newest marks of the window, at most statusCuts of them, and every text a token holder or a user reads
// about it says both numbers. The Persian text of /docs/api is written by hand from the English one, and no other test compares their
// numbers: apiTexts.test.ts only holds the generated JSON to its source, so it kept the 35 days of the first design (review CLC-3-1).
//
// Mutations: the window or the length changed in one of the texts, in the reader or in the route alone; the sentence with a number
// taken out of one of them.
func TestEveryTextOfTheStatusRouteNamesTheWindowAndLengthOfTheCutList(t *testing.T) {
	root := repoRoot(t)
	read := func(path string) string {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	// The Persian digits are a run of ten code points, so a text is read with the Latin ones in their place.
	latin := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r >= '۰' && r <= '۹' {
				return '0' + r - '۰'
			}
			return r
		}, s)
	}
	one := func(path, pattern string) string {
		m := regexp.MustCompile(pattern).FindStringSubmatch(read(path))
		if m == nil {
			t.Fatalf("%s holds no %s", path, pattern)
		}
		return m[1]
	}
	days := one("internal/store/analytics_read.go", `qAnalyticsCuts = [^\n]*?CURRENT_DATE - (\d+)`)
	most := one("internal/api/routes_analytics.go", `const statusCuts = (\d+)`)
	for _, c := range []struct {
		path, pattern string
		// times is how often the file says it: a document has it in the text of the operation and in that of the field.
		times int
	}{
		{"api/openapi.yaml", `of the last (\d+), on which some rows were not kept[ ,(]+at most (\d+) entries`, 2},
		{"api/public-openapi.yaml", `of the last (\d+), on which some rows were not kept[ ,(]+at most (\d+) entries`, 2},
		{"content/fa/api/getAnalyticsStatus.mdx", "`cuts` [^\\n.:]*?([۰-۹]+) روز گذشته [^\\n.:]*?حداکثر ([۰-۹]+) مورد", 1},
		{"packages/ui/src/docs/publicApiTexts.generated.json", "`cuts` [^\\n.:]*?([۰-۹]+) روز گذشته [^\\n.:]*?حداکثر ([۰-۹]+) مورد", 1},
	} {
		found := regexp.MustCompile(c.pattern).FindAllStringSubmatch(read(c.path), -1)
		if len(found) != c.times {
			t.Errorf("%s says the window and the length of the cut list %d times, want %d", c.path, len(found), c.times)
		}
		for _, m := range found {
			if latin(m[1]) != days || latin(m[2]) != most {
				t.Errorf("%s says the last %s days and at most %s entries, and the route gives %s and %s", c.path, latin(m[1]), latin(m[2]), days, most)
			}
		}
	}
}
